//! sBPF interpreter subset: ELF64 validation, instruction decode, metered
//! execution over bounded memory regions, and a syscall boundary.
//!
//! Honest scope: this is a deterministic research subset for Solana
//! Hypercore, NOT a drop-in replacement for the Agave/solana-sbpf VM and
//! NOT consensus-compatible. Known divergences/gaps are listed at the end
//! of this module doc. Nothing here claims mainnet equivalence.
//!
//! Encoding facts used (verified against authoritative sources):
//! - Instructions are 8 bytes, little-endian: opcode:u8, dst:u4|src:u4
//!   (dst in the low nibble of byte 1), offset:i16, imm:i32. `lddw`
//!   (opcode 0x18) is a 16-byte wide instruction whose second slot carries
//!   the high 32 bits of a 64-bit immediate.
//!   Source: Linux kernel eBPF instruction-set documentation
//!   (docs.kernel.org/bpf/instruction-set.html).
//! - Instruction classes (low 3 opcode bits): LD=0x00, LDX=0x01, ST=0x02,
//!   STX=0x03, ALU=0x04, JMP=0x05, JMP32=0x06, ALU64=0x07. For ALU/JMP the
//!   opcode is `code | source_bit(0x08 for register) | class`; ALU codes
//!   include ADD=0x00, SUB=0x10, MUL=0x20, DIV=0x30, MOV=0xb0; JMP codes
//!   include JA=0x00, CALL=0x80 (opcode 0x85), EXIT=0x90 (opcode 0x95).
//!   Load/store opcode is `mode | size | class` with MEM mode=0x60 and
//!   sizes W=0x00, H=0x08, B=0x10, DW=0x18 (e.g. ldxdw=0x79, stxdw=0x7b).
//!   Source: same kernel documentation.
//! - ELF64 program header is 56 bytes: p_type:u32, p_flags:u32,
//!   p_offset:u64, p_vaddr:u64, p_paddr:u64, p_filesz:u64, p_memsz:u64,
//!   p_align:u64. PT_LOAD=1, PT_DYNAMIC=2, PT_NULL=0; PF_X=0x1, PF_W=0x2,
//!   PF_R=0x4. Source: elf(5) man page / Oracle Linker and Libraries Guide.
//! - Solana sBPF ELF: ELFCLASS64, little-endian, e_machine=EM_BPF (247)
//!   for current programs (legacy EM_SBF=263 also accepted here), and the
//!   sBPF version is carried in e_flags (0..=3). Static syscalls use the
//!   call opcode 0x85 with src_reg=0 and imm = murmur32 hash of the syscall
//!   name; internal calls use src_reg=1 with imm as a relative pc offset.
//!   Sources: SIMD-0161/0178/0189 (simd.watch), solana-sbpf crate docs.
//!
//! Deliberate divergences from upstream eBPF/sBPF semantics:
//! - Division/modulo by zero is a deterministic error here (task
//!   requirement). Upstream eBPF defines dst=0 (div) / dst unchanged (mod).
//! - Compute metering is 1 unit per instruction slot (lddw = 2) plus the
//!   per-syscall model costs below. This is NOT Solana compute-unit
//!   calibrated and claims no canonical cost parity.
//! - e_entry must be a virtual address inside an executable PT_LOAD
//!   segment, 8-byte aligned. Section headers are ignored entirely.
//! - Implemented opcodes: ALU64, ALU32, JMP, JMP32, byte-swap,
//!   loads/stores (MEM mode), atomics (4/8-byte, fetch/xchg/cmpxchg),
//!   `lddw`, internal call, `callx` (target validated against the
//!   entry text segment), static syscalls, exit. Signed div/mod,
//!   sign-extending loads, and everything else are deterministic
//!   `UnsupportedOpcode` errors, never a panic or a guess.
//! - ELF: all PT_LOAD virtual ranges must be disjoint and clear of
//!   the reserved stack/heap/input ranges. `PT_DYNAMIC` is parsed:
//!   only `R_BPF_64_RELATIVE` relocations (validated place/target,
//!   load bias zero) are applied; `DT_RELA`, `DT_NEEDED`, other
//!   relocation types/tags are explicit load-time errors. A
//!   relocation place must not alias the dynamic entries or the
//!   relocation table itself (by virtual address or shared file
//!   bytes), `DT_RELCOUNT` must equal the relative-relocation
//!   count, `DT_FLAGS` may carry only `DF_BIND_NOW`, and no
//!   dynamic tag may repeat — each would otherwise let a loader
//!   applying relocations sequentially in mapped memory diverge
//!   from the bytes validated here.
//! - The input region is read-only by default; `Config::writable_input`
//!   maps it writable like the canonical runtime buffer (bounded to
//!   the region, write-back visible in `Outcome::memory`).
//! - Memory model (canonical Solana layout): program/rodata at
//!   `0x1_0000_0000`, stack at [`STACK_BASE`], heap at [`HEAP_BASE`],
//!   input at [`INPUT_BASE`]. The stack is one contiguous writable
//!   region; the entry frame occupies its first
//!   [`CANONICAL_STACK_FRAME_SIZE`] bytes with `r10 = STACK_BASE +
//!   frame_size` (locals below `r10`), and each internal call moves
//!   `r10` up by one frame, so a callee frame never overlaps its
//!   caller's locals and `[r10]` at entry is the next frame's area,
//!   not out of bounds. Guest loads/stores/atomics may be unaligned
//!   (the canonical VM translates the address and accesses the bytes;
//!   compiled programs emit wide loads at packed instruction-data
//!   offsets), but every access must still lie entirely inside one
//!   region with the required permission. Entry ABI: `r1 =
//!   INPUT_BASE`; when the input buffer is exactly the canonical
//!   serialized layout (account records, instruction-data length +
//!   data, program id, optional account-pointer array), `r2` points
//!   at the instruction data inside it, as the canonical VM sets it
//!   (programs using the r2 entrypoint read `[r2 - 8]` for the data
//!   length); a buffer that is not that layout leaves `r2 = 0`.
//!
//! Safe syscall subset (`BuiltinSyscalls`, the default handler):
//! Arguments are in r1..=r5, the return value is written to r0 (0 on
//! success for every implemented syscall), and every guest buffer must lie
//! entirely inside one readable/writable memory region (checked bounds,
//! checked arithmetic, no alignment requirement for syscall buffers).
//! Zero-length buffers are never dereferenced, so a null pointer with
//! length 0 is accepted. Each syscall validates all of its buffers and
//! caps before any side effect, so a rejected syscall writes nothing and
//! appends no log entry. Syscall hashes are murmur3-32 (seed 0) of the
//! syscall name, as in static-syscall sBPF.
//!
//! | Syscall | Arguments | Model cost (plus 1 for the call slot) |
//! |---|---|---|
//! | `sol_log_` | r1=ptr, r2=len (<= [`MAX_LOG_MESSAGE_BYTES`]) | 100 + len |
//! | `sol_log_64_` | r1..=r5 = five u64 values | 100 |
//! | `sol_log_compute_units_` | no arguments (r1..=r5 ignored, no guest buffer dereferenced); captures [`LogEntry::ComputeUnitsRemaining`] with the model compute remaining after this call's charge (interpreter-supplied; `UnsupportedSyscallContext` when driven directly without it, never a fabricated 0) | 100 |
//! | `sol_sha256` | r1=ptr to (ptr,len) slice descriptors, r2=slice count (<= [`MAX_SHA256_SLICES`], total <= [`MAX_SHA256_TOTAL_BYTES`]), r3=result ptr (32 bytes) | 100 + 10*slices + total bytes |
//! | `sol_memcpy_` / `sol_memmove_` | r1=dst, r2=src, r3=len (<= [`MAX_MEM_OP_BYTES`]) | 10 + len |
//! | `sol_memset_` | r1=dst, r2=byte (low 8 bits), r3=len | 10 + len |
//! | `sol_memcmp_` | r1=s1, r2=s2, r3=len, r4=result ptr (i32, first differing byte difference or 0) | 10 + len |
//! | `abort` | none; always `GuestAbort` | 10 |
//! | `sol_panic_` | r1=file ptr, r2=file len (<= [`MAX_PANIC_FILE_BYTES`]), r3=line, r4=column; always `GuestPanic` | 10 + file len |
//! | `sol_get_clock_sysvar` | r1=dst (40 bytes, caller-supplied [`ClockSysvar`], little-endian field order slot, epoch_start_timestamp, epoch, leader_schedule_epoch, unix_timestamp) | 100 |
//! | `sol_create_program_address` | r1=ptr to (ptr,len) seed descriptors, r2=seed count (<= [`MAX_PDA_SEEDS`], each <= [`MAX_PDA_SEED_LEN`] bytes), r3=program-id ptr (32 bytes), r4=result ptr (32 bytes); canonical PDA, see below | 100 + total seed bytes |
//! | `sol_try_find_program_address` | as above plus r5=bump result ptr (1 byte); canonical PDA bump search, see below | (100 + total seed bytes + 1 bump byte) per bump attempt actually tried |
//! | `sol_set_return_data` | r1=ptr, r2=len (<= [`MAX_RETURN_DATA`]); overwrites the return-data slot, stamped with the running program's id | 10 + len |
//! | `sol_get_return_data` | r1=dst, r2=dst capacity (<= [`MAX_MEM_OP_BYTES`]), r3=program-id dst (32 bytes); r0 = full return-data length (may exceed capacity; only `min(capacity, length)` bytes are copied), or 0 when no (or empty) return data is set, in which case nothing is written | 10 + bytes copied |
//! | `sol_invoke_signed_c` / `sol_invoke_signed_rust` | CPI boundary: `UnsupportedCpi` in the default handler, never fake success; opt-in safe subset via [`CpiSyscalls`] (below) | 1000 |
//! | `sol_log_pubkey` | r1=ptr (32 bytes); captured raw, not base58 | 100 |
//! | `sol_log_data` | r1=ptr to (ptr,len) descriptors, r2=count (caps [`MAX_LOG_DATA_SLICES`]/[`MAX_LOG_DATA_TOTAL_BYTES`]) | 100 + 10*slices + total |
//! | `sol_get_rent_sysvar` | r1=dst (17 bytes, host-supplied [`crate::rent_sysvar::RentSysvar`], validated) | 100 |
//! | `sol_get_epoch_schedule_sysvar` | r1=dst (33 bytes, host-supplied [`EpochScheduleSysvar`]) | 100 |
//! | `sol_get_last_restart_slot` | r1=dst (8 bytes, host-supplied slot) | 100 |
//! | `sol_remaining_compute_units` | r0 = model compute remaining after this call's charge (interpreter-supplied; `UnsupportedSyscallContext` when driven directly) | 10 |
//! | `sol_get_stack_height` | r0 = invoke-stack height (1 at top level) | 10 |
//! | `sol_get_epoch_rewards_sysvar` | r1=dst (81 bytes, host-supplied [`EpochRewardsSysvar`]) | 100 |
//! | `sol_get_sysvar` | r1=sysvar-id ptr (32 bytes), r2=dst, r3=offset, r4=len (<= [`MAX_MEM_OP_BYTES`]); serves only host-supplied clock/rent/epoch-schedule/last-restart-slot/epoch-rewards/slot-hashes/stake-history by canonical sysvar id (the SIMD-0127 supported set); slot-hashes/stake-history are typed host entries ([`SlotHashEntry`]/[`StakeHistoryEntry`], <= 512 each, strictly descending slot/epoch) serialized as a u64 count plus fixed-size entries, zero-padded to the fixed sysvar account size; r0 = 0 copied, 1 offset+len exceeds sysvar data, 2 sysvar not supplied/unknown id (graceful codes, nothing written); bad pointers are errors | 100 + len |
//! | `sol_alloc_free_` | r1=size, r2=free ptr; free ptr != 0 is a no-op returning 0 (bump heap never reclaims, canonical legacy behaviour); free ptr == 0 bump-allocates 8-byte-aligned from the writable heap region at [`HEAP_BASE`], r0 = address or 0 when it does not fit / no heap is mapped (never an error, never wraps, offset resets each guest run) | 10 + size when the allocation fits, else 10 |
//! | `sol_get_processed_sibling_instruction` | r1=index into the host-supplied processed-sibling list (reverse order: 0 = most recent), r2=meta ptr (two u64: data_len, accounts_len), r3=program-id dst (32), r4=data dst, r5=accounts dst (34-byte metas: pubkey, signer byte, writable byte); r0 = 1 found / 0 not found (nothing written). Found: if meta lengths exactly match the sibling, program id/data/accounts are written and meta is left unchanged; otherwise only the exact required lengths are written to meta. No host-supplied list = empty list, r0 = 0 | 100, plus data bytes + 34*accounts on the exact-match write phase |
//! | `sol_get_epoch_stake` | r1=vote-account address ptr (32 bytes) or 0 for total cluster stake; r0 = host-supplied current-epoch active stake for that vote account (0 when the supplied epoch stakes contain no such vote account, canonical SIMD-0133), or the checked total of the supplied stakes when r1 is null. No host-supplied epoch stakes = `UnsupportedSyscallContext`, never a fabricated 0/total; a non-null pointer must be fully readable | 100 |
//! | `sol_get_fees_sysvar` | r1=dst (8 bytes, host-supplied [`FeesSysvar`] `lamports_per_signature`, little-endian; deprecated canonical syscall, served only when the host supplies it, never invented; not part of the SIMD-0127 `sol_get_sysvar` set) | 100 |
//! | `sol_curve_validate_point` | r1=curve id, r2=point ptr (32 bytes), r3=result ptr (ignored, may be null); only curve id 0 ([`CURVE25519_EDWARDS`]) is implemented, via the established Ed25519 decompression check ([`is_on_curve`]): r0 = 0 valid point, 1 invalid point. Any other curve id is `UnsupportedSyscallContext`, never a guessed verdict | 100 |
//! | `sol_sha512` | r1=ptr to (ptr,len) slice descriptors, r2=slice count, r3=result ptr (64 bytes); same caps as `sol_sha256`, via the established `sha2` SHA-512 re-exported by `ed25519-dalek` | 100 + 10*slices + total bytes |
//! | `sol_curve_group_op` | r1=curve id, r2=group op ([`CURVE_GROUP_OP_ADD`]/[`CURVE_GROUP_OP_SUBTRACT`]/[`CURVE_GROUP_OP_MULTIPLY`]), r3=left ptr (32 bytes), r4=right ptr (32 bytes), r5=result ptr (32 bytes); only Edwards (curve id 0): add/subtract take two compressed points, multiply takes a canonical little-endian scalar (< group order) on the left and a compressed point on the right. r0 = 0 success (result written), 1 invalid point or non-canonical scalar (nothing written). Any other curve id or group op is abort-style `UnsupportedSyscallContext` (SIMD-0137), never a guessed result | 473 add / 475 subtract / 2,177 multiply (canonical Agave curve25519 Edwards costs, see `crate::compute_budget`) |
//! | `sol_curve_multiscalar_mul` | r1=curve id, r2=scalars ptr (`r4` canonical 32-byte little-endian scalars), r3=points ptr (`r4` compressed 32-byte points), r4=points len (<= [`MAX_CURVE_MULTISCALAR_POINTS`]), r5=result ptr (32 bytes); only Edwards (curve id 0), result is the sum of scalar*point (identity when `r4` is 0, in which case r2/r3 are never dereferenced and may be null). r0 = 0 success, 1 any invalid point or non-canonical scalar (nothing written). Other curve ids are abort-style `UnsupportedSyscallContext` | 2,273 + 758 per additional point beyond the first (canonical Agave cost; an empty MSM pays the base) |
//!
//! Sysvars other than clock/rent/epoch-schedule/last-restart-slot/
//! epoch-rewards/fees/slot-hashes/stake-history (slot-hashes and
//! stake-history only via `sol_get_sysvar`, exactly as canonical
//! SIMD-0127 serves them; fees only via its deprecated dedicated
//! syscall), and the canonical crypto syscalls enumerated in
//! [`UNIMPLEMENTED_CANONICAL_SYSCALLS`] (`sol_keccak256`,
//! `sol_secp256k1_recover`, `sol_blake3`, `sol_poseidon`,
//! `sol_curve_pairing_map`, `sol_alt_bn128_group_op`,
//! `sol_alt_bn128_compression`, `sol_big_mod_exp`; Ristretto
//! point validation/group ops/multiscalar mul under the
//! `sol_curve_*` family likewise) remain fail-closed
//! (`UnknownSyscall`, resp. abort-style
//! `UnsupportedSyscallContext` for an unimplemented curve id, per
//! SIMD-0137), never fake success: no established implementation
//! of those primitives is reachable from this crate's
//! dependencies, and none is hand-rolled here. The seam for each
//! is exactly one established crate added as a direct dependency
//! (confirm the exact ABI/return codes against Agave at that
//! time; the summaries below are orientation, not a spec):
//! `sol_keccak256` (slice-descriptor ABI like `sol_sha256`, 32-byte
//! result) needs RustCrypto `keccak`/`sha3` or `tiny-keccak` —
//! `keccak` 0.2.3 is already in the workspace `Cargo.lock`, but
//! only as a transitive dependency of the oracle's optional
//! `ml-dsa`, not in this crate's tree, so it cannot be called
//! from here without a manifest change; `sol_blake3` (same ABI)
//! needs the `blake3` crate; `sol_poseidon` (parameters,
//! endianness, slice descriptors, 32-byte result) needs
//! `light-poseidon` or an arkworks BN254 stack;
//! `sol_secp256k1_recover` (32-byte hash, recovery id, 64-byte
//! signature, 64-byte uncompressed public-key result) needs
//! `libsecp256k1` or RustCrypto `k256`; `sol_curve_pairing_map`
//! (BLS12-381 pairing over point pairs) needs an arkworks
//! BLS12-381 stack; `sol_alt_bn128_group_op` /
//! `sol_alt_bn128_compression` (BN254 G1/G2 add/mul/pairing and
//! point compression, variable-length inputs) need
//! `solana-alt-bn128` or arkworks BN254; `sol_big_mod_exp`
//! (parameter struct of base/exponent/modulus slices, result the
//! modulus length) needs `solana-big-mod-exp` or `num-bigint`.
//! Edwards group ops above are the exception: `curve25519-dalek`
//! is already in this crate's dependency tree (transitively, via
//! the direct `ed25519-dalek` dependency), and its point/scalar
//! arithmetic is reached through `ed25519-dalek`'s public
//! `VerifyingKey::to_edwards` / `SigningKey::to_scalar` surface
//! (see the helpers by [`is_on_curve`]). Adding
//! `curve25519-dalek` as a direct dependency would let that seam
//! be replaced by its named `Scalar::from_canonical_bytes` /
//! `EdwardsPoint` API and would also unlock Ristretto; until
//! then Ristretto stays fail-closed. `sol_alloc_free_` is the
//! legacy bump-heap syscall: canonical runtimes restrict it for new
//! deployments, so a harness modelling current deployment rules must
//! reject it at load/policy level; this handler only executes it
//! faithfully when called.
//! Return data requires a host-supplied program id in the standalone
//! handler (`ReturnDataProgramIdMissing` otherwise).
//!
//! Canonical PDA derivation: [`create_program_address`] hashes the
//! canonical preimage `seed_0 || ... || seed_n || program_id ||
//! "ProgramDerivedAddress"` with the established SHA-256 in
//! `crate::hash`, under the canonical caps (<= 16 seeds, <= 32 bytes
//! per seed), and rejects the candidate when it lies on the Ed25519
//! curve ([`SbpfError::PdaAddressOnCurve`], canonical `InvalidSeeds`).
//! [`find_program_address`] appends a one-byte bump seed and tries
//! bumps 255 down to 1 inclusive (255 candidates; bump 0 is never
//! tried by the canonical search), returning the first off-curve
//! candidate, or [`SbpfError::PdaBumpNotFound`] if every candidate is
//! on-curve. The off-curve check ([`is_on_curve`]) is decompression
//! success of the candidate as a compressed Edwards-y point via the
//! established `ed25519-dalek` library (its `VerifyingKey::from_bytes`
//! is exactly `CompressedEdwardsY::decompress`, the primitive Solana's
//! `Pubkey::is_on_curve` uses); no curve arithmetic is implemented
//! here. Seed boundaries are not length-prefixed in the preimage
//! (canonical property), so `["ab", "c"]` and `["a", "bc"]` hash the
//! same candidate. A non-canonical (lower) bump that is also
//! off-curve is a different valid PDA for the same seeds; only the
//! first bump found from 255 is canonical. Derivation alone grants
//! no privilege; signer privilege is granted only by the CPI engine,
//! only for an address derived from the *caller* program's id
//! (host-supplied frame, never a guest-supplied program id), and
//! never for writable. [`derive_model_pda`] / [`find_model_pda`]
//! remain only as labelled hash-candidate helpers for differential
//! tests; syscalls and CPI signer derivation do not use them.
//!
//! Return data: one slot per handler/engine, holding
//! `(setter program id, bytes)` with at most [`MAX_RETURN_DATA`]
//! bytes; setting more is an error, never a truncation, and a rejected
//! set leaves the previous slot untouched. In [`CpiSyscalls`] the slot
//! lives in the engine: it is cleared after an invoke passes
//! validation and is charged, just before dispatch (so a callee that
//! sets nothing leaves it empty, and the system program never sets
//! it); a model executor may set it via [`CpiCallContext`], stamped
//! with its own program id, and nested invokes clear/set it the same
//! way, so after a successful invoke the caller reads the most recent
//! setter's data. A failed dispatch restores the pre-invoke slot
//! together with account state (atomic rollback; canonical Solana
//! aborts the whole transaction on CPI failure, so this
//! recoverable-error behaviour is a documented model choice, not a
//! canonical claim). Validation/budget failures before dispatch leave the slot
//! untouched. In the standalone [`BuiltinSyscalls`] the setter stamp
//! is the host-supplied program id ([`BuiltinSyscalls::with_program_id`],
//! zero if the host supplied none).
//!
//! Safe CPI subset (opt-in [`CpiSyscalls`] / [`CpiEngine`], not the
//! default handler): both the C ABI (`sol_invoke_signed_c`) and the
//! Rust ABI (`sol_invoke_signed_rust`, stable-layout serialization
//! subset documented on [`parse_sol_invoke_signed_rust`]) are parsed
//! with strict caps and checked guest-memory bounds, including signer
//! seeds (<= [`MAX_CPI_SIGNERS`] signers; C `SolSignerSeeds` and Rust
//! `&[&[&[u8]]]` have the same (ptr, len) descriptor layout). The
//! host-supplied caller frame is the privilege ceiling: a callee
//! account must already be in the caller frame and its writable flag
//! must not exceed the caller's; its signer flag must not exceed the
//! caller's either, except that signer may be granted for an account
//! whose address is the canonical PDA derived from the caller program's
//! id and supplied signer seeds (see canonical PDA derivation above —
//! this is the one privilege the seeds can mint, and only signer).
//! Guest-written account-info flags are parsed for structure only and
//! are never trusted for privilege. The callee program must be on an
//! explicit allowlist; the system program is dispatched for real
//! (atomic, via `crate::system_program`), and other allowlisted
//! programs run only if the host registered a model executor
//! function, otherwise `CpiProgramUnsupported`. Nested invokes share
//! one [`SharedComputeBudget`] pool (signer-seed derivation and
//! system-program account-space allocation are charged into the
//! same pool, the latter per byte of `space`; checked adapter
//! account-data writes are likewise charged per byte written), are
//! depth-limited ([`MAX_CPI_DEPTH`]), duplicate account metas are
//! privilege-merged, and self-CPI / cycles are allowed within the
//! depth limit, with a nested failure aborting the
//! whole top-level invoke even if an executor catches it. A
//! failed invoke rolls account state and return data back, and so
//! does a guest run that fails after a successful invoke (run
//! atomicity in [`CpiSyscalls`]); compute already charged is not
//! refunded. Callee account changes land in the engine's account map
//! and are NOT written back into guest account-info memory.
//!
//! Callee coverage model (devnet-ready registry): every executor is
//! tagged [`CpiCalleeKind`] — system native (executed for real),
//! native adapter (known native id, strict shape validation from
//! `crate::native_programs` / memo / compute-budget runs before the
//! host adapter, which owns any state effect), sBPF executor (host
//! function standing in for a loaded sBPF program; no ELF callee is
//! executed by the engine itself), or plain model executor.
//! [`CpiEngine::callee_coverage_report`] enumerates system + every
//! known native id + every registered/allowlisted program with a
//! status that never conflates shape-validated or adapter-backed
//! with executed-for-real. Identified-only natives (loader v4, ZK
//! ElGamal proof, native loader) cannot be registered at all.
//! [`CpiEngine::preflight_invoke`] dry-runs every pre-dispatch check
//! (coverage, privilege ceiling, signer-seed derivation, budget)
//! without charging, dispatching, or mutating anything.
//!
//! Log capture is bounded: at most [`MAX_LOG_ENTRIES`] entries and
//! [`MAX_LOG_TOTAL_BYTES`] accounted bytes (message bytes, plus 40 per
//! `sol_log_64_` entry and 8 per `sol_log_compute_units_` entry);
//! exceeding either is `LogCaptureFull`, never a
//! silent truncation. Captured `sol_log_` messages are raw guest bytes
//! (no UTF-8 validation or lossy conversion). `sol_memcpy_` rejects
//! overlapping buffers (`OverlappingSyscallBuffers`); `sol_memmove_`
//! allows overlap and copies as if through a snapshot. The clock is
//! exactly the caller-supplied deterministic value, or
//! `UnsupportedClockSysvar` when none was supplied — never wall-clock
//! time. Every other syscall hash is `UnknownSyscall`.

use std::borrow::Cow;
use std::fmt;

/// ELF magic bytes.
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// ELFCLASS64.
pub const ELFCLASS64: u8 = 2;
/// ELFDATA2LSB (little-endian).
pub const ELFDATA2LSB: u8 = 1;
/// EM_BPF: current Solana sBPF e_machine value.
pub const EM_BPF: u16 = 247;
/// EM_SBF: legacy Solana sBPF e_machine value, also accepted.
pub const EM_SBF: u16 = 263;
/// PT_NULL program header type.
pub const PT_NULL: u32 = 0;
/// PT_LOAD program header type.
pub const PT_LOAD: u32 = 1;
/// PT_DYNAMIC program header type (bounds-checked, then ignored).
pub const PT_DYNAMIC: u32 = 2;
/// PF_X segment flag.
pub const PF_X: u32 = 0x1;
/// PF_W segment flag.
pub const PF_W: u32 = 0x2;
/// PF_R segment flag.
pub const PF_R: u32 = 0x4;

const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const MAX_PROGRAM_HEADERS: u16 = 64;
/// Cap on any single segment's in-memory size (allocation-bomb guard).
pub const MAX_SEGMENT_MEMSZ: u64 = 16 * 1024 * 1024;
/// Cap on the sum of all PT_LOAD in-memory sizes. Bounded near the
/// canonical 10 MiB program-account limit (plus bss headroom) so a
/// tiny ELF cannot materialize tens of MiB at load.
pub const MAX_TOTAL_MEMSZ: u64 = 16 * 1024 * 1024;
/// Hard cap on bytes copied/zeroed to set up one run (segment
/// templates + stack + heap + input), enforced before any of that
/// copying happens. Setup work is therefore bounded
/// absolutely, not merely exposed via `Program::setup_bytes`.
pub const MAX_SETUP_BYTES: u64 = 32 * 1024 * 1024;
/// Cap on instruction slots in the entry text segment.
pub const MAX_TEXT_SLOTS: usize = 1_000_000;
/// Cap on the input buffer accepted by `Program::run`.
pub const MAX_INPUT_LEN: usize = 16 * 1024 * 1024;

/// Base of the stack memory region in this subset's memory map.
pub const STACK_BASE: u64 = 0x2_0000_0000;
/// Base of the heap memory region (only mapped when heap_size > 0).
pub const HEAP_BASE: u64 = 0x3_0000_0000;
/// Base of the read-only input memory region.
pub const INPUT_BASE: u64 = 0x4_0000_0000;
/// Canonical sBPF stack frame size in bytes. Compiled programs
/// address locals as `[r10 - offset]` with offsets up to this size,
/// so a smaller frame stride makes callee frames overlap caller
/// locals.
pub const CANONICAL_STACK_FRAME_SIZE: usize = 4096;
/// Canonical maximum internal-call depth.
pub const CANONICAL_MAX_CALL_DEPTH: usize = 64;
/// Canonical default heap size in bytes (adjustable up to 256 KiB
/// by compute-budget request in the canonical runtime; the caller
/// models that through `Config::heap_size`).
pub const CANONICAL_HEAP_SIZE: usize = 32 * 1024;

// Static-syscall hashes: murmur3-32 (seed 0) of the syscall name.
pub const SYSCALL_ABORT: u32 = 0xb6fc_1a11;
pub const SYSCALL_SOL_PANIC: u32 = 0x6860_93bb;
pub const SYSCALL_SOL_LOG: u32 = 0x2075_59bd;
pub const SYSCALL_SOL_LOG_64: u32 = 0x5c2a_3178;
pub const SYSCALL_SOL_SHA256: u32 = 0x11f4_9d86;
pub const SYSCALL_SOL_MEMCPY: u32 = 0x717c_c4a3;
pub const SYSCALL_SOL_MEMMOVE: u32 = 0x4343_71f8;
pub const SYSCALL_SOL_MEMSET: u32 = 0x3770_fb22;
pub const SYSCALL_SOL_MEMCMP: u32 = 0x5fdc_de31;
pub const SYSCALL_SOL_GET_CLOCK_SYSVAR: u32 = 0xd56b_5fe9;
pub const SYSCALL_SOL_INVOKE_SIGNED_C: u32 = 0xa22b_9c85;
pub const SYSCALL_SOL_INVOKE_SIGNED_RUST: u32 = 0xd744_9092;
pub const SYSCALL_SOL_CREATE_PROGRAM_ADDRESS: u32 = 0x9377_323c;
pub const SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS: u32 = 0x4850_4a38;
pub const SYSCALL_SOL_SET_RETURN_DATA: u32 = 0xa226_d3eb;
pub const SYSCALL_SOL_GET_RETURN_DATA: u32 = 0x5d22_45e4;
/// `sol_log_pubkey` (murmur3-32 of the name).
pub const SYSCALL_SOL_LOG_PUBKEY: u32 = 0x7ef0_88ca;
/// `sol_log_data`.
pub const SYSCALL_SOL_LOG_DATA: u32 = 0x7317_b434;
/// `sol_get_rent_sysvar`.
pub const SYSCALL_SOL_GET_RENT_SYSVAR: u32 = 0xbf71_88f6;
/// `sol_get_epoch_schedule_sysvar`.
pub const SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR: u32 = 0x23a2_9a61;
/// `sol_get_last_restart_slot`.
pub const SYSCALL_SOL_GET_LAST_RESTART_SLOT: u32 = 0x188a_0031;
/// `sol_remaining_compute_units`.
pub const SYSCALL_SOL_REMAINING_COMPUTE_UNITS: u32 = 0xedef_5aee;
/// `sol_get_stack_height`.
pub const SYSCALL_SOL_GET_STACK_HEIGHT: u32 = 0x8553_2d94;
/// `sol_alloc_free_` (legacy bump-heap allocator).
pub const SYSCALL_SOL_ALLOC_FREE: u32 = 0x83f0_0e8f;
/// `sol_get_sysvar` (generic sysvar slice copy).
pub const SYSCALL_SOL_GET_SYSVAR: u32 = 0x13c1_b505;
/// `sol_get_epoch_rewards_sysvar`.
pub const SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR: u32 = 0xfdba_2b3b;
/// `sol_get_processed_sibling_instruction`.
pub const SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION: u32 = 0xadb8_efc8;
/// `sol_curve_validate_point`.
pub const SYSCALL_SOL_CURVE_VALIDATE_POINT: u32 = 0xaa26_07ca;
/// `sol_log_compute_units_` (murmur3-32 of the name).
pub const SYSCALL_SOL_LOG_COMPUTE_UNITS: u32 = 0x52ba_5096;
/// `sol_get_epoch_stake` (murmur3-32 of the name, SIMD-0133).
pub const SYSCALL_SOL_GET_EPOCH_STAKE: u32 = 0x5be9_2f4a;
/// `sol_sha512` (murmur3-32 of the name, SIMD-0512): implemented
/// via the established `sha2` SHA-512 re-exported by
/// `ed25519-dalek` behind its `digest` feature; no hash is
/// hand-rolled.
pub const SYSCALL_SOL_SHA512: u32 = 0x9229_cdcc;
/// `sol_get_fees_sysvar` (murmur3-32 of the name; deprecated
/// canonical syscall, still registered upstream).
pub const SYSCALL_SOL_GET_FEES_SYSVAR: u32 = 0x3b97_b73c;
/// `sol_keccak256`: canonical, NOT implemented here (see
/// [`UNIMPLEMENTED_CANONICAL_SYSCALLS`]).
pub const SYSCALL_SOL_KECCAK256: u32 = 0xd779_3abb;
/// `sol_secp256k1_recover`: canonical, NOT implemented here.
pub const SYSCALL_SOL_SECP256K1_RECOVER: u32 = 0x17e4_0350;
/// `sol_blake3`: canonical, NOT implemented here.
pub const SYSCALL_SOL_BLAKE3: u32 = 0x174c_5122;
/// `sol_poseidon`: canonical, NOT implemented here.
pub const SYSCALL_SOL_POSEIDON: u32 = 0xc494_7c21;
/// `sol_curve_group_op` (murmur3-32 of the name): Edwards
/// (curve id 0) add/subtract/multiply implemented here; every
/// other curve id is abort-style `UnsupportedSyscallContext`.
pub const SYSCALL_SOL_CURVE_GROUP_OP: u32 = 0xdd1c_41a6;
/// `sol_curve_multiscalar_mul` (murmur3-32 of the name): Edwards
/// (curve id 0) implemented here; every other curve id is
/// abort-style `UnsupportedSyscallContext`.
pub const SYSCALL_SOL_CURVE_MULTISCALAR_MUL: u32 = 0x60a4_0880;
/// `sol_curve_pairing_map`: canonical, NOT implemented here.
pub const SYSCALL_SOL_CURVE_PAIRING_MAP: u32 = 0xf111_a47e;
/// `sol_alt_bn128_group_op`: canonical, NOT implemented here.
pub const SYSCALL_SOL_ALT_BN128_GROUP_OP: u32 = 0xae0c_318b;
/// `sol_alt_bn128_compression`: canonical, NOT implemented here.
pub const SYSCALL_SOL_ALT_BN128_COMPRESSION: u32 = 0x334f_d5ed;
/// `sol_big_mod_exp`: canonical, NOT implemented here.
pub const SYSCALL_SOL_BIG_MOD_EXP: u32 = 0x780e_4c15;

/// Every canonical registered syscall this handler deliberately
/// does NOT implement, as `(murmur3-32 hash, name)`: each rejects
/// with `UnknownSyscall` (the interpreter still charges the call
/// slot; the quoted extra cost is 0), never fake success, because
/// no established implementation of the primitive is a dependency
/// of this crate and none is hand-rolled. Together with the
/// implemented hashes above this enumerates the full canonical
/// table (the 41 SIMD-0178 codes plus SIMD-0512 `sol_sha512`), so
/// coverage tooling can name the exact remaining gap instead of
/// guessing from an opaque hash.
pub const UNIMPLEMENTED_CANONICAL_SYSCALLS: &[(u32, &str)] = &[
    (SYSCALL_SOL_KECCAK256, "sol_keccak256"),
    (SYSCALL_SOL_SECP256K1_RECOVER, "sol_secp256k1_recover"),
    (SYSCALL_SOL_BLAKE3, "sol_blake3"),
    (SYSCALL_SOL_POSEIDON, "sol_poseidon"),
    (SYSCALL_SOL_CURVE_PAIRING_MAP, "sol_curve_pairing_map"),
    (SYSCALL_SOL_ALT_BN128_GROUP_OP, "sol_alt_bn128_group_op"),
    (
        SYSCALL_SOL_ALT_BN128_COMPRESSION,
        "sol_alt_bn128_compression",
    ),
    (SYSCALL_SOL_BIG_MOD_EXP, "sol_big_mod_exp"),
];

/// Cap on one `sol_log_` message, in bytes.
pub const MAX_LOG_MESSAGE_BYTES: u64 = 1024;
/// Cap on captured log entries per handler.
pub const MAX_LOG_ENTRIES: usize = 64;
/// Cap on accounted captured log bytes per handler (message bytes plus
/// 40 bytes per `sol_log_64_` entry).
pub const MAX_LOG_TOTAL_BYTES: usize = 16 * 1024;
/// Cap on `sol_sha256` input slice descriptors.
pub const MAX_SHA256_SLICES: u64 = 32;
/// Cap on total `sol_sha256` input bytes across all slices.
pub const MAX_SHA256_TOTAL_BYTES: u64 = 64 * 1024;
/// Cap on one memory-operation syscall length, in bytes.
pub const MAX_MEM_OP_BYTES: u64 = 1024 * 1024;
/// Cap on the `sol_panic_` file-name length, in bytes.
pub const MAX_PANIC_FILE_BYTES: u64 = 256;
/// Serialized size of the Clock sysvar written by
/// `sol_get_clock_sysvar` (five 8-byte little-endian fields).
pub const CLOCK_SYSVAR_SIZE: usize = 40;
/// Serialized Rent sysvar size (see `crate::rent_sysvar`).
pub const RENT_SYSVAR_SIZE: usize = 17;
/// Serialized EpochSchedule sysvar size: slots_per_epoch,
/// leader_schedule_slot_offset, warmup (1 byte), first_normal_epoch,
/// first_normal_slot (four u64 + one bool byte, little-endian).
pub const EPOCH_SCHEDULE_SYSVAR_SIZE: usize = 33;
/// Serialized EpochRewards sysvar size: distribution starting block
/// height, num partitions, parent blockhash (32), total points
/// (u128), total rewards, distributed rewards, active byte.
pub const EPOCH_REWARDS_SYSVAR_SIZE: usize = 81;
/// Serialized Fees sysvar size: one u64 `lamports_per_signature`.
pub const FEES_SYSVAR_SIZE: usize = 8;
/// Curve id for compressed Edwards-y points in
/// `sol_curve_validate_point` (the only curve id implemented here).
pub const CURVE25519_EDWARDS: u64 = 0;
/// Curve id for Ristretto points in the `sol_curve_*` family.
/// Canonical, but NOT implemented here: `sol_curve_validate_point`
/// with this id aborts with `UnsupportedSyscallContext` (the
/// SIMD-0137 abort-on-unsupported-curve behaviour), never a
/// guessed valid/invalid verdict.
pub const CURVE25519_RISTRETTO: u64 = 1;
/// Group-op id for point addition in `sol_curve_group_op`.
pub const CURVE_GROUP_OP_ADD: u64 = 0;
/// Group-op id for point subtraction in `sol_curve_group_op`.
pub const CURVE_GROUP_OP_SUBTRACT: u64 = 1;
/// Group-op id for scalar multiplication in `sol_curve_group_op`
/// (left input is the scalar, right input is the point).
pub const CURVE_GROUP_OP_MULTIPLY: u64 = 2;
/// Cap on points (and scalars) in one
/// `sol_curve_multiscalar_mul` call in this subset. Bounds the
/// host work one syscall can cause; canonical runtimes likewise
/// reject oversized multiscalar calls.
pub const MAX_CURVE_MULTISCALAR_POINTS: u64 = 512;
/// Cap on host-supplied processed sibling instructions.
pub const MAX_SIBLING_INSTRUCTIONS: usize = 64;
/// Cap on one processed sibling's instruction data, in bytes.
pub const MAX_SIBLING_DATA_LEN: usize = 10 * 1024;
/// Cap on account metas in one processed sibling instruction.
pub const MAX_SIBLING_ACCOUNTS: usize = 64;
/// Serialized size of one sibling account meta (pubkey + signer
/// byte + writable byte, the Rust `AccountMeta` layout).
pub const SIBLING_ACCOUNT_META_SIZE: usize = 34;
/// Cap on host-supplied epoch-stake vote accounts for
/// `sol_get_epoch_stake` (bounded lookup state; well above the
/// current vote-account count, still a hard allocation bound).
pub const MAX_EPOCH_STAKE_VOTE_ACCOUNTS: usize = 16_384;
/// Fees sysvar account id (base58
/// `SysvarFees111111111111111111111111111111111`). Served only via
/// the deprecated dedicated `sol_get_fees_sysvar`; it is not in
/// the SIMD-0127 `sol_get_sysvar` supported set, so that syscall
/// answers graceful code 2 for this id even when fees are supplied.
pub const FEES_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 24, 226, 90, 141, 131, 80, 60, 37, 26, 122, 240, 113, 38, 253, 114, 0, 223,
    111, 196, 237, 82, 106, 156, 144, 0, 0, 0, 0,
];
/// EpochSchedule sysvar account id (base58
/// `SysvarEpochSchedu1e111111111111111111111111`).
pub const EPOCH_SCHEDULE_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 24, 220, 63, 238, 2, 211, 228, 127, 1, 0, 248, 176, 84, 247, 148, 46, 96, 89,
    30, 63, 80, 135, 25, 168, 5, 0, 0, 0,
];
/// LastRestartSlot sysvar account id (base58
/// `SysvarLastRestartS1ot1111111111111111111111`).
pub const LAST_RESTART_SLOT_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 25, 6, 221, 225, 205, 63, 148, 125, 202, 180, 200, 244, 244, 245, 27, 173, 15,
    152, 19, 184, 0, 210, 137, 71, 31, 192, 0, 0,
];
/// EpochRewards sysvar account id (base58
/// `SysvarEpochRewards1111111111111111111111111`).
pub const EPOCH_REWARDS_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 24, 220, 63, 238, 2, 165, 88, 191, 131, 206, 102, 225, 68, 66, 42, 28, 52,
    149, 11, 39, 193, 134, 155, 90, 156, 0, 0, 0,
];
/// SlotHashes sysvar account id (base58
/// `SysvarS1otHashes111111111111111111111111111`). Served only via
/// `sol_get_sysvar` (SIMD-0127); there is no dedicated syscall.
pub const SLOT_HASHES_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 25, 47, 10, 175, 198, 242, 101, 227, 251, 119, 204, 122, 218, 130, 197, 41,
    208, 190, 59, 19, 110, 45, 0, 85, 32, 0, 0, 0,
];
/// StakeHistory sysvar account id (base58
/// `SysvarStakeHistory1111111111111111111111111`). Served only via
/// `sol_get_sysvar` (SIMD-0127); there is no dedicated syscall.
pub const STAKE_HISTORY_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 25, 53, 132, 208, 254, 237, 155, 179, 67, 29, 19, 32, 107, 229, 68, 40, 27,
    87, 184, 86, 108, 197, 55, 95, 244, 0, 0, 0,
];
/// Canonical cap on SlotHashes entries (`MAX_ENTRIES`).
pub const MAX_SLOT_HASH_ENTRIES: usize = 512;
/// Serialized size of one SlotHashes entry: slot u64 + hash 32.
pub const SLOT_HASH_ENTRY_SIZE: usize = 40;
/// Fixed SlotHashes sysvar data size: u64 count plus
/// [`MAX_SLOT_HASH_ENTRIES`] entries, zero-padded past the count.
pub const SLOT_HASHES_SYSVAR_SIZE: usize = 8 + MAX_SLOT_HASH_ENTRIES * SLOT_HASH_ENTRY_SIZE;
/// Canonical cap on StakeHistory entries (`MAX_ENTRIES`).
pub const MAX_STAKE_HISTORY_ENTRIES: usize = 512;
/// Serialized size of one StakeHistory entry: epoch, effective,
/// activating, deactivating (four u64).
pub const STAKE_HISTORY_ENTRY_SIZE: usize = 32;
/// Fixed StakeHistory sysvar data size: u64 count plus
/// [`MAX_STAKE_HISTORY_ENTRIES`] entries, zero-padded past the count.
pub const STAKE_HISTORY_SYSVAR_SIZE: usize =
    8 + MAX_STAKE_HISTORY_ENTRIES * STAKE_HISTORY_ENTRY_SIZE;
/// Cap on `sol_log_data` slice descriptors.
pub const MAX_LOG_DATA_SLICES: u64 = 32;
/// Cap on total `sol_log_data` bytes across all slices.
pub const MAX_LOG_DATA_TOTAL_BYTES: u64 = 16 * 1024;
/// Cap on dynamic relocations accepted at load time.
pub const MAX_RELOCATIONS: usize = 100_000;
/// ELF dynamic tag: end of dynamic entries.
pub const DT_NULL: i64 = 0;
/// ELF dynamic tag: relocation table address (Elf64_Rel entries).
pub const DT_REL: i64 = 17;
/// ELF dynamic tag: relocation table size in bytes.
pub const DT_RELSZ: i64 = 18;
/// ELF dynamic tag: relocation entry size (must be 16).
pub const DT_RELENT: i64 = 19;
/// ELF dynamic tag: process all relocations before execution
/// (presence is the flag; accepted, no effect in this subset).
pub const DT_BIND_NOW: i64 = 24;
/// ELF dynamic tag: dynamic-linker flags. Only `DF_BIND_NOW`
/// (0x8) is accepted; origin/symbolic/text-relocation/static-TLS
/// and unknown bits request behaviour this subset does not
/// implement and are explicit load-time errors.
pub const DT_FLAGS: i64 = 30;
/// ELF dynamic tag: number of `R_BPF_64_RELATIVE` relocations.
/// Must equal the relocation-table count exactly, because every
/// relocation this subset accepts is relative.
pub const DT_RELCOUNT: i64 = 0x6fff_fffa;
/// `DT_FLAGS` bit: bind now. The only accepted flag bit.
const DF_BIND_NOW: u64 = 0x8;
/// R_BPF_64_RELATIVE relocation type: the only type applied here.
pub const R_BPF_64_RELATIVE: u32 = 8;

// Per-syscall model costs. These are this subset's documented metering
// model only, charged in addition to the 1 unit for the call instruction
// slot; they are NOT Solana compute units and claim no canonical parity.
/// `sol_log_` base cost; plus 1 per message byte.
pub const SYSCALL_COST_LOG_BASE: u64 = 100;
/// `sol_log_64_` cost.
pub const SYSCALL_COST_LOG_64: u64 = 100;
/// `sol_sha256` base cost; plus 10 per slice and 1 per input byte.
pub const SYSCALL_COST_SHA256_BASE: u64 = 100;
/// `sol_sha256` per-slice cost.
pub const SYSCALL_COST_SHA256_PER_SLICE: u64 = 10;
/// Memory-operation base cost; plus 1 per byte.
pub const SYSCALL_COST_MEM_BASE: u64 = 10;
/// `abort` cost.
pub const SYSCALL_COST_ABORT: u64 = 10;
/// `sol_panic_` base cost; plus 1 per file-name byte.
pub const SYSCALL_COST_PANIC_BASE: u64 = 10;
/// `sol_get_clock_sysvar` cost.
pub const SYSCALL_COST_CLOCK: u64 = 100;
/// Unsupported-CPI attempt cost (charged before the explicit error).
pub const SYSCALL_COST_UNSUPPORTED_CPI: u64 = 1000;
/// `sol_create_program_address` base cost for its one derivation
/// attempt; plus 1 per total seed byte. Model cost only.
pub const SYSCALL_COST_PDA_BASE: u64 = 100;
/// `sol_try_find_program_address` cost per bump attempt actually
/// tried (one hash + off-curve check each); plus 1 per seed byte
/// (bump byte included) per attempt. The quote counts the attempts
/// the search will make, so a seed set whose first bumps land
/// on-curve pays for every derivation it causes, up to 255.
pub const SYSCALL_COST_PDA_PER_BUMP_ATTEMPT: u64 = 100;
/// `sol_set_return_data` base cost; plus 1 per byte.
pub const SYSCALL_COST_SET_RETURN_DATA_BASE: u64 = 10;
/// `sol_get_return_data` base cost; plus 1 per byte copied.
pub const SYSCALL_COST_GET_RETURN_DATA_BASE: u64 = 10;
/// `sol_log_pubkey` cost.
pub const SYSCALL_COST_LOG_PUBKEY: u64 = 100;
/// `sol_log_data` base cost; plus 10 per slice and 1 per byte.
pub const SYSCALL_COST_LOG_DATA_BASE: u64 = 100;
/// `sol_log_data` per-slice cost.
pub const SYSCALL_COST_LOG_DATA_PER_SLICE: u64 = 10;
/// Rent / epoch-schedule / last-restart-slot sysvar cost.
pub const SYSCALL_COST_SYSVAR: u64 = 100;
/// `sol_remaining_compute_units` / `sol_get_stack_height` cost.
pub const SYSCALL_COST_RUNTIME_QUERY: u64 = 10;
/// `sol_alloc_free_` base cost; plus 1 per byte when an allocation
/// actually fits the heap (a failed/free call pays the base only).
pub const SYSCALL_COST_ALLOC_FREE_BASE: u64 = 10;
/// `sol_get_sysvar` base cost; plus 1 per byte requested.
pub const SYSCALL_COST_GET_SYSVAR_BASE: u64 = 100;
/// `sol_get_processed_sibling_instruction` base cost; plus the
/// bytes written on the exact-match phase (data + 34 per account).
pub const SYSCALL_COST_SIBLING_BASE: u64 = 100;
/// `sol_curve_validate_point` (Edwards decompression) cost.
pub const SYSCALL_COST_CURVE_VALIDATE_POINT: u64 = 100;
/// `sol_curve_group_op` Edwards addition cost: the canonical
/// Agave curve25519 Edwards add cost (see
/// `crate::compute_budget::CanonicalCuCosts`), charged in this
/// subset's model metering like every other cost here. An
/// unsupported curve id / group op quotes the addition cost and
/// then aborts at dispatch, so the abort is never free.
pub const SYSCALL_COST_CURVE_GROUP_OP_ADD: u64 = 473;
/// `sol_curve_group_op` Edwards subtraction cost (canonical
/// Agave value, as above).
pub const SYSCALL_COST_CURVE_GROUP_OP_SUBTRACT: u64 = 475;
/// `sol_curve_group_op` Edwards scalar-multiplication cost
/// (canonical Agave value, as above).
pub const SYSCALL_COST_CURVE_GROUP_OP_MULTIPLY: u64 = 2_177;
/// `sol_curve_multiscalar_mul` Edwards base cost (canonical
/// Agave value, as above): covers the first point, and is
/// charged even for an empty multiscalar call.
pub const SYSCALL_COST_CURVE_MULTISCALAR_MUL_BASE: u64 = 2_273;
/// `sol_curve_multiscalar_mul` Edwards cost per additional
/// point beyond the first (canonical Agave value, as above).
pub const SYSCALL_COST_CURVE_MULTISCALAR_MUL_PER_POINT: u64 = 758;
/// `sol_log_compute_units_` cost (log-family base, like
/// `sol_log_64_`).
pub const SYSCALL_COST_LOG_COMPUTE_UNITS: u64 = 100;
/// `sol_get_epoch_stake` cost (fixed, like the sysvar reads; the
/// canonical SIMD-0133 formula is not claimed as CU parity here).
pub const SYSCALL_COST_GET_EPOCH_STAKE: u64 = 100;
/// Canonical PDA seed-count cap (`MAX_SEEDS`), including a bump seed.
pub const MAX_PDA_SEEDS: usize = 16;
/// Canonical PDA per-seed length cap (`MAX_SEED_LEN`), in bytes.
pub const MAX_PDA_SEED_LEN: usize = 32;
/// Canonical cap on PDA signers per CPI (`MAX_SIGNERS`).
pub const MAX_CPI_SIGNERS: usize = 16;
/// Canonical return-data cap (`MAX_RETURN_DATA`), in bytes. Setting
/// more is an error here, never a truncation.
pub const MAX_RETURN_DATA: usize = 1024;
/// Fixed ASCII domain marker in the PDA hash preimage.
pub const PDA_MARKER: &[u8] = b"ProgramDerivedAddress";

// ---- Safe CPI subset limits and model costs ---------------------------
// Model costs only, like every other cost in this module: NOT Solana
// compute-unit calibrated. The shared CPI budget pool is charged
// `CPI_INVOKE_BASE_COST + CPI_COST_PER_ACCOUNT * accounts +
// CPI_COST_PER_DATA_BYTE * data_len` per invoke, nested invokes
// included, before dispatch. A system-program invoke that allocates
// account space (`Allocate` / `CreateAccount`) additionally pays
// `CPI_COST_PER_ACCOUNT_SPACE_BYTE * space`, so materializing up to
// 10 MiB of account data is priced by the bytes allocated, not by
// the small instruction envelope alone.
/// Maximum nested CPI levels below the root caller in this subset.
/// (Canonical Solana's instruction-stack height cap allows a similar
/// nesting bound; this constant is this subset's own enforced limit,
/// not a claim of canonical parity.)
pub const MAX_CPI_DEPTH: usize = 4;
/// Cap on accounts in one CPI instruction (and in a caller frame).
pub const MAX_CPI_ACCOUNTS: usize = 64;
/// Cap on CPI instruction data length, in bytes.
pub const MAX_CPI_DATA_LEN: usize = 10 * 1024;
/// Cap on account-info entries parsed at the invoke boundary.
pub const MAX_CPI_ACCOUNT_INFOS: usize = 64;
/// Cap on host-registered CPI executors (all kinds) in one engine:
/// registry growth is host-driven, but a bounded registry keeps
/// coverage reports and dispatch lookups bounded by construction.
pub const MAX_CPI_EXECUTORS: usize = 256;
/// Cap on allowlisted program ids in one engine:
/// the allowlist was the one unbounded registry, and coverage
/// reporting is linear in it.
pub const MAX_CPI_ALLOWLIST: usize = 1024;
/// Shared-budget cost per byte of existing account data cloned
/// into an invoke/run/write-back rollback snapshot.
/// At 1 per byte, invoking over 64 x 10 MiB accounts costs
/// hundreds of millions of model units and is rejected by the
/// affordability check before any cloning happens.
pub const CPI_COST_PER_SNAPSHOT_BYTE: u64 = 1;
/// Shared-budget base cost of one invoke.
pub const CPI_INVOKE_BASE_COST: u64 = 1000;
/// Shared-budget cost per account in the invoked instruction.
pub const CPI_COST_PER_ACCOUNT: u64 = 10;
/// Shared-budget cost per instruction-data byte.
pub const CPI_COST_PER_DATA_BYTE: u64 = 1;
/// Shared-budget cost per byte of account space a system-program
/// `Allocate` / `CreateAccount` invoke requests (charged for the
/// full `space`, which is the data growth: both require an empty
/// target). At 1 per byte a 10 MiB allocation costs over 10 million
/// model units, far beyond a default-sized pool.
pub const CPI_COST_PER_ACCOUNT_SPACE_BYTE: u64 = 1;
/// Serialized size of the C `SolInstruction` struct parsed at the
/// invoke boundary: program_id ptr, accounts ptr, account_len,
/// data ptr, data_len (five 8-byte fields).
pub const SOL_INSTRUCTION_C_SIZE: usize = 40;
/// Serialized size of one C `SolAccountMeta`: pubkey ptr, is_writable
/// byte, is_signer byte, 6 padding bytes (ignored; they carry no
/// privilege). Flag bytes must be exactly 0 or 1.
pub const SOL_ACCOUNT_META_C_SIZE: usize = 16;
/// Serialized size of one C `SolAccountInfo` as parsed here: key ptr,
/// lamports ptr, data_len, data ptr, owner ptr, rent_epoch,
/// is_signer/is_writable/executable bytes, padding.
pub const SOL_ACCOUNT_INFO_C_SIZE: usize = 56;
/// Serialized size of one C `SolSignerSeed` / Rust `&[u8]` descriptor:
/// addr ptr, len. The C and Rust signer-seed descriptor layouts are
/// byte-identical, so one parser serves both ABIs.
pub const SOL_SIGNER_SEED_SIZE: usize = 16;
/// Serialized size of one C `SolSignerSeeds` / Rust `&[&[u8]]`
/// descriptor: addr ptr, len.
pub const SOL_SIGNER_SEEDS_SIZE: usize = 16;
/// Shared-pool cost per PDA signer whose seeds are derived for one
/// invoke; plus 1 per total seed byte. Model cost only.
pub const CPI_COST_PER_PDA_SIGNER: u64 = 100;
/// Serialized size of the Rust stable-layout `StableInstruction`
/// parsed at the invoke boundary: accounts StableVec (ptr, cap, len)
/// at 0, data StableVec (ptr, cap, len) at 24, program_id inline
/// (32 bytes) at 48.
pub const SOL_INSTRUCTION_RUST_SIZE: usize = 80;
/// Serialized size of one Rust `AccountMeta`: pubkey inline (32
/// bytes), is_signer byte at 32, is_writable byte at 33. Note the
/// flag order is the reverse of the C `SolAccountMeta`.
pub const SOL_ACCOUNT_META_RUST_SIZE: usize = 34;
/// Serialized size of one Rust `AccountInfo` as parsed here: key ptr
/// at 0, lamports/data/owner/rent_epoch words at 8/16/24/32 (never
/// dereferenced), is_signer/is_writable/executable bytes at 40/41/42,
/// padding to 48.
pub const SOL_ACCOUNT_INFO_RUST_SIZE: usize = 48;

/// Deterministic error type for every failure path in this module.
/// No function in this module panics on malformed input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SbpfError {
    /// File shorter than the 64-byte ELF64 header.
    TruncatedHeader { len: usize },
    /// e_ident magic is not 0x7f 'E' 'L' 'F'.
    BadMagic,
    /// EI_CLASS is not ELFCLASS64.
    BadClass(u8),
    /// EI_DATA is not ELFDATA2LSB.
    BadDataEncoding(u8),
    /// EI_VERSION or e_version is not EV_CURRENT (1).
    BadVersion,
    /// e_type is neither ET_EXEC (2) nor ET_DYN (3).
    BadType(u16),
    /// e_machine is neither EM_BPF (247) nor EM_SBF (263).
    BadMachine(u16),
    /// e_flags carries an sBPF version above the supported maximum (3).
    UnsupportedSbpfVersion(u32),
    /// e_ehsize is not 64.
    BadHeaderSize(u16),
    /// e_phentsize is not 56.
    BadProgramHeaderSize(u16),
    /// e_phnum is 0 or above the cap.
    BadProgramHeaderCount(u16),
    /// Program header table extends past the end of the file.
    ProgramHeadersOutOfBounds,
    /// A program header has a p_type this subset does not accept.
    UnsupportedProgramHeader(u32),
    /// A PT_LOAD segment has unknown p_flags bits.
    BadSegmentFlags(u32),
    /// A segment is both writable and executable (W+X is rejected).
    WritableExecutableSegment,
    /// p_filesz exceeds p_memsz.
    FileszExceedsMemsz,
    /// Segment file range extends past the end of the file (or overflows).
    SegmentFileOutOfBounds,
    /// Segment virtual range overflows u64.
    SegmentAddressOverflow,
    /// Segment memsz (or the total) exceeds the allocation caps.
    SegmentTooLarge,
    /// p_align is not 0/1/a power of two, or vaddr/offset are incongruent.
    BadSegmentAlignment,
    /// An executable segment is empty, has memsz != filesz, or its size is
    /// not a multiple of the 8-byte instruction size.
    BadExecutableSegment,
    /// Two executable PT_LOAD segments overlap (virtual or file ranges).
    OverlappingExecutableSegments,
    /// No PT_LOAD segment at all.
    NoLoadableSegment,
    /// e_entry is not inside any executable segment, or is unaligned.
    EntryNotExecutable { entry: u64 },
    /// Entry text segment has more instruction slots than the cap.
    TextTooLarge,
    /// Instruction bytes are truncated.
    TruncatedInstruction,
    /// Opcode outside the implemented core subset.
    UnsupportedOpcode(u8),
    /// Register index above r10, or a write to the r10 frame pointer.
    BadRegister(u8),
    /// A jump/call target lands outside the text or on an lddw second slot.
    BadJumpTarget { pc: usize, target: i64 },
    /// Execution advanced past the last instruction without exit.
    FellOffEnd { pc: usize },
    /// Compute limit would be exceeded; the instruction was not executed.
    ComputeLimitExceeded { limit: u64, used: u64 },
    /// Division or modulo by zero (deliberate divergence, see module doc).
    DivisionByZero { pc: usize },
    /// Memory access outside every region, or spanning a region end.
    MemoryOutOfBounds { addr: u64, len: usize },
    /// Memory access violates region read/write permissions.
    MemoryPermissionDenied { addr: u64, write: bool },
    /// Memory access is not naturally aligned for its size.
    /// Retained for API compatibility: guest loads/stores/atomics
    /// no longer fault on misalignment (canonical VM behaviour,
    /// So the interpreter does not produce this today.
    MemoryMisaligned { addr: u64, size: usize },
    /// Address arithmetic overflowed (base register + offset).
    AddressOverflow,
    /// Two memory regions overlap.
    OverlappingMemoryRegions,
    /// Two PT_LOAD segments overlap in virtual memory (any flags).
    OverlappingSegments,
    /// A PT_LOAD segment overlaps the reserved stack/heap/input ranges.
    SegmentReservedRange { vaddr: u64 },
    /// PT_DYNAMIC is structurally malformed (bad entry size, table
    /// outside every segment, duplicate relocation tags, ...).
    MalformedDynamic(&'static str),
    /// A dynamic tag / relocation type this subset does not apply.
    /// Rejected explicitly at load time, never silently ignored.
    UnsupportedRelocation { tag_or_type: i64 },
    /// Host called `Memory::read`/`write` with a size other than
    /// 1, 2, 4, or 8. An error, never a panic.
    InvalidMemoryAccessSize { len: usize },
    /// `sol_set_return_data` on a handler with no host-supplied
    /// program id: the setter stamp is never defaulted to a real
    /// program id.
    ReturnDataProgramIdMissing,
    /// A syscall needs interpreter/engine context the handler was
    /// not given (e.g. remaining compute when driven directly).
    UnsupportedSyscallContext(&'static str),
    /// A host-supplied sysvar (rent/epoch schedule) was not supplied.
    UnsupportedSysvar(&'static str),
    /// Strict CPI mode: callee program account is absent from the
    /// engine account map (partial binding).
    CpiProgramAccountMissing { program_id: [u8; 32] },
    /// Strict CPI mode: callee program account is present but its
    /// owner is not the loader/native owner that program class
    /// requires (owner binding).
    CpiProgramAccountOwnerMismatch {
        program_id: [u8; 32],
        owner: [u8; 32],
    },
    /// Strict CPI mode: a non-native callee program account was
    /// not marked executable by the host from committed state
    /// (executable binding; the account model itself has
    /// no executable flag, so the mark is the binding record).
    CpiProgramAccountNotExecutable { program_id: [u8; 32] },
    /// CPI account-info write-back was enabled but a guest buffer
    /// cannot hold the callee's resulting account state.
    CpiWriteBackFailed(&'static str),
    /// Call depth would exceed the configured maximum.
    CallDepthExceeded { max_depth: usize },
    /// A call frame would extend below the stack base.
    StackOverflow,
    /// Syscall hash is not implemented by the handler (honest stub).
    UnknownSyscall { hash: u32 },
    /// Cross-program invocation was attempted where CPI is not enabled
    /// (the default handler, for either ABI); returned explicitly,
    /// never as fake success.
    UnsupportedCpi { hash: u32 },
    /// CPI instruction / caller frame is structurally malformed in this
    /// subset (duplicate account, non-boolean flag byte, non-zero
    /// padding, account missing from account-infos, ...).
    CpiMalformedInstruction(&'static str),
    /// CPI account count, data length, or account-info count exceeds a
    /// subset cap. Checked before any allocation against the value.
    CpiArgumentTooLarge {
        what: &'static str,
        len: u64,
        max: u64,
    },
    /// Signer seeds were supplied to the no-seeds convenience parser
    /// [`parse_sol_invoke_signed_c`], which rejects them explicitly
    /// rather than silently discarding signer intent. Use
    /// [`parse_sol_invoke_signed_c_with_seeds`] (or the Rust-ABI
    /// parser) to parse seeds for the engine. Retained as a distinct
    /// variant for API compatibility.
    CpiSignerSeedsUnsupported,
    /// Invoked program is not on the engine's explicit allowlist.
    CpiProgramNotAllowed { program_id: [u8; 32] },
    /// Invoked program is allowlisted but has no executor in this
    /// subset (only the system program and host-registered model
    /// executors dispatch). Never fake success.
    CpiProgramUnsupported { program_id: [u8; 32] },
    /// Invoked account is not in the caller frame at all: CPI cannot
    /// introduce accounts the caller does not hold.
    CpiAccountNotInCaller { account: [u8; 32] },
    /// Invoked account asks for signer and/or writable privilege above
    /// what the caller frame holds for it. `signer`/`writable` name the
    /// escalated privilege(s) that were requested.
    CpiPrivilegeEscalation {
        account: [u8; 32],
        signer: bool,
        writable: bool,
    },
    /// Nested invoke would exceed the configured depth limit.
    CpiDepthExceeded { max_depth: usize, depth: usize },
    /// Retained for API compatibility: self-CPI within the depth
    /// limit is allowed, so the engine no longer
    /// constructs this variant.
    CpiReentrancy { program_id: [u8; 32] },
    /// The shared CPI compute pool cannot cover this invoke. Charged
    /// nothing for this invoke and dispatched nothing.
    CpiComputeBudgetExceeded { limit: u64, used: u64, cost: u64 },
    /// PDA candidate hash lies on the Ed25519 curve: canonical
    /// `create_program_address` failure (`InvalidSeeds`). Also the
    /// failure for CPI signer seeds deriving an on-curve address.
    PdaAddressOnCurve,
    /// Every bump candidate 255..=1 derived an on-curve address.
    PdaBumpNotFound,
    /// The system program rejected the dispatched instruction; account
    /// state was rolled back.
    CpiSystemProgramError(crate::system_program::SystemError),
    /// A host-registered model executor panicked. The panic is caught
    /// at the dispatch boundary and converted to this error so the
    /// invoke stack, account state, and return data roll back exactly
    /// as for a returned error; the compute charge is
    /// kept, as for any dispatched failure. The panic payload is not
    /// propagated or inspected.
    CpiExecutorPanicked { program_id: [u8; 32] },
    /// A native-adapter callee's instruction data failed strict
    /// shape validation (native programs / memo / compute-budget)
    /// before the host adapter ran. Dispatched-failure semantics:
    /// the invoke charge is kept, account state and return data
    /// roll back, and the adapter never observes invalid data.
    /// `reason` is a static category, never guest bytes.
    CpiNativeInstructionInvalid {
        program_id: [u8; 32],
        reason: &'static str,
    },
    /// Checked adapter account write denied: account not in
    /// frame, not writable, not owned by the callee (data/debit), or
    /// absent/insufficient/oversized. Nothing was mutated by the
    /// denied write itself.
    CpiAccountWriteDenied {
        account: [u8; 32],
        reason: &'static str,
    },
    /// Dispatch changed total lamports across its merged accounts
    /// (conservation guard); rolled back.
    CpiLamportConservationViolated { before: u128, after: u128 },
    /// The guest called `abort`.
    GuestAbort,
    /// The guest called `sol_panic_` with a validated file name.
    GuestPanic {
        file: Vec<u8>,
        line: u64,
        column: u64,
    },
    /// `sol_get_clock_sysvar` was called but the caller supplied no
    /// deterministic clock value.
    UnsupportedClockSysvar,
    /// A syscall length/count argument exceeds this subset's cap.
    SyscallArgumentTooLarge {
        syscall: &'static str,
        len: u64,
        max: u64,
    },
    /// Bounded log capture is full (entry count or accounted bytes).
    LogCaptureFull,
    /// `sol_memcpy_` source and destination ranges overlap.
    OverlappingSyscallBuffers { syscall: &'static str },
    /// Input buffer exceeds the cap.
    InputTooLarge { len: usize },
    /// Run setup (templates + stack + heap + input) exceeds
    /// [`MAX_SETUP_BYTES`]; rejected before copying.
    SetupTooLarge { setup_bytes: u64, max: u64 },
    /// A host syscall handler (or its begin/end-run hook) panicked.
    /// Caught at the run boundary, converted to this error, and the
    /// handler's end-run rollback still ran.
    HandlerPanicked,
    /// Invalid interpreter configuration.
    BadConfig(&'static str),
}

impl fmt::Display for SbpfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SbpfError {}

/// One validated PT_LOAD segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

impl Segment {
    pub fn readable(&self) -> bool {
        self.flags & PF_R != 0
    }
    pub fn writable(&self) -> bool {
        self.flags & PF_W != 0
    }
    pub fn executable(&self) -> bool {
        self.flags & PF_X != 0
    }
    fn vaddr_end(&self) -> u64 {
        // Validated not to overflow during ELF validation.
        self.vaddr.wrapping_add(self.memsz)
    }
    fn file_end(&self) -> u64 {
        self.offset.wrapping_add(self.filesz)
    }
}

/// Result of ELF64 structural validation (no instruction decode yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub entry: u64,
    pub sbpf_version: u32,
    pub machine: u16,
    /// All PT_LOAD segments, in program-header order.
    pub segments: Vec<Segment>,
    /// Index into `segments` of the executable segment containing entry.
    pub entry_segment: usize,
    /// Instruction index of the entry point within the entry segment.
    pub entry_pc: usize,
    /// Validated `R_BPF_64_RELATIVE` relocations from `PT_DYNAMIC`
    /// (empty when the ELF has no dynamic relocation table). Any
    /// other relocation type/tag is rejected at load time.
    pub relocations: Vec<Relocation>,
}

/// One validated dynamic relocation. `offset` is the virtual address
/// of the 8-byte place; `value` is the stored target virtual address.
/// Segments are mapped at their ELF virtual addresses in this subset
/// (load bias zero), so applying a relative relocation writes `value`
/// back unchanged; validation (place inside a non-executable segment,
/// 8-aligned, target inside a segment or zero) is the substance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    pub offset: u64,
    pub value: u64,
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, SbpfError> {
    let b = bytes
        .get(off..off + 2)
        .ok_or(SbpfError::TruncatedHeader { len: bytes.len() })?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, SbpfError> {
    let b = bytes
        .get(off..off + 4)
        .ok_or(SbpfError::TruncatedHeader { len: bytes.len() })?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64, SbpfError> {
    let b = bytes
        .get(off..off + 8)
        .ok_or(SbpfError::TruncatedHeader { len: bytes.len() })?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(b);
    Ok(u64::from_le_bytes(buf))
}

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Validate ELF64 structure for an sBPF program.
///
/// Checks: magic, class, data encoding, versions, e_type, e_machine
/// (EM_BPF/EM_SBF), sBPF version in e_flags (<= 3), header/program-header
/// sizes, program-header table bounds, per-segment bounds/flags/alignment/
/// size caps, W+X rejection, no overlapping executable segments (virtual
/// or file ranges), and that e_entry is 8-aligned inside an executable
/// segment. Section headers are ignored.
pub fn validate_elf(bytes: &[u8]) -> Result<ElfInfo, SbpfError> {
    if bytes.len() < ELF64_EHDR_SIZE {
        return Err(SbpfError::TruncatedHeader { len: bytes.len() });
    }
    if bytes[0..4] != ELF_MAGIC {
        return Err(SbpfError::BadMagic);
    }
    if bytes[4] != ELFCLASS64 {
        return Err(SbpfError::BadClass(bytes[4]));
    }
    if bytes[5] != ELFDATA2LSB {
        return Err(SbpfError::BadDataEncoding(bytes[5]));
    }
    if bytes[6] != 1 {
        return Err(SbpfError::BadVersion);
    }
    let e_type = read_u16(bytes, 16)?;
    if e_type != 2 && e_type != 3 {
        return Err(SbpfError::BadType(e_type));
    }
    let machine = read_u16(bytes, 18)?;
    if machine != EM_BPF && machine != EM_SBF {
        return Err(SbpfError::BadMachine(machine));
    }
    if read_u32(bytes, 20)? != 1 {
        return Err(SbpfError::BadVersion);
    }
    let entry = read_u64(bytes, 24)?;
    let phoff = read_u64(bytes, 32)?;
    let sbpf_version = read_u32(bytes, 48)?;
    if sbpf_version > 3 {
        return Err(SbpfError::UnsupportedSbpfVersion(sbpf_version));
    }
    let ehsize = read_u16(bytes, 52)?;
    if ehsize as usize != ELF64_EHDR_SIZE {
        return Err(SbpfError::BadHeaderSize(ehsize));
    }
    let phentsize = read_u16(bytes, 54)?;
    if phentsize as usize != ELF64_PHDR_SIZE {
        return Err(SbpfError::BadProgramHeaderSize(phentsize));
    }
    let phnum = read_u16(bytes, 56)?;
    if phnum == 0 || phnum > MAX_PROGRAM_HEADERS {
        return Err(SbpfError::BadProgramHeaderCount(phnum));
    }
    let table_len = (phnum as u64) * (ELF64_PHDR_SIZE as u64);
    let table_end = phoff
        .checked_add(table_len)
        .ok_or(SbpfError::ProgramHeadersOutOfBounds)?;
    if phoff < ELF64_EHDR_SIZE as u64 || table_end > bytes.len() as u64 {
        return Err(SbpfError::ProgramHeadersOutOfBounds);
    }

    let mut segments: Vec<Segment> = Vec::new();
    let mut dynamic: Option<(u64, u64, u64)> = None;
    let mut total_memsz: u64 = 0;
    for i in 0..phnum as u64 {
        let base = (phoff + i * ELF64_PHDR_SIZE as u64) as usize;
        let p_type = read_u32(bytes, base)?;
        let p_flags = read_u32(bytes, base + 4)?;
        let p_offset = read_u64(bytes, base + 8)?;
        let p_vaddr = read_u64(bytes, base + 16)?;
        // p_paddr at base+24 is ignored (not meaningful for sBPF).
        let p_filesz = read_u64(bytes, base + 32)?;
        let p_memsz = read_u64(bytes, base + 40)?;
        let p_align = read_u64(bytes, base + 48)?;
        match p_type {
            PT_NULL => continue,
            PT_DYNAMIC => {
                // Dynamic segment must be readable, never
                // executable, carry no unknown flags, and memsz must
                // equal filesz (no zero-filled tail a second loader
                // could read differently).
                if p_flags & !(PF_R | PF_W) != 0 || p_flags & PF_R == 0 {
                    return Err(SbpfError::BadSegmentFlags(p_flags));
                }
                if p_memsz != p_filesz {
                    return Err(SbpfError::MalformedDynamic(
                        "PT_DYNAMIC p_memsz differs from p_filesz",
                    ));
                }
                let end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(SbpfError::SegmentFileOutOfBounds)?;
                if end > bytes.len() as u64 {
                    return Err(SbpfError::SegmentFileOutOfBounds);
                }
                if p_align > 1
                    && (!p_align.is_power_of_two() || p_vaddr % p_align != p_offset % p_align)
                {
                    return Err(SbpfError::BadSegmentAlignment);
                }
                if dynamic.is_some() {
                    return Err(SbpfError::MalformedDynamic("duplicate PT_DYNAMIC"));
                }
                dynamic = Some((p_offset, p_filesz, p_vaddr));
                continue;
            }
            PT_LOAD => {}
            other => return Err(SbpfError::UnsupportedProgramHeader(other)),
        }
        if p_flags & !(PF_R | PF_W | PF_X) != 0 {
            return Err(SbpfError::BadSegmentFlags(p_flags));
        }
        if p_flags & PF_W != 0 && p_flags & PF_X != 0 {
            return Err(SbpfError::WritableExecutableSegment);
        }
        if p_filesz > p_memsz {
            return Err(SbpfError::FileszExceedsMemsz);
        }
        if p_memsz > MAX_SEGMENT_MEMSZ {
            return Err(SbpfError::SegmentTooLarge);
        }
        total_memsz = total_memsz
            .checked_add(p_memsz)
            .ok_or(SbpfError::SegmentTooLarge)?;
        if total_memsz > MAX_TOTAL_MEMSZ {
            return Err(SbpfError::SegmentTooLarge);
        }
        let file_end = p_offset
            .checked_add(p_filesz)
            .ok_or(SbpfError::SegmentFileOutOfBounds)?;
        if file_end > bytes.len() as u64 {
            return Err(SbpfError::SegmentFileOutOfBounds);
        }
        p_vaddr
            .checked_add(p_memsz)
            .ok_or(SbpfError::SegmentAddressOverflow)?;
        if p_align > 1 && (!p_align.is_power_of_two() || p_vaddr % p_align != p_offset % p_align) {
            return Err(SbpfError::BadSegmentAlignment);
        }
        let seg = Segment {
            flags: p_flags,
            offset: p_offset,
            vaddr: p_vaddr,
            filesz: p_filesz,
            memsz: p_memsz,
        };
        if seg.executable()
            && (seg.filesz == 0 || seg.filesz != seg.memsz || !seg.filesz.is_multiple_of(8))
        {
            return Err(SbpfError::BadExecutableSegment);
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(SbpfError::NoLoadableSegment);
    }
    // No overlapping PT_LOAD segments in virtual memory, whatever
    // their flags: load must not succeed where run then
    // fails in Memory::new. Executable file-range overlap keeps its
    // dedicated error.
    for i in 0..segments.len() {
        for j in (i + 1)..segments.len() {
            let (a, b) = (&segments[i], &segments[j]);
            if a.executable()
                && b.executable()
                && ranges_overlap(a.offset, a.file_end(), b.offset, b.file_end())
            {
                return Err(SbpfError::OverlappingExecutableSegments);
            }
            if a.memsz > 0
                && b.memsz > 0
                && ranges_overlap(a.vaddr, a.vaddr_end(), b.vaddr, b.vaddr_end())
            {
                return Err(SbpfError::OverlappingSegments);
            }
        }
    }
    // Segments must not collide with the reserved stack/heap/input
    // ranges (sized at their caps, so any legal Config/input fits).
    for seg in &segments {
        if seg.memsz == 0 {
            continue;
        }
        for (base, len) in [
            (STACK_BASE, MAX_SEGMENT_MEMSZ),
            (HEAP_BASE, MAX_SEGMENT_MEMSZ),
            (INPUT_BASE, MAX_INPUT_LEN as u64),
        ] {
            if ranges_overlap(seg.vaddr, seg.vaddr_end(), base, base + len) {
                return Err(SbpfError::SegmentReservedRange { vaddr: seg.vaddr });
            }
        }
    }
    let relocations = parse_dynamic_relocations(bytes, &segments, dynamic)?;
    if entry % 8 != 0 {
        return Err(SbpfError::EntryNotExecutable { entry });
    }
    let mut entry_segment: Option<usize> = None;
    for (i, seg) in segments.iter().enumerate() {
        if seg.executable() && entry >= seg.vaddr && entry < seg.vaddr_end() {
            entry_segment = Some(i);
            break;
        }
    }
    let entry_segment = entry_segment.ok_or(SbpfError::EntryNotExecutable { entry })?;
    let entry_pc = ((entry - segments[entry_segment].vaddr) / 8) as usize;
    Ok(ElfInfo {
        entry,
        sbpf_version,
        machine,
        segments,
        entry_segment,
        entry_pc,
        relocations,
    })
}

/// Parse `PT_DYNAMIC` and validate its `Elf64_Rel` table. Only
/// `R_BPF_64_RELATIVE` entries with symbol index 0 are accepted;
/// `DT_RELA`, `DT_NEEDED` (dynamic linking), and every other
/// relocation type are explicit load-time errors, never ignored
/// The remaining allowlisted tags are validated,
/// not merely tolerated: no tag may repeat (first-wins
/// vs last-wins loaders would diverge), `DT_FLAGS` may carry
/// only `DF_BIND_NOW`, `DT_RELCOUNT` must equal the
/// relative-relocation count, and a relocation place must not
/// alias the dynamic entries or the relocation table by virtual
/// address or shared file bytes (a sequential in-memory loader
/// would rewrite metadata this loader validated in original
/// form).
fn parse_dynamic_relocations(
    bytes: &[u8],
    segments: &[Segment],
    dynamic: Option<(u64, u64, u64)>,
) -> Result<Vec<Relocation>, SbpfError> {
    let Some((dyn_off, dyn_filesz, dyn_vaddr)) = dynamic else {
        return Ok(Vec::new());
    };
    // Loader-differential guard: a non-zero PT_DYNAMIC p_vaddr must
    // name the same bytes p_offset names, inside one readable
    // non-executable PT_LOAD segment's file bytes. A loader that
    // follows p_vaddr (canonical) and this loader, which reads the
    // file range, must never parse different dynamic entries.
    // p_vaddr == 0 is the legacy model-fixture form and remains
    // accepted (documented divergence; see module gaps).
    if dyn_vaddr != 0 {
        let dyn_end = dyn_vaddr
            .checked_add(dyn_filesz)
            .ok_or(SbpfError::MalformedDynamic("PT_DYNAMIC vaddr overflows"))?;
        let congruent = segments.iter().any(|seg| {
            seg.readable()
                && !seg.executable()
                && dyn_vaddr >= seg.vaddr
                && dyn_end <= seg.vaddr + seg.filesz
                && dyn_off == seg.offset + (dyn_vaddr - seg.vaddr)
        });
        if !congruent {
            return Err(SbpfError::MalformedDynamic(
                "PT_DYNAMIC p_vaddr is not congruent with p_offset in a load segment",
            ));
        }
    }
    if dyn_filesz % 16 != 0 {
        return Err(SbpfError::MalformedDynamic(
            "PT_DYNAMIC size is not a multiple of 16",
        ));
    }
    let entries = dyn_filesz / 16;
    if entries > 1024 {
        return Err(SbpfError::MalformedDynamic("too many dynamic entries"));
    }
    let (mut rel_addr, mut rel_sz, mut rel_ent) = (None, None, None);
    let (mut rel_count, mut seen_flags, mut seen_bind_now) = (None, false, false);
    let mut seen_null = false;
    for i in 0..entries {
        let base = (dyn_off + i * 16) as usize;
        let tag = read_u64(bytes, base)? as i64;
        let val = read_u64(bytes, base + 8)?;
        if seen_null {
            // Nothing may hide after DT_NULL; a loader that
            // honoured a trailing DT_REL/DT_NEEDED would diverge.
            return Err(SbpfError::MalformedDynamic("dynamic entries after DT_NULL"));
        }
        match tag {
            DT_NULL => {
                if val != 0 {
                    return Err(SbpfError::MalformedDynamic("DT_NULL value is non-zero"));
                }
                seen_null = true;
            }
            DT_REL => {
                if rel_addr.replace(val).is_some() {
                    return Err(SbpfError::MalformedDynamic("duplicate DT_REL"));
                }
            }
            DT_RELSZ => {
                if rel_sz.replace(val).is_some() {
                    return Err(SbpfError::MalformedDynamic("duplicate DT_RELSZ"));
                }
            }
            DT_RELENT => {
                if rel_ent.replace(val).is_some() {
                    return Err(SbpfError::MalformedDynamic("duplicate DT_RELENT"));
                }
            }
            DT_FLAGS => {
                if seen_flags {
                    return Err(SbpfError::MalformedDynamic("duplicate DT_FLAGS"));
                }
                seen_flags = true;
                // DF_ORIGIN / DF_SYMBOLIC / DF_TEXTREL /
                // DF_STATIC_TLS / unknown bits request dynamic
                // behaviour this subset does not implement;
                // ignoring them would diverge from a loader that
                // honours them.
                if val & !DF_BIND_NOW != 0 {
                    return Err(SbpfError::MalformedDynamic(
                        "DT_FLAGS requests unsupported dynamic behaviour",
                    ));
                }
            }
            DT_BIND_NOW => {
                if seen_bind_now {
                    return Err(SbpfError::MalformedDynamic("duplicate DT_BIND_NOW"));
                }
                seen_bind_now = true;
            }
            DT_RELCOUNT => {
                if rel_count.replace(val).is_some() {
                    return Err(SbpfError::MalformedDynamic("duplicate DT_RELCOUNT"));
                }
            }
            // DT_RELA family and DT_NEEDED need machinery this subset
            // does not have; reject, do not ignore.
            other => return Err(SbpfError::UnsupportedRelocation { tag_or_type: other }),
        }
    }
    if !seen_null {
        return Err(SbpfError::MalformedDynamic(
            "PT_DYNAMIC has no DT_NULL terminator",
        ));
    }
    let (Some(rel_addr), Some(rel_sz)) = (rel_addr, rel_sz) else {
        if rel_addr.is_some() || rel_sz.is_some() || rel_ent.is_some() {
            return Err(SbpfError::MalformedDynamic(
                "incomplete DT_REL/DT_RELSZ pair",
            ));
        }
        if rel_count.is_some_and(|count| count != 0) {
            return Err(SbpfError::MalformedDynamic(
                "DT_RELCOUNT without a relocation table",
            ));
        }
        return Ok(Vec::new());
    };
    if rel_ent.is_some_and(|ent| ent != 16) {
        return Err(SbpfError::MalformedDynamic("DT_RELENT is not 16"));
    }
    if rel_sz % 16 != 0 {
        return Err(SbpfError::MalformedDynamic(
            "DT_RELSZ is not a multiple of 16",
        ));
    }
    let count = rel_sz / 16;
    if count > MAX_RELOCATIONS as u64 {
        return Err(SbpfError::MalformedDynamic("too many relocations"));
    }
    // Every accepted relocation is R_BPF_64_RELATIVE (checked per
    // entry below), so DT_RELCOUNT — the relative-relocation
    // count a sequential loader may apply as a prefix — must
    // equal the table count exactly.
    if rel_count.is_some_and(|declared| declared != count) {
        return Err(SbpfError::MalformedDynamic(
            "DT_RELCOUNT does not match relocation count",
        ));
    }
    // The table must lie inside one segment's file bytes.
    let rel_end = rel_addr
        .checked_add(rel_sz)
        .ok_or(SbpfError::MalformedDynamic("relocation table overflows"))?;
    let table_seg = segments
        .iter()
        .find(|seg| {
            seg.readable()
                && !seg.executable()
                && rel_addr >= seg.vaddr
                && rel_end <= seg.vaddr + seg.filesz
        })
        .ok_or(SbpfError::MalformedDynamic(
            "relocation table outside every segment",
        ))?;
    let table_off = (table_seg.offset + (rel_addr - table_seg.vaddr)) as usize;
    let mut relocations = Vec::with_capacity(count as usize);
    let mut seen_places: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    for i in 0..count as usize {
        let r_offset = read_u64(bytes, table_off + i * 16)?;
        let r_info = read_u64(bytes, table_off + i * 16 + 8)?;
        let (sym, r_type) = ((r_info >> 32) as u32, r_info as u32);
        if r_type != R_BPF_64_RELATIVE || sym != 0 {
            return Err(SbpfError::UnsupportedRelocation {
                tag_or_type: r_type as i64,
            });
        }
        if r_offset % 8 != 0 {
            return Err(SbpfError::MalformedDynamic("relocation place unaligned"));
        }
        if !seen_places.insert(r_offset) {
            return Err(SbpfError::MalformedDynamic("duplicate relocation place"));
        }
        let place_end = r_offset
            .checked_add(8)
            .ok_or(SbpfError::MalformedDynamic("relocation place overflows"))?;
        let place_seg = segments
            .iter()
            .find(|seg| !seg.executable() && r_offset >= seg.vaddr && place_end <= seg.vaddr_end())
            .ok_or(SbpfError::MalformedDynamic(
                "relocation place outside non-executable segments",
            ))?;
        // Metadata-aliasing guard: the place must not
        // overlap the relocation table or the dynamic entries,
        // by virtual address or by shared file bytes (a second
        // PT_LOAD mapping the metadata's file range at another
        // vaddr). A loader applying relocations sequentially in
        // mapped memory would rewrite a later entry/dynamic tag
        // after this loader validated the original bytes.
        let aliases_virtual = ranges_overlap(r_offset, place_end, rel_addr, rel_end)
            || (dyn_vaddr != 0
                && ranges_overlap(r_offset, place_end, dyn_vaddr, dyn_vaddr + dyn_filesz));
        let aliases_file = if place_end <= place_seg.vaddr + place_seg.filesz {
            let place_off = place_seg.offset + (r_offset - place_seg.vaddr);
            ranges_overlap(place_off, place_off + 8, dyn_off, dyn_off + dyn_filesz)
                || ranges_overlap(
                    place_off,
                    place_off + 8,
                    table_off as u64,
                    table_off as u64 + rel_sz,
                )
        } else {
            false
        };
        if aliases_virtual || aliases_file {
            return Err(SbpfError::MalformedDynamic(
                "relocation place overlaps dynamic metadata",
            ));
        }
        // Stored target: file bytes, or zero in the memsz>filesz tail.
        let value = if place_end <= place_seg.vaddr + place_seg.filesz {
            let off = (place_seg.offset + (r_offset - place_seg.vaddr)) as usize;
            read_u64(bytes, off)?
        } else if r_offset >= place_seg.vaddr + place_seg.filesz {
            0
        } else {
            return Err(SbpfError::MalformedDynamic(
                "relocation place straddles filesz",
            ));
        };
        // Target may point into any mapped PT_LOAD segment,
        // including .text (rodata function-pointer tables). The
        // *place* restriction above stays non-executable.
        if value != 0
            && !segments
                .iter()
                .any(|seg| value >= seg.vaddr && value < seg.vaddr_end())
        {
            return Err(SbpfError::MalformedDynamic(
                "relocation target outside loadable segments",
            ));
        }
        relocations.push(Relocation {
            offset: r_offset,
            value,
        });
    }
    Ok(relocations)
}

/// Raw decoded instruction fields (one 8-byte slot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawInstruction {
    pub opcode: u8,
    pub dst: u8,
    pub src: u8,
    pub offset: i16,
    pub imm: i32,
}

/// Encode one raw instruction slot (little-endian). Useful for tests and
/// tooling; inverse of the raw field split in `decode_instruction`.
pub fn encode_raw(opcode: u8, dst: u8, src: u8, offset: i16, imm: i32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0] = opcode;
    b[1] = (dst & 0x0f) | ((src & 0x0f) << 4);
    b[2..4].copy_from_slice(&offset.to_le_bytes());
    b[4..8].copy_from_slice(&imm.to_le_bytes());
    b
}

/// ALU64 operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AluOp {
    Add,
    Sub,
    Mul,
    Div,
    Or,
    And,
    Lsh,
    Rsh,
    Neg,
    Mod,
    Xor,
    Mov,
    Arsh,
}

/// Conditional-jump comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JumpCond {
    Eq,
    Gt,
    Ge,
    Set,
    Ne,
    SGt,
    SGe,
    Lt,
    Le,
    SLt,
    SLe,
}

/// Operand: sign-extended immediate or register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Imm(i32),
    Reg(u8),
}

/// Memory access size in bytes: 1, 2, 4, or 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemSize(pub usize);

/// Atomic read-modify-write operation (eBPF `BPF_ATOMIC` mode,
/// 4- or 8-byte). Single-threaded deterministic semantics; `fetch`
/// variants return the old value in r0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicOp {
    Add,
    Or,
    And,
    Xor,
    Xchg,
    CmpXchg,
}

/// One decoded instruction. `WideSecond` marks the second slot of an
/// `lddw`; jumping onto it is rejected at load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instruction {
    Alu64 {
        op: AluOp,
        dst: u8,
        src: Operand,
    },
    /// 32-bit ALU: operates on low 32 bits, zero-extends the result.
    Alu32 {
        op: AluOp,
        dst: u8,
        src: Operand,
    },
    /// Endian-convert dst in place; width is 16, 32, or 64 bits.
    /// `to_be` (opcode 0xdc, BPF_TO_BE) byte-swaps the low `width`
    /// bits; `!to_be` (opcode 0xd4, BPF_TO_LE) on this
    /// little-endian machine only truncates/zero-extends them.
    /// The low `width` bits are zero-extended for 16/32 either way
    ByteSwap {
        dst: u8,
        width: u32,
        to_be: bool,
    },
    /// 32-bit conditional jump: compares low 32 bits (signed
    /// conditions interpret them as i32).
    Jump32 {
        cond: JumpCond,
        dst: u8,
        src: Operand,
        offset: i16,
    },
    /// Indirect internal call (`callx`, opcode 0x8d): target virtual
    /// address in register `dst`, validated at run time against the
    /// entry text segment.
    CallX {
        dst: u8,
    },
    /// Atomic read-modify-write at `regs[dst] + offset` with
    /// `regs[src]`; size 4 or 8. `fetch` (or Xchg/CmpXchg) puts the
    /// old value in r0; CmpXchg compares against r0.
    Atomic {
        op: AtomicOp,
        dst: u8,
        src: u8,
        offset: i16,
        size: MemSize,
        fetch: bool,
    },
    Jump {
        cond: JumpCond,
        dst: u8,
        src: Operand,
        offset: i16,
    },
    Ja {
        offset: i16,
    },
    /// Internal call: target pc = pc + 1 + offset (src_reg == 1 encoding).
    CallInternal {
        offset: i32,
    },
    /// Static syscall: hash is the murmur32 name hash (src_reg == 0).
    Syscall {
        hash: u32,
    },
    Exit,
    Load {
        dst: u8,
        src: u8,
        offset: i16,
        size: MemSize,
    },
    StoreReg {
        dst: u8,
        src: u8,
        offset: i16,
        size: MemSize,
    },
    StoreImm {
        dst: u8,
        imm: i32,
        offset: i16,
        size: MemSize,
    },
    Lddw {
        dst: u8,
        imm: u64,
    },
    WideSecond,
}

impl Instruction {
    /// Compute cost in this subset's metering: 1 per slot, lddw = 2.
    /// NOT Solana compute-unit calibrated.
    pub fn compute_cost(&self) -> u64 {
        match self {
            // lddw occupies two slots; atomics are priced at two
            // model units for the read-modify-write.
            Instruction::Lddw { .. } | Instruction::Atomic { .. } => 2,
            _ => 1,
        }
    }
    fn slots(&self) -> usize {
        match self {
            Instruction::Lddw { .. } => 2,
            _ => 1,
        }
    }
}

fn check_reg(r: u8, writable: bool) -> Result<(), SbpfError> {
    if r > 10 || (writable && r == 10) {
        return Err(SbpfError::BadRegister(r));
    }
    Ok(())
}

fn mem_size(opcode: u8) -> MemSize {
    // Size bits (opcode & 0x18): W=0x00, H=0x08, B=0x10, DW=0x18.
    match opcode & 0x18 {
        0x00 => MemSize(4),
        0x08 => MemSize(2),
        0x10 => MemSize(1),
        _ => MemSize(8),
    }
}

/// Decode one instruction from the front of `bytes`.
///
/// Returns the instruction and the number of 8-byte slots it consumes
/// (2 for `lddw`, which requires 16 bytes present). Only the core subset
/// documented at the top of this module is accepted; anything else is
/// `UnsupportedOpcode`. Register fields are validated (r0..=r10, and r10
/// is never a writable destination).
pub fn decode_instruction(bytes: &[u8]) -> Result<(Instruction, usize), SbpfError> {
    if bytes.len() < 8 {
        return Err(SbpfError::TruncatedInstruction);
    }
    let opcode = bytes[0];
    let dst = bytes[1] & 0x0f;
    let src = bytes[1] >> 4;
    let offset = i16::from_le_bytes([bytes[2], bytes[3]]);
    let imm = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);

    // lddw: BPF_LD | BPF_DW | BPF_IMM = 0x18, wide instruction.
    if opcode == 0x18 {
        check_reg(dst, true)?;
        // Reserved fields must be zero, first and second slot.
        if src != 0 || offset != 0 {
            return Err(SbpfError::UnsupportedOpcode(opcode));
        }
        if bytes.len() < 16 {
            return Err(SbpfError::TruncatedInstruction);
        }
        if bytes[8] != 0 || bytes[9] != 0 || bytes[10] != 0 || bytes[11] != 0 {
            // Second slot: only its imm field may be non-zero.
            return Err(SbpfError::UnsupportedOpcode(bytes[8]));
        }
        let hi = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let imm64 = (imm as u32 as u64) | ((hi as u64) << 32);
        return Ok((Instruction::Lddw { dst, imm: imm64 }, 2));
    }

    let class = opcode & 0x07;
    let is_reg = opcode & 0x08 != 0;
    let code = opcode & 0xf0;
    let operand = |src: u8, imm: i32| -> Result<Operand, SbpfError> {
        if is_reg {
            if imm != 0 {
                return Err(SbpfError::UnsupportedOpcode(opcode));
            }
            check_reg(src, false)?;
            Ok(Operand::Reg(src))
        } else {
            if src != 0 {
                return Err(SbpfError::UnsupportedOpcode(opcode));
            }
            Ok(Operand::Imm(imm))
        }
    };

    let insn = match class {
        // ALU64 (0x07) and ALU32 (0x04); byte-swap is ALU32 code 0xd0.
        0x07 | 0x04 => {
            check_reg(dst, true)?;
            if offset != 0 {
                return Err(SbpfError::UnsupportedOpcode(opcode));
            }
            if class == 0x04 && code == 0xd0 {
                // BPF_TO_LE = 0xd4 (src bit clear), BPF_TO_BE = 0xdc
                // (src bit set); the src register field itself must
                // still be zero in both forms.
                if src != 0 || !matches!(imm, 16 | 32 | 64) {
                    return Err(SbpfError::UnsupportedOpcode(opcode));
                }
                return Ok((
                    Instruction::ByteSwap {
                        dst,
                        width: imm as u32,
                        to_be: is_reg,
                    },
                    1,
                ));
            }
            let op = match code {
                0x00 => AluOp::Add,
                0x10 => AluOp::Sub,
                0x20 => AluOp::Mul,
                0x30 => AluOp::Div,
                0x40 => AluOp::Or,
                0x50 => AluOp::And,
                0x60 => AluOp::Lsh,
                0x70 => AluOp::Rsh,
                0x80 => AluOp::Neg,
                0x90 => AluOp::Mod,
                0xa0 => AluOp::Xor,
                0xb0 => AluOp::Mov,
                0xc0 => AluOp::Arsh,
                _ => return Err(SbpfError::UnsupportedOpcode(opcode)),
            };
            let src_op = if op == AluOp::Neg {
                if is_reg || src != 0 || imm != 0 {
                    return Err(SbpfError::UnsupportedOpcode(opcode));
                }
                Operand::Imm(0)
            } else {
                operand(src, imm)?
            };
            if class == 0x07 {
                Instruction::Alu64 {
                    op,
                    dst,
                    src: src_op,
                }
            } else {
                Instruction::Alu32 {
                    op,
                    dst,
                    src: src_op,
                }
            }
        }
        // JMP (0x05) and JMP32 (0x06, conditional jumps only).
        0x05 | 0x06 => match code {
            0x00 if class == 0x05 => {
                if is_reg || dst != 0 || src != 0 || imm != 0 {
                    return Err(SbpfError::UnsupportedOpcode(opcode));
                }
                Instruction::Ja { offset }
            }
            0x80 if class == 0x05 => {
                if is_reg {
                    // callx (0x8d): target address in dst register.
                    if src != 0 || offset != 0 || imm != 0 {
                        return Err(SbpfError::UnsupportedOpcode(opcode));
                    }
                    check_reg(dst, false)?;
                    Instruction::CallX { dst }
                } else {
                    if dst != 0 || offset != 0 {
                        return Err(SbpfError::UnsupportedOpcode(opcode));
                    }
                    // call: src_reg 0 = static syscall, 1 = internal.
                    match src {
                        0 => Instruction::Syscall { hash: imm as u32 },
                        1 => Instruction::CallInternal { offset: imm },
                        _ => return Err(SbpfError::UnsupportedOpcode(opcode)),
                    }
                }
            }
            0x90 if class == 0x05 => {
                if is_reg || dst != 0 || src != 0 || offset != 0 || imm != 0 {
                    return Err(SbpfError::UnsupportedOpcode(opcode));
                }
                Instruction::Exit
            }
            _ => {
                check_reg(dst, false)?;
                let cond = match code {
                    0x10 => JumpCond::Eq,
                    0x20 => JumpCond::Gt,
                    0x30 => JumpCond::Ge,
                    0x40 => JumpCond::Set,
                    0x50 => JumpCond::Ne,
                    0x60 => JumpCond::SGt,
                    0x70 => JumpCond::SGe,
                    0xa0 => JumpCond::Lt,
                    0xb0 => JumpCond::Le,
                    0xc0 => JumpCond::SLt,
                    0xd0 => JumpCond::SLe,
                    _ => return Err(SbpfError::UnsupportedOpcode(opcode)),
                };
                if class == 0x05 {
                    Instruction::Jump {
                        cond,
                        dst,
                        src: operand(src, imm)?,
                        offset,
                    }
                } else {
                    Instruction::Jump32 {
                        cond,
                        dst,
                        src: operand(src, imm)?,
                        offset,
                    }
                }
            }
        },
        // LDX / ST / STX with MEM mode (0x60), plus STX ATOMIC mode
        // (0xc0) for 4/8-byte read-modify-write.
        0x01..=0x03 => {
            if class == 0x03 && opcode & 0xe0 == 0xc0 {
                let size = mem_size(opcode);
                if size.0 != 4 && size.0 != 8 {
                    return Err(SbpfError::UnsupportedOpcode(opcode));
                }
                check_reg(dst, false)?;
                check_reg(src, false)?;
                let (op, fetch) = match imm {
                    0x00 => (AtomicOp::Add, false),
                    0x01 => (AtomicOp::Add, true),
                    0x40 => (AtomicOp::Or, false),
                    0x41 => (AtomicOp::Or, true),
                    0x50 => (AtomicOp::And, false),
                    0x51 => (AtomicOp::And, true),
                    0xa0 => (AtomicOp::Xor, false),
                    0xa1 => (AtomicOp::Xor, true),
                    0xe1 => (AtomicOp::Xchg, true),
                    0xf1 => (AtomicOp::CmpXchg, true),
                    _ => return Err(SbpfError::UnsupportedOpcode(opcode)),
                };
                return Ok((
                    Instruction::Atomic {
                        op,
                        dst,
                        src,
                        offset,
                        size,
                        fetch,
                    },
                    1,
                ));
            }
            if opcode & 0xe0 != 0x60 {
                return Err(SbpfError::UnsupportedOpcode(opcode));
            }
            let size = mem_size(opcode);
            match class {
                0x01 => {
                    if imm != 0 {
                        return Err(SbpfError::UnsupportedOpcode(opcode));
                    }
                    check_reg(dst, true)?;
                    check_reg(src, false)?;
                    Instruction::Load {
                        dst,
                        src,
                        offset,
                        size,
                    }
                }
                0x02 => {
                    if src != 0 {
                        return Err(SbpfError::UnsupportedOpcode(opcode));
                    }
                    check_reg(dst, false)?;
                    Instruction::StoreImm {
                        dst,
                        imm,
                        offset,
                        size,
                    }
                }
                _ => {
                    if imm != 0 {
                        return Err(SbpfError::UnsupportedOpcode(opcode));
                    }
                    check_reg(dst, false)?;
                    check_reg(src, false)?;
                    Instruction::StoreReg {
                        dst,
                        src,
                        offset,
                        size,
                    }
                }
            }
        }
        _ => return Err(SbpfError::UnsupportedOpcode(opcode)),
    };
    Ok((insn, 1))
}

/// Permissions of a memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl Permissions {
    pub const READ_ONLY: Permissions = Permissions {
        readable: true,
        writable: false,
        executable: false,
    };
    pub const READ_WRITE: Permissions = Permissions {
        readable: true,
        writable: true,
        executable: false,
    };
    pub const READ_EXEC: Permissions = Permissions {
        readable: true,
        writable: false,
        executable: true,
    };
}

/// One bounded, permissioned memory region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRegion {
    pub base: u64,
    pub data: Vec<u8>,
    pub permissions: Permissions,
}

impl MemoryRegion {
    fn end(&self) -> u64 {
        self.base.wrapping_add(self.data.len() as u64)
    }
}

/// A set of non-overlapping bounded memory regions. Every access must lie
/// entirely within a single region and respect its permissions.
/// Natural alignment is NOT required: the canonical sBPF VM
/// allows unaligned guest loads/stores, and compiled programs rely
/// on it for packed instruction-data fields (e.g. a `u64` at
/// instruction-data offset 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Memory {
    regions: Vec<MemoryRegion>,
}

impl Memory {
    /// Build memory from regions; rejects overlaps and address overflow.
    pub fn new(mut regions: Vec<MemoryRegion>) -> Result<Memory, SbpfError> {
        for r in &regions {
            r.base
                .checked_add(r.data.len() as u64)
                .ok_or(SbpfError::AddressOverflow)?;
        }
        regions.sort_by_key(|r| r.base);
        for w in regions.windows(2) {
            // Duplicate bases are rejected even when one region is
            // empty: an empty region at a real region's base would
            // otherwise shadow it for base-keyed lookups (the bump
            // heap at HEAP_BASE) while range overlap checks, which
            // treat empty ranges as touching nothing, let it pass.
            if w[0].base == w[1].base
                || ranges_overlap(w[0].base, w[0].end(), w[1].base, w[1].end())
            {
                return Err(SbpfError::OverlappingMemoryRegions);
            }
        }
        Ok(Memory { regions })
    }

    pub fn regions(&self) -> &[MemoryRegion] {
        &self.regions
    }

    fn locate(&self, addr: u64, len: usize, write: bool) -> Result<(usize, usize), SbpfError> {
        // No alignment check: see the type-level doc. The
        // access must still fit entirely inside one region below,
        // so an unaligned access straddling a region end faults
        // exactly like an aligned one.
        for (i, r) in self.regions.iter().enumerate() {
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

    /// Read `len` bytes (zero-extended into u64; len must be 1, 2, 4,
    /// or 8 — anything else is `InvalidMemoryAccessSize`, never a
    /// panic).
    pub fn read(&self, addr: u64, len: usize) -> Result<u64, SbpfError> {
        if !matches!(len, 1 | 2 | 4 | 8) {
            return Err(SbpfError::InvalidMemoryAccessSize { len });
        }
        let (i, off) = self.locate(addr, len, false)?;
        let mut buf = [0u8; 8];
        buf[..len].copy_from_slice(&self.regions[i].data[off..off + len]);
        Ok(u64::from_le_bytes(buf))
    }

    /// Read an arbitrary byte range for inspection by the caller.
    /// Alignment is not required for this host-side helper.
    pub fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, SbpfError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        for r in &self.regions {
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

    /// Write the low `len` bytes of `value` (len must be 1, 2, 4, or
    /// 8 — anything else is `InvalidMemoryAccessSize`, never a panic).
    pub fn write(&mut self, addr: u64, len: usize, value: u64) -> Result<(), SbpfError> {
        if !matches!(len, 1 | 2 | 4 | 8) {
            return Err(SbpfError::InvalidMemoryAccessSize { len });
        }
        let (i, off) = self.locate(addr, len, true)?;
        let bytes = value.to_le_bytes();
        self.regions[i].data[off..off + len].copy_from_slice(&bytes[..len]);
        Ok(())
    }

    /// Locate a guest syscall buffer: it must lie entirely inside one
    /// region with the required permission. No alignment is required.
    /// A zero-length buffer is never dereferenced and always validates,
    /// whatever the address. Address arithmetic is checked.
    fn locate_bytes(
        &self,
        addr: u64,
        len: usize,
        write: bool,
    ) -> Result<Option<(usize, usize)>, SbpfError> {
        if len == 0 {
            return Ok(None);
        }
        // The end must not wrap; the buffer also cannot span regions.
        addr.checked_add(len as u64)
            .ok_or(SbpfError::MemoryOutOfBounds { addr, len })?;
        for (i, r) in self.regions.iter().enumerate() {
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
                return Ok(Some((i, off)));
            }
        }
        Err(SbpfError::MemoryOutOfBounds { addr, len })
    }

    /// Validate a guest buffer without touching it.
    fn validate_guest(&self, addr: u64, len: usize, write: bool) -> Result<(), SbpfError> {
        self.locate_bytes(addr, len, write).map(|_| ())
    }

    /// Copy a guest buffer out (snapshot; later guest writes cannot
    /// affect the copy).
    fn read_guest(&self, addr: u64, len: usize) -> Result<Vec<u8>, SbpfError> {
        match self.locate_bytes(addr, len, false)? {
            None => Ok(Vec::new()),
            Some((i, off)) => Ok(self.regions[i].data[off..off + len].to_vec()),
        }
    }

    /// Write bytes into a validated guest buffer.
    fn write_guest(&mut self, addr: u64, bytes: &[u8]) -> Result<(), SbpfError> {
        if let Some((i, off)) = self.locate_bytes(addr, bytes.len(), true)? {
            self.regions[i].data[off..off + bytes.len()].copy_from_slice(bytes);
        }
        Ok(())
    }
}

/// Interpreter configuration. All limits are explicit and deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Maximum total compute units (1 per instruction slot, lddw = 2).
    pub compute_limit: u64,
    /// Stack region size in bytes (mapped contiguously at
    /// STACK_BASE). The entry frame is the first
    /// `stack_frame_size` bytes; internal calls move `r10` up by
    /// one frame each, so the region must hold the entry frame
    /// plus one frame per nesting level actually reached.
    pub stack_size: usize,
    /// Bytes per internal-call frame; `r10` starts at
    /// `STACK_BASE + stack_frame_size` and locals live below it.
    /// Canonical value: [`CANONICAL_STACK_FRAME_SIZE`].
    pub stack_frame_size: usize,
    /// Maximum internal-call nesting depth.
    pub max_call_depth: usize,
    /// Heap region size in bytes at HEAP_BASE; 0 maps no heap.
    pub heap_size: usize,
    /// Map the input region writable. The canonical Solana runtime
    /// input buffer is writable (programs write account lamports/data
    /// back into it); this subset defaults to read-only so existing
    /// callers keep the stricter boundary, and a validator harness
    /// running real programs must opt in explicitly. Writes are
    /// still bounded to the input region and visible in
    /// `Outcome::memory` for write-back diffing.
    pub writable_input: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            compute_limit: 200_000,
            // Entry frame plus one frame per permitted nesting
            // level, at the canonical frame size. The old
            // 32 KiB region with a 1 KiB frame stride overlapped
            // caller/callee locals and put entry `r10` at the
            // region top, so a compiled program's `[r10]` store
            // faulted where the canonical VM succeeds.
            stack_size: CANONICAL_STACK_FRAME_SIZE * (CANONICAL_MAX_CALL_DEPTH + 1),
            stack_frame_size: CANONICAL_STACK_FRAME_SIZE,
            max_call_depth: CANONICAL_MAX_CALL_DEPTH,
            heap_size: CANONICAL_HEAP_SIZE,
            writable_input: false,
        }
    }
}

impl Config {
    fn validate(&self) -> Result<(), SbpfError> {
        if self.stack_size == 0 || !self.stack_size.is_multiple_of(8) {
            return Err(SbpfError::BadConfig(
                "stack_size must be a non-zero multiple of 8",
            ));
        }
        if self.stack_frame_size == 0 || !self.stack_frame_size.is_multiple_of(8) {
            return Err(SbpfError::BadConfig(
                "stack_frame_size must be a non-zero multiple of 8",
            ));
        }
        if self.stack_frame_size > self.stack_size {
            return Err(SbpfError::BadConfig("stack_frame_size exceeds stack_size"));
        }
        if self.max_call_depth == 0 {
            return Err(SbpfError::BadConfig("max_call_depth must be non-zero"));
        }
        if self.stack_size > MAX_SEGMENT_MEMSZ as usize
            || self.heap_size > MAX_SEGMENT_MEMSZ as usize
        {
            return Err(SbpfError::BadConfig("stack/heap size exceeds cap"));
        }
        Ok(())
    }
}

/// Syscall boundary. Implementors receive the static-syscall hash, the
/// register file (r1..=r5 are arguments by convention), and memory, and
/// return the value placed in r0. Returning `UnknownSyscall` is the
/// honest behaviour for any hash that is not really implemented.
pub trait SyscallHandler {
    fn syscall(
        &mut self,
        hash: u32,
        regs: &mut [u64; 11],
        memory: &mut Memory,
    ) -> Result<u64, SbpfError>;

    /// Extra compute charged for this syscall, on top of the 1 unit for
    /// the call instruction slot. The interpreter quotes this cost and
    /// checks it against the compute limit *before* dispatching, so a
    /// syscall that would exceed the limit has no side effects.
    /// Implementations must be side-effect free (registers and memory
    /// are shared references here) and use checked arithmetic; returning
    /// an error rejects the syscall before dispatch. The default is 0,
    /// which preserves the pre-existing behaviour for custom handlers.
    fn syscall_compute_cost(
        &mut self,
        _hash: u32,
        _regs: &[u64; 11],
        _memory: &Memory,
    ) -> Result<u64, SbpfError> {
        Ok(0)
    }

    /// Drain log entries captured so far. The interpreter calls this on
    /// successful exit and puts the entries in `Outcome::logs`; on an
    /// error exit it is not called, so a caller-owned handler keeps its
    /// captured logs for inspection.
    fn take_logs(&mut self) -> Vec<LogEntry> {
        Vec::new()
    }

    /// Interpreter tells the handler the model compute remaining
    /// after charging the call slot and quoted syscall cost, just
    /// before dispatch, so `sol_remaining_compute_units` can answer
    /// honestly. Default: ignore (that syscall then stays
    /// `UnsupportedSyscallContext` in the built-in handler).
    fn set_remaining_compute(&mut self, _remaining: u64) {}

    /// Called by [`Program::run_with_syscalls`] before a guest run
    /// starts. Handlers holding state a guest can mutate (the CPI
    /// engine, the return-data slot) use this with
    /// [`SyscallHandler::end_run`] to make the run atomic: effects of
    /// a run that later fails are rolled back, not left behind for
    /// the host to commit by mistake. Default: no-op.
    fn begin_run(&mut self) -> Result<(), SbpfError> {
        Ok(())
    }

    /// Compute refunded after dispatch: a handler that quoted
    /// a worst-case cost (e.g. the 255-attempt PDA bump search)
    /// reports the unused part here; the interpreter subtracts at
    /// most the quoted extra. Default: no refund.
    fn syscall_compute_refund(&mut self) -> u64 {
        0
    }

    /// Called by [`Program::run_with_syscalls`] after a guest run
    /// ends, with whether it succeeded. On failure the handler must
    /// restore any guest-mutated state to its pre-run value; compute
    /// already charged and captured logs are not refunded/drained.
    /// Default: no-op.
    fn end_run(&mut self, _success: bool) {}
}

/// Handler with no syscalls at all: every hash is unknown. This is an
/// honest stub for callers that want no syscall surface; the default
/// `Program::run` handler is `BuiltinSyscalls`.
pub struct NoSyscalls;

impl SyscallHandler for NoSyscalls {
    fn syscall(
        &mut self,
        hash: u32,
        _regs: &mut [u64; 11],
        _memory: &mut Memory,
    ) -> Result<u64, SbpfError> {
        Err(SbpfError::UnknownSyscall { hash })
    }
}

/// One captured log entry from the `sol_log*` syscall family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEntry {
    /// Raw guest bytes from `sol_log_` (not UTF-8 validated).
    Message(Vec<u8>),
    /// The five values from `sol_log_64_` (r1..=r5).
    Values([u64; 5]),
    /// The 32 raw bytes from `sol_log_pubkey` (not base58-encoded;
    /// encoding is a presentation choice for the host).
    Pubkey([u8; 32]),
    /// The slices from `sol_log_data`, snapshotted in order.
    Data(Vec<Vec<u8>>),
    /// Model compute remaining after the `sol_log_compute_units_`
    /// call's own charge, captured raw (the host renders the
    /// canonical "units remaining" text; this subset's metering is
    /// not Solana CU calibrated).
    ComputeUnitsRemaining(u64),
}

/// Caller-supplied deterministic EpochSchedule sysvar values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EpochScheduleSysvar {
    pub slots_per_epoch: u64,
    pub leader_schedule_slot_offset: u64,
    pub warmup: bool,
    pub first_normal_epoch: u64,
    pub first_normal_slot: u64,
}

impl EpochScheduleSysvar {
    /// Little-endian serialized form (33 bytes): slots_per_epoch,
    /// leader_schedule_slot_offset, warmup byte, first_normal_epoch,
    /// first_normal_slot.
    pub fn to_le_bytes(&self) -> [u8; EPOCH_SCHEDULE_SYSVAR_SIZE] {
        let mut out = [0u8; EPOCH_SCHEDULE_SYSVAR_SIZE];
        out[0..8].copy_from_slice(&self.slots_per_epoch.to_le_bytes());
        out[8..16].copy_from_slice(&self.leader_schedule_slot_offset.to_le_bytes());
        out[16] = self.warmup as u8;
        out[17..25].copy_from_slice(&self.first_normal_epoch.to_le_bytes());
        out[25..33].copy_from_slice(&self.first_normal_slot.to_le_bytes());
        out
    }
}

/// Caller-supplied deterministic Clock sysvar values. The interpreter
/// never reads wall-clock time; without a supplied value,
/// `sol_get_clock_sysvar` is `UnsupportedClockSysvar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClockSysvar {
    pub slot: u64,
    pub epoch_start_timestamp: i64,
    pub epoch: u64,
    pub leader_schedule_epoch: u64,
    pub unix_timestamp: i64,
}

impl ClockSysvar {
    /// Little-endian serialized form written to guest memory:
    /// slot, epoch_start_timestamp, epoch, leader_schedule_epoch,
    /// unix_timestamp (five 8-byte fields, 40 bytes total).
    pub fn to_le_bytes(&self) -> [u8; CLOCK_SYSVAR_SIZE] {
        let mut out = [0u8; CLOCK_SYSVAR_SIZE];
        out[0..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..16].copy_from_slice(&self.epoch_start_timestamp.to_le_bytes());
        out[16..24].copy_from_slice(&self.epoch.to_le_bytes());
        out[24..32].copy_from_slice(&self.leader_schedule_epoch.to_le_bytes());
        out[32..40].copy_from_slice(&self.unix_timestamp.to_le_bytes());
        out
    }
}

/// Caller-supplied deterministic EpochRewards sysvar values.
/// Serialized form is exactly [`EPOCH_REWARDS_SYSVAR_SIZE`] bytes,
/// little-endian, in field order (parent blockhash raw, total
/// points as u128, active as one 0/1 byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EpochRewardsSysvar {
    pub distribution_starting_block_height: u64,
    pub num_partitions: u64,
    pub parent_blockhash: [u8; 32],
    pub total_points: u128,
    pub total_rewards: u64,
    pub distributed_rewards: u64,
    pub active: bool,
}

impl EpochRewardsSysvar {
    pub fn to_le_bytes(&self) -> [u8; EPOCH_REWARDS_SYSVAR_SIZE] {
        let mut out = [0u8; EPOCH_REWARDS_SYSVAR_SIZE];
        out[0..8].copy_from_slice(&self.distribution_starting_block_height.to_le_bytes());
        out[8..16].copy_from_slice(&self.num_partitions.to_le_bytes());
        out[16..48].copy_from_slice(&self.parent_blockhash);
        out[48..64].copy_from_slice(&self.total_points.to_le_bytes());
        out[64..72].copy_from_slice(&self.total_rewards.to_le_bytes());
        out[72..80].copy_from_slice(&self.distributed_rewards.to_le_bytes());
        out[80] = self.active as u8;
        out
    }
}

/// Caller-supplied deterministic Fees sysvar value for the
/// deprecated `sol_get_fees_sysvar`: the canonical `Fees {
/// fee_calculator: FeeCalculator { lamports_per_signature } }`
/// serialized as that single u64, little-endian. Without a
/// supplied value the syscall is `UnsupportedSysvar`; the handler
/// never invents a fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FeesSysvar {
    pub lamports_per_signature: u64,
}

impl FeesSysvar {
    /// Little-endian serialized form written to guest memory
    /// ([`FEES_SYSVAR_SIZE`] bytes).
    pub fn to_le_bytes(&self) -> [u8; FEES_SYSVAR_SIZE] {
        self.lamports_per_signature.to_le_bytes()
    }
}

/// One host-supplied SlotHashes entry, served to the guest only
/// via `sol_get_sysvar` under [`SLOT_HASHES_SYSVAR_ID`]. Entries
/// are supplied newest slot first (strictly descending), matching
/// the canonical sysvar; the handler never invents slot hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotHashEntry {
    pub slot: u64,
    pub hash: [u8; 32],
}

/// One host-supplied StakeHistory entry, served to the guest only
/// via `sol_get_sysvar` under [`STAKE_HISTORY_SYSVAR_ID`]. Entries
/// are supplied newest epoch first (strictly descending), matching
/// the canonical sysvar; the handler never invents stake history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StakeHistoryEntry {
    pub epoch: u64,
    pub effective: u64,
    pub activating: u64,
    pub deactivating: u64,
}

/// One account meta of a host-supplied processed sibling
/// instruction, serialized for the guest as pubkey || signer byte
/// || writable byte ([`SIBLING_ACCOUNT_META_SIZE`] bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiblingAccountMeta {
    pub pubkey: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

/// One host-supplied processed sibling instruction for
/// `sol_get_processed_sibling_instruction`. The host supplies the
/// list in reverse processing order (index 0 = most recently
/// processed sibling), matching the canonical syscall; this subset
/// never invents siblings the host did not supply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessedSiblingInstruction {
    pub program_id: [u8; 32],
    pub data: Vec<u8>,
    pub accounts: Vec<SiblingAccountMeta>,
}

/// Check a guest length/count argument against a cap and convert it.
fn capped_len(syscall: &'static str, len: u64, max: u64) -> Result<usize, SbpfError> {
    if len > max {
        return Err(SbpfError::SyscallArgumentTooLarge { syscall, len, max });
    }
    usize::try_from(len).map_err(|_| SbpfError::SyscallArgumentTooLarge { syscall, len, max })
}

/// Do two non-empty guest ranges overlap? Ends are checked; a range
/// whose end wraps is an error, never a silent non-overlap.
fn guest_ranges_overlap(a: u64, a_len: usize, b: u64, b_len: usize) -> Result<bool, SbpfError> {
    if a_len == 0 || b_len == 0 {
        return Ok(false);
    }
    let a_end = a
        .checked_add(a_len as u64)
        .ok_or(SbpfError::AddressOverflow)?;
    let b_end = b
        .checked_add(b_len as u64)
        .ok_or(SbpfError::AddressOverflow)?;
    Ok(ranges_overlap(a, a_end, b, b_end))
}

/// Parse and validate `sol_sha256` slice descriptors: r1 points to
/// `r2` (ptr, len) u64 pairs. Returns the descriptors and the checked
/// total input length. The descriptor array itself must be readable;
/// the pointed-to slices are validated by the caller.
fn sha256_descriptors(
    regs: &[u64; 11],
    memory: &Memory,
) -> Result<(Vec<(u64, u64)>, u64), SbpfError> {
    slice_descriptors(
        "sol_sha256",
        regs,
        memory,
        MAX_SHA256_SLICES,
        MAX_SHA256_TOTAL_BYTES,
    )
}

/// Generic (ptr, len) slice-descriptor parsing shared by
/// `sol_sha256` and `sol_log_data`: r1 = descriptor array, r2 =
/// count; caps checked before the array is read; pointed-to slices
/// are validated by the caller.
fn slice_descriptors(
    syscall: &'static str,
    regs: &[u64; 11],
    memory: &Memory,
    max_slices: u64,
    max_total: u64,
) -> Result<(Vec<(u64, u64)>, u64), SbpfError> {
    let count = capped_len(syscall, regs[2], max_slices)?;
    let desc_bytes = count
        .checked_mul(16)
        .ok_or(SbpfError::SyscallArgumentTooLarge {
            syscall,
            len: regs[2],
            max: max_slices,
        })?;
    let raw = memory.read_guest(regs[1], desc_bytes)?;
    let mut descriptors = Vec::with_capacity(count);
    let mut total: u64 = 0;
    for pair in raw.as_chunks::<16>().0 {
        let ptr = u64::from_le_bytes(pair[0..8].try_into().unwrap_or([0u8; 8]));
        let len = u64::from_le_bytes(pair[8..16].try_into().unwrap_or([0u8; 8]));
        total = total
            .checked_add(len)
            .ok_or(SbpfError::SyscallArgumentTooLarge {
                syscall,
                len: u64::MAX,
                max: max_total,
            })?;
        if total > max_total {
            return Err(SbpfError::SyscallArgumentTooLarge {
                syscall,
                len: total,
                max: max_total,
            });
        }
        descriptors.push((ptr, len));
    }
    Ok((descriptors, total))
}

/// Validate one PDA seed set against the canonical caps. Shared by
/// the model derivation, the PDA syscalls, and CPI signer seeds, so
/// every path enforces identical bounds before any hashing.
fn validate_pda_seed_lens<I>(seed_lens: I) -> Result<(), SbpfError>
where
    I: IntoIterator<Item = usize>,
{
    let mut count = 0usize;
    for len in seed_lens {
        count += 1;
        if count > MAX_PDA_SEEDS {
            return Err(SbpfError::CpiArgumentTooLarge {
                what: "pda_seeds",
                len: count as u64,
                max: MAX_PDA_SEEDS as u64,
            });
        }
        if len > MAX_PDA_SEED_LEN {
            return Err(SbpfError::CpiArgumentTooLarge {
                what: "pda_seed_len",
                len: len as u64,
                max: MAX_PDA_SEED_LEN as u64,
            });
        }
    }
    Ok(())
}

/// Derive a **model** program-derived address: SHA-256 (established
/// `crate::hash` implementation) over the canonical preimage
/// `seed_0 || ... || seed_n || program_id || "ProgramDerivedAddress"`,
/// under the canonical caps (<= [`MAX_PDA_SEEDS`] seeds, each
/// <= [`MAX_PDA_SEED_LEN`] bytes; empty seeds and an empty seed list
/// are accepted).
///
/// This is NOT canonical PDA derivation: no Ed25519 off-curve check
/// is performed, so the candidate may lie on the curve where
/// canonical [`create_program_address`] fails. Retained only as a
/// labelled hash-candidate helper for differential tests; syscalls
/// and CPI signer derivation use the canonical functions. Never
/// present a model candidate as a canonical PDA. Seed boundaries are
/// not length-prefixed (canonical property), so different seed splits
/// of the same byte string derive the same address.
pub fn derive_model_pda(seeds: &[&[u8]], program_id: &[u8; 32]) -> Result<[u8; 32], SbpfError> {
    validate_pda_seed_lens(seeds.iter().map(|s| s.len()))?;
    let total: usize = seeds.iter().map(|s| s.len()).sum();
    let mut preimage = Vec::with_capacity(total + 32 + PDA_MARKER.len());
    for seed in seeds {
        preimage.extend_from_slice(seed);
    }
    preimage.extend_from_slice(program_id);
    preimage.extend_from_slice(PDA_MARKER);
    Ok(crate::hash::sha256(&preimage))
}

/// Find a **model** PDA candidate and bump: appends bump 255 with no
/// off-curve rejection, so this always returns bump 255. The
/// canonical bump ([`find_program_address`], 255 down to 1 rejecting
/// on-curve hashes) may be lower and derive a different address;
/// never present this as the canonical bump. Differential-test
/// helper only. At most
/// [`MAX_PDA_SEEDS`] - 1 caller seeds are accepted, because the bump
/// counts as a seed.
pub fn find_model_pda(seeds: &[&[u8]], program_id: &[u8; 32]) -> Result<([u8; 32], u8), SbpfError> {
    if seeds.len() >= MAX_PDA_SEEDS {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            len: seeds.len() as u64 + 1,
            max: MAX_PDA_SEEDS as u64,
        });
    }
    let bump = [u8::MAX];
    let mut with_bump: Vec<&[u8]> = seeds.to_vec();
    with_bump.push(&bump);
    Ok((derive_model_pda(&with_bump, program_id)?, u8::MAX))
}

/// Whether `bytes` decompresses to an Ed25519 curve point, the
/// canonical Solana `Pubkey::is_on_curve` test: interpret the bytes
/// as a compressed Edwards-y point and attempt decompression.
/// Implemented with the established `ed25519-dalek` library, whose
/// `VerifyingKey::from_bytes` is exactly
/// `CompressedEdwardsY::decompress` success (ZIP-215 point
/// validation, small-order points included); no curve arithmetic is
/// implemented here. This is a public-data check only: it says
/// nothing about whether a private key is known for the point.
pub fn is_on_curve(bytes: &[u8; 32]) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(bytes).is_ok()
}

/// Edwards25519 prime group order L, little-endian:
/// 2^252 + 27742317777372353535851937790883648493. A canonical
/// scalar encoding is a little-endian integer strictly below L;
/// anything at or above it is rejected (never reduced), matching
/// the canonical curve25519 syscall scalar conversion.
const EDWARDS_GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Is `bytes` the canonical little-endian encoding of a scalar
/// below the Edwards group order? Plain integer comparison of
/// public input bytes; no arithmetic is performed here.
fn is_canonical_edwards_scalar(bytes: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if bytes[i] != EDWARDS_GROUP_ORDER_LE[i] {
            return bytes[i] < EDWARDS_GROUP_ORDER_LE[i];
        }
    }
    false // exactly L is not canonical
}

/// Edwards point addition/subtraction of two compressed points,
/// via the established `curve25519-dalek` arithmetic already in
/// this crate's dependency tree (reached through
/// `ed25519-dalek`'s public `VerifyingKey::to_edwards`, whose
/// `from_bytes` is the same decompression check as
/// [`is_on_curve`]). `None` when either input does not
/// decompress. No curve arithmetic is implemented here.
fn edwards_add_subtract(left: &[u8; 32], right: &[u8; 32], subtract: bool) -> Option<[u8; 32]> {
    let left = ed25519_dalek::VerifyingKey::from_bytes(left)
        .ok()?
        .to_edwards();
    let right = ed25519_dalek::VerifyingKey::from_bytes(right)
        .ok()?
        .to_edwards();
    let result = if subtract { left - right } else { left + right };
    Some(result.compress().to_bytes())
}

/// Edwards multiscalar multiplication: the sum of
/// `scalars[i] * points[i]` over compressed points, via the
/// established `curve25519-dalek` arithmetic already in this
/// crate's dependency tree. `None` when any point does not
/// decompress or any scalar is non-canonical (at or above the
/// group order; rejected, never reduced). An empty input is the
/// identity point. Callers cap the length
/// ([`MAX_CURVE_MULTISCALAR_POINTS`]) before calling.
///
/// Seam note: `curve25519-dalek` is a transitive dependency
/// (via `ed25519-dalek`), not a direct one, so its `Scalar` /
/// `EdwardsPoint` types cannot be named here. Points come from
/// `VerifyingKey::to_edwards`; a scalar value is obtained from
/// `SigningKey::to_scalar` and the guest's canonical scalar is
/// then built from its bits using only dalek scalar addition
/// (double-and-add in the scalar field, with the derived
/// zero/one verified byte-exactly before use, failing closed
/// otherwise). Every arithmetic operation is dalek's; nothing
/// is hand-rolled. Adding `curve25519-dalek` as a direct
/// dependency would replace this construction with
/// `Scalar::from_canonical_bytes` and unlock Ristretto.
// eq_op: `seed - seed` below is the intentional derivation of a
// verified zero scalar (no named Scalar type is reachable here);
// the result is checked byte-exactly before use and fails closed.
#[allow(clippy::eq_op)]
fn edwards_multiscalar_mul(scalars: &[[u8; 32]], points: &[[u8; 32]]) -> Option<[u8; 32]> {
    debug_assert_eq!(scalars.len(), points.len());
    // Identity accumulator: the compressed identity encoding.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut result = ed25519_dalek::VerifyingKey::from_bytes(&identity)
        .ok()?
        .to_edwards();
    if scalars.is_empty() {
        return Some(result.compress().to_bytes());
    }
    // A known non-zero dalek scalar to derive verified zero/one
    // values from (see seam note above). The seed is fixed and
    // public; it is not key material and signs nothing.
    let seed = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]).to_scalar();
    let one = seed * seed.invert();
    let zero = seed - seed;
    let mut one_bytes = [0u8; 32];
    one_bytes[0] = 1;
    if one.to_bytes() != one_bytes || zero.to_bytes() != [0u8; 32] {
        return None; // fail closed, never a guessed result
    }
    for (scalar_bytes, point_bytes) in scalars.iter().zip(points.iter()) {
        if !is_canonical_edwards_scalar(scalar_bytes) {
            return None;
        }
        let point = ed25519_dalek::VerifyingKey::from_bytes(point_bytes)
            .ok()?
            .to_edwards();
        // Build the canonical scalar from its bits with dalek
        // scalar addition only (public input; the canonical
        // runtime likewise uses variable-time multiscalar mul).
        let mut scalar = zero;
        for bit in (0..256).rev() {
            scalar += scalar;
            if scalar_bytes[bit / 8] >> (bit % 8) & 1 == 1 {
                scalar += one;
            }
        }
        if scalar.to_bytes() != *scalar_bytes {
            return None; // fail closed, never a guessed result
        }
        result += scalar * point;
    }
    Some(result.compress().to_bytes())
}

/// Canonical `create_program_address`: hash the PDA preimage (see
/// [`derive_model_pda`] for the exact bytes) and reject an on-curve
/// candidate with [`SbpfError::PdaAddressOnCurve`] (canonical
/// `InvalidSeeds`). Caps are checked before hashing, as in the
/// canonical implementation. The caller supplies every seed,
/// including any bump seed as the last seed; this function never
/// searches for a bump.
pub fn create_program_address(
    seeds: &[&[u8]],
    program_id: &[u8; 32],
) -> Result<[u8; 32], SbpfError> {
    let candidate = derive_model_pda(seeds, program_id)?;
    if is_on_curve(&candidate) {
        return Err(SbpfError::PdaAddressOnCurve);
    }
    Ok(candidate)
}

/// Canonical `try_find_program_address`: append a one-byte bump seed
/// and try bumps 255 down to 1 inclusive, returning the first
/// off-curve address and its bump. Bump 0 is never tried, matching
/// the canonical 255-iteration search; if all 255 candidates are
/// on-curve this is [`SbpfError::PdaBumpNotFound`] rather than a
/// panic. At most [`MAX_PDA_SEEDS`] - 1 caller seeds are accepted,
/// because the bump counts as a seed; seed-length caps are checked
/// before the search starts, so a cap failure is never masked as a
/// bump failure.
pub fn find_program_address(
    seeds: &[&[u8]],
    program_id: &[u8; 32],
) -> Result<([u8; 32], u8), SbpfError> {
    if seeds.len() >= MAX_PDA_SEEDS {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            len: seeds.len() as u64 + 1,
            max: MAX_PDA_SEEDS as u64,
        });
    }
    validate_pda_seed_lens(seeds.iter().map(|s| s.len()))?;
    for bump in (1..=u8::MAX).rev() {
        let bump_seed = [bump];
        let mut with_bump: Vec<&[u8]> = seeds.to_vec();
        with_bump.push(&bump_seed);
        match create_program_address(&with_bump, program_id) {
            Ok(address) => return Ok((address, bump)),
            Err(SbpfError::PdaAddressOnCurve) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(SbpfError::PdaBumpNotFound)
}

/// Parse PDA seed descriptors from guest memory: `count` (ptr, len)
/// pairs at `ptr`, caps checked before the descriptor array is read
/// and before any seed bytes are touched. Returns the descriptors and
/// the checked total seed length. Zero seeds never dereference `ptr`.
fn pda_seed_descriptors(
    memory: &Memory,
    ptr: u64,
    count: u64,
) -> Result<(Vec<(u64, u64)>, u64), SbpfError> {
    if count > MAX_PDA_SEEDS as u64 {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            len: count,
            max: MAX_PDA_SEEDS as u64,
        });
    }
    let raw = memory.read_guest(ptr, (count as usize) * SOL_SIGNER_SEED_SIZE)?;
    let mut descriptors = Vec::with_capacity(count as usize);
    let mut total: u64 = 0;
    for pair in raw.as_chunks::<SOL_SIGNER_SEED_SIZE>().0 {
        let seed_ptr = u64::from_le_bytes(pair[0..8].try_into().unwrap_or([0u8; 8]));
        let seed_len = u64::from_le_bytes(pair[8..16].try_into().unwrap_or([0u8; 8]));
        if seed_len > MAX_PDA_SEED_LEN as u64 {
            return Err(SbpfError::CpiArgumentTooLarge {
                what: "pda_seed_len",
                len: seed_len,
                max: MAX_PDA_SEED_LEN as u64,
            });
        }
        total += seed_len;
        descriptors.push((seed_ptr, seed_len));
    }
    Ok((descriptors, total))
}

/// Snapshot the seed bytes named by validated descriptors. A
/// zero-length seed is never dereferenced, whatever its pointer.
fn snapshot_seed_bytes(
    memory: &Memory,
    descriptors: &[(u64, u64)],
) -> Result<Vec<Vec<u8>>, SbpfError> {
    let mut seeds = Vec::with_capacity(descriptors.len());
    for (ptr, len) in descriptors {
        seeds.push(memory.read_guest(*ptr, *len as usize)?);
    }
    Ok(seeds)
}

/// Can dispatch reach the bump search for these descriptors?
/// Cheap readability probe only (bounded copies, no hashing): the
/// quote charges the analytic worst case (255 attempts) when this
/// is true and refunds the unused attempts after dispatch, so an
/// over-limit call never triggers the search. When false,
/// dispatch rejects before searching and the quote is one attempt.
fn pda_search_reachable(memory: &Memory, descriptors: &[(u64, u64)], program_id_ptr: u64) -> bool {
    descriptors.len() < MAX_PDA_SEEDS
        && snapshot_seed_bytes(memory, descriptors).is_ok()
        && cpi_read_pubkey(memory, program_id_ptr).is_ok()
}

/// One return-data slot: `(setter program id, bytes)`, bytes at most
/// [`MAX_RETURN_DATA`] long.
pub type ReturnData = ([u8; 32], Vec<u8>);

/// Validate and store host-supplied return data into a slot.
fn store_return_data(
    slot: &mut Option<ReturnData>,
    program_id: [u8; 32],
    data: &[u8],
) -> Result<(), SbpfError> {
    if data.len() > MAX_RETURN_DATA {
        return Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_set_return_data",
            len: data.len() as u64,
            max: MAX_RETURN_DATA as u64,
        });
    }
    *slot = Some((program_id, data.to_vec()));
    Ok(())
}

/// `sol_get_return_data` against a slot: r1=dst, r2=capacity,
/// r3=program-id dst. Both buffers are validated (capacity capped at
/// [`MAX_MEM_OP_BYTES`], full claimed capacity must be writable)
/// before anything is written, so a rejected call writes nothing.
/// With no (or empty) return data, returns 0 and writes nothing —
/// in particular the program-id buffer is not stamped. Otherwise
/// copies `min(capacity, length)` bytes, stamps the setter program
/// id, and returns the full length, which may exceed the capacity.
/// The slot is snapshotted first, so overlapping dst/program-id
/// buffers are deterministic (program id is written last).
fn apply_get_return_data(
    slot: &Option<ReturnData>,
    regs: &[u64; 11],
    memory: &mut Memory,
) -> Result<u64, SbpfError> {
    let capacity = capped_len("sol_get_return_data", regs[2], MAX_MEM_OP_BYTES)?;
    let Some((program_id, data)) = slot else {
        return Ok(0);
    };
    if data.is_empty() {
        return Ok(0);
    }
    // Validate only bytes actually written.
    let copied = capacity.min(data.len());
    memory.validate_guest(regs[1], copied, true)?;
    memory.validate_guest(regs[3], 32, true)?;
    let snapshot = data[..copied].to_vec();
    let program_id = *program_id;
    let full_len = data.len() as u64;
    memory.write_guest(regs[1], &snapshot)?;
    memory.write_guest(regs[3], &program_id)?;
    Ok(full_len)
}

/// The safe syscall subset documented at the top of this module:
/// bounded log capture, SHA-256 via the established `crate::hash`
/// implementation, bounded memory operations, honest abort/panic,
/// caller-supplied clock, canonical PDA derivation, bounded return data,
/// and an explicit unsupported-CPI boundary. Every other hash is
/// `UnknownSyscall`.
#[derive(Debug, Clone, Default)]
pub struct BuiltinSyscalls {
    clock: Option<ClockSysvar>,
    rent: Option<crate::rent_sysvar::RentSysvar>,
    epoch_schedule: Option<EpochScheduleSysvar>,
    last_restart_slot: Option<u64>,
    epoch_rewards: Option<EpochRewardsSysvar>,
    fees: Option<FeesSysvar>,
    /// Host-supplied SlotHashes entries plus their serialized
    /// fixed-size sysvar bytes for `sol_get_sysvar`. `None` until
    /// supplied, so the guest gets graceful code 2 rather than a
    /// fabricated empty history.
    slot_hashes: Option<(Vec<SlotHashEntry>, Vec<u8>)>,
    /// Host-supplied StakeHistory entries plus their serialized
    /// fixed-size sysvar bytes for `sol_get_sysvar`.
    stake_history: Option<(Vec<StakeHistoryEntry>, Vec<u8>)>,
    /// Host-supplied current-epoch stakes for
    /// `sol_get_epoch_stake`: (vote account, active stake) pairs
    /// sorted by vote account, plus their checked total. `None`
    /// until the host supplies them, so the syscall is an explicit
    /// error rather than a fabricated 0/total.
    epoch_stakes: Option<(Vec<([u8; 32], u64)>, u64)>,
    /// Host-supplied processed siblings, reverse processing order.
    siblings: Vec<ProcessedSiblingInstruction>,
    /// Bump offset into the heap region for `sol_alloc_free_`;
    /// reset at the start of every guest run (fresh heap per
    /// invocation) and never reclaimed by free within a run.
    heap_offset: usize,
    remaining_compute: Option<u64>,
    stack_height: u64,
    logs: Vec<LogEntry>,
    log_bytes: usize,
    /// Host-supplied running program id; `None` until supplied, so
    /// return data is never stamped with a defaulted identity.
    program_id: Option<[u8; 32]>,
    return_data: Option<ReturnData>,
    /// True between `begin_run`/`end_run` of a guest run.
    in_run: bool,
    /// Pre-run return-data slot, snapshotted lazily on the first
    /// guest mutation of the run (`Some(None)` = slot was empty) and
    /// restored if the run then fails.
    run_return_data_snapshot: Option<Option<ReturnData>>,
    /// Worst-case PDA quote awaiting dispatch: per-attempt cost.
    pda_quote_per_attempt: Option<u64>,
    /// Refund computed at dispatch for the interpreter.
    pending_refund: u64,
}

impl BuiltinSyscalls {
    /// No clock/sysvars supplied: those syscalls are unsupported,
    /// never wall-clock or invented values. No program id supplied:
    /// `sol_set_return_data` is `ReturnDataProgramIdMissing` until
    /// the host supplies one with [`BuiltinSyscalls::with_program_id`]
    /// or [`BuiltinSyscalls::set_program_id`].
    pub fn new() -> Self {
        BuiltinSyscalls {
            stack_height: 1,
            ..Self::default()
        }
    }

    /// Supply the deterministic clock returned by
    /// `sol_get_clock_sysvar`.
    pub fn with_clock(clock: ClockSysvar) -> Self {
        BuiltinSyscalls {
            clock: Some(clock),
            ..Self::new()
        }
    }

    /// Supply the running program's id, stamped as the setter when
    /// the guest calls `sol_set_return_data`.
    pub fn with_program_id(program_id: [u8; 32]) -> Self {
        BuiltinSyscalls {
            program_id: Some(program_id),
            ..Self::new()
        }
    }

    pub fn set_program_id(&mut self, program_id: [u8; 32]) {
        self.program_id = Some(program_id);
    }

    /// Host-supplied program id, if any.
    pub fn program_id(&self) -> Option<[u8; 32]> {
        self.program_id
    }

    /// Supply the deterministic Rent sysvar returned by
    /// `sol_get_rent_sysvar` (validated at dispatch).
    pub fn with_rent_sysvar(rent: crate::rent_sysvar::RentSysvar) -> Self {
        BuiltinSyscalls {
            rent: Some(rent),
            ..Self::new()
        }
    }
    pub fn set_rent_sysvar(&mut self, rent: crate::rent_sysvar::RentSysvar) {
        self.rent = Some(rent);
    }
    /// Supply the deterministic EpochSchedule sysvar.
    pub fn with_epoch_schedule(epoch_schedule: EpochScheduleSysvar) -> Self {
        BuiltinSyscalls {
            epoch_schedule: Some(epoch_schedule),
            ..Self::new()
        }
    }
    pub fn set_epoch_schedule(&mut self, epoch_schedule: EpochScheduleSysvar) {
        self.epoch_schedule = Some(epoch_schedule);
    }
    /// Supply the last-restart slot returned by
    /// `sol_get_last_restart_slot`.
    pub fn with_last_restart_slot(slot: u64) -> Self {
        BuiltinSyscalls {
            last_restart_slot: Some(slot),
            ..Self::new()
        }
    }
    pub fn set_last_restart_slot(&mut self, slot: u64) {
        self.last_restart_slot = Some(slot);
    }
    /// Supply the deterministic EpochRewards sysvar returned by
    /// `sol_get_epoch_rewards_sysvar` / `sol_get_sysvar`.
    pub fn with_epoch_rewards(epoch_rewards: EpochRewardsSysvar) -> Self {
        BuiltinSyscalls {
            epoch_rewards: Some(epoch_rewards),
            ..Self::new()
        }
    }
    pub fn set_epoch_rewards(&mut self, epoch_rewards: EpochRewardsSysvar) {
        self.epoch_rewards = Some(epoch_rewards);
    }
    pub fn epoch_rewards(&self) -> Option<EpochRewardsSysvar> {
        self.epoch_rewards
    }
    /// Supply the deterministic Fees sysvar returned by the
    /// deprecated `sol_get_fees_sysvar`.
    pub fn with_fees_sysvar(fees: FeesSysvar) -> Self {
        BuiltinSyscalls {
            fees: Some(fees),
            ..Self::new()
        }
    }
    pub fn set_fees_sysvar(&mut self, fees: FeesSysvar) {
        self.fees = Some(fees);
    }
    pub fn fees_sysvar(&self) -> Option<FeesSysvar> {
        self.fees
    }
    /// Supply the SlotHashes entries served by `sol_get_sysvar`
    /// under [`SLOT_HASHES_SYSVAR_ID`], newest slot first. The
    /// canonical cap ([`MAX_SLOT_HASH_ENTRIES`]) and strictly
    /// descending slot order are checked before anything is
    /// stored, so a rejected list leaves any previously supplied
    /// entries untouched. An empty list is a host assertion of an
    /// empty history (count 0, zero padding), distinct from never
    /// supplying entries, which keeps the sysvar absent (guest
    /// code 2). Serialized form: u64 count, then per entry slot
    /// u64 + hash 32 bytes, zero-padded to
    /// [`SLOT_HASHES_SYSVAR_SIZE`].
    pub fn set_slot_hashes(&mut self, entries: Vec<SlotHashEntry>) -> Result<(), SbpfError> {
        if entries.len() > MAX_SLOT_HASH_ENTRIES {
            return Err(SbpfError::SyscallArgumentTooLarge {
                syscall: "sol_get_sysvar",
                len: entries.len() as u64,
                max: MAX_SLOT_HASH_ENTRIES as u64,
            });
        }
        if entries.windows(2).any(|w| w[0].slot <= w[1].slot) {
            return Err(SbpfError::BadConfig(
                "slot hashes must be strictly descending by slot",
            ));
        }
        let mut bytes = vec![0u8; SLOT_HASHES_SYSVAR_SIZE];
        bytes[0..8].copy_from_slice(&(entries.len() as u64).to_le_bytes());
        for (index, entry) in entries.iter().enumerate() {
            let at = 8 + index * SLOT_HASH_ENTRY_SIZE;
            bytes[at..at + 8].copy_from_slice(&entry.slot.to_le_bytes());
            bytes[at + 8..at + SLOT_HASH_ENTRY_SIZE].copy_from_slice(&entry.hash);
        }
        self.slot_hashes = Some((entries, bytes));
        Ok(())
    }
    /// Host-supplied SlotHashes entries, newest first, if any.
    pub fn slot_hashes(&self) -> Option<&[SlotHashEntry]> {
        self.slot_hashes
            .as_ref()
            .map(|(entries, _)| entries.as_slice())
    }
    /// Supply the StakeHistory entries served by `sol_get_sysvar`
    /// under [`STAKE_HISTORY_SYSVAR_ID`], newest epoch first. The
    /// canonical cap ([`MAX_STAKE_HISTORY_ENTRIES`]) and strictly
    /// descending epoch order are checked before anything is
    /// stored, so a rejected list leaves any previously supplied
    /// entries untouched. An empty list is a host assertion of an
    /// empty history, distinct from never supplying entries
    /// (guest code 2). Serialized form: u64 count, then per entry
    /// epoch/effective/activating/deactivating u64s, zero-padded
    /// to [`STAKE_HISTORY_SYSVAR_SIZE`].
    pub fn set_stake_history(&mut self, entries: Vec<StakeHistoryEntry>) -> Result<(), SbpfError> {
        if entries.len() > MAX_STAKE_HISTORY_ENTRIES {
            return Err(SbpfError::SyscallArgumentTooLarge {
                syscall: "sol_get_sysvar",
                len: entries.len() as u64,
                max: MAX_STAKE_HISTORY_ENTRIES as u64,
            });
        }
        if entries.windows(2).any(|w| w[0].epoch <= w[1].epoch) {
            return Err(SbpfError::BadConfig(
                "stake history must be strictly descending by epoch",
            ));
        }
        let mut bytes = vec![0u8; STAKE_HISTORY_SYSVAR_SIZE];
        bytes[0..8].copy_from_slice(&(entries.len() as u64).to_le_bytes());
        for (index, entry) in entries.iter().enumerate() {
            let at = 8 + index * STAKE_HISTORY_ENTRY_SIZE;
            bytes[at..at + 8].copy_from_slice(&entry.epoch.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&entry.effective.to_le_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&entry.activating.to_le_bytes());
            bytes[at + 24..at + STAKE_HISTORY_ENTRY_SIZE]
                .copy_from_slice(&entry.deactivating.to_le_bytes());
        }
        self.stake_history = Some((entries, bytes));
        Ok(())
    }
    /// Host-supplied StakeHistory entries, newest first, if any.
    pub fn stake_history(&self) -> Option<&[StakeHistoryEntry]> {
        self.stake_history
            .as_ref()
            .map(|(entries, _)| entries.as_slice())
    }
    /// Supply the current epoch's active stakes returned by
    /// `sol_get_epoch_stake` (SIMD-0133): one
    /// `(vote_account, active_stake)` pair per vote account. The
    /// cluster total (null-pointer query) is the checked sum of
    /// exactly these pairs, so the host must supply the complete
    /// epoch set, not a sample. Entries are stored sorted by vote
    /// account. The cap, duplicate vote accounts, and a total
    /// that would overflow `u64` are all rejected before anything
    /// is stored, leaving any previously supplied stakes
    /// untouched. An empty list is a host assertion of an epoch
    /// with no active stake (total 0), distinct from never
    /// supplying stakes, which keeps the syscall unsupported.
    pub fn set_epoch_stakes(&mut self, mut stakes: Vec<([u8; 32], u64)>) -> Result<(), SbpfError> {
        if stakes.len() > MAX_EPOCH_STAKE_VOTE_ACCOUNTS {
            return Err(SbpfError::SyscallArgumentTooLarge {
                syscall: "sol_get_epoch_stake",
                len: stakes.len() as u64,
                max: MAX_EPOCH_STAKE_VOTE_ACCOUNTS as u64,
            });
        }
        stakes.sort_unstable_by_key(|(vote_account, _)| *vote_account);
        let mut total: u64 = 0;
        for (index, (vote_account, stake)) in stakes.iter().enumerate() {
            if index > 0 && stakes[index - 1].0 == *vote_account {
                return Err(SbpfError::BadConfig("duplicate epoch stake vote account"));
            }
            total = total
                .checked_add(*stake)
                .ok_or(SbpfError::BadConfig("epoch stake total overflow"))?;
        }
        self.epoch_stakes = Some((stakes, total));
        Ok(())
    }
    /// Host-supplied epoch stakes, sorted by vote account, if any.
    pub fn epoch_stakes(&self) -> Option<&[([u8; 32], u64)]> {
        self.epoch_stakes
            .as_ref()
            .map(|(stakes, _)| stakes.as_slice())
    }
    /// Checked total of the host-supplied epoch stakes, if any.
    pub fn epoch_total_stake(&self) -> Option<u64> {
        self.epoch_stakes.as_ref().map(|(_, total)| *total)
    }
    /// Supply the processed sibling instructions the guest may read
    /// via `sol_get_processed_sibling_instruction`, in reverse
    /// processing order (index 0 = most recent). Caps are checked
    /// before anything is stored, so a rejected list leaves the
    /// previous list untouched.
    pub fn set_processed_sibling_instructions(
        &mut self,
        siblings: Vec<ProcessedSiblingInstruction>,
    ) -> Result<(), SbpfError> {
        if siblings.len() > MAX_SIBLING_INSTRUCTIONS {
            return Err(SbpfError::SyscallArgumentTooLarge {
                syscall: "sol_get_processed_sibling_instruction",
                len: siblings.len() as u64,
                max: MAX_SIBLING_INSTRUCTIONS as u64,
            });
        }
        for sibling in &siblings {
            if sibling.data.len() > MAX_SIBLING_DATA_LEN {
                return Err(SbpfError::SyscallArgumentTooLarge {
                    syscall: "sol_get_processed_sibling_instruction",
                    len: sibling.data.len() as u64,
                    max: MAX_SIBLING_DATA_LEN as u64,
                });
            }
            if sibling.accounts.len() > MAX_SIBLING_ACCOUNTS {
                return Err(SbpfError::SyscallArgumentTooLarge {
                    syscall: "sol_get_processed_sibling_instruction",
                    len: sibling.accounts.len() as u64,
                    max: MAX_SIBLING_ACCOUNTS as u64,
                });
            }
        }
        self.siblings = siblings;
        Ok(())
    }
    pub fn processed_sibling_instructions(&self) -> &[ProcessedSiblingInstruction] {
        &self.siblings
    }
    /// Serialized bytes of a host-supplied sysvar by canonical id,
    /// for `sol_get_sysvar`. `None` = unknown id or not supplied
    /// (graceful code 2); a supplied-but-invalid rent sysvar is a
    /// host configuration error, exactly as in the direct syscall.
    fn sysvar_bytes(&self, id: &[u8; 32]) -> Option<Result<Cow<'_, [u8]>, SbpfError>> {
        if *id == crate::rent_sysvar::CLOCK_SYSVAR_ID {
            self.clock.map(|c| Ok(Cow::Owned(c.to_le_bytes().to_vec())))
        } else if *id == crate::rent_sysvar::RENT_SYSVAR_ID {
            self.rent.map(|rent| {
                rent.validate()
                    .map_err(|_| SbpfError::BadConfig("invalid host rent sysvar"))?;
                Ok(Cow::Owned(rent.to_bytes().to_vec()))
            })
        } else if *id == EPOCH_SCHEDULE_SYSVAR_ID {
            self.epoch_schedule
                .map(|schedule| Ok(Cow::Owned(schedule.to_le_bytes().to_vec())))
        } else if *id == LAST_RESTART_SLOT_SYSVAR_ID {
            self.last_restart_slot
                .map(|slot| Ok(Cow::Owned(slot.to_le_bytes().to_vec())))
        } else if *id == EPOCH_REWARDS_SYSVAR_ID {
            self.epoch_rewards
                .map(|rewards| Ok(Cow::Owned(rewards.to_le_bytes().to_vec())))
        } else if *id == SLOT_HASHES_SYSVAR_ID {
            // Borrowed: the fixed-size serialized form is stored
            // at supply time, so a guest call never clones ~20 KiB
            // of host state it may only read a slice of.
            self.slot_hashes
                .as_ref()
                .map(|(_, bytes)| Ok(Cow::Borrowed(bytes.as_slice())))
        } else if *id == STAKE_HISTORY_SYSVAR_ID {
            self.stake_history
                .as_ref()
                .map(|(_, bytes)| Ok(Cow::Borrowed(bytes.as_slice())))
        } else {
            None
        }
    }
    /// Plan a `sol_alloc_free_` allocation against the writable
    /// heap region actually mapped in `memory`: `Some((address,
    /// new_offset))` when it fits 8-byte-aligned, `None` for a
    /// free call, a missing/non-writable heap, or an allocation
    /// that does not fit (all return 0 to the guest). Shared by
    /// the cost quote and dispatch so metering matches the work.
    fn alloc_plan(&self, regs: &[u64; 11], memory: &Memory) -> Option<(u64, usize)> {
        if regs[2] != 0 {
            return None; // free: bump heap never reclaims
        }
        let heap_len = memory
            .regions
            .iter()
            .filter(|r| r.base == HEAP_BASE && r.permissions.writable)
            .map(|r| r.data.len())
            .max()?;
        let size = usize::try_from(regs[1]).ok()?;
        let start = self.heap_offset.checked_add(7)? & !7;
        let end = start.checked_add(size)?;
        if end > heap_len {
            return None;
        }
        Some((HEAP_BASE.checked_add(start as u64)?, end))
    }
    /// Set the invoke-stack height reported by
    /// `sol_get_stack_height` (1 = top-level instruction).
    pub fn set_stack_height(&mut self, height: u64) {
        self.stack_height = height.max(1);
    }
    pub fn stack_height(&self) -> u64 {
        self.stack_height.max(1)
    }

    /// Clear transient per-run state (captured logs + accounting,
    /// return-data slot, remaining-compute snapshot) so a handler
    /// can be reused across runs without carry-over.
    /// Host-supplied clock/sysvars/program id are kept.
    pub fn reset_transient_state(&mut self) {
        self.logs.clear();
        self.log_bytes = 0;
        self.return_data = None;
        self.remaining_compute = None;
        self.run_return_data_snapshot = None;
        self.pda_quote_per_attempt = None;
        self.pending_refund = 0;
        self.heap_offset = 0;
    }

    /// Current return-data slot, if the guest (or host) set one.
    pub fn return_data(&self) -> Option<(&[u8; 32], &[u8])> {
        self.return_data
            .as_ref()
            .map(|(program_id, data)| (program_id, data.as_slice()))
    }

    /// Host-side return-data setup (e.g. modelling a previous callee).
    /// Rejects data over [`MAX_RETURN_DATA`]; never truncates.
    pub fn seed_return_data(&mut self, program_id: [u8; 32], data: &[u8]) -> Result<(), SbpfError> {
        store_return_data(&mut self.return_data, program_id, data)
    }

    pub fn clock(&self) -> Option<ClockSysvar> {
        self.clock
    }

    /// Captured log entries, oldest first.
    pub fn logs(&self) -> &[LogEntry] {
        &self.logs
    }

    /// Snapshot the return-data slot before its first guest mutation
    /// in a run, so a later guest failure restores the pre-run slot.
    fn snapshot_return_data_for_run(&mut self) {
        if self.in_run && self.run_return_data_snapshot.is_none() {
            self.run_return_data_snapshot = Some(self.return_data.clone());
        }
    }

    fn push_log(&mut self, entry: LogEntry, accounted_bytes: usize) -> Result<(), SbpfError> {
        let total = self
            .log_bytes
            .checked_add(accounted_bytes)
            .ok_or(SbpfError::LogCaptureFull)?;
        if self.logs.len() >= MAX_LOG_ENTRIES || total > MAX_LOG_TOTAL_BYTES {
            return Err(SbpfError::LogCaptureFull);
        }
        self.log_bytes = total;
        self.logs.push(entry);
        Ok(())
    }
}

impl SyscallHandler for BuiltinSyscalls {
    fn syscall_compute_cost(
        &mut self,
        hash: u32,
        regs: &[u64; 11],
        memory: &Memory,
    ) -> Result<u64, SbpfError> {
        // Length/count caps (and, for sha256, descriptor readability)
        // are validated during the quote, before the budget check;
        // buffer bounds/permissions are validated at dispatch, after
        // the charge. Both stages are deterministic.
        let cost = match hash {
            SYSCALL_SOL_LOG => {
                let len = capped_len("sol_log_", regs[2], MAX_LOG_MESSAGE_BYTES)? as u64;
                SYSCALL_COST_LOG_BASE.checked_add(len)
            }
            SYSCALL_SOL_LOG_64 => Some(SYSCALL_COST_LOG_64),
            SYSCALL_SOL_SHA256 | SYSCALL_SOL_SHA512 => {
                let (descriptors, total) = sha256_descriptors(regs, memory)?;
                SYSCALL_COST_SHA256_BASE
                    .checked_add(SYSCALL_COST_SHA256_PER_SLICE * descriptors.len() as u64)
                    .and_then(|c| c.checked_add(total))
            }
            SYSCALL_SOL_MEMCPY => {
                let len = capped_len("sol_memcpy_", regs[3], MAX_MEM_OP_BYTES)? as u64;
                SYSCALL_COST_MEM_BASE.checked_add(len)
            }
            SYSCALL_SOL_MEMMOVE => {
                let len = capped_len("sol_memmove_", regs[3], MAX_MEM_OP_BYTES)? as u64;
                SYSCALL_COST_MEM_BASE.checked_add(len)
            }
            SYSCALL_SOL_MEMSET => {
                let len = capped_len("sol_memset_", regs[3], MAX_MEM_OP_BYTES)? as u64;
                SYSCALL_COST_MEM_BASE.checked_add(len)
            }
            SYSCALL_SOL_MEMCMP => {
                let len = capped_len("sol_memcmp_", regs[3], MAX_MEM_OP_BYTES)? as u64;
                SYSCALL_COST_MEM_BASE.checked_add(len)
            }
            SYSCALL_ABORT => Some(SYSCALL_COST_ABORT),
            SYSCALL_SOL_PANIC => {
                let len = capped_len("sol_panic_", regs[2], MAX_PANIC_FILE_BYTES)? as u64;
                SYSCALL_COST_PANIC_BASE.checked_add(len)
            }
            SYSCALL_SOL_GET_CLOCK_SYSVAR => Some(SYSCALL_COST_CLOCK),
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS => {
                // Descriptor caps/readability validated during the
                // quote, like sol_sha256; seed bytes and result
                // buffers are validated at dispatch.
                let (_descriptors, total) = pda_seed_descriptors(memory, regs[1], regs[2])?;
                SYSCALL_COST_PDA_BASE.checked_add(total)
            }
            SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS => {
                // Meter per bump attempt actually tried: count the
                // attempts the search will make (each one hashes the
                // seeds plus the bump byte and decompresses the
                // candidate) and charge the full per-attempt cost
                // for each, before dispatch. If dispatch will reject
                // before searching, quote one attempt and let
                // dispatch produce the real error.
                let (descriptors, total) = pda_seed_descriptors(memory, regs[1], regs[2])?;
                // Analytic worst-case quote, no search during
                // quoting. Dispatch refunds unused attempts. If
                // dispatch cannot reach the search, quote 1 attempt.
                let attempts = if pda_search_reachable(memory, &descriptors, regs[3]) {
                    255
                } else {
                    1
                };
                let per_attempt = SYSCALL_COST_PDA_PER_BUMP_ATTEMPT
                    .checked_add(total)
                    .and_then(|c| c.checked_add(1));
                self.pda_quote_per_attempt = per_attempt;
                // Default refund if dispatch rejects pre-search:
                // charge one attempt. Dispatch overwrites on search.
                self.pending_refund = if attempts == 255 {
                    per_attempt.map_or(0, |c| c.saturating_mul(254))
                } else {
                    0
                };
                per_attempt.and_then(|c| c.checked_mul(attempts))
            }
            SYSCALL_SOL_SET_RETURN_DATA => {
                let len = capped_len("sol_set_return_data", regs[2], MAX_RETURN_DATA as u64)?;
                SYSCALL_COST_SET_RETURN_DATA_BASE.checked_add(len as u64)
            }
            SYSCALL_SOL_GET_RETURN_DATA => {
                let capacity = capped_len("sol_get_return_data", regs[2], MAX_MEM_OP_BYTES)?;
                let copied = self
                    .return_data
                    .as_ref()
                    .map_or(0, |(_, data)| capacity.min(data.len()));
                SYSCALL_COST_GET_RETURN_DATA_BASE.checked_add(copied as u64)
            }
            SYSCALL_SOL_INVOKE_SIGNED_C | SYSCALL_SOL_INVOKE_SIGNED_RUST => {
                Some(SYSCALL_COST_UNSUPPORTED_CPI)
            }
            SYSCALL_SOL_LOG_PUBKEY => Some(SYSCALL_COST_LOG_PUBKEY),
            SYSCALL_SOL_LOG_DATA => {
                let (descriptors, total) = slice_descriptors(
                    "sol_log_data",
                    regs,
                    memory,
                    MAX_LOG_DATA_SLICES,
                    MAX_LOG_DATA_TOTAL_BYTES,
                )?;
                SYSCALL_COST_LOG_DATA_BASE
                    .checked_add(SYSCALL_COST_LOG_DATA_PER_SLICE * descriptors.len() as u64)
                    .and_then(|c| c.checked_add(total))
            }
            SYSCALL_SOL_GET_RENT_SYSVAR
            | SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR
            | SYSCALL_SOL_GET_LAST_RESTART_SLOT
            | SYSCALL_SOL_GET_FEES_SYSVAR
            | SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR => Some(SYSCALL_COST_SYSVAR),
            SYSCALL_SOL_REMAINING_COMPUTE_UNITS | SYSCALL_SOL_GET_STACK_HEIGHT => {
                Some(SYSCALL_COST_RUNTIME_QUERY)
            }
            SYSCALL_SOL_ALLOC_FREE => {
                // Pay per byte only when the allocation will
                // actually be carved out of the heap; a free or a
                // does-not-fit allocation is base cost only.
                let bytes = if self.alloc_plan(regs, memory).is_some() {
                    regs[1]
                } else {
                    0
                };
                SYSCALL_COST_ALLOC_FREE_BASE.checked_add(bytes)
            }
            SYSCALL_SOL_GET_SYSVAR => {
                let len = capped_len("sol_get_sysvar", regs[4], MAX_MEM_OP_BYTES)? as u64;
                SYSCALL_COST_GET_SYSVAR_BASE.checked_add(len)
            }
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION => {
                // Exact-match phase writes data + metas and pays
                // for those bytes; the length-discovery phase and
                // not-found pay the base only. An unreadable meta
                // quotes the base and dispatch reports the error.
                let written = usize::try_from(regs[1])
                    .ok()
                    .and_then(|index| self.siblings.get(index))
                    .and_then(|sibling| {
                        let meta = memory.read_guest(regs[2], 16).ok()?;
                        let data_len = u64::from_le_bytes(meta[0..8].try_into().ok()?);
                        let accounts_len = u64::from_le_bytes(meta[8..16].try_into().ok()?);
                        if data_len == sibling.data.len() as u64
                            && accounts_len == sibling.accounts.len() as u64
                        {
                            Some(
                                sibling.data.len() as u64
                                    + (sibling.accounts.len() * SIBLING_ACCOUNT_META_SIZE) as u64,
                            )
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                SYSCALL_COST_SIBLING_BASE.checked_add(written)
            }
            SYSCALL_SOL_CURVE_VALIDATE_POINT => Some(SYSCALL_COST_CURVE_VALIDATE_POINT),
            SYSCALL_SOL_CURVE_GROUP_OP => Some(match regs[2] {
                CURVE_GROUP_OP_SUBTRACT => SYSCALL_COST_CURVE_GROUP_OP_SUBTRACT,
                CURVE_GROUP_OP_MULTIPLY => SYSCALL_COST_CURVE_GROUP_OP_MULTIPLY,
                // Addition, and unsupported curve/op aborts quote
                // the addition cost (never free).
                _ => SYSCALL_COST_CURVE_GROUP_OP_ADD,
            }),
            SYSCALL_SOL_CURVE_MULTISCALAR_MUL => {
                let count = capped_len(
                    "sol_curve_multiscalar_mul",
                    regs[4],
                    MAX_CURVE_MULTISCALAR_POINTS,
                )? as u64;
                SYSCALL_COST_CURVE_MULTISCALAR_MUL_PER_POINT
                    .checked_mul(count.saturating_sub(1))
                    .and_then(|extra| SYSCALL_COST_CURVE_MULTISCALAR_MUL_BASE.checked_add(extra))
            }
            SYSCALL_SOL_LOG_COMPUTE_UNITS => Some(SYSCALL_COST_LOG_COMPUTE_UNITS),
            SYSCALL_SOL_GET_EPOCH_STAKE => Some(SYSCALL_COST_GET_EPOCH_STAKE),
            // Unknown hashes quote 0 and reject at dispatch with
            // `UnknownSyscall` (the call slot itself is still
            // charged by the interpreter); never fake success.
            _ => Some(0),
        };
        cost.ok_or(SbpfError::AddressOverflow)
    }

    fn take_logs(&mut self) -> Vec<LogEntry> {
        self.log_bytes = 0;
        std::mem::take(&mut self.logs)
    }

    fn set_remaining_compute(&mut self, remaining: u64) {
        self.remaining_compute = Some(remaining);
    }

    fn begin_run(&mut self) -> Result<(), SbpfError> {
        if self.in_run {
            return Err(SbpfError::BadConfig("re-entrant guest run on same handler"));
        }
        self.in_run = true;
        self.run_return_data_snapshot = None;
        // A failed run's logs never leak into the next run.
        self.logs.clear();
        self.log_bytes = 0;
        self.pda_quote_per_attempt = None;
        self.pending_refund = 0;
        // Remaining-compute is interpreter-supplied per dispatch;
        // a previous run's value must never answer a later query.
        self.remaining_compute = None;
        // Fresh bump heap per invocation, like the canonical
        // per-instruction heap; allocations never carry over.
        self.heap_offset = 0;
        Ok(())
    }

    fn syscall_compute_refund(&mut self) -> u64 {
        std::mem::take(&mut self.pending_refund)
    }

    fn end_run(&mut self, success: bool) {
        self.in_run = false;
        // Per-dispatch metering state never outlives the run: a
        // stale remaining-compute value or PDA quote/refund must
        // not answer or discount a later direct call or run.
        self.remaining_compute = None;
        self.pda_quote_per_attempt = None;
        self.pending_refund = 0;
        if !success {
            // Run atomicity: a failed run's bump-heap allocations do
            // not carry into direct calls or the next run.
            self.heap_offset = 0;
        }
        if let Some(snapshot) = self.run_return_data_snapshot.take()
            && !success
        {
            self.return_data = snapshot;
        }
    }

    fn syscall(
        &mut self,
        hash: u32,
        regs: &mut [u64; 11],
        memory: &mut Memory,
    ) -> Result<u64, SbpfError> {
        match hash {
            SYSCALL_SOL_LOG => {
                let len = capped_len("sol_log_", regs[2], MAX_LOG_MESSAGE_BYTES)?;
                let message = memory.read_guest(regs[1], len)?;
                self.push_log(LogEntry::Message(message), len)?;
                Ok(0)
            }
            SYSCALL_SOL_LOG_64 => {
                let values = [regs[1], regs[2], regs[3], regs[4], regs[5]];
                // Accounted as 40 bytes (five u64 values) toward the cap.
                self.push_log(LogEntry::Values(values), 40)?;
                Ok(0)
            }
            SYSCALL_SOL_LOG_COMPUTE_UNITS => {
                // No arguments: r1..=r5 are ignored and no guest
                // buffer is dereferenced. The value is exactly the
                // interpreter-supplied remaining compute after this
                // call's charge (same snapshot
                // `sol_remaining_compute_units` answers from);
                // without that context this is an explicit error,
                // never a fabricated 0, and nothing is logged.
                let remaining =
                    self.remaining_compute
                        .ok_or(SbpfError::UnsupportedSyscallContext(
                            "sol_log_compute_units_",
                        ))?;
                // Accounted as 8 bytes (one u64) toward the cap; a
                // full capture rejects and appends nothing.
                self.push_log(LogEntry::ComputeUnitsRemaining(remaining), 8)?;
                Ok(0)
            }
            SYSCALL_SOL_SHA256 | SYSCALL_SOL_SHA512 => {
                let name = if hash == SYSCALL_SOL_SHA256 {
                    "sol_sha256"
                } else {
                    "sol_sha512"
                };
                let (descriptors, _total) = sha256_descriptors(regs, memory)?;
                // Snapshot every input slice and validate the result
                // buffer before writing anything, so overlap between
                // result and inputs is deterministic and a rejected
                // call writes nothing.
                let mut input = Vec::new();
                for (ptr, len) in descriptors {
                    let len = capped_len(name, len, MAX_SHA256_TOTAL_BYTES)?;
                    input.extend_from_slice(&memory.read_guest(ptr, len)?);
                }
                if hash == SYSCALL_SOL_SHA256 {
                    memory.validate_guest(regs[3], 32, true)?;
                    let digest = crate::hash::sha256(&input);
                    memory.write_guest(regs[3], &digest)?;
                } else {
                    use ed25519_dalek::Digest as _;
                    memory.validate_guest(regs[3], 64, true)?;
                    let digest = ed25519_dalek::Sha512::digest(&input);
                    memory.write_guest(regs[3], &digest)?;
                }
                Ok(0)
            }
            SYSCALL_SOL_MEMCPY | SYSCALL_SOL_MEMMOVE => {
                let name = if hash == SYSCALL_SOL_MEMCPY {
                    "sol_memcpy_"
                } else {
                    "sol_memmove_"
                };
                let len = capped_len(name, regs[3], MAX_MEM_OP_BYTES)?;
                let snapshot = memory.read_guest(regs[2], len)?;
                memory.validate_guest(regs[1], len, true)?;
                if hash == SYSCALL_SOL_MEMCPY && guest_ranges_overlap(regs[1], len, regs[2], len)? {
                    return Err(SbpfError::OverlappingSyscallBuffers { syscall: name });
                }
                memory.write_guest(regs[1], &snapshot)?;
                Ok(0)
            }
            SYSCALL_SOL_MEMSET => {
                let len = capped_len("sol_memset_", regs[3], MAX_MEM_OP_BYTES)?;
                memory.validate_guest(regs[1], len, true)?;
                memory.write_guest(regs[1], &vec![regs[2] as u8; len])?;
                Ok(0)
            }
            SYSCALL_SOL_MEMCMP => {
                let len = capped_len("sol_memcmp_", regs[3], MAX_MEM_OP_BYTES)?;
                let a = memory.read_guest(regs[1], len)?;
                let b = memory.read_guest(regs[2], len)?;
                memory.validate_guest(regs[4], 4, true)?;
                let mut result: i32 = 0;
                for (x, y) in a.iter().zip(b.iter()) {
                    if x != y {
                        result = *x as i32 - *y as i32;
                        break;
                    }
                }
                memory.write_guest(regs[4], &result.to_le_bytes())?;
                Ok(0)
            }
            SYSCALL_ABORT => Err(SbpfError::GuestAbort),
            SYSCALL_SOL_PANIC => {
                let len = capped_len("sol_panic_", regs[2], MAX_PANIC_FILE_BYTES)?;
                let file = memory.read_guest(regs[1], len)?;
                Err(SbpfError::GuestPanic {
                    file,
                    line: regs[3],
                    column: regs[4],
                })
            }
            SYSCALL_SOL_GET_CLOCK_SYSVAR => {
                let clock = self.clock.ok_or(SbpfError::UnsupportedClockSysvar)?;
                memory.validate_guest(regs[1], CLOCK_SYSVAR_SIZE, true)?;
                memory.write_guest(regs[1], &clock.to_le_bytes())?;
                Ok(0)
            }
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS | SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS => {
                // Canonical derivation (off-curve check and bump
                // search; see module doc). Snapshot seeds and
                // program id and validate
                // every result buffer before writing anything, so a
                // rejected call writes nothing and overlap between
                // inputs and results is deterministic.
                let (descriptors, _total) = pda_seed_descriptors(memory, regs[1], regs[2])?;
                let seeds = snapshot_seed_bytes(memory, &descriptors)?;
                let program_id = cpi_read_pubkey(memory, regs[3])?;
                memory.validate_guest(regs[4], 32, true)?;
                let find = hash == SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS;
                if find {
                    memory.validate_guest(regs[5], 1, true)?;
                    // The bump byte must not alias the address
                    // result: writing address-then-bump would
                    // silently corrupt the derived address while
                    // reporting success. Rejected before the
                    // search, so nothing is written (stricter
                    // than canonical, by design here).
                    if guest_ranges_overlap(regs[4], 32, regs[5], 1)? {
                        return Err(SbpfError::OverlappingSyscallBuffers {
                            syscall: "sol_try_find_program_address",
                        });
                    }
                }
                let seed_refs: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
                // Derivation runs before any result write, so an
                // on-curve candidate (or exhausted bump search)
                // writes nothing, address or bump.
                let derived = if find {
                    find_program_address(&seed_refs, &program_id)
                } else {
                    create_program_address(&seed_refs, &program_id).map(|a| (a, 0))
                };
                if find {
                    // Refund: quoted 255 attempts, charge only
                    // attempts actually tried (256-bump on success,
                    // 255 exhausted, 1 when rejected pre-search --
                    // handled by the `?` paths above leaving the
                    // quote refund set below via take).
                    if let Some(per_attempt) = self.pda_quote_per_attempt.take() {
                        let attempts: u64 = match &derived {
                            Ok((_, bump)) => 256 - u64::from(*bump),
                            Err(SbpfError::PdaBumpNotFound) => 255,
                            Err(_) => 1,
                        };
                        self.pending_refund = per_attempt.saturating_mul(255 - attempts);
                    }
                }
                let (address, bump) = derived?;
                memory.write_guest(regs[4], &address)?;
                if find {
                    memory.write_guest(regs[5], &[bump])?;
                }
                Ok(0)
            }
            SYSCALL_SOL_SET_RETURN_DATA => {
                let len = capped_len("sol_set_return_data", regs[2], MAX_RETURN_DATA as u64)?;
                // Never stamp a defaulted identity.
                let program_id = self
                    .program_id
                    .ok_or(SbpfError::ReturnDataProgramIdMissing)?;
                // Snapshot first: a rejected read leaves the previous
                // slot untouched.
                let data = memory.read_guest(regs[1], len)?;
                self.snapshot_return_data_for_run();
                store_return_data(&mut self.return_data, program_id, &data)?;
                Ok(0)
            }
            SYSCALL_SOL_GET_RETURN_DATA => apply_get_return_data(&self.return_data, regs, memory),
            SYSCALL_SOL_INVOKE_SIGNED_C | SYSCALL_SOL_INVOKE_SIGNED_RUST => {
                Err(SbpfError::UnsupportedCpi { hash })
            }
            SYSCALL_SOL_LOG_PUBKEY => {
                let key = cpi_read_pubkey(memory, regs[1])?;
                self.push_log(LogEntry::Pubkey(key), 32)?;
                Ok(0)
            }
            SYSCALL_SOL_LOG_DATA => {
                let (descriptors, total) = slice_descriptors(
                    "sol_log_data",
                    regs,
                    memory,
                    MAX_LOG_DATA_SLICES,
                    MAX_LOG_DATA_TOTAL_BYTES,
                )?;
                // Snapshot every slice before appending, so a
                // rejected call appends nothing.
                let mut slices = Vec::with_capacity(descriptors.len());
                for (ptr, len) in descriptors {
                    slices.push(memory.read_guest(ptr, len as usize)?);
                }
                self.push_log(LogEntry::Data(slices), total as usize)?;
                Ok(0)
            }
            SYSCALL_SOL_GET_RENT_SYSVAR => {
                let rent = self
                    .rent
                    .ok_or(SbpfError::UnsupportedSysvar("sol_get_rent_sysvar"))?;
                rent.validate()
                    .map_err(|_| SbpfError::BadConfig("invalid host rent sysvar"))?;
                memory.validate_guest(regs[1], RENT_SYSVAR_SIZE, true)?;
                memory.write_guest(regs[1], &rent.to_bytes())?;
                Ok(0)
            }
            SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR => {
                let schedule = self.epoch_schedule.ok_or(SbpfError::UnsupportedSysvar(
                    "sol_get_epoch_schedule_sysvar",
                ))?;
                memory.validate_guest(regs[1], EPOCH_SCHEDULE_SYSVAR_SIZE, true)?;
                memory.write_guest(regs[1], &schedule.to_le_bytes())?;
                Ok(0)
            }
            SYSCALL_SOL_GET_LAST_RESTART_SLOT => {
                let slot = self
                    .last_restart_slot
                    .ok_or(SbpfError::UnsupportedSysvar("sol_get_last_restart_slot"))?;
                memory.validate_guest(regs[1], 8, true)?;
                memory.write_guest(regs[1], &slot.to_le_bytes())?;
                Ok(0)
            }
            SYSCALL_SOL_REMAINING_COMPUTE_UNITS => {
                self.remaining_compute
                    .ok_or(SbpfError::UnsupportedSyscallContext(
                        "sol_remaining_compute_units",
                    ))
            }
            SYSCALL_SOL_GET_STACK_HEIGHT => Ok(self.stack_height()),
            SYSCALL_SOL_GET_FEES_SYSVAR => {
                // Deprecated canonical syscall: only a
                // host-supplied fee is served, never an invented
                // default. Destination validated before writing.
                let fees = self
                    .fees
                    .ok_or(SbpfError::UnsupportedSysvar("sol_get_fees_sysvar"))?;
                memory.validate_guest(regs[1], FEES_SYSVAR_SIZE, true)?;
                memory.write_guest(regs[1], &fees.to_le_bytes())?;
                Ok(0)
            }
            SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR => {
                let rewards = self
                    .epoch_rewards
                    .ok_or(SbpfError::UnsupportedSysvar("sol_get_epoch_rewards_sysvar"))?;
                memory.validate_guest(regs[1], EPOCH_REWARDS_SYSVAR_SIZE, true)?;
                memory.write_guest(regs[1], &rewards.to_le_bytes())?;
                Ok(0)
            }
            SYSCALL_SOL_GET_SYSVAR => {
                // r1=sysvar id, r2=dst, r3=offset, r4=len. Pointer
                // and cap validation abort (errors) before the
                // graceful codes, matching the canonical ordering;
                // graceful 1/2 write nothing.
                let len = capped_len("sol_get_sysvar", regs[4], MAX_MEM_OP_BYTES)?;
                let id = cpi_read_pubkey(memory, regs[1])?;
                memory.validate_guest(regs[2], len, true)?;
                let end = regs[3]
                    .checked_add(regs[4])
                    .ok_or(SbpfError::AddressOverflow)?;
                let Some(bytes) = self.sysvar_bytes(&id) else {
                    return Ok(2); // unknown id or not host-supplied
                };
                let bytes = bytes?;
                if end > bytes.len() as u64 {
                    return Ok(1); // offset+len exceeds sysvar data
                }
                let start = regs[3] as usize;
                memory.write_guest(regs[2], &bytes[start..start + len])?;
                Ok(0)
            }
            SYSCALL_SOL_ALLOC_FREE => {
                // Legacy bump heap: free is a no-op, allocation
                // failure is r0=0, never an error or a wrap.
                match self.alloc_plan(regs, memory) {
                    Some((address, new_offset)) => {
                        self.heap_offset = new_offset;
                        Ok(address)
                    }
                    None => Ok(0),
                }
            }
            SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION => {
                // Meta buffer is validated first, so a bad meta
                // pointer is an error even for a missing index.
                memory.validate_guest(regs[2], 16, true)?;
                let Some(sibling) = usize::try_from(regs[1])
                    .ok()
                    .and_then(|index| self.siblings.get(index).cloned())
                else {
                    return Ok(0); // not found: nothing written
                };
                let meta = memory.read_guest(regs[2], 16)?;
                let data_len = u64::from_le_bytes(meta[0..8].try_into().unwrap_or([0u8; 8]));
                let accounts_len = u64::from_le_bytes(meta[8..16].try_into().unwrap_or([0u8; 8]));
                if data_len != sibling.data.len() as u64
                    || accounts_len != sibling.accounts.len() as u64
                {
                    // Length-discovery phase: exact required
                    // lengths only, no other output touched.
                    let mut out = [0u8; 16];
                    out[0..8].copy_from_slice(&(sibling.data.len() as u64).to_le_bytes());
                    out[8..16].copy_from_slice(&(sibling.accounts.len() as u64).to_le_bytes());
                    memory.write_guest(regs[2], &out)?;
                    return Ok(1);
                }
                // Exact-match phase: validate every output before
                // writing any, meta left unchanged.
                memory.validate_guest(regs[3], 32, true)?;
                memory.validate_guest(regs[4], sibling.data.len(), true)?;
                memory.validate_guest(
                    regs[5],
                    sibling.accounts.len() * SIBLING_ACCOUNT_META_SIZE,
                    true,
                )?;
                // Outputs (and the meta buffer) must not alias each
                // other: last-write-wins corruption of the program
                // id / data / metas / lengths while reporting
                // success is rejected, writing nothing.
                let outputs: [(u64, usize); 4] = [
                    (regs[2], 16),
                    (regs[3], 32),
                    (regs[4], sibling.data.len()),
                    (regs[5], sibling.accounts.len() * SIBLING_ACCOUNT_META_SIZE),
                ];
                for i in 0..outputs.len() {
                    for j in (i + 1)..outputs.len() {
                        if guest_ranges_overlap(
                            outputs[i].0,
                            outputs[i].1,
                            outputs[j].0,
                            outputs[j].1,
                        )? {
                            return Err(SbpfError::OverlappingSyscallBuffers {
                                syscall: "sol_get_processed_sibling_instruction",
                            });
                        }
                    }
                }
                let mut metas =
                    Vec::with_capacity(sibling.accounts.len() * SIBLING_ACCOUNT_META_SIZE);
                for account in &sibling.accounts {
                    metas.extend_from_slice(&account.pubkey);
                    metas.push(account.is_signer as u8);
                    metas.push(account.is_writable as u8);
                }
                memory.write_guest(regs[3], &sibling.program_id)?;
                memory.write_guest(regs[4], &sibling.data)?;
                memory.write_guest(regs[5], &metas)?;
                Ok(1)
            }
            SYSCALL_SOL_GET_EPOCH_STAKE => {
                // SIMD-0133: r1 = vote-account address pointer, or
                // null for total cluster stake. Only host-supplied
                // epoch stakes are served; without them this is an
                // explicit error, never a fabricated 0/total that a
                // guest could mistake for real cluster state.
                let (stakes, total) = self
                    .epoch_stakes
                    .as_ref()
                    .ok_or(SbpfError::UnsupportedSyscallContext("sol_get_epoch_stake"))?;
                if regs[1] == 0 {
                    return Ok(*total);
                }
                let vote_account = cpi_read_pubkey(memory, regs[1])?;
                // A vote account absent from the supplied epoch
                // stakes (non-vote or nonexistent account) is
                // canonical 0, not an error.
                Ok(stakes
                    .binary_search_by_key(&vote_account, |(account, _)| *account)
                    .map_or(0, |index| stakes[index].1))
            }
            SYSCALL_SOL_CURVE_VALIDATE_POINT => {
                if regs[1] != CURVE25519_EDWARDS {
                    // Ristretto/BLS/other curve ids are not
                    // implemented here; abort-style error, never a
                    // guessed valid/invalid verdict.
                    return Err(SbpfError::UnsupportedSyscallContext(
                        "sol_curve_validate_point: unsupported curve_id",
                    ));
                }
                let point = cpi_read_pubkey(memory, regs[2])?;
                // r3 result pointer is ignored for point
                // validation (canonical callers pass null).
                Ok(if is_on_curve(&point) { 0 } else { 1 })
            }
            SYSCALL_SOL_CURVE_GROUP_OP => {
                // r1=curve id, r2=group op, r3=left, r4=right,
                // r5=result (32 bytes each). Only Edwards is
                // implemented; other curve ids (Ristretto
                // included) and unknown group ops abort
                // (SIMD-0137), never a guessed result.
                if regs[1] != CURVE25519_EDWARDS {
                    return Err(SbpfError::UnsupportedSyscallContext(
                        "sol_curve_group_op: unsupported curve_id",
                    ));
                }
                if !matches!(
                    regs[2],
                    CURVE_GROUP_OP_ADD | CURVE_GROUP_OP_SUBTRACT | CURVE_GROUP_OP_MULTIPLY
                ) {
                    return Err(SbpfError::UnsupportedSyscallContext(
                        "sol_curve_group_op: unsupported group_op",
                    ));
                }
                // Snapshot both inputs and validate the result
                // buffer before computing or writing, so aliasing
                // is deterministic and a rejected call (bad
                // pointer, invalid point, non-canonical scalar)
                // writes nothing.
                let left = cpi_read_pubkey(memory, regs[3])?;
                let right = cpi_read_pubkey(memory, regs[4])?;
                memory.validate_guest(regs[5], 32, true)?;
                let result = match regs[2] {
                    CURVE_GROUP_OP_ADD => edwards_add_subtract(&left, &right, false),
                    CURVE_GROUP_OP_SUBTRACT => edwards_add_subtract(&left, &right, true),
                    // Multiply: left is the scalar, right is the
                    // point (canonical operand order).
                    _ => edwards_multiscalar_mul(&[left], &[right]),
                };
                match result {
                    Some(bytes) => {
                        memory.write_guest(regs[5], &bytes)?;
                        Ok(0)
                    }
                    // Invalid point / non-canonical scalar:
                    // canonical graceful failure, nothing written.
                    None => Ok(1),
                }
            }
            SYSCALL_SOL_CURVE_MULTISCALAR_MUL => {
                // r1=curve id, r2=scalars, r3=points, r4=count,
                // r5=result (32 bytes). Only Edwards is
                // implemented; other curve ids abort (SIMD-0137).
                if regs[1] != CURVE25519_EDWARDS {
                    return Err(SbpfError::UnsupportedSyscallContext(
                        "sol_curve_multiscalar_mul: unsupported curve_id",
                    ));
                }
                let count = capped_len(
                    "sol_curve_multiscalar_mul",
                    regs[4],
                    MAX_CURVE_MULTISCALAR_POINTS,
                )?;
                // Snapshot every scalar/point and validate the
                // result buffer before computing or writing.
                // Zero count dereferences neither array (null is
                // accepted) and yields the identity.
                let scalar_bytes = memory.read_guest(regs[2], count * 32)?;
                let point_bytes = memory.read_guest(regs[3], count * 32)?;
                memory.validate_guest(regs[5], 32, true)?;
                let mut scalars = Vec::with_capacity(count);
                let mut points = Vec::with_capacity(count);
                for i in 0..count {
                    let mut scalar = [0u8; 32];
                    scalar.copy_from_slice(&scalar_bytes[i * 32..(i + 1) * 32]);
                    scalars.push(scalar);
                    let mut point = [0u8; 32];
                    point.copy_from_slice(&point_bytes[i * 32..(i + 1) * 32]);
                    points.push(point);
                }
                match edwards_multiscalar_mul(&scalars, &points) {
                    Some(bytes) => {
                        memory.write_guest(regs[5], &bytes)?;
                        Ok(0)
                    }
                    None => Ok(1),
                }
            }
            _ => Err(SbpfError::UnknownSyscall { hash }),
        }
    }
}

// ---- Safe CPI subset ---------------------------------------------------
//
// Model, in simple words: a running program asks to call another
// program with some accounts. This subset only allows the call when
// (1) the callee is on an explicit allowlist, (2) every account handed
// over is one the caller already holds, with no more writable
// privilege than the caller holds and no more signer privilege than
// the caller holds or than PDA signer seeds derived from the
// caller program's own id prove, (3) nesting is within the depth
// limit and no program already on the stack is re-entered, and (4) the
// one shared compute pool can pay for the invoke, seed derivation
// included. Only then does dispatch happen: the system program for
// real, or a host-registered model executor. Anything else is a named
// error, never fake success.

/// Signer seeds for one invoke: one seed list per PDA signer, each
/// seed list holding that signer's seeds (bump included by the
/// caller, as in canonical `invoke_signed`; the engine never searches
/// for a bump). Bounded by [`MAX_CPI_SIGNERS`], [`MAX_PDA_SEEDS`],
/// and [`MAX_PDA_SEED_LEN`], enforced on every engine path.
pub type CpiSignerSeeds = Vec<Vec<Vec<u8>>>;

/// Derive the **model**-PDA signer candidates for `signer_seeds`
/// under `program_id` (hash only, no off-curve check). Retained for
/// differential tests only; the CPI engine uses
/// [`derive_pda_signers`], never this function, so a model candidate
/// can never mint signer privilege.
pub fn derive_model_pda_signers(
    program_id: &[u8; 32],
    signer_seeds: &CpiSignerSeeds,
) -> Result<Vec<CpiAccountId>, SbpfError> {
    if signer_seeds.len() > MAX_CPI_SIGNERS {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            len: signer_seeds.len() as u64,
            max: MAX_CPI_SIGNERS as u64,
        });
    }
    let mut addresses = Vec::with_capacity(signer_seeds.len());
    for seeds in signer_seeds {
        let seed_refs: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
        addresses.push(derive_model_pda(&seed_refs, program_id)?);
    }
    Ok(addresses)
}

/// Derive the canonical PDA signer addresses for `signer_seeds`
/// under `program_id` — in engine use this is always the *caller*
/// program's id from the host-supplied frame, never a
/// guest-supplied id, so a program can only ever sign for its own
/// PDAs. Every signer seed set is derived with
/// [`create_program_address`]: caps are checked first, and a seed
/// set deriving an on-curve address fails the whole derivation with
/// [`SbpfError::PdaAddressOnCurve`], even if that signer would have
/// been unused, matching canonical `invoke_signed` seed validation.
/// Duplicate derived addresses are kept (granting the same signer
/// twice is idempotent); unused off-curve signers grant nothing.
/// The engine never searches for a bump: the caller supplies the
/// bump as the last seed, canonical or not.
pub fn derive_pda_signers(
    program_id: &[u8; 32],
    signer_seeds: &CpiSignerSeeds,
) -> Result<Vec<CpiAccountId>, SbpfError> {
    if signer_seeds.len() > MAX_CPI_SIGNERS {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            len: signer_seeds.len() as u64,
            max: MAX_CPI_SIGNERS as u64,
        });
    }
    // Caps for every signer before any derivation, so a cap failure
    // in a later signer is not masked by an on-curve earlier signer.
    for seeds in signer_seeds {
        validate_pda_seed_lens(seeds.iter().map(|s| s.len()))?;
    }
    let mut addresses = Vec::with_capacity(signer_seeds.len());
    for seeds in signer_seeds {
        let seed_refs: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
        addresses.push(create_program_address(&seed_refs, program_id)?);
    }
    Ok(addresses)
}

/// Shared-pool cost of deriving `signer_seeds` for one invoke:
/// [`CPI_COST_PER_PDA_SIGNER`] per signer plus 1 per total seed byte
/// (checked arithmetic; model cost only). Assumes caps were already
/// validated by [`derive_pda_signers`].
/// Cap-check signer seeds without deriving anything (cheap
/// checks and affordability run before any hashing).
fn validate_signer_seed_caps(signer_seeds: &CpiSignerSeeds) -> Result<(), SbpfError> {
    if signer_seeds.len() > MAX_CPI_SIGNERS {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            len: signer_seeds.len() as u64,
            max: MAX_CPI_SIGNERS as u64,
        });
    }
    for seeds in signer_seeds {
        validate_pda_seed_lens(seeds.iter().map(|s| s.len()))?;
    }
    Ok(())
}

fn signer_seeds_cost(signer_seeds: &CpiSignerSeeds) -> Result<u64, SbpfError> {
    let seed_bytes: u64 = signer_seeds
        .iter()
        .flat_map(|seeds| seeds.iter())
        .map(|seed| seed.len() as u64)
        .sum();
    CPI_COST_PER_PDA_SIGNER
        .checked_mul(signer_seeds.len() as u64)
        .and_then(|c| c.checked_add(seed_bytes))
        .ok_or(SbpfError::AddressOverflow)
}

/// Account identifier in the CPI subset (32 raw bytes).
pub type CpiAccountId = [u8; 32];
/// One account reference with requested privileges. Reuses the system
/// program module's meta type so dispatch needs no translation.
pub type CpiAccountMeta = crate::system_program::AccountMeta;

fn validate_cpi_metas(metas: &[CpiAccountMeta]) -> Result<(), SbpfError> {
    if metas.len() > MAX_CPI_ACCOUNTS {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "accounts",
            len: metas.len() as u64,
            max: MAX_CPI_ACCOUNTS as u64,
        });
    }
    Ok(())
}

/// Canonical privilege merging for duplicate account metas
/// One entry per account, first-occurrence order,
/// signer/writable unioned. Instruction metas keep their positions
/// (system dispatch is positional); the merged view is what the
/// privilege ceiling, the callee frame, and snapshots use.
fn merged_cpi_metas(metas: &[CpiAccountMeta]) -> Vec<CpiAccountMeta> {
    let mut merged: Vec<CpiAccountMeta> = Vec::with_capacity(metas.len());
    for meta in metas {
        match merged.iter_mut().find(|m| m.id == meta.id) {
            Some(existing) => {
                existing.is_signer |= meta.is_signer;
                existing.is_writable |= meta.is_writable;
            }
            None => merged.push(*meta),
        }
    }
    merged
}

/// One validated CPI instruction: callee program, requested account
/// privileges, and instruction data. Constructing it enforces the
/// subset caps (duplicate metas are privilege-merged at invoke);
/// privilege against a
/// specific caller is checked by [`CpiEngine::invoke`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpiInstruction {
    program_id: CpiAccountId,
    accounts: Vec<CpiAccountMeta>,
    data: Vec<u8>,
}

impl CpiInstruction {
    pub fn new(
        program_id: CpiAccountId,
        accounts: Vec<CpiAccountMeta>,
        data: Vec<u8>,
    ) -> Result<Self, SbpfError> {
        validate_cpi_metas(&accounts)?;
        if data.len() > MAX_CPI_DATA_LEN {
            return Err(SbpfError::CpiArgumentTooLarge {
                what: "data",
                len: data.len() as u64,
                max: MAX_CPI_DATA_LEN as u64,
            });
        }
        Ok(CpiInstruction {
            program_id,
            accounts,
            data,
        })
    }

    pub fn program_id(&self) -> CpiAccountId {
        self.program_id
    }
    pub fn accounts(&self) -> &[CpiAccountMeta] {
        &self.accounts
    }
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Shared-pool cost of dispatching this instruction (model cost,
    /// checked arithmetic; see the constants above). Includes the
    /// per-byte account-space charge for system-program
    /// `Allocate` / `CreateAccount` (see
    /// [`CPI_COST_PER_ACCOUNT_SPACE_BYTE`]); signer-seed derivation
    /// is charged on top by the engine.
    pub fn compute_cost(&self) -> Result<u64, SbpfError> {
        CPI_INVOKE_BASE_COST
            .checked_add(CPI_COST_PER_ACCOUNT * self.accounts.len() as u64)
            .and_then(|c| c.checked_add(CPI_COST_PER_DATA_BYTE * self.data.len() as u64))
            .and_then(|c| c.checked_add(self.account_space_cost()))
            .ok_or(SbpfError::AddressOverflow)
    }

    /// Per-byte charge for account space this invoke would allocate:
    /// the full `space` of a system-program `Allocate` /
    /// `CreateAccount` (both require an empty target, so `space` is
    /// exactly the data growth materialized). Zero for every other
    /// program/instruction, for undecodable system data (dispatch
    /// rejects it and allocates nothing), and for `space` above the
    /// system program's cap (dispatch rejects it as invalid space
    /// and allocates nothing, so error precedence is preserved).
    fn account_space_cost(&self) -> u64 {
        if self.program_id != crate::system_program::SYSTEM_PROGRAM_ID {
            return 0;
        }
        let space = match crate::system_program::SystemInstruction::decode(&self.data) {
            Ok(crate::system_program::SystemInstruction::Allocate { space }) => space,
            Ok(crate::system_program::SystemInstruction::CreateAccount { space, .. }) => space,
            _ => return 0,
        };
        if space > crate::system_program::MAX_PERMITTED_DATA_LENGTH {
            return 0;
        }
        CPI_COST_PER_ACCOUNT_SPACE_BYTE.saturating_mul(space)
    }
}

/// The caller's privilege ceiling: the program that is running and the
/// accounts it holds, with the signer/writable flags it was granted.
/// Host-supplied and trusted; guest memory never defines this frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpiFrame {
    program_id: CpiAccountId,
    accounts: Vec<CpiAccountMeta>,
}

impl CpiFrame {
    pub fn new(program_id: CpiAccountId, accounts: Vec<CpiAccountMeta>) -> Result<Self, SbpfError> {
        validate_cpi_metas(&accounts)?;
        // A frame is a privilege ceiling set: duplicate entries
        // merge by union, as canonical account loading does.
        Ok(CpiFrame {
            program_id,
            accounts: merged_cpi_metas(&accounts),
        })
    }

    pub fn program_id(&self) -> CpiAccountId {
        self.program_id
    }
    pub fn accounts(&self) -> &[CpiAccountMeta] {
        &self.accounts
    }
}

/// Binding between a program id, its ELF bytes, and a caller frame
/// (partial): the pipeline integration point that proves
/// the frame's program is the program whose ELF was loaded. The
/// hash is SHA-256 of the exact ELF bytes (established
/// `crate::hash`); comparing it against the executable account's
/// program-data hash from committed state is the caller's duty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramBinding {
    pub program_id: CpiAccountId,
    pub elf_sha256: [u8; 32],
    pub entry: u64,
    pub sbpf_version: u32,
}

/// Validate `elf_bytes` and bind them to `frame`: fails unless the
/// frame's program id equals `program_id`. Returns the binding for
/// the host to check against committed executable-account state
/// before running or invoking.
pub fn bind_program(
    program_id: CpiAccountId,
    elf_bytes: &[u8],
    frame: &CpiFrame,
) -> Result<ProgramBinding, SbpfError> {
    if frame.program_id() != program_id {
        return Err(SbpfError::CpiMalformedInstruction(
            "caller frame program id does not match bound program",
        ));
    }
    let info = validate_elf(elf_bytes)?;
    Ok(ProgramBinding {
        program_id,
        elf_sha256: crate::hash::sha256(elf_bytes),
        entry: info.entry,
        sbpf_version: info.sbpf_version,
    })
}

/// One compute pool shared by a caller and every nested CPI below it.
/// The host may also charge the caller's own work into the same pool
/// with [`SharedComputeBudget::charge`], so caller + callees draw from
/// a single limit. A charge that would exceed the limit charges
/// nothing. This pool is separate from the interpreter's instruction
/// metering (the syscall trait carries no remaining-budget parameter);
/// the host must size it within the transaction's remaining budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedComputeBudget {
    limit: u64,
    used: u64,
}

impl SharedComputeBudget {
    pub fn new(limit: u64) -> Self {
        SharedComputeBudget { limit, used: 0 }
    }
    pub fn limit(&self) -> u64 {
        self.limit
    }
    pub fn used(&self) -> u64 {
        self.used
    }
    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used)
    }
    /// Charge `cost`; on exhaustion nothing is charged.
    pub fn charge(&mut self, cost: u64) -> Result<(), SbpfError> {
        let total = self.used.checked_add(cost).filter(|t| *t <= self.limit);
        match total {
            Some(t) => {
                self.used = t;
                Ok(())
            }
            None => Err(SbpfError::CpiComputeBudgetExceeded {
                limit: self.limit,
                used: self.used,
                cost,
            }),
        }
    }
}

/// What one successful dispatch did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpiOutcome {
    pub program_id: CpiAccountId,
    /// Nesting level of this invoke: 1 for a direct call from the root
    /// caller, +1 per nested level.
    pub depth: usize,
    /// Shared-pool units charged for this invoke (nested invokes charge
    /// the pool separately and are not included here).
    pub compute_charged: u64,
    /// Kind of callee that dispatched (coverage accounting; only
    /// `SystemNative` was executed by the engine itself).
    pub callee_kind: CpiCalleeKind,
    /// Return-data slot after dispatch: setter program id and byte
    /// length, if the callee (or a nested callee) set it. Bytes
    /// themselves stay in the engine slot for the caller to read.
    pub return_data: Option<(CpiAccountId, usize)>,
    /// Whether any merged account actually changed during
    /// dispatch. `NoStateEffectObserved` adapter success must never
    /// be recorded as an executed native transition.
    pub state_effect: CpiStateEffect,
}

/// Observed account-state effect of one CPI dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpiStateEffect {
    /// At least one merged account differs from its pre-dispatch
    /// snapshot (created, mutated, or purged after draining).
    StateChanged,
    /// Success with byte-identical merged accounts: shape-only /
    /// no-op adapter success (legitimate for memo, not evidence a
    /// native state transition executed).
    NoStateEffectObserved,
}

impl CpiStateEffect {
    pub fn as_str(self) -> &'static str {
        match self {
            CpiStateEffect::StateChanged => "state-changed",
            CpiStateEffect::NoStateEffectObserved => "no-state-effect-observed",
        }
    }
}

/// What kind of callee one CPI dispatch targets. The tag is set at
/// registration time and can never be upgraded by guest input: a
/// model executor cannot present itself as native or sBPF, and a
/// known native id cannot be registered as sBPF/model through the
/// typed registration paths (the legacy
/// [`CpiEngine::register_executor`] path keeps its historical
/// overwrite-and-tag-model semantics for existing callers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CpiCalleeKind {
    /// System program: dispatched for real via
    /// `crate::system_program`, atomically. The only kind whose
    /// state transition this engine itself executes.
    SystemNative,
    /// Known native program (vote/stake/config/lookup-table/
    /// loaders/precompiles/memo/compute-budget) backed by a host
    /// adapter. Strict instruction-shape validation runs before
    /// the adapter; the adapter owns any state effect, so this is
    /// shape-gated host execution, never a claim that the engine
    /// executed the native program. Precompile adapters still owe
    /// signature verification (shape validation does not verify).
    NativeAdapter,
    /// Host function standing in for a loaded sBPF program. The
    /// engine does not load or interpret a callee ELF here; the
    /// tag records the host's claim about what the function
    /// models, for coverage accounting only.
    SbpfExecutor,
    /// Plain host model executor with no native/sBPF claim.
    ModelExecutor,
}

impl CpiCalleeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CpiCalleeKind::SystemNative => "system-native",
            CpiCalleeKind::NativeAdapter => "native-adapter",
            CpiCalleeKind::SbpfExecutor => "sbpf-executor",
            CpiCalleeKind::ModelExecutor => "model-executor",
        }
    }
    /// True only for the system program, whose transition the
    /// engine executes itself. Adapter/sBPF/model dispatch is
    /// host code and must not be reported as native execution.
    pub fn executed_for_real(self) -> bool {
        matches!(self, CpiCalleeKind::SystemNative)
    }
}

/// Stable label for every program id this tree knows as native:
/// system, [`crate::native_programs::NativeProgram::ALL`],
/// [`crate::native_programs::AdditionalNativeProgram::ALL`], memo,
/// and compute-budget. `None` for application/unknown programs.
/// Identification is not coverage: a labelled id still needs an
/// adapter (or is identified-only) before it can dispatch.
pub fn cpi_native_callee_label(program_id: &CpiAccountId) -> Option<&'static str> {
    if *program_id == crate::system_program::SYSTEM_PROGRAM_ID {
        return Some("system");
    }
    if let Some(program) = crate::native_programs::NativeProgram::from_program_id(program_id) {
        return Some(program.as_str());
    }
    if let Some(program) =
        crate::native_programs::AdditionalNativeProgram::from_program_id(program_id)
    {
        return Some(program.as_str());
    }
    if *program_id == crate::memo_program::MEMO_PROGRAM_ID {
        return Some("memo");
    }
    if *program_id == crate::compute_budget::COMPUTE_BUDGET_PROGRAM_ID {
        return Some("compute-budget");
    }
    None
}

/// Known natives whose instruction layout/activation is not pinned
/// (or which execute no instruction): registering an adapter for
/// one would fake execution, so typed registration rejects them.
fn cpi_identified_only_native(program_id: &CpiAccountId) -> bool {
    matches!(
        crate::native_programs::AdditionalNativeProgram::from_program_id(program_id),
        Some(
            crate::native_programs::AdditionalNativeProgram::BpfLoaderV4
                | crate::native_programs::AdditionalNativeProgram::ZkElGamalProof
                | crate::native_programs::AdditionalNativeProgram::NativeLoader
        )
    )
}

/// Dispatch status of one callee in one engine. Exactly one status
/// per program id; `dispatchable` statuses are the only ones an
/// invoke can succeed through, and only
/// [`CpiCalleeStatus::ExecutedForReal`] is engine-executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CpiCalleeStatus {
    ExecutedForReal,
    NativeAdapterShapeGated,
    SbpfExecutorRegistered,
    ModelExecutorRegistered,
    /// Allowlisted but no executor: invoke is
    /// `CpiProgramUnsupported`, never fake success.
    AllowlistedNoExecutor,
    /// Known native id with no adapter registered.
    KnownNativeNotRegistered,
    /// Identified-only native: adapter registration is rejected.
    IdentifiedOnlyNative,
    /// Unknown program, not allowlisted: `CpiProgramNotAllowed`.
    NotAllowed,
}

impl CpiCalleeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CpiCalleeStatus::ExecutedForReal => "executed-for-real",
            CpiCalleeStatus::NativeAdapterShapeGated => "native-adapter-shape-gated",
            CpiCalleeStatus::SbpfExecutorRegistered => "sbpf-executor-registered",
            CpiCalleeStatus::ModelExecutorRegistered => "model-executor-registered",
            CpiCalleeStatus::AllowlistedNoExecutor => "allowlisted-no-executor",
            CpiCalleeStatus::KnownNativeNotRegistered => "known-native-not-registered",
            CpiCalleeStatus::IdentifiedOnlyNative => "identified-only-native",
            CpiCalleeStatus::NotAllowed => "not-allowed",
        }
    }
    pub fn dispatchable(self) -> bool {
        matches!(
            self,
            CpiCalleeStatus::ExecutedForReal
                | CpiCalleeStatus::NativeAdapterShapeGated
                | CpiCalleeStatus::SbpfExecutorRegistered
                | CpiCalleeStatus::ModelExecutorRegistered
        )
    }
}

/// Coverage of one callee program id in one engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpiCalleeCoverage {
    pub program_id: CpiAccountId,
    /// Known-native label, if any (see
    /// [`cpi_native_callee_label`]).
    pub native_label: Option<&'static str>,
    /// Registered executor kind; `SystemNative` for the system
    /// program, `None` when nothing is registered.
    pub kind: Option<CpiCalleeKind>,
    pub allowlisted: bool,
    pub status: CpiCalleeStatus,
}

/// Tallies over a [`CpiEngine::callee_coverage_report`]. Counts are
/// exact over the report rows; `dispatchable` never includes
/// allowlisted-without-executor or known-but-unregistered rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpiCoverageSummary {
    pub total: usize,
    pub dispatchable: usize,
    pub executed_for_real: usize,
    pub native_adapter: usize,
    pub sbpf_executor: usize,
    pub model_executor: usize,
    pub allowlisted_no_executor: usize,
    pub known_native_not_registered: usize,
    pub identified_only_native: usize,
    pub not_allowed: usize,
}

/// Shape of one invoke's signer seeds, validated against every cap
/// without deriving any address (cheap preflight; derivation and
/// its on-curve failure remain [`derive_pda_signers`] / invoke).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpiSignerSeedSummary {
    pub signers: usize,
    pub total_seeds: usize,
    pub total_seed_bytes: usize,
    /// Shared-pool derivation cost an invoke would charge.
    pub derivation_cost: u64,
}

/// Validate signer-seed caps and summarize them. Rejects exactly
/// what invoke rejects on caps (signer count, seeds per signer,
/// seed length); derives nothing and grants nothing.
pub fn signer_seed_summary(
    signer_seeds: &CpiSignerSeeds,
) -> Result<CpiSignerSeedSummary, SbpfError> {
    validate_signer_seed_caps(signer_seeds)?;
    Ok(CpiSignerSeedSummary {
        signers: signer_seeds.len(),
        total_seeds: signer_seeds.iter().map(|seeds| seeds.len()).sum(),
        total_seed_bytes: signer_seeds
            .iter()
            .flat_map(|seeds| seeds.iter())
            .map(|seed| seed.len())
            .sum(),
        derivation_cost: signer_seeds_cost(signer_seeds)?,
    })
}

/// Result of a successful [`CpiEngine::preflight_invoke`]: every
/// pre-dispatch check passed at preflight time. Advisory only —
/// invoke rechecks everything, and state/budget may change in
/// between.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpiPreflight {
    pub coverage: CpiCalleeCoverage,
    /// Total shared-pool cost invoke would charge for this invoke
    /// (instruction cost + signer-seed derivation; nested invokes
    /// and adapter-internal charges excluded).
    pub compute_cost: u64,
    pub signer_seeds: CpiSignerSeedSummary,
    /// Canonical PDA addresses the seeds derive under the caller
    /// program's id (signer privilege candidates; unused ones
    /// grant nothing).
    pub pda_signers: Vec<CpiAccountId>,
    /// Nesting level the invoke would run at (1 from root).
    pub depth: usize,
}

/// Strict shape gate for native-adapter dispatch. Runs inside
/// dispatch (charge kept, rollback on failure) so an adapter can
/// never observe a malformed native instruction. Shape only:
/// precompile signatures, vote/stake state rules, and loader
/// account transitions remain the adapter's / pipeline's duty.
fn validate_native_cpi_instruction(
    instruction: &CpiInstruction,
    merged: &[CpiAccountMeta],
    allow_shape_only: bool,
    accounts: &crate::system_program::AccountMap,
) -> Result<(), SbpfError> {
    let program_id = instruction.program_id;
    let invalid =
        |reason: &'static str| SbpfError::CpiNativeInstructionInvalid { program_id, reason };
    if program_id == crate::memo_program::MEMO_PROGRAM_ID {
        // Merged duplicate privileges, same view as frame /
        // system dispatch (split signer/non-signer duplicates merge).
        let signer_flags: Vec<bool> = merged.iter().map(|meta| meta.is_signer).collect();
        return crate::memo_program::validate_memo_instruction(&instruction.data, &signer_flags)
            .map_err(|error| {
                invalid(match error {
                    crate::memo_program::MemoError::InvalidUtf8 { .. } => {
                        "memo data is not valid UTF-8"
                    }
                    crate::memo_program::MemoError::MissingRequiredSignature { .. } => {
                        "memo account is not a signer"
                    }
                })
            });
    }
    if program_id == crate::compute_budget::COMPUTE_BUDGET_PROGRAM_ID {
        return crate::compute_budget::parse_instruction(&instruction.data)
            .map(|_| ())
            .map_err(|_| invalid("compute-budget instruction failed strict parse"));
    }
    // CPI-context validation: shape-only /
    // identified-only levels and non-MAX precompile instruction
    // indices are rejected unless the host explicitly opted this
    // program in as shape-only (adapter then owns verification).
    match crate::native_programs::validate_any_native_strict_cpi(
        &program_id,
        &instruction.data,
        allow_shape_only,
    ) {
        Ok(Some(_)) => {
            // Account-context checks: config signer keys,
            // lookup-table PDA, and present-account ownership for
            // the state account each native program mutates. An
            // account absent from the engine map stays the
            // adapter's duty (labelled shape-gated); a present
            // account owned by the wrong program is rejected here
            // instead of reaching the adapter as a valid shape.
            {
                use crate::native_programs as np;
                let owner_of = |id: &[u8; 32]| accounts.get(id).map(|a| a.owner);
                let first = instruction.accounts.first();
                let first_owner_ok = |expected: [u8; 32]| match first {
                    Some(meta) => owner_of(&meta.id).is_none_or(|o| o == expected),
                    None => true,
                };
                if matches!(
                    program_id,
                    np::VOTE_PROGRAM_ID | np::STAKE_PROGRAM_ID | np::CONFIG_PROGRAM_ID
                ) && !first_owner_ok(program_id)
                {
                    return Err(invalid(
                        "native state account is not owned by the native program",
                    ));
                }
                if program_id == np::ADDRESS_LOOKUP_TABLE_PROGRAM_ID {
                    let is_create = matches!(
                        np::decode_lookup_table_strict(&instruction.data),
                        Ok(np::LookupTableStrictModel::Create { .. })
                    );
                    if is_create {
                        // Table must be absent or an empty system
                        // account; an existing table (ALT-owned or
                        // otherwise) cannot be re-created.
                        if let Some(meta) = first
                            && let Some(account) = accounts.get(&meta.id)
                            && !(account.owner == crate::system_program::SYSTEM_PROGRAM_ID
                                && account.data.is_empty())
                        {
                            return Err(invalid("lookup-table create target already exists"));
                        }
                    } else if !first_owner_ok(program_id) {
                        return Err(invalid(
                            "lookup table account is not owned by the lookup-table program",
                        ));
                    }
                }
                if program_id == np::BPF_LOADER_UPGRADEABLE_PROGRAM_ID {
                    // Positional buffer/programdata ownership by
                    // discriminant (see loader account layouts):
                    // InitializeBuffer/Write/SetAuthority(/Checked)/
                    // Close/Extend(/Checked): accounts[0] is the
                    // buffer/program/programdata account.
                    // DeployWithMaxDataLen: buffer is accounts[3].
                    // Upgrade: programdata accounts[0], buffer
                    // accounts[2]. Migrate layout is not pinned.
                    let disc = instruction
                        .data
                        .get(0..4)
                        .map(|b| u32::from_le_bytes(b.try_into().unwrap()));
                    let loader_owned = |pos: usize| match instruction.accounts.get(pos) {
                        Some(meta) => owner_of(&meta.id).is_none_or(|o| o == program_id),
                        None => true,
                    };
                    let ok = match disc {
                        Some(0 | 1 | 4 | 5 | 6 | 7 | 9) => loader_owned(0),
                        Some(2) => loader_owned(3),
                        Some(3) => loader_owned(0) && loader_owned(2),
                        _ => true,
                    };
                    if !ok {
                        return Err(invalid(
                            "loader buffer/programdata account is not owned by the loader",
                        ));
                    }
                }
            }
            if program_id == crate::native_programs::CONFIG_PROGRAM_ID {
                let model = crate::native_programs::decode_config_strict(&instruction.data)
                    .map_err(|_| invalid("config instruction failed strict decode"))?;
                for (key, must_sign) in &model.keys {
                    if *must_sign && !merged.iter().any(|m| m.id == *key && m.is_signer) {
                        return Err(invalid("config signer key is not a signer account"));
                    }
                }
            }
            if program_id == crate::native_programs::ADDRESS_LOOKUP_TABLE_PROGRAM_ID
                && let Ok(crate::native_programs::LookupTableStrictModel::Create {
                    recent_slot,
                    bump_seed,
                }) = crate::native_programs::decode_lookup_table_strict(&instruction.data)
            {
                // Positional [table, authority, payer, system].
                let accounts = &instruction.accounts;
                if accounts.len() < 2 {
                    return Err(invalid(
                        "lookup-table create needs table and authority accounts",
                    ));
                }
                let slot_bytes = recent_slot.to_le_bytes();
                let bump = [bump_seed];
                let derived = create_program_address(
                    &[accounts[1].id.as_slice(), &slot_bytes, &bump],
                    &program_id,
                )
                .map_err(|_| invalid("lookup-table PDA derivation failed"))?;
                if derived != accounts[0].id {
                    return Err(invalid("lookup-table account is not the derived PDA"));
                }
            }
            Ok(())
        }
        Ok(None) => Err(invalid("program is not a modelled native program")),
        Err(crate::native_programs::NativeParseError::NeedsTransactionContext { .. }) => Err(
            invalid("native precompile references another instruction; no CPI context for it"),
        ),
        Err(crate::native_programs::NativeParseError::EmptyPrecompile { .. }) => {
            Err(invalid("native precompile instruction has no entries"))
        }
        Err(_) => Err(invalid("native instruction failed strict shape validation")),
    }
}

/// Host-registered model executor for an allowlisted non-system
/// program. A plain function pointer: stateless by design in this
/// subset, it sees only the call context and the instruction. It may
/// invoke further through the context, under exactly the privileges
/// this instruction granted it.
pub type CpiExecutorFn = fn(&mut CpiCallContext<'_>, &CpiInstruction) -> Result<(), SbpfError>;

/// The context a model executor runs in: its granted frame, read access
/// to account state, the shared budget, and nested invoke.
pub struct CpiCallContext<'a> {
    engine: &'a mut CpiEngine,
    budget: &'a mut SharedComputeBudget,
    frame: CpiFrame,
    kind: CpiCalleeKind,
}

impl CpiCallContext<'_> {
    /// This program's id.
    pub fn program_id(&self) -> CpiAccountId {
        self.frame.program_id()
    }
    /// Registered kind this executor dispatched as.
    pub fn callee_kind(&self) -> CpiCalleeKind {
        self.kind
    }
    /// Privileges this program was granted for this call.
    pub fn frame(&self) -> &CpiFrame {
        &self.frame
    }
    /// Current invoke-stack height (root caller = 1).
    pub fn stack_height(&self) -> usize {
        self.engine.stack.len()
    }
    /// Read an account this program was granted in its frame.
    /// Accounts outside the frame are invisible (`None`), even if
    /// they exist in the engine map: an executor
    /// modelling an untrusted program must not read state it was
    /// never handed.
    pub fn account(&self, id: &CpiAccountId) -> Option<&crate::system_program::Account> {
        if !self.frame.accounts.iter().any(|m| m.id == *id) {
            return None;
        }
        self.engine.accounts.get(id)
    }
    fn writable_frame_meta(&self, id: &CpiAccountId) -> Result<CpiAccountMeta, SbpfError> {
        let meta = self
            .frame
            .accounts
            .iter()
            .find(|m| m.id == *id)
            .copied()
            .ok_or(SbpfError::CpiAccountWriteDenied {
                account: *id,
                reason: "account not in callee frame",
            })?;
        if !meta.is_writable {
            return Err(SbpfError::CpiAccountWriteDenied {
                account: *id,
                reason: "account not writable in callee frame",
            });
        }
        Ok(meta)
    }
    /// Checked data write: frame + writable + account owned
    /// by this program; data capped at the canonical 10 MiB account
    /// maximum. Owner/lamports/nonce/version are not writable here.
    /// Subject to dispatch snapshot/rollback and the lamport
    /// conservation guard. The shared pool is charged
    /// [`CPI_COST_PER_ACCOUNT_SPACE_BYTE`] per byte of new data
    /// before the write lands, so growing an account toward 10 MiB
    /// through an adapter is priced by the bytes materialized —
    /// exactly like system-program account-space allocation —
    /// instead of being free state growth. A denied write (frame,
    /// cap, absent, owner, or budget) mutates nothing and, for the
    /// budget denial, charges nothing.
    pub fn set_account_data(&mut self, id: &CpiAccountId, data: Vec<u8>) -> Result<(), SbpfError> {
        self.writable_frame_meta(id)?;
        if data.len() > 10 * 1024 * 1024 {
            return Err(SbpfError::CpiAccountWriteDenied {
                account: *id,
                reason: "account data over 10 MiB cap",
            });
        }
        let program_id = self.frame.program_id();
        let owner = self
            .engine
            .accounts
            .get(id)
            .ok_or(SbpfError::CpiAccountWriteDenied {
                account: *id,
                reason: "account absent",
            })?
            .owner;
        if owner != program_id {
            return Err(SbpfError::CpiAccountWriteDenied {
                account: *id,
                reason: "data write on account not owned by callee",
            });
        }
        self.budget
            .charge(CPI_COST_PER_ACCOUNT_SPACE_BYTE.saturating_mul(data.len() as u64))?;
        let account = self
            .engine
            .accounts
            .get_mut(id)
            .ok_or(SbpfError::CpiAccountWriteDenied {
                account: *id,
                reason: "account absent",
            })?;
        account.data = data;
        account.version = account.version.saturating_add(1);
        Ok(())
    }
    /// Checked lamport debit: frame + writable + owned by
    /// this program + sufficient balance. Pair with
    /// [`CpiCallContext::credit_lamports`]; dispatch enforces total
    /// conservation across merged accounts, so unpaired debits or
    /// credits roll the whole invoke back.
    pub fn debit_lamports(&mut self, id: &CpiAccountId, amount: u64) -> Result<(), SbpfError> {
        self.writable_frame_meta(id)?;
        let program_id = self.frame.program_id();
        let account = self
            .engine
            .accounts
            .get_mut(id)
            .ok_or(SbpfError::CpiAccountWriteDenied {
                account: *id,
                reason: "account absent",
            })?;
        if account.owner != program_id {
            return Err(SbpfError::CpiAccountWriteDenied {
                account: *id,
                reason: "lamport debit from account not owned by callee",
            });
        }
        account.lamports =
            account
                .lamports
                .checked_sub(amount)
                .ok_or(SbpfError::CpiAccountWriteDenied {
                    account: *id,
                    reason: "insufficient lamports",
                })?;
        account.version = account.version.saturating_add(1);
        Ok(())
    }
    /// Checked lamport credit: frame + writable; creates the
    /// account as system-owned empty if absent (canonical credit to
    /// a new account). Conservation is enforced at dispatch.
    pub fn credit_lamports(&mut self, id: &CpiAccountId, amount: u64) -> Result<(), SbpfError> {
        self.writable_frame_meta(id)?;
        let account = self
            .engine
            .accounts
            .entry(*id)
            .or_insert_with(|| crate::system_program::Account::system(0));
        account.lamports =
            account
                .lamports
                .checked_add(amount)
                .ok_or(SbpfError::CpiAccountWriteDenied {
                    account: *id,
                    reason: "lamport overflow",
                })?;
        account.version = account.version.saturating_add(1);
        Ok(())
    }
    pub fn budget_remaining(&self) -> u64 {
        self.budget.remaining()
    }
    /// Charge the shared pool for modelled native work inside an
    /// executor (hashing, loops, allocation). Executor CPU is host
    /// code and cannot be metered automatically; an executor that
    /// models real work must charge here, and the charge is kept
    /// even if the invoke later fails (partial).
    pub fn charge_compute(&mut self, cost: u64) -> Result<(), SbpfError> {
        self.budget.charge(cost)
    }
    /// Nested invoke under this frame's privileges. All engine checks
    /// (allowlist, privilege ceiling, depth, shared
    /// budget) apply again, transitively.
    pub fn invoke(&mut self, instruction: &CpiInstruction) -> Result<CpiOutcome, SbpfError> {
        self.invoke_signed(instruction, &Vec::new())
    }
    /// Nested invoke with PDA signer seeds, derived under this
    /// program's own id (never the root caller's or the callee's):
    /// seeds can grant signer only for this program's PDAs, and
    /// never writable. All other engine checks apply as in
    /// [`CpiCallContext::invoke`].
    pub fn invoke_signed(
        &mut self,
        instruction: &CpiInstruction,
        signer_seeds: &CpiSignerSeeds,
    ) -> Result<CpiOutcome, SbpfError> {
        self.engine
            .invoke_inner(&self.frame, instruction, signer_seeds, &mut *self.budget)
    }
    /// Set the return-data slot, stamped with this program's id.
    /// Rejects data over [`MAX_RETURN_DATA`]; never truncates, and a
    /// rejected set leaves the previous slot untouched. The slot was
    /// cleared just before this program was dispatched, so setting
    /// nothing leaves it empty for the caller.
    pub fn set_return_data(&mut self, data: &[u8]) -> Result<(), SbpfError> {
        store_return_data(&mut self.engine.return_data, self.frame.program_id(), data)
    }
    /// Current return-data slot (e.g. set by a nested callee this
    /// program just invoked), if any.
    pub fn return_data(&self) -> Option<(&[u8; 32], &[u8])> {
        self.engine.return_data()
    }
    /// Clear the return-data slot (e.g. consume a nested callee's
    /// data so the caller does not observe it as this program's).
    /// Distinct from setting empty data, which stamps this
    /// program's id with a zero length.
    pub fn clear_return_data(&mut self) {
        self.engine.return_data = None;
    }
}

/// The CPI engine: account state, program allowlist, model executors,
/// depth limit, and the live invoke stack.
///
/// Dispatch model: the system program
/// (`crate::system_program::SYSTEM_PROGRAM_ID`, allowlisted by
/// default) executes for real and atomically. Any other program must
/// be both allowlisted and have a registered [`CpiExecutorFn`]
/// tagged by kind ([`CpiCalleeKind`]: native adapter with strict
/// shape gate, sBPF executor, or model executor);
/// allowlisted-without-executor is `CpiProgramUnsupported`, and
/// not-allowlisted is `CpiProgramNotAllowed`. There is no sBPF ELF
/// callee execution in this subset: an sBPF-tagged executor is host
/// code modelling a loaded program, labelled as such in coverage.
#[derive(Debug)]
pub struct CpiEngine {
    accounts: crate::system_program::AccountMap,
    allowlist: std::collections::BTreeSet<CpiAccountId>,
    executors: std::collections::BTreeMap<CpiAccountId, (CpiCalleeKind, CpiExecutorFn)>,
    max_depth: usize,
    stack: Vec<CpiAccountId>,
    system_context: crate::system_program::SystemContext,
    dispatched_invokes: u64,
    return_data: Option<ReturnData>,
    require_program_account: bool,
    /// Host-marked executable program accounts: seeded
    /// from committed state where the account model cannot carry
    /// the executable flag. Known native/system programs are
    /// executable by definition and need no mark.
    executable_programs: std::collections::BTreeSet<CpiAccountId>,
    /// Native programs the host explicitly opted in to shape-only
    /// adapter dispatch; empty by default.
    shape_only_native: std::collections::BTreeSet<CpiAccountId>,
    /// First nested-invoke failure inside the current top-level
    /// invoke: canonical CPI failure aborts the
    /// transaction, so an executor catching a nested failure and
    /// returning Ok still fails the outer dispatch with this error.
    invoke_abort: Option<SbpfError>,
}

impl CpiEngine {
    /// New engine over `accounts`, system program allowlisted,
    /// `max_depth` nested CPI levels (1..=[`MAX_CPI_DEPTH`]).
    pub fn new(
        accounts: crate::system_program::AccountMap,
        max_depth: usize,
    ) -> Result<Self, SbpfError> {
        if max_depth == 0 || max_depth > MAX_CPI_DEPTH {
            return Err(SbpfError::BadConfig(
                "CPI max_depth must be within 1..=MAX_CPI_DEPTH",
            ));
        }
        // Host-seeded accounts obey the canonical data cap too
        // An oversized account would otherwise be
        // cloned by every snapshot that touches it.
        for account in accounts.values() {
            if account.data.len() as u64 > crate::system_program::MAX_PERMITTED_DATA_LENGTH {
                return Err(SbpfError::CpiArgumentTooLarge {
                    what: "account_data",
                    len: account.data.len() as u64,
                    max: crate::system_program::MAX_PERMITTED_DATA_LENGTH,
                });
            }
        }
        let mut allowlist = std::collections::BTreeSet::new();
        allowlist.insert(crate::system_program::SYSTEM_PROGRAM_ID);
        Ok(CpiEngine {
            accounts,
            allowlist,
            executors: std::collections::BTreeMap::new(),
            max_depth,
            stack: Vec::new(),
            system_context: crate::system_program::SystemContext::default(),
            dispatched_invokes: 0,
            return_data: None,
            require_program_account: false,
            executable_programs: std::collections::BTreeSet::new(),
            shape_only_native: std::collections::BTreeSet::new(),
            invoke_abort: None,
        })
    }

    pub fn set_system_context(&mut self, ctx: crate::system_program::SystemContext) {
        self.system_context = ctx;
    }
    /// Strict program-account binding: when
    /// enabled, an invoke is rejected unless the callee program
    /// account exists in the engine map with the owner its class
    /// requires (system/native-loader/BPF-loader) and, for
    /// non-native programs, was marked executable via
    /// [`CpiEngine::mark_program_executable`] from committed state
    /// (the account model has no executable flag to read). The
    /// host seeds program accounts, system program included, from
    /// committed state. Default off for the existing model tests;
    /// a validator integration should enable it.
    pub fn set_require_program_account(&mut self, require: bool) {
        self.require_program_account = require;
    }
    pub fn require_program_account(&self) -> bool {
        self.require_program_account
    }
    /// Mark a program account executable, as read from
    /// committed state by the host. In strict mode a non-native
    /// callee must be both present with a loader owner and marked
    /// here; presence alone no longer binds a program account.
    pub fn mark_program_executable(&mut self, program_id: CpiAccountId) {
        self.executable_programs.insert(program_id);
    }
    pub fn is_program_executable(&self, program_id: &CpiAccountId) -> bool {
        self.executable_programs.contains(program_id)
            || cpi_native_callee_label(program_id).is_some()
    }
    /// Strict program-account binding: presence, owner
    /// class, and (for non-native programs) the executable mark.
    /// System program account must be system-owned; known native
    /// program accounts must be native-loader-owned (memo is a
    /// BPF program: upgradeable-loader-owned); any other program
    /// account must be owned by a BPF loader (v1/v2/upgradeable).
    fn check_program_account_binding(&self, program_id: &CpiAccountId) -> Result<(), SbpfError> {
        if !self.require_program_account {
            return Ok(());
        }
        let account = self
            .accounts
            .get(program_id)
            .ok_or(SbpfError::CpiProgramAccountMissing {
                program_id: *program_id,
            })?;
        use crate::native_programs as np;
        let owner_ok = if *program_id == crate::system_program::SYSTEM_PROGRAM_ID {
            account.owner == crate::system_program::SYSTEM_PROGRAM_ID
        } else if *program_id == np::BPF_LOADER_UPGRADEABLE_PROGRAM_ID
            || cpi_native_callee_label(program_id).is_some()
                && *program_id != crate::memo_program::MEMO_PROGRAM_ID
        {
            account.owner == np::NATIVE_LOADER_PROGRAM_ID
        } else {
            matches!(
                account.owner,
                np::BPF_LOADER_UPGRADEABLE_PROGRAM_ID
                    | np::BPF_LOADER_V1_PROGRAM_ID
                    | np::BPF_LOADER_V2_PROGRAM_ID
            )
        };
        if !owner_ok {
            return Err(SbpfError::CpiProgramAccountOwnerMismatch {
                program_id: *program_id,
                owner: account.owner,
            });
        }
        if cpi_native_callee_label(program_id).is_none()
            && !self.executable_programs.contains(program_id)
        {
            return Err(SbpfError::CpiProgramAccountNotExecutable {
                program_id: *program_id,
            });
        }
        Ok(())
    }
    pub fn max_depth(&self) -> usize {
        self.max_depth
    }
    /// Allow a program id to be invoked. Allowing alone does not make
    /// it executable; see [`CpiEngine::register_executor`].
    /// Bounded by [`MAX_CPI_ALLOWLIST`]; re-allowing
    /// an already-allowlisted id is a no-op success.
    pub fn allow_program(&mut self, program_id: CpiAccountId) -> Result<(), SbpfError> {
        if !self.allowlist.contains(&program_id) && self.allowlist.len() >= MAX_CPI_ALLOWLIST {
            return Err(SbpfError::CpiArgumentTooLarge {
                what: "cpi_allowlist",
                len: self.allowlist.len() as u64,
                max: MAX_CPI_ALLOWLIST as u64,
            });
        }
        self.allowlist.insert(program_id);
        Ok(())
    }
    /// Explicit host opt-in: a native adapter for `program_id` may
    /// observe shape-only-validated instructions (precompiles,
    /// compact vote payloads), owning all verification the shape
    /// gate did not do. Default is rejection.
    pub fn allow_shape_only_native(&mut self, program_id: CpiAccountId) {
        self.shape_only_native.insert(program_id);
    }
    pub fn is_allowed(&self, program_id: &CpiAccountId) -> bool {
        self.allowlist.contains(program_id)
    }
    /// Register a model executor; this also allowlists the program.
    /// Registering for the system program or any known native id is
    /// rejected (native ids must use
    /// [`CpiEngine::register_native_executor`] so the strict shape
    /// gate cannot be bypassed), as is duplicate
    /// registration: an existing registration — in particular a
    /// native adapter — can never be silently downgraded. Use
    /// [`CpiEngine::remove_executor`] first to replace one.
    pub fn register_executor(
        &mut self,
        program_id: CpiAccountId,
        executor: CpiExecutorFn,
    ) -> Result<(), SbpfError> {
        if cpi_native_callee_label(&program_id).is_some() {
            return Err(SbpfError::CpiMalformedInstruction(
                "known native program must register as a native adapter, not a model executor",
            ));
        }
        self.register_typed(program_id, CpiCalleeKind::ModelExecutor, executor, false)
    }

    /// Register an sBPF executor: host code modelling a loaded sBPF
    /// program (no callee ELF is interpreted by the engine).
    /// Rejects the system program, every known native id (those
    /// must use [`CpiEngine::register_native_executor`] so the
    /// strict shape gate cannot be bypassed by mislabelling), and
    /// duplicate registration.
    pub fn register_sbpf_executor(
        &mut self,
        program_id: CpiAccountId,
        executor: CpiExecutorFn,
    ) -> Result<(), SbpfError> {
        if cpi_native_callee_label(&program_id).is_some() {
            return Err(SbpfError::CpiMalformedInstruction(
                "known native program must register as a native adapter, not sBPF",
            ));
        }
        self.register_typed(program_id, CpiCalleeKind::SbpfExecutor, executor, false)
    }

    /// Register a native adapter for a known native program id
    /// (vote/stake/config/lookup-table/loaders/precompiles/memo/
    /// compute-budget). Dispatch strict-validates instruction
    /// shape before the adapter runs; the adapter owns any state
    /// effect and, for precompiles, signature verification.
    /// Rejects unknown ids, the system program (already executed
    /// for real), identified-only natives (loader v4, ZK ElGamal
    /// proof, native loader — an adapter there would fake
    /// execution), and duplicate registration.
    pub fn register_native_executor(
        &mut self,
        program_id: CpiAccountId,
        executor: CpiExecutorFn,
    ) -> Result<(), SbpfError> {
        if program_id == crate::system_program::SYSTEM_PROGRAM_ID {
            return Err(SbpfError::CpiMalformedInstruction(
                "system program dispatch cannot be replaced by a native adapter",
            ));
        }
        if cpi_native_callee_label(&program_id).is_none() {
            return Err(SbpfError::CpiMalformedInstruction(
                "native adapter registration requires a known native program id",
            ));
        }
        if cpi_identified_only_native(&program_id) {
            return Err(SbpfError::CpiMalformedInstruction(
                "identified-only native program cannot be adapter-executed",
            ));
        }
        self.register_typed(program_id, CpiCalleeKind::NativeAdapter, executor, false)
    }

    fn register_typed(
        &mut self,
        program_id: CpiAccountId,
        kind: CpiCalleeKind,
        executor: CpiExecutorFn,
        replace: bool,
    ) -> Result<(), SbpfError> {
        if program_id == crate::system_program::SYSTEM_PROGRAM_ID {
            return Err(SbpfError::CpiMalformedInstruction(
                "system program dispatch cannot be replaced by a model executor",
            ));
        }
        if self.executors.contains_key(&program_id) && !replace {
            return Err(SbpfError::CpiMalformedInstruction(
                "CPI executor already registered for program id",
            ));
        }
        if !self.executors.contains_key(&program_id) && self.executors.len() >= MAX_CPI_EXECUTORS {
            return Err(SbpfError::CpiArgumentTooLarge {
                what: "cpi_executors",
                len: self.executors.len() as u64,
                max: MAX_CPI_EXECUTORS as u64,
            });
        }
        self.allow_program(program_id)?;
        self.executors.insert(program_id, (kind, executor));
        Ok(())
    }

    /// Remove a registered executor (allowlist entry is kept, so
    /// the program becomes allowlisted-without-executor and invokes
    /// fail `CpiProgramUnsupported` until re-registered). Returns
    /// whether an executor was present. The system program has no
    /// executor entry and cannot be removed.
    pub fn remove_executor(&mut self, program_id: &CpiAccountId) -> bool {
        self.executors.remove(program_id).is_some()
    }

    /// Registered kind for `program_id`: `SystemNative` for the
    /// system program, the tagged kind for a registered executor,
    /// `None` otherwise.
    pub fn executor_kind(&self, program_id: &CpiAccountId) -> Option<CpiCalleeKind> {
        if *program_id == crate::system_program::SYSTEM_PROGRAM_ID {
            return Some(CpiCalleeKind::SystemNative);
        }
        self.executors.get(program_id).map(|(kind, _)| *kind)
    }

    /// Every registered executor as `(program_id, kind)`, sorted by
    /// program id (deterministic; system program excluded, it has
    /// no executor entry). Bounded by [`MAX_CPI_EXECUTORS`].
    pub fn registered_executors(&self) -> Vec<(CpiAccountId, CpiCalleeKind)> {
        self.executors
            .iter()
            .map(|(program_id, (kind, _))| (*program_id, *kind))
            .collect()
    }

    /// Coverage status of one callee id in this engine.
    pub fn callee_coverage(&self, program_id: &CpiAccountId) -> CpiCalleeCoverage {
        let native_label = cpi_native_callee_label(program_id);
        let kind = self.executor_kind(program_id);
        let allowlisted = self.allowlist.contains(program_id);
        let status = match kind {
            Some(CpiCalleeKind::SystemNative) => CpiCalleeStatus::ExecutedForReal,
            Some(CpiCalleeKind::NativeAdapter) => CpiCalleeStatus::NativeAdapterShapeGated,
            Some(CpiCalleeKind::SbpfExecutor) => CpiCalleeStatus::SbpfExecutorRegistered,
            Some(CpiCalleeKind::ModelExecutor) => CpiCalleeStatus::ModelExecutorRegistered,
            None if cpi_identified_only_native(program_id) => CpiCalleeStatus::IdentifiedOnlyNative,
            None if allowlisted => CpiCalleeStatus::AllowlistedNoExecutor,
            None if native_label.is_some() => CpiCalleeStatus::KnownNativeNotRegistered,
            None => CpiCalleeStatus::NotAllowed,
        };
        CpiCalleeCoverage {
            program_id: *program_id,
            native_label,
            kind,
            allowlisted,
            status,
        }
    }

    /// Deterministic coverage report: system program, every known
    /// native id in inventory order, then every remaining
    /// registered/allowlisted program sorted by id. Row count is
    /// bounded by the native inventory plus host registry/allowlist
    /// state (executors capped by [`MAX_CPI_EXECUTORS`]).
    pub fn callee_coverage_report(&self) -> Vec<CpiCalleeCoverage> {
        // Set-based dedup: linear in the bounded
        // registry, never quadratic contains-scans.
        let mut seen: std::collections::BTreeSet<CpiAccountId> = std::collections::BTreeSet::new();
        let mut ids: Vec<CpiAccountId> = Vec::new();
        let mut push = |id: CpiAccountId, ids: &mut Vec<CpiAccountId>| {
            if seen.insert(id) {
                ids.push(id);
            }
        };
        push(crate::system_program::SYSTEM_PROGRAM_ID, &mut ids);
        for program in crate::native_programs::NativeProgram::ALL {
            push(program.program_id(), &mut ids);
        }
        for program in crate::native_programs::AdditionalNativeProgram::ALL {
            push(program.program_id(), &mut ids);
        }
        push(crate::memo_program::MEMO_PROGRAM_ID, &mut ids);
        push(crate::compute_budget::COMPUTE_BUDGET_PROGRAM_ID, &mut ids);
        let rest: std::collections::BTreeSet<CpiAccountId> = self
            .allowlist
            .iter()
            .chain(self.executors.keys())
            .copied()
            .filter(|id| !seen.contains(id))
            .collect();
        ids.extend(rest);
        ids.iter().map(|id| self.callee_coverage(id)).collect()
    }

    /// Exact tallies over [`CpiEngine::callee_coverage_report`].
    pub fn coverage_summary(&self) -> CpiCoverageSummary {
        let mut summary = CpiCoverageSummary::default();
        for row in self.callee_coverage_report() {
            summary.total += 1;
            if row.status.dispatchable() {
                summary.dispatchable += 1;
            }
            match row.status {
                CpiCalleeStatus::ExecutedForReal => summary.executed_for_real += 1,
                CpiCalleeStatus::NativeAdapterShapeGated => summary.native_adapter += 1,
                CpiCalleeStatus::SbpfExecutorRegistered => summary.sbpf_executor += 1,
                CpiCalleeStatus::ModelExecutorRegistered => summary.model_executor += 1,
                CpiCalleeStatus::AllowlistedNoExecutor => summary.allowlisted_no_executor += 1,
                CpiCalleeStatus::KnownNativeNotRegistered => {
                    summary.known_native_not_registered += 1
                }
                CpiCalleeStatus::IdentifiedOnlyNative => summary.identified_only_native += 1,
                CpiCalleeStatus::NotAllowed => summary.not_allowed += 1,
            }
        }
        summary
    }

    /// Dry-run every pre-dispatch check of a top-level invoke —
    /// coverage/allowlist/executor existence, strict program
    /// account (when enabled), signer-seed caps and canonical PDA
    /// derivation under the caller id, account-in-caller, writable
    /// and signer privilege ceiling, and shared-budget
    /// affordability — without charging, dispatching, or mutating
    /// account/return-data state. Native instruction shape is
    /// also gated here for native adapters, so a preflight pass
    /// means dispatch would reach the adapter/system program
    /// (whose own failure remains possible). Advisory: invoke
    /// rechecks everything against live state.
    pub fn preflight_invoke(
        &self,
        caller: &CpiFrame,
        instruction: &CpiInstruction,
        signer_seeds: &CpiSignerSeeds,
        budget: &SharedComputeBudget,
    ) -> Result<CpiPreflight, SbpfError> {
        if !self.stack.is_empty() {
            return Err(SbpfError::CpiMalformedInstruction(
                "preflight is a top-level check; nested invoke rechecks in context",
            ));
        }
        let depth = 1usize;
        if depth > self.max_depth {
            return Err(SbpfError::CpiDepthExceeded {
                max_depth: self.max_depth,
                depth,
            });
        }
        // Self-CPI is canonical within the depth limit.
        let coverage = self.callee_coverage(&instruction.program_id);
        if !coverage.allowlisted {
            return Err(SbpfError::CpiProgramNotAllowed {
                program_id: instruction.program_id,
            });
        }
        self.check_program_account_binding(&instruction.program_id)?;
        if !coverage.status.dispatchable() {
            return Err(SbpfError::CpiProgramUnsupported {
                program_id: instruction.program_id,
            });
        }
        let summary = signer_seed_summary(signer_seeds)?;
        let merged = merged_cpi_metas(&instruction.accounts);
        for meta in &merged {
            let held = caller
                .accounts
                .iter()
                .find(|m| m.id == meta.id)
                .ok_or(SbpfError::CpiAccountNotInCaller { account: meta.id })?;
            // First escalating account in instruction order is
            // reported; signer escalation with no seeds to derive
            // is decidable here without hashing.
            let signer_escalation = meta.is_signer && !held.is_signer;
            let writable_escalation = meta.is_writable && !held.is_writable;
            if writable_escalation || (signer_escalation && signer_seeds.is_empty()) {
                return Err(SbpfError::CpiPrivilegeEscalation {
                    account: meta.id,
                    // Seeds may grant signer; writable never.
                    signer: signer_escalation && signer_seeds.is_empty(),
                    writable: writable_escalation,
                });
            }
        }
        let compute_cost = instruction
            .compute_cost()?
            .checked_add(summary.derivation_cost)
            .and_then(|c| c.checked_add(self.snapshot_cost(merged.iter().map(|m| m.id))))
            .ok_or(SbpfError::AddressOverflow)?;
        if budget.remaining() < compute_cost {
            return Err(SbpfError::CpiComputeBudgetExceeded {
                limit: budget.limit(),
                used: budget.used(),
                cost: compute_cost,
            });
        }
        let pda_signers = derive_pda_signers(&caller.program_id, signer_seeds)?;
        for meta in &merged {
            let held = caller
                .accounts
                .iter()
                .find(|m| m.id == meta.id)
                .expect("checked above");
            if meta.is_signer && !held.is_signer && !pda_signers.contains(&meta.id) {
                return Err(SbpfError::CpiPrivilegeEscalation {
                    account: meta.id,
                    signer: true,
                    writable: false,
                });
            }
        }
        if coverage.kind == Some(CpiCalleeKind::NativeAdapter) {
            let allow_shape_only = self.shape_only_native.contains(&instruction.program_id);
            // Gate the exact merged-duplicate view dispatch gates:
            // positional native checks (lookup-table create reads
            // accounts[0]/[1]) must not see raw duplicate positions
            // here and merged positions at dispatch, or preflight
            // and invoke would disagree on the same instruction.
            let merged_instruction = CpiInstruction {
                program_id: instruction.program_id,
                accounts: merged.clone(),
                data: instruction.data.clone(),
            };
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                validate_native_cpi_instruction(
                    &merged_instruction,
                    &merged_instruction.accounts,
                    allow_shape_only,
                    &self.accounts,
                )
            }))
            .unwrap_or(Err(SbpfError::HandlerPanicked))?;
        }
        Ok(CpiPreflight {
            coverage,
            compute_cost,
            signer_seeds: summary,
            pda_signers,
            depth,
        })
    }

    /// Engine with strict program-account binding required from
    /// construction (validator-path default): presence,
    /// owner class, and executable mark for non-native programs
    /// (see [`CpiEngine::set_require_program_account`]).
    pub fn new_strict(
        accounts: crate::system_program::AccountMap,
        max_depth: usize,
    ) -> Result<Self, SbpfError> {
        let mut engine = Self::new(accounts, max_depth)?;
        engine.require_program_account = true;
        Ok(engine)
    }
    pub fn accounts(&self) -> &crate::system_program::AccountMap {
        &self.accounts
    }
    pub fn account(&self, id: &CpiAccountId) -> Option<&crate::system_program::Account> {
        self.accounts.get(id)
    }
    /// Host-side account setup between invokes (not a guest path).
    /// Account data is capped at the canonical maximum
    /// an oversized account is rejected, not stored.
    pub fn insert_account(
        &mut self,
        id: CpiAccountId,
        account: crate::system_program::Account,
    ) -> Result<(), SbpfError> {
        if account.data.len() as u64 > crate::system_program::MAX_PERMITTED_DATA_LENGTH {
            return Err(SbpfError::CpiArgumentTooLarge {
                what: "account_data",
                len: account.data.len() as u64,
                max: crate::system_program::MAX_PERMITTED_DATA_LENGTH,
            });
        }
        self.accounts.insert(id, account);
        Ok(())
    }
    /// Bytes of existing account data a rollback snapshot of `ids`
    /// would clone, priced at [`CPI_COST_PER_SNAPSHOT_BYTE`]
    /// Duplicate ids count once.
    fn snapshot_cost(&self, ids: impl Iterator<Item = CpiAccountId>) -> u64 {
        let unique: std::collections::BTreeSet<CpiAccountId> = ids.collect();
        unique
            .iter()
            .filter_map(|id| self.accounts.get(id))
            .map(|account| account.data.len() as u64)
            .sum::<u64>()
            .saturating_mul(CPI_COST_PER_SNAPSHOT_BYTE)
    }
    /// Invokes that passed validation and were charged + dispatched.
    pub fn dispatched_invokes(&self) -> u64 {
        self.dispatched_invokes
    }
    /// Programs currently on the invoke stack, root first. Empty
    /// between top-level invokes.
    pub fn active_programs(&self) -> &[CpiAccountId] {
        &self.stack
    }
    /// Current return-data slot: the most recent setter's program id
    /// and bytes, if any. Cleared just before each dispatch and
    /// restored with account state when a dispatch fails.
    pub fn return_data(&self) -> Option<(&[u8; 32], &[u8])> {
        self.return_data
            .as_ref()
            .map(|(program_id, data)| (program_id, data.as_slice()))
    }
    /// Host-side return-data setup (e.g. modelling a previous callee
    /// before a guest reads it). Rejects data over
    /// [`MAX_RETURN_DATA`]; never truncates.
    pub fn seed_return_data(&mut self, program_id: [u8; 32], data: &[u8]) -> Result<(), SbpfError> {
        store_return_data(&mut self.return_data, program_id, data)
    }
    /// Host-side return-data clear between invokes.
    pub fn clear_return_data(&mut self) {
        self.return_data = None;
    }

    /// Top-level invoke from the root caller frame, with no signer
    /// seeds. See [`CpiEngine::invoke_signed`] for check order and
    /// rollback semantics.
    pub fn invoke(
        &mut self,
        caller: &CpiFrame,
        instruction: &CpiInstruction,
        budget: &mut SharedComputeBudget,
    ) -> Result<CpiOutcome, SbpfError> {
        self.invoke_signed(caller, instruction, &Vec::new(), budget)
    }

    /// Top-level invoke from the root caller frame with PDA
    /// signer seeds. Seeds are derived under the caller frame's
    /// program id only; they can grant signer (never writable) for
    /// the caller's own PDAs, and every account must still be
    /// held by the caller frame.
    ///
    /// Check order (deterministic, pinned by tests): depth,
    /// allowlist, executor existence, signer-seed caps
    /// and derivation, account-in-caller, privilege ceiling,
    /// shared-budget charge (invoke cost plus seed derivation),
    /// return-data clear, dispatch. Validation and budget failures
    /// charge nothing and change nothing, return data included (the
    /// guest still paid the interpreter's per-syscall quote); a
    /// dispatched invoke that fails rolls account state and return
    /// data back but keeps its charge.
    pub fn invoke_signed(
        &mut self,
        caller: &CpiFrame,
        instruction: &CpiInstruction,
        signer_seeds: &CpiSignerSeeds,
        budget: &mut SharedComputeBudget,
    ) -> Result<CpiOutcome, SbpfError> {
        if !self.stack.is_empty() {
            return Err(SbpfError::CpiMalformedInstruction(
                "nested invoke must go through CpiCallContext",
            ));
        }
        self.invoke_abort = None;
        self.stack.push(caller.program_id());
        // A panic anywhere in dispatch must not leave the root
        // caller on the stack poisoning the engine.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.invoke_inner(caller, instruction, signer_seeds, budget)
        }))
        .unwrap_or(Err(SbpfError::CpiExecutorPanicked {
            program_id: instruction.program_id,
        }));
        self.stack.clear();
        self.invoke_abort = None;
        result
    }

    /// Nested-failure abort recording wrapper: a
    /// failure below the top level poisons the whole top-level
    /// invoke even if an executor catches it and returns Ok.
    fn invoke_inner(
        &mut self,
        caller: &CpiFrame,
        instruction: &CpiInstruction,
        signer_seeds: &CpiSignerSeeds,
        budget: &mut SharedComputeBudget,
    ) -> Result<CpiOutcome, SbpfError> {
        let nested = self.stack.len() > 1;
        let result = self.invoke_inner_impl(caller, instruction, signer_seeds, budget);
        if nested
            && let Err(error) = &result
            && self.invoke_abort.is_none()
        {
            self.invoke_abort = Some(error.clone());
        }
        result
    }

    fn invoke_inner_impl(
        &mut self,
        caller: &CpiFrame,
        instruction: &CpiInstruction,
        signer_seeds: &CpiSignerSeeds,
        budget: &mut SharedComputeBudget,
    ) -> Result<CpiOutcome, SbpfError> {
        // Stack holds root..=current caller, so its length is this
        // invoke's nesting level (root invoking = level 1).
        let depth = self.stack.len();
        if depth > self.max_depth {
            return Err(SbpfError::CpiDepthExceeded {
                max_depth: self.max_depth,
                depth,
            });
        }
        // Self-CPI / cycles are canonical within the depth limit
        // above; there is no reentrancy ban.
        if !self.allowlist.contains(&instruction.program_id) {
            return Err(SbpfError::CpiProgramNotAllowed {
                program_id: instruction.program_id,
            });
        }
        self.check_program_account_binding(&instruction.program_id)?;
        let is_system = instruction.program_id == crate::system_program::SYSTEM_PROGRAM_ID;
        let executor = self.executors.get(&instruction.program_id).copied();
        let callee_kind = if is_system {
            CpiCalleeKind::SystemNative
        } else {
            executor
                .map(|(kind, _)| kind)
                .unwrap_or(CpiCalleeKind::ModelExecutor)
        };
        if !is_system && executor.is_none() {
            return Err(SbpfError::CpiProgramUnsupported {
                program_id: instruction.program_id,
            });
        }
        // Cheap checks and affordability before any hashing;
        // derivation cost is charged before deriving and kept when
        // derivation or the signer-privilege check then fails, so a
        // failing invoke still consumes the shared pool for the host
        // work it caused. Cheap failures (not-in-caller, writable
        // escalation, caps, unaffordable) charge nothing.
        validate_signer_seed_caps(signer_seeds)?;
        let merged = merged_cpi_metas(&instruction.accounts);
        for meta in &merged {
            let held = caller
                .accounts
                .iter()
                .find(|m| m.id == meta.id)
                .ok_or(SbpfError::CpiAccountNotInCaller { account: meta.id })?;
            // First escalating account in instruction order is
            // reported; signer escalation with no seeds to derive
            // is decidable here without hashing.
            let signer_escalation = meta.is_signer && !held.is_signer;
            let writable_escalation = meta.is_writable && !held.is_writable;
            if writable_escalation || (signer_escalation && signer_seeds.is_empty()) {
                return Err(SbpfError::CpiPrivilegeEscalation {
                    account: meta.id,
                    // Seeds may grant signer; writable never.
                    signer: signer_escalation && signer_seeds.is_empty(),
                    writable: writable_escalation,
                });
            }
        }
        let derivation_cost = signer_seeds_cost(signer_seeds)?;
        // Snapshot cloning is priced before it happens, so
        // affordability rejects amplification pre-clone.
        let cost = instruction
            .compute_cost()?
            .checked_add(derivation_cost)
            .and_then(|c| c.checked_add(self.snapshot_cost(merged.iter().map(|m| m.id))))
            .ok_or(SbpfError::AddressOverflow)?;
        if budget.remaining() < cost {
            return Err(SbpfError::CpiComputeBudgetExceeded {
                limit: budget.limit(),
                used: budget.used(),
                cost,
            });
        }
        budget.charge(derivation_cost)?;
        // Signer seeds derive under the caller program's id only
        // (host frame, never guest-supplied).
        let pda_signers = derive_pda_signers(&caller.program_id, signer_seeds)?;
        for meta in &merged {
            let held = caller
                .accounts
                .iter()
                .find(|m| m.id == meta.id)
                .expect("checked above");
            if meta.is_signer && !held.is_signer && !pda_signers.contains(&meta.id) {
                return Err(SbpfError::CpiPrivilegeEscalation {
                    account: meta.id,
                    signer: true,
                    writable: false,
                });
            }
        }
        budget.charge(cost - derivation_cost)?;
        self.dispatched_invokes = self.dispatched_invokes.saturating_add(1);
        // Atomicity: snapshot accounts and return data, clear return
        // data for the callee, dispatch, roll both back on any
        // failure (including a nested success followed by an outer
        // failure). The charge above is not refunded. Clearing only
        // after validation and charging means a rejected invoke
        // leaves the caller's return data untouched.
        // Snapshot only the accounts this invoke can touch (its
        // metas; nested invokes snapshot their own subsets), not
        // the whole map. Executors cannot mutate
        // accounts except through nested invokes, and system
        // dispatch only writes its metas, so this is sufficient.
        let snapshot: Vec<(CpiAccountId, Option<crate::system_program::Account>)> = merged
            .iter()
            .map(|m| (m.id, self.accounts.get(&m.id).cloned()))
            .collect();
        let return_data_snapshot = self.return_data.take();
        self.stack.push(instruction.program_id);
        let mut dispatched = if is_system {
            // Same panic boundary as model executors:
            // a panicking system dispatch rolls back and leaves the
            // invoke stack clean instead of poisoning the engine.
            let program_id = instruction.program_id;
            // Positional metas, each carrying the merged privilege
            // union for its account (duplicate merging).
            let positional: Vec<CpiAccountMeta> = instruction
                .accounts
                .iter()
                .map(|meta| {
                    *merged
                        .iter()
                        .find(|m| m.id == meta.id)
                        .expect("merged covers every meta")
                })
                .collect();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::system_program::apply_data(
                    &mut self.accounts,
                    &positional,
                    &instruction.data,
                    &self.system_context,
                )
                .map(|_| ())
                .map_err(SbpfError::CpiSystemProgramError)
            }))
            .unwrap_or(Err(SbpfError::CpiExecutorPanicked { program_id }))
        } else {
            let allow_shape_only = self.shape_only_native.contains(&instruction.program_id);
            let frame = CpiFrame {
                program_id: instruction.program_id,
                accounts: merged.clone(),
            };
            let mut ctx = CpiCallContext {
                engine: self,
                budget,
                frame,
                kind: callee_kind,
            };
            // executor is Some here (checked above); stay panic-free.
            // A panicking executor (host code reacting to guest-shaped
            // input) must not unwind through the engine leaving the
            // stack pushed and state half-applied: catch it and let
            // the normal dispatched-failure rollback below run.
            // Executor observes the same merged-duplicate
            // view as its frame (positional system dispatch keeps
            // raw positions with merged privileges, above).
            let merged_instruction = CpiInstruction {
                program_id: instruction.program_id,
                accounts: merged.clone(),
                data: instruction.data.clone(),
            };
            match executor {
                Some((kind, f)) => {
                    let program_id = instruction.program_id;
                    // Native adapters never observe malformed native
                    // data: strict shape gate inside dispatch, so
                    // failure keeps the charge and rolls back like
                    // any dispatched failure. The gate itself runs
                    // inside the panic boundary, so a
                    // gate panic rolls back snapshot + return data
                    // exactly like an executor panic.
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        if kind == CpiCalleeKind::NativeAdapter {
                            validate_native_cpi_instruction(
                                &merged_instruction,
                                &merged_instruction.accounts,
                                allow_shape_only,
                                &ctx.engine.accounts,
                            )?;
                        }
                        f(&mut ctx, &merged_instruction)
                    }))
                    .unwrap_or(Err(SbpfError::CpiExecutorPanicked { program_id }))
                }
                None => Err(SbpfError::CpiProgramUnsupported {
                    program_id: instruction.program_id,
                }),
            }
        };
        self.stack.pop();
        // A nested invoke failed and an executor caught it:
        // canonical CPI failure aborts the transaction, so
        // this dispatch fails and rolls back regardless.
        if dispatched.is_ok()
            && let Some(abort) = &self.invoke_abort
        {
            dispatched = Err(abort.clone());
        }
        // Conservation guard: total lamports over merged
        // accounts must be unchanged by dispatch (system, nested,
        // and checked adapter writes alike).
        if dispatched.is_ok() {
            let before: u128 = snapshot
                .iter()
                .map(|(_, prior)| u128::from(prior.as_ref().map_or(0, |a| a.lamports)))
                .sum();
            let after: u128 = merged
                .iter()
                .map(|m| u128::from(self.accounts.get(&m.id).map_or(0, |a| a.lamports)))
                .sum();
            if before != after {
                dispatched = Err(SbpfError::CpiLamportConservationViolated { before, after });
            }
        }
        if dispatched.is_ok() {
            // Zero-lamport purge (narrowed): only
            // an account that held lamports before dispatch, is
            // writable in the merged view, and was drained to zero
            // is purged. Pre-existing zero-lamport accounts,
            // read-only mentions, and just-allocated zero-lamport
            // accounts (allocate-then-fund) are preserved.
            for meta in &merged {
                let drained = meta.is_writable
                    && snapshot.iter().any(|(id, prior)| {
                        *id == meta.id && prior.as_ref().is_some_and(|a| a.lamports > 0)
                    })
                    && self
                        .accounts
                        .get(&meta.id)
                        .is_some_and(|account| account.lamports == 0);
                if drained {
                    self.accounts.remove(&meta.id);
                }
            }
        }
        // State-effect label, computed before snapshot moves
        // into rollback. Purge of a drained account counts changed.
        let state_effect = if snapshot
            .iter()
            .any(|(id, prior)| self.accounts.get(id) != prior.as_ref())
        {
            CpiStateEffect::StateChanged
        } else {
            CpiStateEffect::NoStateEffectObserved
        };
        if dispatched.is_err() {
            for (id, prior) in snapshot {
                match prior {
                    Some(account) => {
                        self.accounts.insert(id, account);
                    }
                    None => {
                        self.accounts.remove(&id);
                    }
                }
            }
            self.return_data = return_data_snapshot;
        }
        dispatched?;
        Ok(CpiOutcome {
            program_id: instruction.program_id,
            depth,
            compute_charged: cost,
            callee_kind,
            return_data: self
                .return_data
                .as_ref()
                .map(|(setter, data)| (*setter, data.len())),
            state_effect,
        })
    }
}

fn cpi_read_u64(bytes: &[u8], off: usize) -> u64 {
    let mut buf = [0u8; 8];
    if let Some(slice) = bytes.get(off..off + 8) {
        buf.copy_from_slice(slice);
    }
    u64::from_le_bytes(buf)
}

fn cpi_read_bool(bytes: &[u8], off: usize) -> Result<bool, SbpfError> {
    match bytes.get(off) {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(SbpfError::CpiMalformedInstruction(
            "flag byte is not 0 or 1",
        )),
    }
}

fn cpi_read_pubkey(memory: &Memory, ptr: u64) -> Result<CpiAccountId, SbpfError> {
    let raw = memory.read_guest(ptr, 32)?;
    let mut id = [0u8; 32];
    id.copy_from_slice(&raw);
    Ok(id)
}

/// One parsed invoke boundary: the instruction plus its signer seeds
/// (empty when the guest supplied none). Parsing grants no privilege;
/// [`CpiEngine::invoke_signed`] decides privilege from the host
/// caller frame and seeds derived under the caller program's id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCpiInvoke {
    pub instruction: CpiInstruction,
    pub signer_seeds: CpiSignerSeeds,
    /// C-ABI account-info buffer pointers for optional write-back;
    /// `None` for the Rust ABI (its layout words are never
    /// dereferenced in this subset).
    pub account_info_buffers: Option<Vec<ParsedAccountInfo>>,
    /// Guest ranges write-back must never overwrite:
    /// the instruction struct, program-id/meta/key buffers,
    /// instruction data, account-info array, and signer-seed
    /// descriptors/bytes, as `(addr, len)` captured at parse time.
    pub protected_ranges: Vec<(u64, u64)>,
}

/// Guest buffers named by one C `SolAccountInfo`, captured at parse
/// time for optional post-invoke write-back. Pointers are validated
/// again at write-back; parsing grants no privilege.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedAccountInfo {
    pub key: CpiAccountId,
    /// Address of the key buffer (protected from write-back).
    pub key_ptr: u64,
    pub lamports_ptr: u64,
    pub data_ptr: u64,
    /// The C `data_len` field value at parse time (original length;
    /// guest capacity is this plus the 10,240-byte realloc reserve).
    pub data_capacity: u64,
    pub owner_ptr: u64,
    /// Address of the `SolAccountInfo` struct itself, so write-back
    /// can update its `data_len` field (offset 16).
    pub info_ptr: u64,
}

/// Cap-check the account-infos count register before its array is read.
fn check_account_infos_len(len: u64) -> Result<usize, SbpfError> {
    if len > MAX_CPI_ACCOUNT_INFOS as u64 {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "account_infos",
            len,
            max: MAX_CPI_ACCOUNT_INFOS as u64,
        });
    }
    Ok(len as usize)
}

/// Cap-check instruction account/data lengths before their arrays are
/// read (array pointers may be dead when a cap fires).
fn check_instruction_lens(account_len: u64, data_len: u64) -> Result<(), SbpfError> {
    if account_len > MAX_CPI_ACCOUNTS as u64 {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "accounts",
            len: account_len,
            max: MAX_CPI_ACCOUNTS as u64,
        });
    }
    if data_len > MAX_CPI_DATA_LEN as u64 {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "data",
            len: data_len,
            max: MAX_CPI_DATA_LEN as u64,
        });
    }
    Ok(())
}

/// Structural account-info key validation shared by both ABIs: no
/// duplicate keys, every instruction account present. Flags were
/// already checked as strict 0/1 bytes by the caller and are never
/// trusted for privilege.
fn check_account_info_keys(
    accounts: &[CpiAccountMeta],
    info_keys: &[CpiAccountId],
) -> Result<(), SbpfError> {
    for (i, key) in info_keys.iter().enumerate() {
        if info_keys[..i].contains(key) {
            return Err(SbpfError::CpiMalformedInstruction(
                "duplicate account in account_infos",
            ));
        }
    }
    for meta in accounts {
        if !info_keys.contains(&meta.id) {
            return Err(SbpfError::CpiMalformedInstruction(
                "instruction account missing from account_infos",
            ));
        }
    }
    Ok(())
}

/// Parse signer seeds from guest memory. The C `SolSignerSeeds` /
/// `SolSignerSeed` structs and the Rust `&[&[&[u8]]]` slice
/// descriptors are byte-identical (ptr, len) pairs, so this one
/// parser serves both ABIs: `count` outer descriptors at `ptr`, each
/// naming an inner descriptor array, each inner descriptor naming
/// seed bytes. Every count/length is cap-checked before the array it
/// sizes is read or allocated against (<= [`MAX_CPI_SIGNERS`]
/// signers, <= [`MAX_PDA_SEEDS`] seeds each, <= [`MAX_PDA_SEED_LEN`]
/// bytes per seed); zero-length arrays/seed bytes are never
/// dereferenced. Seed bytes are snapshotted, so later guest writes
/// cannot change what was parsed.
fn parse_signer_seeds(memory: &Memory, ptr: u64, count: u64) -> Result<CpiSignerSeeds, SbpfError> {
    Ok(parse_signer_seeds_with_ranges(memory, ptr, count)?.0)
}

/// As [`parse_signer_seeds`], also returning every guest range the
/// descriptors/seed bytes occupy (write-back protection).
fn parse_signer_seeds_with_ranges(
    memory: &Memory,
    ptr: u64,
    count: u64,
) -> Result<(CpiSignerSeeds, Vec<(u64, u64)>), SbpfError> {
    if count > MAX_CPI_SIGNERS as u64 {
        return Err(SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            len: count,
            max: MAX_CPI_SIGNERS as u64,
        });
    }
    let mut ranges = vec![(ptr, count * SOL_SIGNER_SEEDS_SIZE as u64)];
    let outer_raw = memory.read_guest(ptr, (count as usize) * SOL_SIGNER_SEEDS_SIZE)?;
    let mut signer_seeds = Vec::with_capacity(count as usize);
    for outer in outer_raw.as_chunks::<SOL_SIGNER_SEEDS_SIZE>().0 {
        let seeds_ptr = cpi_read_u64(outer, 0);
        let seeds_len = cpi_read_u64(outer, 8);
        ranges.push((
            seeds_ptr,
            seeds_len.saturating_mul(SOL_SIGNER_SEED_SIZE as u64),
        ));
        let (descriptors, _total) = pda_seed_descriptors(memory, seeds_ptr, seeds_len)?;
        for (seed_ptr, seed_len) in &descriptors {
            ranges.push((*seed_ptr, *seed_len));
        }
        signer_seeds.push(snapshot_seed_bytes(memory, &descriptors)?);
    }
    Ok((signer_seeds, ranges))
}

/// Parse the `sol_invoke_signed_c` boundary from guest memory,
/// including signer seeds.
///
/// Registers: r1 = `SolInstruction` ptr, r2 = account-infos ptr,
/// r3 = account-infos length, r4 = signer-seeds ptr, r5 = signer-seeds
/// length. Every pointer/length is cap-checked before allocation and
/// bounds/permission-checked against guest memory; zero-length buffers
/// are never dereferenced. Signer seeds are parsed and snapshotted
/// under the caps in [`parse_signer_seeds`]; parsing them grants
/// nothing — the engine derives PDA signers under the caller
/// program's id and applies the privilege ceiling.
///
/// Account-infos are parsed structurally (key pointer, strict 0/1 flag
/// bytes, no duplicate keys, every instruction account present) but
/// their signer/writable flags are guest-written and therefore NEVER
/// trusted for privilege; [`CpiEngine::invoke_signed`] decides
/// privilege from the host caller frame and signer seeds alone.
/// Lamports/data/owner pointers inside account-infos are not
/// dereferenced and callee changes are not written back into guest
/// memory in this subset.
pub fn parse_sol_invoke_signed_c_with_seeds(
    memory: &Memory,
    regs: &[u64; 11],
) -> Result<ParsedCpiInvoke, SbpfError> {
    let infos_len = check_account_infos_len(regs[3])?;
    let ix_raw = memory.read_guest(regs[1], SOL_INSTRUCTION_C_SIZE)?;
    let program_id_ptr = cpi_read_u64(&ix_raw, 0);
    let accounts_ptr = cpi_read_u64(&ix_raw, 8);
    let account_len = cpi_read_u64(&ix_raw, 16);
    let data_ptr = cpi_read_u64(&ix_raw, 24);
    let data_len = cpi_read_u64(&ix_raw, 32);
    check_instruction_lens(account_len, data_len)?;
    let mut protected_ranges: Vec<(u64, u64)> = vec![
        (regs[1], SOL_INSTRUCTION_C_SIZE as u64),
        (program_id_ptr, 32),
        (accounts_ptr, account_len * SOL_ACCOUNT_META_C_SIZE as u64),
        (data_ptr, data_len),
        (regs[2], infos_len as u64 * SOL_ACCOUNT_INFO_C_SIZE as u64),
    ];
    let program_id = cpi_read_pubkey(memory, program_id_ptr)?;
    let metas_raw = memory.read_guest(
        accounts_ptr,
        (account_len as usize) * SOL_ACCOUNT_META_C_SIZE,
    )?;
    let mut accounts = Vec::with_capacity(account_len as usize);
    for meta in metas_raw.as_chunks::<SOL_ACCOUNT_META_C_SIZE>().0 {
        let pubkey_ptr = cpi_read_u64(meta, 0);
        protected_ranges.push((pubkey_ptr, 32));
        let is_writable = cpi_read_bool(meta, 8)?;
        let is_signer = cpi_read_bool(meta, 9)?;
        accounts.push(CpiAccountMeta {
            id: cpi_read_pubkey(memory, pubkey_ptr)?,
            is_signer,
            is_writable,
        });
    }
    let data = memory.read_guest(data_ptr, data_len as usize)?;
    // Structural account-info validation only (see doc: flags untrusted).
    let infos_raw = memory.read_guest(regs[2], infos_len * SOL_ACCOUNT_INFO_C_SIZE)?;
    let mut info_keys: Vec<CpiAccountId> = Vec::with_capacity(infos_len);
    let mut buffers: Vec<ParsedAccountInfo> = Vec::with_capacity(infos_len);
    for (info_index, info) in infos_raw
        .as_chunks::<SOL_ACCOUNT_INFO_C_SIZE>()
        .0
        .iter()
        .enumerate()
    {
        let key_ptr = cpi_read_u64(info, 0);
        protected_ranges.push((key_ptr, 32));
        let key = cpi_read_pubkey(memory, key_ptr)?;
        cpi_read_bool(info, 48)?; // is_signer
        cpi_read_bool(info, 49)?; // is_writable
        cpi_read_bool(info, 50)?; // executable
        info_keys.push(key);
        buffers.push(ParsedAccountInfo {
            key,
            key_ptr,
            lamports_ptr: cpi_read_u64(info, 8),
            data_ptr: cpi_read_u64(info, 24),
            data_capacity: cpi_read_u64(info, 16),
            owner_ptr: cpi_read_u64(info, 32),
            info_ptr: regs[2] + (info_index * SOL_ACCOUNT_INFO_C_SIZE) as u64,
        });
    }
    check_account_info_keys(&accounts, &info_keys)?;
    let (signer_seeds, seed_ranges) = parse_signer_seeds_with_ranges(memory, regs[4], regs[5])?;
    protected_ranges.extend(seed_ranges);
    Ok(ParsedCpiInvoke {
        instruction: CpiInstruction::new(program_id, accounts, data)?,
        signer_seeds,
        account_info_buffers: Some(buffers),
        protected_ranges,
    })
}

/// No-seeds convenience parser for the `sol_invoke_signed_c`
/// boundary: identical to [`parse_sol_invoke_signed_c_with_seeds`]
/// when r5 = 0, and rejects supplied signer seeds with
/// `CpiSignerSeedsUnsupported` before the seeds pointer is touched,
/// rather than silently discarding signer intent.
pub fn parse_sol_invoke_signed_c(
    memory: &Memory,
    regs: &[u64; 11],
) -> Result<CpiInstruction, SbpfError> {
    if regs[5] > 0 {
        return Err(SbpfError::CpiSignerSeedsUnsupported);
    }
    Ok(parse_sol_invoke_signed_c_with_seeds(memory, regs)?.instruction)
}

/// Parse the `sol_invoke_signed_rust` boundary from guest memory:
/// the Rust stable-layout serialization subset.
///
/// Registers: r1 = `StableInstruction` ptr, r2 = account-infos ptr,
/// r3 = account-infos length, r4 = signer-seeds ptr, r5 = signer-seeds
/// length. Layout (offsets as pinned by the upstream
/// `check_type_assumptions` layout checks; if a future upstream
/// `AccountInfo` gains a field, this parser needs a new version —
/// unknown layouts are never guessed): `StableInstruction` is 80
/// bytes — accounts
/// StableVec (ptr, cap, len) at 0, data StableVec (ptr, cap, len) at
/// 24, program_id inline at 48; each `AccountMeta` is 34 bytes —
/// pubkey inline, is_signer byte at 32, is_writable byte at 33 (flag
/// order reversed versus the C ABI); each `AccountInfo` is 48 bytes —
/// key ptr at 0, lamports/data/owner/rent_epoch words at 8/16/24/32,
/// is_signer/is_writable/executable bytes at 40/41/42. Signer seeds
/// (`&[&[&[u8]]]`) share the C descriptor layout; see
/// [`parse_signer_seeds`].
///
/// Strictness: every length is cap-checked before the array it sizes
/// is read; a StableVec cap smaller than its len is malformed (cap
/// is never allocated against, and a larger cap is accepted);
/// flag bytes must be exactly 0 or 1; duplicate instruction accounts,
/// duplicate account-info keys, and instruction accounts missing from
/// account-infos are rejected. Account-info flags are guest-written
/// and NEVER trusted for privilege, and the lamports/data/owner
/// words are not dereferenced (canonical translation does follow
/// them; here callee changes land in the engine account map and are
/// not written back into guest memory, exactly as in the C subset).
/// No alignment is required for any guest pointer in this subset,
/// matching the C parser.
pub fn parse_sol_invoke_signed_rust(
    memory: &Memory,
    regs: &[u64; 11],
) -> Result<ParsedCpiInvoke, SbpfError> {
    let infos_len = check_account_infos_len(regs[3])?;
    let ix_raw = memory.read_guest(regs[1], SOL_INSTRUCTION_RUST_SIZE)?;
    let accounts_ptr = cpi_read_u64(&ix_raw, 0);
    let accounts_cap = cpi_read_u64(&ix_raw, 8);
    let account_len = cpi_read_u64(&ix_raw, 16);
    let data_ptr = cpi_read_u64(&ix_raw, 24);
    let data_cap = cpi_read_u64(&ix_raw, 32);
    let data_len = cpi_read_u64(&ix_raw, 40);
    let mut program_id = [0u8; 32];
    program_id.copy_from_slice(&ix_raw[48..80]);
    check_instruction_lens(account_len, data_len)?;
    if accounts_cap < account_len || data_cap < data_len {
        return Err(SbpfError::CpiMalformedInstruction(
            "StableVec capacity smaller than length",
        ));
    }
    let metas_raw = memory.read_guest(
        accounts_ptr,
        (account_len as usize) * SOL_ACCOUNT_META_RUST_SIZE,
    )?;
    let mut accounts = Vec::with_capacity(account_len as usize);
    for meta in metas_raw.as_chunks::<SOL_ACCOUNT_META_RUST_SIZE>().0 {
        let mut id = [0u8; 32];
        id.copy_from_slice(&meta[0..32]);
        accounts.push(CpiAccountMeta {
            id,
            is_signer: cpi_read_bool(meta, 32)?,
            is_writable: cpi_read_bool(meta, 33)?,
        });
    }
    let data = memory.read_guest(data_ptr, data_len as usize)?;
    // Structural account-info validation only (see doc: flags untrusted).
    let infos_raw = memory.read_guest(regs[2], infos_len * SOL_ACCOUNT_INFO_RUST_SIZE)?;
    let mut info_keys: Vec<CpiAccountId> = Vec::with_capacity(infos_len);
    for info in infos_raw.as_chunks::<SOL_ACCOUNT_INFO_RUST_SIZE>().0 {
        let key = cpi_read_pubkey(memory, cpi_read_u64(info, 0))?;
        cpi_read_bool(info, 40)?; // is_signer
        cpi_read_bool(info, 41)?; // is_writable
        cpi_read_bool(info, 42)?; // executable
        info_keys.push(key);
    }
    check_account_info_keys(&accounts, &info_keys)?;
    let signer_seeds = parse_signer_seeds(memory, regs[4], regs[5])?;
    Ok(ParsedCpiInvoke {
        instruction: CpiInstruction::new(program_id, accounts, data)?,
        signer_seeds,
        account_info_buffers: None,
        protected_ranges: Vec::new(),
    })
}

/// Write callee account state back into C-ABI guest account-info
/// buffers (lamports, data, owner) after a successful invoke.
/// Every buffer is validated writable and capacity-checked before
/// any write, so a rejected write-back writes nothing; an account
/// that grew past its guest capacity, or is absent from the engine
/// map, is an explicit error, never a truncation.
///
/// Guest-pointer hardening: only merged-writable
/// instruction accounts are written (a readonly account's record
/// can never be forged through write-back); no write may overlap
/// the parse-time protected ranges (instruction/metas/keys/data/
/// account-info array/signer seeds — the sole exception is the
/// account's own `data_len` field inside its info struct); and no
/// write may alias any account-info buffer range (key, lamports,
/// data+reserve, owner, info struct) except its own exact field.
/// The engine account map remains the source of truth: a host must
/// commit from it, never by diffing guest buffers write-back
/// touched.
pub fn write_back_account_infos(
    memory: &mut Memory,
    parsed: &ParsedCpiInvoke,
    engine: &CpiEngine,
    outcome: &CpiOutcome,
) -> Result<(), SbpfError> {
    // Bound to a successful invoke of this exact instruction;
    // absent accounts are read as purged only under that token.
    if outcome.program_id != parsed.instruction.program_id() {
        return Err(SbpfError::CpiWriteBackFailed(
            "write-back outcome does not match parsed instruction program",
        ));
    }
    let buffers = parsed
        .account_info_buffers
        .as_ref()
        .ok_or(SbpfError::CpiWriteBackFailed(
            "write-back requires the C ABI account-info layout",
        ))?;
    // Allocation-amplification guard: plan every write as a
    // (ptr, len) range first and run ALL overlap / protected /
    // claimed-field checks on ranges before materializing any
    // bytes. Materializing first would let many writable accounts
    // claiming a 10 MiB capacity at one aliased guest buffer force
    // hundreds of MiB of zero-tail allocation before the overlap
    // check rejected them. After the checks, writes are pairwise
    // non-overlapping and each lies inside one guest region, so
    // total materialized bytes are bounded by guest memory size.
    enum WriteKind {
        Small(Vec<u8>),
        /// Account data plus zero tail up to the original capacity.
        Data,
    }
    struct PlannedWrite {
        ptr: u64,
        len: usize,
        key: CpiAccountId,
        /// 0 lamports, 1 info-struct field, 2 data, 3 owner.
        field: u8,
        kind: WriteKind,
    }
    let mut writes: Vec<PlannedWrite> = Vec::new();
    for meta in merged_cpi_metas(parsed.instruction.accounts()) {
        if !meta.is_writable {
            continue;
        }
        let info =
            buffers
                .iter()
                .find(|b| b.key == meta.id)
                .ok_or(SbpfError::CpiWriteBackFailed(
                    "instruction account missing from account_infos",
                ))?;
        // Absent = purged zero-lamport account: write back
        // zero lamports / zero data length, leave owner untouched.
        let purged = crate::system_program::Account {
            lamports: 0,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 0,
        };
        let account = engine.account(&meta.id).unwrap_or(&purged);
        // data_capacity holds the original data_len; capacity is
        // that plus the canonical realloc reserve, capped at the
        // permitted account data length.
        if info.data_capacity > 10 * 1024 * 1024
            || account.data.len() as u64 > info.data_capacity.saturating_add(10_240)
            || account.data.len() as u64 > crate::system_program::MAX_PERMITTED_DATA_LENGTH
        {
            return Err(SbpfError::CpiWriteBackFailed(
                "account data exceeds guest buffer capacity",
            ));
        }
        let capacity = usize::try_from(info.data_capacity).map_err(|_| {
            SbpfError::CpiWriteBackFailed("account data exceeds guest buffer capacity")
        })?;
        let data_write_len = account.data.len().max(capacity);
        memory.validate_guest(info.lamports_ptr, 8, true)?;
        memory.validate_guest(info.data_ptr, data_write_len, true)?;
        memory.validate_guest(info.owner_ptr, 32, true)?;
        let data_len_ptr = info
            .info_ptr
            .checked_add(16)
            .ok_or(SbpfError::CpiWriteBackFailed(
                "account-info address overflow",
            ))?;
        memory.validate_guest(data_len_ptr, 8, true)?;
        writes.push(PlannedWrite {
            ptr: info.lamports_ptr,
            len: 8,
            key: meta.id,
            field: 0,
            kind: WriteKind::Small(account.lamports.to_le_bytes().to_vec()),
        });
        writes.push(PlannedWrite {
            ptr: data_len_ptr,
            len: 8,
            key: meta.id,
            field: 1,
            kind: WriteKind::Small((account.data.len() as u64).to_le_bytes().to_vec()),
        });
        // Zero the guest tail up to the original capacity
        // when data shrank (or account purged), and always write
        // owner (system owner for purged) instead of leaving stale.
        writes.push(PlannedWrite {
            ptr: info.data_ptr,
            len: data_write_len,
            key: meta.id,
            field: 2,
            kind: WriteKind::Data,
        });
        writes.push(PlannedWrite {
            ptr: info.owner_ptr,
            len: 32,
            key: meta.id,
            field: 3,
            kind: WriteKind::Small(account.owner.to_vec()),
        });
        // Rent_epoch (offset 40, canonical u64::MAX marker)
        // and signer/writable/executable flags (48/49/50, merged
        // view; executable from the binding marks / known
        // native definition, false for a purged account).
        let rent_ptr = info
            .info_ptr
            .checked_add(40)
            .ok_or(SbpfError::CpiWriteBackFailed(
                "account-info address overflow",
            ))?;
        memory.validate_guest(rent_ptr, 8, true)?;
        writes.push(PlannedWrite {
            ptr: rent_ptr,
            len: 8,
            key: meta.id,
            field: 1,
            kind: WriteKind::Small(u64::MAX.to_le_bytes().to_vec()),
        });
        let flags_ptr = info
            .info_ptr
            .checked_add(48)
            .ok_or(SbpfError::CpiWriteBackFailed(
                "account-info address overflow",
            ))?;
        memory.validate_guest(flags_ptr, 3, true)?;
        let executable =
            engine.account(&meta.id).is_some() && engine.is_program_executable(&meta.id);
        writes.push(PlannedWrite {
            ptr: flags_ptr,
            len: 3,
            key: meta.id,
            field: 1,
            kind: WriteKind::Small(vec![
                meta.is_signer as u8,
                meta.is_writable as u8,
                executable as u8,
            ]),
        });
    }
    // Guest-aliased write-back ranges are rejected, never
    // last-write-wins.
    for i in 0..writes.len() {
        for j in (i + 1)..writes.len() {
            if guest_ranges_overlap(writes[i].ptr, writes[i].len, writes[j].ptr, writes[j].len)? {
                return Err(SbpfError::CpiWriteBackFailed(
                    "overlapping account-info write-back buffers",
                ));
            }
        }
    }
    for write in &writes {
        let (ptr, len, key, field) = (write.ptr, write.len, &write.key, &write.field);
        // Protected parse-time ranges.
        for (range_ptr, range_len) in &parsed.protected_ranges {
            let range_len = usize::try_from(*range_len).unwrap_or(usize::MAX);
            if guest_ranges_overlap(ptr, len, *range_ptr, range_len)? {
                // Sole exception: this account's own data_len field.
                let own_data_len = *field == 1
                    && buffers.iter().any(|b| {
                        b.key == *key
                            && ptr >= b.info_ptr
                            && ptr < b.info_ptr + SOL_ACCOUNT_INFO_C_SIZE as u64
                    });
                if !own_data_len {
                    return Err(SbpfError::CpiWriteBackFailed(
                        "write-back buffer overlaps protected invoke buffers",
                    ));
                }
            }
        }
        // No aliasing another account-info field: a write may
        // touch only its own exact field range.
        for info in buffers {
            let claimed: [(u64, usize, u8); 5] = [
                (info.key_ptr, 32, 4),
                (info.lamports_ptr, 8, 0),
                (
                    info.data_ptr,
                    usize::try_from(
                        info.data_capacity
                            .saturating_add(10_240)
                            .min(crate::system_program::MAX_PERMITTED_DATA_LENGTH + 10_240),
                    )
                    .unwrap_or(usize::MAX),
                    2,
                ),
                (info.owner_ptr, 32, 3),
                (info.info_ptr, SOL_ACCOUNT_INFO_C_SIZE, 1),
            ];
            for (range_ptr, range_len, range_field) in claimed {
                if !guest_ranges_overlap(ptr, len, range_ptr, range_len)? {
                    continue;
                }
                let own_field = info.key == *key
                    && range_field == *field
                    && match field {
                        // data write starts at data_ptr, within the
                        // claimed data+reserve range.
                        2 => ptr == range_ptr,
                        // info-struct field write (data_len/rent/flags).
                        1 => {
                            ptr >= info.info_ptr
                                && ptr < info.info_ptr + SOL_ACCOUNT_INFO_C_SIZE as u64
                        }
                        _ => ptr == range_ptr && len == range_len,
                    };
                if !own_field {
                    return Err(SbpfError::CpiWriteBackFailed(
                        "write-back buffer aliases another account-info field",
                    ));
                }
            }
        }
    }
    // All range checks passed: only now materialize bytes (bounded
    // by non-overlapping guest memory, per the guard above).
    for write in writes {
        let bytes = match write.kind {
            WriteKind::Small(bytes) => bytes,
            WriteKind::Data => {
                let mut data = engine
                    .account(&write.key)
                    .map(|account| account.data.clone())
                    .unwrap_or_default();
                data.resize(write.len, 0);
                data
            }
        };
        memory.write_guest(write.ptr, &bytes)?;
    }
    Ok(())
}

/// Pre-run snapshot of the accounts a CPI frame can touch.
type TouchedAccounts = Vec<(CpiAccountId, Option<crate::system_program::Account>)>;

/// Opt-in syscall handler with the safe CPI subset enabled. Both
/// invoke ABIs parse (including signer seeds) and dispatch through
/// the engine under the host caller frame and shared budget.
/// `sol_set_return_data` / `sol_get_return_data` operate on the
/// engine's return-data slot, stamped with the caller frame's
/// program id, so a guest reads exactly what its callee set. All
/// other syscalls (logs, SHA-256, memory ops, clock, canonical
/// PDA derivation) delegate to [`BuiltinSyscalls`]; the inner handler's
/// own return-data slot is never used on this path.
/// The interpreter still charges its flat per-syscall quote
/// ([`CPI_INVOKE_BASE_COST`]) in its own metering; the shared pool is
/// charged the full invoke cost (base, per-account, per-data-byte,
/// account-space allocation, signer-seed derivation) per dispatch,
/// nested invokes included.
///
/// Run atomicity: when driven through
/// [`Program::run_with_syscalls`], a guest run is all-or-nothing.
/// Engine accounts and the return-data slot are snapshotted before
/// the run's first mutating syscall (invoke or set-return-data) and
/// restored if the guest then fails for any reason (abort, panic,
/// compute limit, bad memory, failed syscall), so a successful CPI
/// followed by a guest failure leaves no partial effects behind.
/// Compute already charged (shared pool and interpreter) and
/// captured logs are kept, matching failed-instruction charging.
/// Driving [`SyscallHandler::syscall`] directly, outside a run, has
/// no such rollback boundary.
#[derive(Debug)]
pub struct CpiSyscalls {
    inner: BuiltinSyscalls,
    engine: CpiEngine,
    budget: SharedComputeBudget,
    caller: CpiFrame,
    /// True between `begin_run`/`end_run` of a guest run.
    in_run: bool,
    /// Pre-run (touched accounts, return data), snapshotted lazily
    /// on the first mutating syscall of the run and restored on
    /// failure. Only caller-frame accounts can be touched by CPI
    /// below this frame, so only those are cloned.
    run_snapshot: Option<(TouchedAccounts, Option<ReturnData>)>,
    write_back: bool,
}

impl CpiSyscalls {
    pub fn new(caller: CpiFrame, engine: CpiEngine, budget: SharedComputeBudget) -> Self {
        CpiSyscalls {
            inner: BuiltinSyscalls::new(),
            engine,
            budget,
            caller,
            in_run: false,
            run_snapshot: None,
            write_back: false,
        }
    }
    pub fn with_clock(
        clock: ClockSysvar,
        caller: CpiFrame,
        engine: CpiEngine,
        budget: SharedComputeBudget,
    ) -> Self {
        CpiSyscalls {
            inner: BuiltinSyscalls::with_clock(clock),
            engine,
            budget,
            caller,
            in_run: false,
            run_snapshot: None,
            write_back: false,
        }
    }
    pub fn engine(&self) -> &CpiEngine {
        &self.engine
    }
    pub fn engine_mut(&mut self) -> &mut CpiEngine {
        &mut self.engine
    }
    pub fn budget(&self) -> SharedComputeBudget {
        self.budget
    }
    pub fn caller(&self) -> &CpiFrame {
        &self.caller
    }
    pub fn logs(&self) -> &[LogEntry] {
        self.inner.logs()
    }
    /// Current engine return-data slot (most recent setter), if any.
    pub fn return_data(&self) -> Option<(&[u8; 32], &[u8])> {
        self.engine.return_data()
    }

    /// Enable C-ABI account-info write-back after each successful
    /// invoke (see [`write_back_account_infos`]). Default off:
    /// callee changes land in the engine map only. When enabled, a
    /// write-back failure fails the syscall (and, inside a guest
    /// run, rolls the run back via run atomicity).
    pub fn set_write_back_account_infos(&mut self, enabled: bool) {
        self.write_back = enabled;
    }
    /// Delegate host sysvar setup to the inner handler.
    pub fn set_rent_sysvar(&mut self, rent: crate::rent_sysvar::RentSysvar) {
        self.inner.set_rent_sysvar(rent);
    }
    pub fn set_epoch_schedule(&mut self, schedule: EpochScheduleSysvar) {
        self.inner.set_epoch_schedule(schedule);
    }
    pub fn set_last_restart_slot(&mut self, slot: u64) {
        self.inner.set_last_restart_slot(slot);
    }
    pub fn set_epoch_rewards(&mut self, epoch_rewards: EpochRewardsSysvar) {
        self.inner.set_epoch_rewards(epoch_rewards);
    }
    /// Delegate Fees setup (deprecated `sol_get_fees_sysvar`) to
    /// the inner handler.
    pub fn set_fees_sysvar(&mut self, fees: FeesSysvar) {
        self.inner.set_fees_sysvar(fees);
    }
    /// Delegate SlotHashes setup (`sol_get_sysvar`) to the inner
    /// handler; cap/order checked there.
    pub fn set_slot_hashes(&mut self, entries: Vec<SlotHashEntry>) -> Result<(), SbpfError> {
        self.inner.set_slot_hashes(entries)
    }
    /// Delegate StakeHistory setup (`sol_get_sysvar`) to the inner
    /// handler; cap/order checked there.
    pub fn set_stake_history(&mut self, entries: Vec<StakeHistoryEntry>) -> Result<(), SbpfError> {
        self.inner.set_stake_history(entries)
    }
    /// Delegate epoch-stake setup (`sol_get_epoch_stake`) to the
    /// inner handler; caps/duplicates/overflow checked there.
    pub fn set_epoch_stakes(&mut self, stakes: Vec<([u8; 32], u64)>) -> Result<(), SbpfError> {
        self.inner.set_epoch_stakes(stakes)
    }
    /// Delegate processed-sibling setup to the inner handler
    /// (reverse processing order; caps checked there).
    pub fn set_processed_sibling_instructions(
        &mut self,
        siblings: Vec<ProcessedSiblingInstruction>,
    ) -> Result<(), SbpfError> {
        self.inner.set_processed_sibling_instructions(siblings)
    }
    /// Clear captured logs (handler reuse; engine/budget state is
    /// host-owned and deliberately not reset here).
    pub fn reset_transient_state(&mut self) {
        self.inner.reset_transient_state();
        self.engine.return_data = None;
        self.run_snapshot = None;
        // Budget charges and dispatched count are accounting, kept.
    }

    /// Snapshot caller-frame accounts + return data before the
    /// first mutating syscall of a guest run, so a later guest
    /// failure restores the pre-run state (run atomicity).
    /// Priced bytes of the pending run snapshot (0 once taken or
    /// outside a run): quoted to the interpreter before the first
    /// mutating syscall clones caller-frame account data.
    fn pending_run_snapshot_cost(&self) -> u64 {
        if self.in_run && self.run_snapshot.is_none() {
            self.engine
                .snapshot_cost(self.caller.accounts().iter().map(|m| m.id))
        } else {
            0
        }
    }

    fn snapshot_for_run(&mut self) {
        if self.in_run && self.run_snapshot.is_none() {
            let touched = self
                .caller
                .accounts()
                .iter()
                .map(|m| (m.id, self.engine.accounts.get(&m.id).cloned()))
                .collect();
            self.run_snapshot = Some((touched, self.engine.return_data.clone()));
        }
    }
}

impl SyscallHandler for CpiSyscalls {
    fn syscall_compute_cost(
        &mut self,
        hash: u32,
        regs: &[u64; 11],
        memory: &Memory,
    ) -> Result<u64, SbpfError> {
        match hash {
            SYSCALL_SOL_INVOKE_SIGNED_C | SYSCALL_SOL_INVOKE_SIGNED_RUST => {
                // Quote base + signer-seed derivation cost so a
                // failing max-signer invoke consumes interpreter
                // compute for the hashing it causes. Parsing here is
                // bounded and hash-free; a parse failure quotes the
                // base and dispatch reproduces the exact error.
                let parsed = if hash == SYSCALL_SOL_INVOKE_SIGNED_C {
                    parse_sol_invoke_signed_c_with_seeds(memory, regs)
                } else {
                    parse_sol_invoke_signed_rust(memory, regs)
                };
                match parsed {
                    Ok(parsed) => {
                        // Price every snapshot this invoke will clone
                        // Dispatch snapshot, pending run
                        // snapshot, and write-back pre-snapshot.
                        let mut cost = CPI_INVOKE_BASE_COST
                            .checked_add(signer_seeds_cost(&parsed.signer_seeds)?)
                            .and_then(|c| {
                                c.checked_add(self.engine.snapshot_cost(
                                    parsed.instruction.accounts().iter().map(|m| m.id),
                                ))
                            })
                            .and_then(|c| c.checked_add(self.pending_run_snapshot_cost()))
                            .ok_or(SbpfError::AddressOverflow)?;
                        if self.write_back {
                            cost = cost
                                .checked_add(
                                    self.engine.snapshot_cost(
                                        self.caller.accounts().iter().map(|m| m.id).chain(
                                            parsed.instruction.accounts().iter().map(|m| m.id),
                                        ),
                                    ),
                                )
                                .ok_or(SbpfError::AddressOverflow)?;
                        }
                        Ok(cost)
                    }
                    Err(_) => Ok(CPI_INVOKE_BASE_COST),
                }
            }
            // Quote against the engine slot, not the inner handler's.
            SYSCALL_SOL_GET_RETURN_DATA => {
                let capacity = capped_len("sol_get_return_data", regs[2], MAX_MEM_OP_BYTES)?;
                let copied = self
                    .engine
                    .return_data()
                    .map_or(0, |(_, data)| capacity.min(data.len()));
                SYSCALL_COST_GET_RETURN_DATA_BASE
                    .checked_add(copied as u64)
                    .ok_or(SbpfError::AddressOverflow)
            }
            SYSCALL_SOL_SET_RETURN_DATA => self
                .inner
                .syscall_compute_cost(hash, regs, memory)?
                .checked_add(self.pending_run_snapshot_cost())
                .ok_or(SbpfError::AddressOverflow),
            _ => self.inner.syscall_compute_cost(hash, regs, memory),
        }
    }

    fn take_logs(&mut self) -> Vec<LogEntry> {
        self.inner.take_logs()
    }

    fn set_remaining_compute(&mut self, remaining: u64) {
        self.inner.set_remaining_compute(remaining);
    }

    fn begin_run(&mut self) -> Result<(), SbpfError> {
        if self.in_run {
            return Err(SbpfError::BadConfig("re-entrant guest run on same handler"));
        }
        self.inner.begin_run()?;
        self.in_run = true;
        self.run_snapshot = None;
        Ok(())
    }

    fn syscall_compute_refund(&mut self) -> u64 {
        self.inner.syscall_compute_refund()
    }

    fn end_run(&mut self, success: bool) {
        self.in_run = false;
        self.inner.end_run(success);
        if let Some((touched, return_data)) = self.run_snapshot.take()
            && !success
        {
            // Roll the whole guest run back: CPI effects and
            // return data from a failed guest must not survive.
            // Budget charges and logs are kept on purpose.
            for (id, prior) in touched {
                match prior {
                    Some(account) => {
                        self.engine.accounts.insert(id, account);
                    }
                    None => {
                        self.engine.accounts.remove(&id);
                    }
                }
            }
            self.engine.return_data = return_data;
        }
    }

    fn syscall(
        &mut self,
        hash: u32,
        regs: &mut [u64; 11],
        memory: &mut Memory,
    ) -> Result<u64, SbpfError> {
        match hash {
            SYSCALL_SOL_INVOKE_SIGNED_C | SYSCALL_SOL_INVOKE_SIGNED_RUST => {
                let parsed = if hash == SYSCALL_SOL_INVOKE_SIGNED_C {
                    parse_sol_invoke_signed_c_with_seeds(memory, regs)?
                } else {
                    parse_sol_invoke_signed_rust(memory, regs)?
                };
                let caller = self.caller.clone();
                // Write-back capacity is host-verified, never
                // guest-claimed: the C data_len field
                // must equal the account's current data length.
                if self.write_back {
                    let buffers = parsed.account_info_buffers.as_ref().ok_or(
                        SbpfError::CpiWriteBackFailed(
                            "write-back requires the C ABI account-info layout",
                        ),
                    )?;
                    for meta in merged_cpi_metas(parsed.instruction.accounts()) {
                        if !meta.is_writable {
                            continue;
                        }
                        let info = buffers.iter().find(|b| b.key == meta.id).ok_or(
                            SbpfError::CpiWriteBackFailed(
                                "instruction account missing from account_infos",
                            ),
                        )?;
                        let current_len = self
                            .engine
                            .account(&meta.id)
                            .map_or(0, |account| account.data.len() as u64);
                        if info.data_capacity != current_len {
                            return Err(SbpfError::CpiWriteBackFailed(
                                "account-info data_len does not match current account data length",
                            ));
                        }
                    }
                }
                self.snapshot_for_run();
                // Snapshot before dispatch so a write-back
                // failure rolls engine state back even when driven
                // directly, outside a guest run.
                let pre_writeback = if self.write_back {
                    let mut ids: Vec<CpiAccountId> =
                        caller.accounts().iter().map(|m| m.id).collect();
                    for meta in parsed.instruction.accounts() {
                        if !ids.contains(&meta.id) {
                            ids.push(meta.id);
                        }
                    }
                    // Price the pre-write-back clone in the shared
                    // pool before cloning; inside a guest run
                    // the interpreter quote already priced it, and
                    // this charge is the same host work accounted
                    // in the pool the invoke itself draws from.
                    if !self.in_run {
                        self.budget
                            .charge(self.engine.snapshot_cost(ids.iter().copied()))?;
                    }
                    Some((
                        ids.iter()
                            .map(|id| (*id, self.engine.accounts.get(id).cloned()))
                            .collect::<TouchedAccounts>(),
                        self.engine.return_data.clone(),
                    ))
                } else {
                    None
                };
                let outcome = self.engine.invoke_signed(
                    &caller,
                    &parsed.instruction,
                    &parsed.signer_seeds,
                    &mut self.budget,
                )?;
                if self.write_back
                    && let Err(error) =
                        write_back_account_infos(memory, &parsed, &self.engine, &outcome)
                {
                    if let Some((touched, return_data)) = pre_writeback {
                        for (id, prior) in touched {
                            match prior {
                                Some(account) => {
                                    self.engine.accounts.insert(id, account);
                                }
                                None => {
                                    self.engine.accounts.remove(&id);
                                }
                            }
                        }
                        self.engine.return_data = return_data;
                    }
                    return Err(error);
                }
                Ok(0)
            }
            SYSCALL_SOL_SET_RETURN_DATA => {
                let len = capped_len("sol_set_return_data", regs[2], MAX_RETURN_DATA as u64)?;
                let data = memory.read_guest(regs[1], len)?;
                self.snapshot_for_run();
                store_return_data(
                    &mut self.engine.return_data,
                    self.caller.program_id(),
                    &data,
                )?;
                Ok(0)
            }
            SYSCALL_SOL_GET_RETURN_DATA => {
                apply_get_return_data(&self.engine.return_data, regs, memory)
            }
            SYSCALL_SOL_GET_STACK_HEIGHT => {
                // Root caller is height 1; engine stack holds any
                // programs currently dispatched below it.
                Ok(1 + self.engine.active_programs().len() as u64)
            }
            _ => self.inner.syscall(hash, regs, memory),
        }
    }
}

/// Successful execution outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Value of r0 at top-level exit.
    pub return_value: u64,
    /// Compute units consumed (see metering note in the module doc).
    pub compute_used: u64,
    /// Instructions executed (lddw counts once).
    pub instructions_executed: u64,
    /// Final register file r0..=r10.
    pub registers: [u64; 11],
    /// Final memory, for caller inspection of writes.
    pub memory: Memory,
    /// Log entries captured by the syscall handler during the run
    /// (empty for handlers that capture none).
    pub logs: Vec<LogEntry>,
}

impl Outcome {
    /// Canonical program success: exit with r0 == 0. `Ok(Outcome)`
    /// alone only means the guest exited; a non-zero r0 is a guest
    /// program error and must not be committed as success
    /// Handler run-atomicity already keys rollback
    /// off this, so CPI effects of a non-zero exit are rolled back.
    pub fn is_success(&self) -> bool {
        self.return_value == 0
    }
}

/// Result of a run plus its metering, including on failure: compute
/// already charged is never refunded, and callers (a validator
/// charging a failed instruction) need the number even when the
/// guest errored.
#[derive(Debug)]
pub struct RunReport {
    pub result: Result<Outcome, SbpfError>,
    /// Model compute charged up to success/failure.
    pub compute_used: u64,
    /// Instructions whose slot cost was charged.
    pub instructions_executed: u64,
    /// Logs captured during the run, success or failure.
    /// On success these are the same entries as `Outcome::logs`.
    pub logs: Vec<LogEntry>,
}

struct CallFrame {
    return_pc: usize,
    saved_callee: [u64; 4], // r6..=r9
    saved_fp: u64,
}

/// A loaded, decode-validated program ready to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    info: ElfInfo,
    instructions: Vec<Instruction>,
    /// Memory-region templates built from PT_LOAD segments.
    region_templates: Vec<MemoryRegion>,
}

impl Program {
    /// Validate the ELF, decode and statically check every instruction in
    /// the entry text segment (including jump/call targets), and build
    /// memory-region templates from all PT_LOAD segments.
    ///
    /// Strictness note: an unsupported opcode anywhere in the entry text
    /// segment rejects the program, even in dead code.
    pub fn from_elf(bytes: &[u8]) -> Result<Program, SbpfError> {
        let info = validate_elf(bytes)?;
        let text_seg = &info.segments[info.entry_segment];
        let slots = (text_seg.filesz / 8) as usize;
        if slots > MAX_TEXT_SLOTS {
            return Err(SbpfError::TextTooLarge);
        }
        let text = &bytes[text_seg.offset as usize..text_seg.file_end() as usize];
        let mut instructions: Vec<Instruction> = Vec::with_capacity(slots);
        let mut pc = 0usize;
        while pc < slots {
            let (insn, consumed) = decode_instruction(&text[pc * 8..])?;
            if pc + consumed > slots {
                return Err(SbpfError::TruncatedInstruction);
            }
            instructions.push(insn);
            if consumed == 2 {
                instructions.push(Instruction::WideSecond);
            }
            pc += consumed;
        }
        // Statically validate jump/call targets.
        for (pc, insn) in instructions.iter().enumerate() {
            let target: Option<i64> = match insn {
                Instruction::Jump { offset, .. }
                | Instruction::Jump32 { offset, .. }
                | Instruction::Ja { offset } => Some(pc as i64 + 1 + *offset as i64),
                Instruction::CallInternal { offset } => Some(pc as i64 + 1 + *offset as i64),
                _ => None,
            };
            if let Some(t) = target
                && (t < 0
                    || t as usize >= instructions.len()
                    || instructions[t as usize] == Instruction::WideSecond)
            {
                return Err(SbpfError::BadJumpTarget { pc, target: t });
            }
        }
        if instructions[info.entry_pc] == Instruction::WideSecond {
            return Err(SbpfError::EntryNotExecutable { entry: info.entry });
        }
        let mut region_templates = Vec::new();
        for seg in &info.segments {
            if seg.memsz == 0 {
                continue;
            }
            let mut data = vec![0u8; seg.memsz as usize];
            let file_bytes = &bytes[seg.offset as usize..seg.file_end() as usize];
            data[..file_bytes.len()].copy_from_slice(file_bytes);
            region_templates.push(MemoryRegion {
                base: seg.vaddr,
                data,
                permissions: Permissions {
                    readable: seg.readable(),
                    writable: seg.writable(),
                    executable: seg.executable(),
                },
            });
        }
        // Apply validated relative relocations (load bias zero: the
        // stored virtual address is already the mapped address).
        for reloc in &info.relocations {
            for region in region_templates.iter_mut() {
                let region_end = region.base + region.data.len() as u64;
                if reloc.offset >= region.base && reloc.offset + 8 <= region_end {
                    let off = (reloc.offset - region.base) as usize;
                    region.data[off..off + 8].copy_from_slice(&reloc.value.to_le_bytes());
                    break;
                }
            }
        }
        Ok(Program {
            info,
            instructions,
            region_templates,
        })
    }

    pub fn info(&self) -> &ElfInfo {
        &self.info
    }

    pub fn instructions(&self) -> &[Instruction] {
        &self.instructions
    }

    /// Run with the safe built-in syscall subset (no clock supplied, so
    /// `sol_get_clock_sysvar` is unsupported; captured logs are returned
    /// in `Outcome::logs`).
    pub fn run(&self, input: &[u8], config: &Config) -> Result<Outcome, SbpfError> {
        self.run_with_syscalls(input, config, &mut BuiltinSyscalls::new())
    }

    /// Run with the built-in syscall subset and a caller-supplied
    /// deterministic clock for `sol_get_clock_sysvar`.
    pub fn run_with_clock(
        &self,
        input: &[u8],
        config: &Config,
        clock: ClockSysvar,
    ) -> Result<Outcome, SbpfError> {
        self.run_with_syscalls(input, config, &mut BuiltinSyscalls::with_clock(clock))
    }

    /// Run the program. Canonical entry ABI: r1 = INPUT_BASE,
    /// r2 = instruction-data pointer when `input` is exactly the
    /// canonical serialized layout (else 0), r10 = STACK_BASE +
    /// stack_frame_size (top of the entry frame); all other
    /// registers start at 0. Memory is freshly built from
    /// the segment templates plus stack/heap/input regions on every run,
    /// so runs are deterministic and independent.
    ///
    /// The run is atomic for handler state: `begin_run`/`end_run`
    /// bracket execution, so on any error (abort, panic, compute
    /// limit, bad memory, failed syscall, invalid config/input) a
    /// stateful handler such as [`CpiSyscalls`] rolls guest-mutated
    /// state (engine accounts, return data) back to its pre-run
    /// value instead of leaving partial CPI effects behind.
    pub fn run_with_syscalls(
        &self,
        input: &[u8],
        config: &Config,
        handler: &mut dyn SyscallHandler,
    ) -> Result<Outcome, SbpfError> {
        self.run_with_syscalls_report(input, config, handler).result
    }

    /// Like [`Program::run_with_syscalls`], but always reports the
    /// model compute charged and instructions executed, success or
    /// failure.
    pub fn run_with_syscalls_report(
        &self,
        input: &[u8],
        config: &Config,
        handler: &mut dyn SyscallHandler,
    ) -> RunReport {
        // Panic containment at the run boundary: a
        // panicking handler hook/dispatch must not unwind through
        // the validator, skip end_run rollback, or poison the
        // handler's in-run flag. Every hook runs under catch_unwind
        // and a panic becomes HandlerPanicked.
        let begin = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler.begin_run()));
        match begin {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                return RunReport {
                    result: Err(error),
                    compute_used: 0,
                    instructions_executed: 0,
                    logs: Vec::new(),
                };
            }
            Err(_panic) => {
                // Best-effort unpoison/rollback; a second panic here
                // is contained too.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler.end_run(false)
                }));
                return RunReport {
                    result: Err(SbpfError::HandlerPanicked),
                    compute_used: 0,
                    instructions_executed: 0,
                    logs: Vec::new(),
                };
            }
        }
        let mut stats = (0u64, 0u64);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.run_with_syscalls_inner(input, config, handler, &mut stats)
        }))
        .unwrap_or(Err(SbpfError::HandlerPanicked));
        // Non-zero guest exit is a program error: roll handler
        // state back exactly as for an interpreter error.
        let success = matches!(&result, Ok(outcome) if outcome.is_success());
        let end =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler.end_run(success)));
        let result = match (result, end) {
            (Ok(_), Err(_panic)) => Err(SbpfError::HandlerPanicked),
            (result, _) => result,
        };
        let logs = match &result {
            Ok(outcome) => outcome.logs.clone(),
            Err(_) => {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler.take_logs()))
                    .unwrap_or_default()
            }
        };
        RunReport {
            result,
            compute_used: stats.0,
            instructions_executed: stats.1,
            logs,
        }
    }

    /// Bytes copied/zeroed to set up one run (segment templates +
    /// stack + heap + input). Enforced against [`MAX_SETUP_BYTES`]
    /// before any copying in the run path; this lets a
    /// host also price it explicitly before running.
    pub fn setup_bytes(&self, input_len: usize, config: &Config) -> u64 {
        let templates: u64 = self
            .region_templates
            .iter()
            .map(|r| r.data.len() as u64)
            .sum();
        templates
            .saturating_add(config.stack_size as u64)
            .saturating_add(config.heap_size as u64)
            .saturating_add(input_len as u64)
    }

    fn run_with_syscalls_inner(
        &self,
        input: &[u8],
        config: &Config,
        handler: &mut dyn SyscallHandler,
        stats: &mut (u64, u64),
    ) -> Result<Outcome, SbpfError> {
        config.validate()?;
        if input.len() > MAX_INPUT_LEN {
            return Err(SbpfError::InputTooLarge { len: input.len() });
        }
        // Bound setup host work before cloning templates or
        // allocating stack/heap/input.
        let setup_bytes = self.setup_bytes(input.len(), config);
        if setup_bytes > MAX_SETUP_BYTES {
            return Err(SbpfError::SetupTooLarge {
                setup_bytes,
                max: MAX_SETUP_BYTES,
            });
        }
        let mut regions = self.region_templates.clone();
        regions.push(MemoryRegion {
            base: STACK_BASE,
            data: vec![0u8; config.stack_size],
            permissions: Permissions::READ_WRITE,
        });
        if config.heap_size > 0 {
            regions.push(MemoryRegion {
                base: HEAP_BASE,
                data: vec![0u8; config.heap_size],
                permissions: Permissions::READ_WRITE,
            });
        }
        regions.push(MemoryRegion {
            base: INPUT_BASE,
            data: input.to_vec(),
            permissions: if config.writable_input {
                Permissions::READ_WRITE
            } else {
                Permissions::READ_ONLY
            },
        });
        let mut memory = Memory::new(regions)?;

        let mut regs = [0u64; 11];
        regs[1] = INPUT_BASE;
        // The canonical VM sets r2 to the instruction-data
        // pointer inside the serialized input (the r2 entrypoint
        // reads the data length at [r2 - 8]). This API receives
        // only the buffer, so the offset is recovered by strictly
        // parsing the canonical layout; a buffer that is not that
        // layout (synthetic host input) leaves r2 = 0, preserving
        // the old behaviour for non-serialized inputs.
        if let Some(offset) = serialized_instruction_data_offset(input) {
            regs[2] = INPUT_BASE + offset as u64;
        }
        // Entry frame is the first frame of the contiguous
        // stack region; r10 is its top, locals below it, and
        // [r10] is the next frame's area (mapped), matching the
        // canonical VM. The old r10-at-region-top model faulted
        // compiled programs that store at [r10].
        regs[10] = STACK_BASE + config.stack_frame_size as u64;
        let mut pc = self.info.entry_pc;
        let mut compute_used: u64 = 0;
        let mut executed: u64 = 0;
        let mut call_stack: Vec<CallFrame> = Vec::new();

        loop {
            let insn = match self.instructions.get(pc) {
                Some(i) => *i,
                None => return Err(SbpfError::FellOffEnd { pc }),
            };
            let cost = insn.compute_cost();
            if compute_used
                .checked_add(cost)
                .is_none_or(|t| t > config.compute_limit)
            {
                return Err(SbpfError::ComputeLimitExceeded {
                    limit: config.compute_limit,
                    used: compute_used,
                });
            }
            compute_used += cost;
            executed += 1;
            *stats = (compute_used, executed);
            let next_pc = pc + insn.slots();
            match insn {
                Instruction::WideSecond => {
                    // Unreachable: jump targets and entry are validated,
                    // and lddw advances pc by 2. Kept panic-free anyway.
                    return Err(SbpfError::FellOffEnd { pc });
                }
                Instruction::Exit => match call_stack.pop() {
                    Some(frame) => {
                        regs[6..10].copy_from_slice(&frame.saved_callee);
                        regs[10] = frame.saved_fp;
                        pc = frame.return_pc;
                    }
                    None => {
                        return Ok(Outcome {
                            return_value: regs[0],
                            compute_used,
                            instructions_executed: executed,
                            registers: regs,
                            memory,
                            logs: handler.take_logs(),
                        });
                    }
                },
                Instruction::Ja { offset } => {
                    pc = jump_target(pc, offset as i64, self.instructions.len())?;
                }
                Instruction::Jump {
                    cond,
                    dst,
                    src,
                    offset,
                } => {
                    let a = regs[dst as usize];
                    let b = operand_value(src, &regs);
                    let taken = match cond {
                        JumpCond::Eq => a == b,
                        JumpCond::Ne => a != b,
                        JumpCond::Gt => a > b,
                        JumpCond::Ge => a >= b,
                        JumpCond::Lt => a < b,
                        JumpCond::Le => a <= b,
                        JumpCond::Set => a & b != 0,
                        JumpCond::SGt => (a as i64) > (b as i64),
                        JumpCond::SGe => (a as i64) >= (b as i64),
                        JumpCond::SLt => (a as i64) < (b as i64),
                        JumpCond::SLe => (a as i64) <= (b as i64),
                    };
                    pc = if taken {
                        jump_target(pc, offset as i64, self.instructions.len())?
                    } else {
                        next_pc
                    };
                }
                Instruction::CallInternal { offset } => {
                    if call_stack.len() >= config.max_call_depth {
                        return Err(SbpfError::CallDepthExceeded {
                            max_depth: config.max_call_depth,
                        });
                    }
                    let target = jump_target(pc, offset as i64, self.instructions.len())?;
                    // Frames grow up the contiguous stack
                    // region, one canonical frame per call, so
                    // callee locals never overlap the caller's.
                    let new_fp = regs[10]
                        .checked_add(config.stack_frame_size as u64)
                        .ok_or(SbpfError::StackOverflow)?;
                    if new_fp > STACK_BASE + config.stack_size as u64 {
                        return Err(SbpfError::StackOverflow);
                    }
                    call_stack.push(CallFrame {
                        return_pc: next_pc,
                        saved_callee: [regs[6], regs[7], regs[8], regs[9]],
                        saved_fp: regs[10],
                    });
                    regs[10] = new_fp;
                    pc = target;
                }
                Instruction::Syscall { hash } => {
                    // Quote and charge the per-syscall model cost before
                    // dispatch: a syscall that would exceed the limit
                    // is not executed and has no side effects.
                    let extra = handler.syscall_compute_cost(hash, &regs, &memory)?;
                    if compute_used
                        .checked_add(extra)
                        .is_none_or(|t| t > config.compute_limit)
                    {
                        return Err(SbpfError::ComputeLimitExceeded {
                            limit: config.compute_limit,
                            used: compute_used,
                        });
                    }
                    compute_used += extra;
                    stats.0 = compute_used;
                    handler
                        .set_remaining_compute(config.compute_limit.saturating_sub(compute_used));
                    // Callee-saved r6..=r10 are interpreter-owned
                    // across a syscall; a handler cannot clobber them.
                    let saved_callee = [regs[6], regs[7], regs[8], regs[9], regs[10]];
                    let syscall_result = handler.syscall(hash, &mut regs, &mut memory);
                    regs[6..=10].copy_from_slice(&saved_callee);
                    // Refund unused worst-case quote.
                    let refund = handler.syscall_compute_refund().min(extra);
                    compute_used -= refund;
                    stats.0 = compute_used;
                    regs[0] = syscall_result?;
                    pc = next_pc;
                }
                Instruction::Lddw { dst, imm } => {
                    regs[dst as usize] = imm;
                    pc = next_pc;
                }
                Instruction::Alu64 { op, dst, src } => {
                    let a = regs[dst as usize];
                    let b = operand_value(src, &regs);
                    let result = match op {
                        AluOp::Add => a.wrapping_add(b),
                        AluOp::Sub => a.wrapping_sub(b),
                        AluOp::Mul => a.wrapping_mul(b),
                        AluOp::Div => {
                            if b == 0 {
                                return Err(SbpfError::DivisionByZero { pc });
                            }
                            a / b
                        }
                        AluOp::Mod => {
                            if b == 0 {
                                return Err(SbpfError::DivisionByZero { pc });
                            }
                            a % b
                        }
                        AluOp::Or => a | b,
                        AluOp::And => a & b,
                        AluOp::Xor => a ^ b,
                        AluOp::Lsh => a << ((b & 63) as u32),
                        AluOp::Rsh => a >> ((b & 63) as u32),
                        AluOp::Arsh => ((a as i64) >> ((b & 63) as u32)) as u64,
                        AluOp::Neg => a.wrapping_neg(),
                        AluOp::Mov => b,
                    };
                    regs[dst as usize] = result;
                    pc = next_pc;
                }
                Instruction::Jump32 {
                    cond,
                    dst,
                    src,
                    offset,
                } => {
                    let a = regs[dst as usize] as u32;
                    let b = operand_value(src, &regs) as u32;
                    let taken = match cond {
                        JumpCond::Eq => a == b,
                        JumpCond::Ne => a != b,
                        JumpCond::Gt => a > b,
                        JumpCond::Ge => a >= b,
                        JumpCond::Lt => a < b,
                        JumpCond::Le => a <= b,
                        JumpCond::Set => a & b != 0,
                        JumpCond::SGt => (a as i32) > (b as i32),
                        JumpCond::SGe => (a as i32) >= (b as i32),
                        JumpCond::SLt => (a as i32) < (b as i32),
                        JumpCond::SLe => (a as i32) <= (b as i32),
                    };
                    pc = if taken {
                        jump_target(pc, offset as i64, self.instructions.len())?
                    } else {
                        next_pc
                    };
                }
                Instruction::Alu32 { op, dst, src } => {
                    let a = regs[dst as usize] as u32;
                    let b = operand_value(src, &regs) as u32;
                    let result: u32 = match op {
                        AluOp::Add => a.wrapping_add(b),
                        AluOp::Sub => a.wrapping_sub(b),
                        AluOp::Mul => a.wrapping_mul(b),
                        AluOp::Div => {
                            if b == 0 {
                                return Err(SbpfError::DivisionByZero { pc });
                            }
                            a / b
                        }
                        AluOp::Mod => {
                            if b == 0 {
                                return Err(SbpfError::DivisionByZero { pc });
                            }
                            a % b
                        }
                        AluOp::Or => a | b,
                        AluOp::And => a & b,
                        AluOp::Xor => a ^ b,
                        AluOp::Lsh => a << (b & 31),
                        AluOp::Rsh => a >> (b & 31),
                        AluOp::Arsh => ((a as i32) >> (b & 31)) as u32,
                        AluOp::Neg => a.wrapping_neg(),
                        AluOp::Mov => b,
                    };
                    regs[dst as usize] = result as u64;
                    pc = next_pc;
                }
                Instruction::ByteSwap { dst, width, to_be } => {
                    let a = regs[dst as usize];
                    regs[dst as usize] = match (width, to_be) {
                        (16, true) => (a as u16).swap_bytes() as u64,
                        (32, true) => (a as u32).swap_bytes() as u64,
                        (64, true) => a.swap_bytes(),
                        (16, false) => (a as u16) as u64,
                        (32, false) => (a as u32) as u64,
                        _ => a,
                    };
                    pc = next_pc;
                }
                Instruction::CallX { dst } => {
                    if call_stack.len() >= config.max_call_depth {
                        return Err(SbpfError::CallDepthExceeded {
                            max_depth: config.max_call_depth,
                        });
                    }
                    let text = &self.info.segments[self.info.entry_segment];
                    let target_addr = regs[dst as usize];
                    let target = target_addr
                        .checked_sub(text.vaddr)
                        .filter(|off| off % 8 == 0)
                        .map(|off| (off / 8) as usize)
                        .filter(|t| {
                            *t < self.instructions.len()
                                && self.instructions[*t] != Instruction::WideSecond
                        })
                        .ok_or(SbpfError::BadJumpTarget {
                            pc,
                            target: target_addr as i64,
                        })?;
                    // Frames grow up the contiguous stack
                    // region, one canonical frame per call, so
                    // callee locals never overlap the caller's.
                    let new_fp = regs[10]
                        .checked_add(config.stack_frame_size as u64)
                        .ok_or(SbpfError::StackOverflow)?;
                    if new_fp > STACK_BASE + config.stack_size as u64 {
                        return Err(SbpfError::StackOverflow);
                    }
                    call_stack.push(CallFrame {
                        return_pc: next_pc,
                        saved_callee: [regs[6], regs[7], regs[8], regs[9]],
                        saved_fp: regs[10],
                    });
                    regs[10] = new_fp;
                    pc = target;
                }
                Instruction::Atomic {
                    op,
                    dst,
                    src,
                    offset,
                    size,
                    fetch,
                } => {
                    let addr = effective_addr(regs[dst as usize], offset)?;
                    let mask: u64 = if size.0 == 4 { 0xffff_ffff } else { u64::MAX };
                    let old = memory.read(addr, size.0)? & mask;
                    let operand = regs[src as usize] & mask;
                    let new_value = match op {
                        AtomicOp::Add => old.wrapping_add(operand) & mask,
                        AtomicOp::Or => old | operand,
                        AtomicOp::And => old & operand,
                        AtomicOp::Xor => old ^ operand,
                        AtomicOp::Xchg => operand,
                        AtomicOp::CmpXchg => {
                            if old == regs[0] & mask {
                                operand
                            } else {
                                old
                            }
                        }
                    };
                    memory.write(addr, size.0, new_value)?;
                    if fetch {
                        regs[0] = old;
                    }
                    pc = next_pc;
                }
                Instruction::Load {
                    dst,
                    src,
                    offset,
                    size,
                } => {
                    let addr = effective_addr(regs[src as usize], offset)?;
                    regs[dst as usize] = memory.read(addr, size.0)?;
                    pc = next_pc;
                }
                Instruction::StoreReg {
                    dst,
                    src,
                    offset,
                    size,
                } => {
                    let addr = effective_addr(regs[dst as usize], offset)?;
                    let value = regs[src as usize];
                    memory.write(addr, size.0, value)?;
                    pc = next_pc;
                }
                Instruction::StoreImm {
                    dst,
                    imm,
                    offset,
                    size,
                } => {
                    let addr = effective_addr(regs[dst as usize], offset)?;
                    memory.write(addr, size.0, imm as i64 as u64)?;
                    pc = next_pc;
                }
            }
        }
    }
}

fn operand_value(src: Operand, regs: &[u64; 11]) -> u64 {
    match src {
        Operand::Imm(imm) => imm as i64 as u64,
        Operand::Reg(r) => regs[r as usize],
    }
}

fn effective_addr(base: u64, offset: i16) -> Result<u64, SbpfError> {
    // Widen before negating: `-offset` in i16 overflows for
    // i16::MIN (-32768, e.g. a wide negative stack offset),
    // which panicked in debug builds and wrapped to a spurious
    // AddressOverflow in release builds.
    if offset >= 0 {
        base.checked_add(offset as u64)
    } else {
        base.checked_sub((-(offset as i32)) as u64)
    }
    .ok_or(SbpfError::AddressOverflow)
}

/// Recover the instruction-data offset from a buffer in the
/// canonical serialized-input layout, or `None` when the
/// buffer is not exactly that layout.
///
/// Layout (little-endian): `u64 num_accounts` (<= 64, the
/// canonical account-lock cap), then per account either a
/// duplicate record (`u8 first_index` + 7 zero bytes) or a full
/// record (`0xff, is_signer, is_writable, executable`, 4 zero
/// reserved bytes, key, owner, lamports, data_len, data, the
/// 10,240-byte realloc reserve, zero padding to 8-byte alignment,
/// rent_epoch = `u64::MAX`), then `u64 instruction_data_len`,
/// the instruction data, and the 32-byte program id. An optional
/// trailing account-pointer array (SIMD-0449: zero padding to
/// 8-byte alignment, then one pointer per account to its record
/// start, duplicates pointing at the original record) is also
/// accepted. Every length is bounds-checked and the buffer must
/// end exactly at the program id or the pointer array, so a
/// synthetic host buffer that merely starts with a small integer
/// does not acquire a fabricated `r2`.
fn serialized_instruction_data_offset(input: &[u8]) -> Option<usize> {
    const MAX_ACCOUNTS: u64 = 64;
    const ACCOUNT_HEADER_LEN: usize = 88;
    const MAX_PERMITTED_DATA_INCREASE: usize = 10_240;
    const MAX_ACCOUNT_DATA_LEN: u64 = 10 * 1024 * 1024;
    let u64_at = |off: usize| -> Option<u64> {
        input
            .get(off..off.checked_add(8)?)
            .map(|b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
    };
    let num_accounts = u64_at(0)?;
    if num_accounts > MAX_ACCOUNTS {
        return None;
    }
    let mut off = 8usize;
    let mut record_starts: Vec<usize> = Vec::with_capacity(num_accounts as usize);
    for index in 0..num_accounts as usize {
        let marker = *input.get(off)?;
        if marker != 0xff {
            // Duplicate record: index of the first occurrence.
            if (marker as usize) >= index || input.get(off + 1..off + 8)? != [0u8; 7] {
                return None;
            }
            record_starts.push(record_starts[marker as usize]);
            off += 8;
            continue;
        }
        record_starts.push(off);
        let flags = input.get(off + 1..off + 8)?;
        if flags[..3].iter().any(|b| *b > 1) || flags[3..] != [0u8; 4] {
            return None;
        }
        let data_len = u64_at(off + 80)?;
        if data_len > MAX_ACCOUNT_DATA_LEN {
            return None;
        }
        let data_start = off.checked_add(ACCOUNT_HEADER_LEN)?;
        let reserve_end = data_start
            .checked_add(data_len as usize)?
            .checked_add(MAX_PERMITTED_DATA_INCREASE)?;
        // The realloc reserve is zero-filled by the serializer.
        if input
            .get(data_start + data_len as usize..reserve_end)?
            .iter()
            .any(|b| *b != 0)
        {
            return None;
        }
        let aligned = reserve_end.checked_add(7)? / 8 * 8;
        if input.get(reserve_end..aligned)?.iter().any(|b| *b != 0) {
            return None;
        }
        if u64_at(aligned)? != u64::MAX {
            return None;
        }
        off = aligned.checked_add(8)?;
    }
    let instruction_data_len = u64_at(off)? as usize;
    let instruction_data_offset = off.checked_add(8)?;
    let program_id_end = instruction_data_offset
        .checked_add(instruction_data_len)?
        .checked_add(32)?;
    if program_id_end > input.len() {
        return None;
    }
    if program_id_end == input.len() {
        return Some(instruction_data_offset);
    }
    // Optional SIMD-0449 account-pointer array.
    let array_start = program_id_end.checked_add(7)? / 8 * 8;
    if input
        .get(program_id_end..array_start)?
        .iter()
        .any(|b| *b != 0)
        || array_start.checked_add(record_starts.len() * 8)? != input.len()
    {
        return None;
    }
    for (i, start) in record_starts.iter().enumerate() {
        if u64_at(array_start + i * 8)? != INPUT_BASE + *start as u64 {
            return None;
        }
    }
    Some(instruction_data_offset)
}

fn jump_target(pc: usize, offset: i64, text_len: usize) -> Result<usize, SbpfError> {
    let target = pc as i64 + 1 + offset;
    if target < 0 || target as usize >= text_len {
        return Err(SbpfError::BadJumpTarget { pc, target });
    }
    Ok(target as usize)
}

// Gaps / not implemented (honest list, vs canonical SVM/sBPF):
// - Syscalls: only the subset in the module doc. No keccak256,
//   blake3, poseidon, secp256k1 recover, curve decompress /
//   pairing, Ristretto (or any non-Edwards) curve ops,
//   alt-bn128 ops, or big-mod-exp (see the seam list in the
//   module doc); sol_get_sysvar serves only the seven
//   host-supplied SIMD-0127 sysvars; every other hash is
//   UnknownSyscall. sol_alloc_free_ executes the legacy bump heap
//   when called; deployment-time rejection of it is a load/policy
//   decision this handler does not make.
// - CPI is the opt-in safe subset only: no sBPF callee execution
//   (system program + host model executors only), duplicate CPI
//   accounts privilege-merged and self-CPI allowed within the
//   depth limit, failed invoke is a recoverable error at
//   the engine API
//   (canonical aborts the transaction), account-info write-back is
//   opt-in and C-ABI only, and there is no account serialization
//   here (the harness/pipeline owns the input layout; writable
//   input is opt-in via Config).
// - No signed div/mod, sign-extending loads, or verifier beyond
//   decode + jump/callx-target + register checks; unsupported
//   opcodes in dead code still reject the program. Relocations:
//   R_BPF_64_RELATIVE only, load bias zero; a non-zero PT_DYNAMIC
//   p_vaddr must be congruent with p_offset inside a load segment,
//   but the legacy p_vaddr == 0 form is still accepted and read via
//   p_offset (a loader following p_vaddr would diverge there).
// - Compute metering is per-slot + model syscall costs, NOT Solana
//   CU calibrated; run setup copying is unmetered (see
//   Program::setup_bytes); executor native CPU is unmetered unless
//   the executor charges via CpiCallContext::charge_compute.
//   Interpreter and CPI pools are still separate; run reports
//   expose compute charged on failure.
// - Stack/heap/memory-map defaults follow the canonical layout
// but custom `Config` values remain this subset's own
//   choices and stack-frame gaps / dynamic stack frames are not
//   modelled; not Agave equivalence. Division by zero errors
//   instead of upstream eBPF semantics. No pipeline binding yet:
//   bind_program + strict program-account mode are the integration
//   hooks, not a wired validator path.

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT_VADDR: u64 = 0x1_0000_0000;
    const RODATA_VADDR: u64 = 0x1_8000_0000;

    fn ins(opcode: u8, dst: u8, src: u8, offset: i16, imm: i32) -> [u8; 8] {
        encode_raw(opcode, dst, src, offset, imm)
    }
    // Opcode shorthands (see module doc for derivation).
    const MOV64_IMM: u8 = 0xb7;
    const MOV64_REG: u8 = 0xbf;
    const ADD64_IMM: u8 = 0x07;
    const ADD64_REG: u8 = 0x0f;
    const SUB64_IMM: u8 = 0x17;
    const MUL64_IMM: u8 = 0x27;
    const DIV64_IMM: u8 = 0x37;
    const DIV64_REG: u8 = 0x3f;
    const MOD64_IMM: u8 = 0x97;
    const JA: u8 = 0x05;
    const JEQ_IMM: u8 = 0x15;
    const JGT_IMM: u8 = 0x25;
    const JNE_IMM: u8 = 0x55;
    const JLE_IMM: u8 = 0xb5;
    const CALL: u8 = 0x85;
    const EXIT: u8 = 0x95;
    const LDXDW: u8 = 0x79;
    const LDXW: u8 = 0x61;
    const LDXH: u8 = 0x69;
    const LDXB: u8 = 0x71;
    const STXDW: u8 = 0x7b;
    const STDW: u8 = 0x7a;

    fn lddw(dst: u8, imm: u64) -> [[u8; 8]; 2] {
        [
            ins(0x18, dst, 0, 0, imm as u32 as i32),
            ins(0, 0, 0, 0, (imm >> 32) as u32 as i32),
        ]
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

    /// Build a minimal valid sBPF ELF: PT_LOAD rodata (PF_R) then
    /// PT_LOAD text (PF_R|PF_X), entry at the start of text. Text is the
    /// last thing in the file so every truncation is invalid.
    fn make_elf(text: &[[u8; 8]], rodata: &[u8]) -> Vec<u8> {
        let phoff = 64usize;
        let rodata_off = phoff + 2 * 56;
        let text_off = (rodata_off + rodata.len() + 7) & !7;
        let text_len = text.len() * 8;
        let mut b = vec![0u8; text_off + text_len];
        b[0..4].copy_from_slice(&ELF_MAGIC);
        b[4] = ELFCLASS64;
        b[5] = ELFDATA2LSB;
        b[6] = 1;
        put_u16(&mut b, 16, 3); // ET_DYN
        put_u16(&mut b, 18, EM_BPF);
        put_u32(&mut b, 20, 1);
        put_u64(&mut b, 24, TEXT_VADDR); // e_entry
        put_u64(&mut b, 32, phoff as u64);
        put_u32(&mut b, 48, 3); // e_flags: sBPF v3
        put_u16(&mut b, 52, 64);
        put_u16(&mut b, 54, 56);
        put_u16(&mut b, 56, 2);
        // Phdr 0: rodata.
        let p0 = phoff;
        put_u32(&mut b, p0, PT_LOAD);
        put_u32(&mut b, p0 + 4, PF_R);
        put_u64(&mut b, p0 + 8, rodata_off as u64);
        put_u64(&mut b, p0 + 16, RODATA_VADDR);
        put_u64(&mut b, p0 + 32, rodata.len() as u64);
        put_u64(&mut b, p0 + 40, rodata.len() as u64);
        put_u64(&mut b, p0 + 48, 8);
        // Phdr 1: text.
        let p1 = phoff + 56;
        put_u32(&mut b, p1, PT_LOAD);
        put_u32(&mut b, p1 + 4, PF_R | PF_X);
        put_u64(&mut b, p1 + 8, text_off as u64);
        put_u64(&mut b, p1 + 16, TEXT_VADDR);
        put_u64(&mut b, p1 + 32, text_len as u64);
        put_u64(&mut b, p1 + 40, text_len as u64);
        put_u64(&mut b, p1 + 48, 8);
        b[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
        for (i, slot) in text.iter().enumerate() {
            b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
        }
        b
    }

    fn run_text(text: &[[u8; 8]]) -> Result<Outcome, SbpfError> {
        let elf = make_elf(text, &[]);
        Program::from_elf(&elf)?.run(&[], &Config::default())
    }

    #[test]
    fn valid_elf_mov_add_exit() {
        let elf = make_elf(
            &[
                ins(MOV64_IMM, 0, 0, 0, 40),
                ins(ADD64_IMM, 0, 0, 0, 2),
                ins(EXIT, 0, 0, 0, 0),
            ],
            b"hello-rodata!!\0\0",
        );
        let info = validate_elf(&elf).unwrap();
        assert_eq!(info.sbpf_version, 3);
        assert_eq!(info.machine, EM_BPF);
        assert_eq!(info.entry_pc, 0);
        assert_eq!(info.segments.len(), 2);
        let out = Program::from_elf(&elf)
            .unwrap()
            .run(&[], &Config::default())
            .unwrap();
        assert_eq!(out.return_value, 42);
        assert_eq!(out.compute_used, 3);
        assert_eq!(out.instructions_executed, 3);
    }

    #[test]
    fn alu64_imm_and_reg() {
        // r1=100; r1-=30 (70); r1*=3 (210); r1/=7 (30); r1%=7 (2);
        // r2=40; r0=r1; r0+=r2 (42); exit
        let out = run_text(&[
            ins(MOV64_IMM, 1, 0, 0, 100),
            ins(SUB64_IMM, 1, 0, 0, 30),
            ins(MUL64_IMM, 1, 0, 0, 3),
            ins(DIV64_IMM, 1, 0, 0, 7),
            ins(MOD64_IMM, 1, 0, 0, 7),
            ins(MOV64_IMM, 2, 0, 0, 40),
            ins(MOV64_REG, 0, 1, 0, 0),
            ins(ADD64_REG, 0, 2, 0, 0),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(out.return_value, 42);
        // Negative immediate sign-extends.
        let out = run_text(&[ins(MOV64_IMM, 0, 0, 0, -1), ins(EXIT, 0, 0, 0, 0)]).unwrap();
        assert_eq!(out.return_value, u64::MAX);
    }

    #[test]
    fn division_by_zero_is_error() {
        let err = run_text(&[
            ins(MOV64_IMM, 0, 0, 0, 10),
            ins(DIV64_IMM, 0, 0, 0, 0),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap_err();
        assert_eq!(err, SbpfError::DivisionByZero { pc: 1 });
        let err = run_text(&[
            ins(MOV64_IMM, 0, 0, 0, 10),
            ins(MOV64_IMM, 1, 0, 0, 0),
            ins(DIV64_REG, 0, 1, 0, 0),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap_err();
        assert_eq!(err, SbpfError::DivisionByZero { pc: 2 });
    }

    #[test]
    fn conditional_jumps_and_loop() {
        // Sum 1..=10 with a backward conditional jump.
        let out = run_text(&[
            ins(MOV64_IMM, 0, 0, 0, 0),
            ins(MOV64_IMM, 1, 0, 0, 1),
            ins(ADD64_REG, 0, 1, 0, 0), // pc2 loop
            ins(ADD64_IMM, 1, 0, 0, 1),
            ins(JLE_IMM, 1, 0, -3, 10), // -> pc2 while r1 <= 10
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(out.return_value, 55);
        // jeq taken, jne not taken, jgt taken.
        let out = run_text(&[
            ins(MOV64_IMM, 0, 0, 0, 5),
            ins(JEQ_IMM, 0, 0, 1, 5), // taken -> pc3
            ins(MOV64_IMM, 0, 0, 0, 99),
            ins(JNE_IMM, 0, 0, 1, 5), // not taken
            ins(JGT_IMM, 0, 0, 1, 4), // taken -> pc6
            ins(MOV64_IMM, 0, 0, 0, 99),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(out.return_value, 5);
    }

    #[test]
    fn internal_call_exit_and_callee_saved() {
        let out = run_text(&[
            ins(MOV64_IMM, 6, 0, 0, 99),
            ins(CALL, 0, 1, 0, 1), // internal call -> pc3
            ins(EXIT, 0, 0, 0, 0),
            ins(MOV64_IMM, 6, 0, 0, 1),
            ins(MOV64_IMM, 0, 0, 0, 7),
            ins(EXIT, 0, 0, 0, 0), // return to pc2
        ])
        .unwrap();
        assert_eq!(out.return_value, 7);
        assert_eq!(out.registers[6], 99, "r6 must be restored after call");
    }

    #[test]
    fn unknown_syscall_is_deterministic_error() {
        let text = [
            ins(CALL, 0, 0, 0, 0xdead_beefu32 as i32),
            ins(EXIT, 0, 0, 0, 0),
        ];
        let e1 = run_text(&text).unwrap_err();
        let e2 = run_text(&text).unwrap_err();
        assert_eq!(e1, SbpfError::UnknownSyscall { hash: 0xdead_beef });
        assert_eq!(e1, e2);
    }

    #[test]
    fn custom_syscall_handler() {
        struct Known;
        impl SyscallHandler for Known {
            fn syscall(
                &mut self,
                hash: u32,
                regs: &mut [u64; 11],
                _m: &mut Memory,
            ) -> Result<u64, SbpfError> {
                if hash == 42 {
                    Ok(regs[1] + 1)
                } else {
                    Err(SbpfError::UnknownSyscall { hash })
                }
            }
        }
        let elf = make_elf(
            &[
                ins(MOV64_IMM, 1, 0, 0, 41),
                ins(CALL, 0, 0, 0, 42),
                ins(EXIT, 0, 0, 0, 0),
            ],
            &[],
        );
        let out = Program::from_elf(&elf)
            .unwrap()
            .run_with_syscalls(&[], &Config::default(), &mut Known)
            .unwrap();
        assert_eq!(out.return_value, 42);
    }

    fn syscall_ins(hash: u32) -> [u8; 8] {
        ins(CALL, 0, 0, 0, hash as i32)
    }

    fn arg_regs(args: &[u64]) -> [u64; 11] {
        let mut regs = [0u64; 11];
        regs[1..1 + args.len()].copy_from_slice(args);
        regs
    }

    /// Direct-handler memory: 8 KiB writable heap filled with 0xAA and a
    /// 64-byte read-only input region.
    fn guest_memory() -> Memory {
        Memory::new(vec![
            MemoryRegion {
                base: HEAP_BASE,
                data: vec![0xaa; 8192],
                permissions: Permissions::READ_WRITE,
            },
            MemoryRegion {
                base: INPUT_BASE,
                data: b"readonly-data!!!".repeat(4),
                permissions: Permissions::READ_ONLY,
            },
        ])
        .unwrap()
    }

    #[test]
    fn syscall_hashes_are_pinned() {
        // murmur3-32 (seed 0) of each syscall name.
        assert_eq!(SYSCALL_ABORT, 0xb6fc_1a11);
        assert_eq!(SYSCALL_SOL_PANIC, 0x6860_93bb);
        assert_eq!(SYSCALL_SOL_LOG, 0x2075_59bd);
        assert_eq!(SYSCALL_SOL_LOG_64, 0x5c2a_3178);
        assert_eq!(SYSCALL_SOL_SHA256, 0x11f4_9d86);
        assert_eq!(SYSCALL_SOL_MEMCPY, 0x717c_c4a3);
        assert_eq!(SYSCALL_SOL_MEMMOVE, 0x4343_71f8);
        assert_eq!(SYSCALL_SOL_MEMSET, 0x3770_fb22);
        assert_eq!(SYSCALL_SOL_MEMCMP, 0x5fdc_de31);
        assert_eq!(SYSCALL_SOL_GET_CLOCK_SYSVAR, 0xd56b_5fe9);
        assert_eq!(SYSCALL_SOL_INVOKE_SIGNED_C, 0xa22b_9c85);
        assert_eq!(SYSCALL_SOL_INVOKE_SIGNED_RUST, 0xd744_9092);
        assert_eq!(SYSCALL_SOL_CREATE_PROGRAM_ADDRESS, 0x9377_323c);
        assert_eq!(SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS, 0x4850_4a38);
        assert_eq!(SYSCALL_SOL_SET_RETURN_DATA, 0xa226_d3eb);
        assert_eq!(SYSCALL_SOL_GET_RETURN_DATA, 0x5d22_45e4);
        assert_eq!(SYSCALL_SOL_ALLOC_FREE, 0x83f0_0e8f);
        assert_eq!(SYSCALL_SOL_GET_SYSVAR, 0x13c1_b505);
        assert_eq!(SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR, 0xfdba_2b3b);
        assert_eq!(SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION, 0xadb8_efc8);
        assert_eq!(SYSCALL_SOL_CURVE_VALIDATE_POINT, 0xaa26_07ca);
    }

    #[test]
    fn sol_log_and_log_64_program() {
        let [a, b] = lddw(1, RODATA_VADDR);
        let elf = make_elf(
            &[
                a,
                b,
                ins(MOV64_IMM, 2, 0, 0, 5),
                syscall_ins(SYSCALL_SOL_LOG),
                ins(MOV64_IMM, 1, 0, 0, 1),
                ins(MOV64_IMM, 2, 0, 0, 2),
                ins(MOV64_IMM, 3, 0, 0, 3),
                ins(MOV64_IMM, 4, 0, 0, 4),
                ins(MOV64_IMM, 5, 0, 0, 5),
                syscall_ins(SYSCALL_SOL_LOG_64),
                ins(EXIT, 0, 0, 0, 0),
            ],
            b"hello",
        );
        let out = Program::from_elf(&elf)
            .unwrap()
            .run(&[], &Config::default())
            .unwrap();
        assert_eq!(out.return_value, 0);
        assert_eq!(
            out.logs,
            vec![
                LogEntry::Message(b"hello".to_vec()),
                LogEntry::Values([1, 2, 3, 4, 5]),
            ]
        );
        // lddw 2 + mov 1 + log (1 + 100 + 5) + 5 movs + log64 (1 + 100)
        // + exit 1.
        assert_eq!(out.compute_used, 216);
    }

    #[test]
    fn sol_sha256_program_and_empty() {
        // Input: two slice descriptors, then "abcdef" at INPUT+32.
        let mut input = vec![0u8; 64];
        input[0..8].copy_from_slice(&(INPUT_BASE + 32).to_le_bytes());
        input[8..16].copy_from_slice(&3u64.to_le_bytes());
        input[16..24].copy_from_slice(&(INPUT_BASE + 35).to_le_bytes());
        input[24..32].copy_from_slice(&3u64.to_le_bytes());
        input[32..38].copy_from_slice(b"abcdef");
        let [a, b] = lddw(3, HEAP_BASE);
        let elf = make_elf(
            &[
                ins(MOV64_IMM, 2, 0, 0, 2), // r1 = INPUT_BASE already
                a,
                b,
                syscall_ins(SYSCALL_SOL_SHA256),
                ins(EXIT, 0, 0, 0, 0),
            ],
            &[],
        );
        let out = Program::from_elf(&elf)
            .unwrap()
            .run(&input, &Config::default())
            .unwrap();
        assert_eq!(
            out.memory.read_bytes(HEAP_BASE, 32).unwrap(),
            crate::hash::sha256(b"abcdef").to_vec()
        );
        // mov 1 + lddw 2 + sha256 (1 + 100 + 2*10 + 6) + exit 1.
        assert_eq!(out.compute_used, 131);
        // Zero slices hash the empty string; null descriptor pointer is
        // never dereferenced.
        let mut handler = BuiltinSyscalls::new();
        let mut mem = guest_memory();
        let mut regs = arg_regs(&[0, 0, HEAP_BASE]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_SHA256, &mut regs, &mut mem),
            Ok(0)
        );
        assert_eq!(
            mem.read_bytes(HEAP_BASE, 32).unwrap(),
            crate::hash::sha256(b"").to_vec()
        );
    }

    #[test]
    fn mem_ops_program() {
        let [h1a, h1b] = lddw(1, HEAP_BASE);
        let [h2a, h2b] = lddw(1, HEAP_BASE + 16);
        let [s2a, s2b] = lddw(2, HEAP_BASE);
        let [c1a, c1b] = lddw(1, HEAP_BASE + 16);
        let [c2a, c2b] = lddw(2, HEAP_BASE);
        let [r4a, r4b] = lddw(4, HEAP_BASE + 32);
        let out = run_text(&[
            h1a,
            h1b,
            ins(MOV64_IMM, 2, 0, 0, 0x41),
            ins(MOV64_IMM, 3, 0, 0, 4),
            syscall_ins(SYSCALL_SOL_MEMSET),
            h2a,
            h2b,
            s2a,
            s2b,
            ins(MOV64_IMM, 3, 0, 0, 4),
            syscall_ins(SYSCALL_SOL_MEMCPY),
            c1a,
            c1b,
            c2a,
            c2b,
            ins(MOV64_IMM, 3, 0, 0, 4),
            r4a,
            r4b,
            syscall_ins(SYSCALL_SOL_MEMCMP),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(out.return_value, 0);
        assert_eq!(out.memory.read_bytes(HEAP_BASE, 4).unwrap(), b"AAAA");
        assert_eq!(out.memory.read_bytes(HEAP_BASE + 16, 4).unwrap(), b"AAAA");
        assert_eq!(
            out.memory.read_bytes(HEAP_BASE + 32, 4).unwrap(),
            0i32.to_le_bytes()
        );
    }

    #[test]
    fn memmove_overlap_and_memcmp_difference() {
        let mut handler = BuiltinSyscalls::new();
        let mut mem = guest_memory();
        mem.write_guest(HEAP_BASE, b"abcdefgh").unwrap();
        // memcpy overlap is rejected and writes nothing.
        let mut regs = arg_regs(&[HEAP_BASE + 2, HEAP_BASE, 4]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_MEMCPY, &mut regs, &mut mem),
            Err(SbpfError::OverlappingSyscallBuffers {
                syscall: "sol_memcpy_"
            })
        );
        assert_eq!(mem.read_bytes(HEAP_BASE, 8).unwrap(), b"abcdefgh");
        // memmove overlap copies as if through a snapshot, both ways.
        assert_eq!(
            handler.syscall(SYSCALL_SOL_MEMMOVE, &mut regs, &mut mem),
            Ok(0)
        );
        assert_eq!(mem.read_bytes(HEAP_BASE, 8).unwrap(), b"ababcdgh");
        mem.write_guest(HEAP_BASE, b"abcdefgh").unwrap();
        let mut regs = arg_regs(&[HEAP_BASE, HEAP_BASE + 2, 4]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_MEMMOVE, &mut regs, &mut mem),
            Ok(0)
        );
        assert_eq!(mem.read_bytes(HEAP_BASE, 8).unwrap(), b"cdefefgh");
        // memcmp writes the first differing byte difference.
        mem.write_guest(HEAP_BASE, b"abc").unwrap();
        mem.write_guest(HEAP_BASE + 16, b"abd").unwrap();
        let mut regs = arg_regs(&[HEAP_BASE, HEAP_BASE + 16, 3, HEAP_BASE + 32]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_MEMCMP, &mut regs, &mut mem),
            Ok(0)
        );
        assert_eq!(
            mem.read_bytes(HEAP_BASE + 32, 4).unwrap(),
            (-1i32).to_le_bytes()
        );
        // memset uses only the low byte of r2.
        let mut regs = arg_regs(&[HEAP_BASE, 0x1_5a, 3]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_MEMSET, &mut regs, &mut mem),
            Ok(0)
        );
        assert_eq!(mem.read_bytes(HEAP_BASE, 3).unwrap(), [0x5a, 0x5a, 0x5a]);
    }

    #[test]
    fn clock_sysvar_caller_supplied_or_unsupported() {
        let clock = ClockSysvar {
            slot: 123_456,
            epoch_start_timestamp: -10,
            epoch: 7,
            leader_schedule_epoch: 8,
            unix_timestamp: 1_700_000_000,
        };
        let [a, b] = lddw(1, HEAP_BASE);
        let elf = make_elf(
            &[
                a,
                b,
                syscall_ins(SYSCALL_SOL_GET_CLOCK_SYSVAR),
                ins(EXIT, 0, 0, 0, 0),
            ],
            &[],
        );
        let prog = Program::from_elf(&elf).unwrap();
        let out = prog.run_with_clock(&[], &Config::default(), clock).unwrap();
        assert_eq!(
            out.memory.read_bytes(HEAP_BASE, CLOCK_SYSVAR_SIZE).unwrap(),
            clock.to_le_bytes().to_vec()
        );
        assert_eq!(out.memory.read(HEAP_BASE, 8).unwrap(), 123_456);
        // No supplied clock: honest unsupported, never wall-clock time.
        assert_eq!(
            prog.run(&[], &Config::default()).unwrap_err(),
            SbpfError::UnsupportedClockSysvar
        );
    }

    #[test]
    fn abort_panic_and_cpi_are_honest_errors() {
        let err = run_text(&[syscall_ins(SYSCALL_ABORT), ins(EXIT, 0, 0, 0, 0)]).unwrap_err();
        assert_eq!(err, SbpfError::GuestAbort);
        let [a, b] = lddw(1, RODATA_VADDR);
        let elf = make_elf(
            &[
                a,
                b,
                ins(MOV64_IMM, 2, 0, 0, 7),
                ins(MOV64_IMM, 3, 0, 0, 42),
                ins(MOV64_IMM, 4, 0, 0, 9),
                syscall_ins(SYSCALL_SOL_PANIC),
                ins(EXIT, 0, 0, 0, 0),
            ],
            b"main.rs",
        );
        assert_eq!(
            Program::from_elf(&elf)
                .unwrap()
                .run(&[], &Config::default())
                .unwrap_err(),
            SbpfError::GuestPanic {
                file: b"main.rs".to_vec(),
                line: 42,
                column: 9,
            }
        );
        // CPI boundary: explicit unsupported for both ABIs, never success.
        for hash in [SYSCALL_SOL_INVOKE_SIGNED_C, SYSCALL_SOL_INVOKE_SIGNED_RUST] {
            let err = run_text(&[syscall_ins(hash), ins(EXIT, 0, 0, 0, 0)]).unwrap_err();
            assert_eq!(err, SbpfError::UnsupportedCpi { hash });
        }
    }

    #[test]
    fn syscall_oob_rejections_write_nothing() {
        // sol_log_64_ / abort / CPI take no guest buffer, so they have
        // no OOB case; every buffer-taking syscall is covered here.
        let mut handler = BuiltinSyscalls::with_clock(ClockSysvar::default());
        let mut mem = guest_memory();
        let dead = 0xdead_0000u64;
        let call = |h: &mut BuiltinSyscalls, hash: u32, args: &[u64], m: &mut Memory| {
            h.syscall(hash, &mut arg_regs(args), m)
        };
        // sol_log_: unmapped and region-spanning.
        assert!(matches!(
            call(&mut handler, SYSCALL_SOL_LOG, &[dead, 4], &mut mem),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        assert!(matches!(
            call(&mut handler, SYSCALL_SOL_LOG, &[INPUT_BASE, 100], &mut mem),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        assert!(handler.logs().is_empty());
        // sol_sha256: descriptor array OOB, slice OOB, result read-only.
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_SHA256,
                &[dead, 1, HEAP_BASE],
                &mut mem
            ),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        mem.write(HEAP_BASE, 8, dead).unwrap();
        mem.write(HEAP_BASE + 8, 8, 4).unwrap();
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_SHA256,
                &[HEAP_BASE, 1, HEAP_BASE + 64],
                &mut mem
            ),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        mem.write(HEAP_BASE, 8, INPUT_BASE).unwrap();
        mem.write(HEAP_BASE + 8, 8, 4).unwrap();
        assert_eq!(
            call(
                &mut handler,
                SYSCALL_SOL_SHA256,
                &[HEAP_BASE, 1, INPUT_BASE],
                &mut mem
            ),
            Err(SbpfError::MemoryPermissionDenied {
                addr: INPUT_BASE,
                write: true
            })
        );
        // memcpy/memmove/memset/memcmp bounds and permissions.
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_MEMCPY,
                &[HEAP_BASE + 64, dead, 4],
                &mut mem
            ),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        assert_eq!(mem.read_bytes(HEAP_BASE + 64, 4).unwrap(), [0xaa; 4]);
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_MEMCPY,
                &[INPUT_BASE, HEAP_BASE, 4],
                &mut mem
            ),
            Err(SbpfError::MemoryPermissionDenied { write: true, .. })
        ));
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_MEMMOVE,
                &[HEAP_BASE + 8188, HEAP_BASE, 8],
                &mut mem
            ),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_MEMSET,
                &[INPUT_BASE, 1, 4],
                &mut mem
            ),
            Err(SbpfError::MemoryPermissionDenied { write: true, .. })
        ));
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_MEMCMP,
                &[HEAP_BASE, dead, 4, HEAP_BASE + 64],
                &mut mem
            ),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        assert_eq!(mem.read_bytes(HEAP_BASE + 64, 4).unwrap(), [0xaa; 4]);
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_MEMCMP,
                &[HEAP_BASE, HEAP_BASE, 4, INPUT_BASE],
                &mut mem
            ),
            Err(SbpfError::MemoryPermissionDenied { write: true, .. })
        ));
        // sol_panic_ file OOB is a memory error, not a fabricated panic.
        assert!(matches!(
            call(&mut handler, SYSCALL_SOL_PANIC, &[dead, 4, 1, 1], &mut mem),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        // Clock destination OOB / read-only.
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_GET_CLOCK_SYSVAR,
                &[dead],
                &mut mem
            ),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        assert!(matches!(
            call(
                &mut handler,
                SYSCALL_SOL_GET_CLOCK_SYSVAR,
                &[INPUT_BASE],
                &mut mem
            ),
            Err(SbpfError::MemoryPermissionDenied { write: true, .. })
        ));
        // Read-only input was never written by any rejected call.
        assert_eq!(mem.read_bytes(INPUT_BASE, 16).unwrap(), b"readonly-data!!!");
    }

    #[test]
    fn syscall_caps_zero_len_and_log_capture_full() {
        let mut handler = BuiltinSyscalls::new();
        let mut mem = guest_memory();
        let too_large =
            |syscall, len, max| SbpfError::SyscallArgumentTooLarge { syscall, len, max };
        let mut regs = arg_regs(&[HEAP_BASE, MAX_LOG_MESSAGE_BYTES + 1]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_LOG, &mut regs, &mut mem),
            Err(too_large("sol_log_", 1025, MAX_LOG_MESSAGE_BYTES))
        );
        let mut regs = arg_regs(&[HEAP_BASE, MAX_SHA256_SLICES + 1, HEAP_BASE]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_SHA256, &mut regs, &mut mem),
            Err(too_large("sol_sha256", 33, MAX_SHA256_SLICES))
        );
        mem.write(HEAP_BASE, 8, HEAP_BASE + 64).unwrap();
        mem.write(HEAP_BASE + 8, 8, MAX_SHA256_TOTAL_BYTES + 1)
            .unwrap();
        let mut regs = arg_regs(&[HEAP_BASE, 1, HEAP_BASE + 128]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_SHA256, &mut regs, &mut mem),
            Err(too_large(
                "sol_sha256",
                MAX_SHA256_TOTAL_BYTES + 1,
                MAX_SHA256_TOTAL_BYTES
            ))
        );
        for hash in [
            SYSCALL_SOL_MEMCPY,
            SYSCALL_SOL_MEMMOVE,
            SYSCALL_SOL_MEMSET,
            SYSCALL_SOL_MEMCMP,
        ] {
            let mut regs = arg_regs(&[HEAP_BASE, HEAP_BASE, MAX_MEM_OP_BYTES + 1, HEAP_BASE]);
            assert!(matches!(
                handler.syscall(hash, &mut regs, &mut mem),
                Err(SbpfError::SyscallArgumentTooLarge { .. })
            ));
        }
        let mut regs = arg_regs(&[HEAP_BASE, MAX_PANIC_FILE_BYTES + 1, 1, 1]);
        assert!(matches!(
            handler.syscall(SYSCALL_SOL_PANIC, &mut regs, &mut mem),
            Err(SbpfError::SyscallArgumentTooLarge { .. })
        ));
        // Zero-length buffers are never dereferenced (null is fine).
        let mut regs = arg_regs(&[0, 0]);
        assert_eq!(handler.syscall(SYSCALL_SOL_LOG, &mut regs, &mut mem), Ok(0));
        assert_eq!(handler.logs(), &[LogEntry::Message(Vec::new())]);
        for hash in [SYSCALL_SOL_MEMCPY, SYSCALL_SOL_MEMMOVE, SYSCALL_SOL_MEMSET] {
            let mut regs = arg_regs(&[0, 0, 0]);
            assert_eq!(handler.syscall(hash, &mut regs, &mut mem), Ok(0));
        }
        let mut regs = arg_regs(&[0, 0, 0, HEAP_BASE]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_MEMCMP, &mut regs, &mut mem),
            Ok(0)
        );
        assert_eq!(mem.read_bytes(HEAP_BASE, 4).unwrap(), 0i32.to_le_bytes());
        // Entry-count cap: the 65th entry is rejected, none truncated.
        let mut handler = BuiltinSyscalls::new();
        let mut regs = arg_regs(&[1, 2, 3, 4, 5]);
        for _ in 0..MAX_LOG_ENTRIES {
            assert_eq!(
                handler.syscall(SYSCALL_SOL_LOG_64, &mut regs, &mut mem),
                Ok(0)
            );
        }
        assert_eq!(
            handler.syscall(SYSCALL_SOL_LOG_64, &mut regs, &mut mem),
            Err(SbpfError::LogCaptureFull)
        );
        assert_eq!(handler.logs().len(), MAX_LOG_ENTRIES);
        // Accounted-bytes cap: 16 maximum messages fill it exactly.
        let mut handler = BuiltinSyscalls::new();
        let mut regs = arg_regs(&[HEAP_BASE, MAX_LOG_MESSAGE_BYTES]);
        for _ in 0..16 {
            assert_eq!(handler.syscall(SYSCALL_SOL_LOG, &mut regs, &mut mem), Ok(0));
        }
        let mut regs = arg_regs(&[HEAP_BASE, 1]);
        assert_eq!(
            handler.syscall(SYSCALL_SOL_LOG, &mut regs, &mut mem),
            Err(SbpfError::LogCaptureFull)
        );
    }

    #[test]
    fn syscall_cost_quotes_and_metering_exhaustion() {
        let mut handler = BuiltinSyscalls::new();
        let mem = guest_memory();
        let quote = |h: &mut BuiltinSyscalls, hash: u32, args: &[u64]| {
            h.syscall_compute_cost(hash, &arg_regs(args), &mem)
        };
        assert_eq!(
            quote(&mut handler, SYSCALL_SOL_LOG, &[HEAP_BASE, 5]),
            Ok(105)
        );
        assert_eq!(
            quote(&mut handler, SYSCALL_SOL_LOG_64, &[1, 2, 3, 4, 5]),
            Ok(100)
        );
        assert_eq!(
            quote(&mut handler, SYSCALL_SOL_MEMCPY, &[HEAP_BASE, HEAP_BASE, 7]),
            Ok(17)
        );
        assert_eq!(quote(&mut handler, SYSCALL_ABORT, &[]), Ok(10));
        assert_eq!(
            quote(&mut handler, SYSCALL_SOL_PANIC, &[HEAP_BASE, 7, 1, 1]),
            Ok(17)
        );
        assert_eq!(
            quote(&mut handler, SYSCALL_SOL_GET_CLOCK_SYSVAR, &[HEAP_BASE]),
            Ok(100)
        );
        assert_eq!(
            quote(&mut handler, SYSCALL_SOL_INVOKE_SIGNED_C, &[]),
            Ok(1000)
        );
        assert_eq!(quote(&mut handler, 0xdead_beef, &[]), Ok(0));
        // Exhaustion: the syscall is not dispatched, so no log is kept.
        let [a, b] = lddw(1, RODATA_VADDR);
        let elf = make_elf(
            &[
                a,
                b,
                ins(MOV64_IMM, 2, 0, 0, 5),
                syscall_ins(SYSCALL_SOL_LOG),
                ins(EXIT, 0, 0, 0, 0),
            ],
            b"hello",
        );
        let prog = Program::from_elf(&elf).unwrap();
        // Before the log charge: lddw 2 + mov 1 + call slot 1 = 4 used;
        // the log itself costs 105 and exit costs 1 (110 total).
        let mut handler = BuiltinSyscalls::new();
        let cfg = Config {
            compute_limit: 108,
            ..Config::default()
        };
        assert_eq!(
            prog.run_with_syscalls(&[], &cfg, &mut handler).unwrap_err(),
            SbpfError::ComputeLimitExceeded {
                limit: 108,
                used: 4
            }
        );
        assert!(handler.logs().is_empty());
        let cfg = Config {
            compute_limit: 110,
            ..Config::default()
        };
        let out = prog.run_with_syscalls(&[], &cfg, &mut handler).unwrap();
        assert_eq!(out.compute_used, 110);
        assert_eq!(out.logs, vec![LogEntry::Message(b"hello".to_vec())]);
        assert!(handler.logs().is_empty(), "logs drained into Outcome");
        // CPI cost is charged before the unsupported error.
        let elf = make_elf(
            &[
                syscall_ins(SYSCALL_SOL_INVOKE_SIGNED_RUST),
                ins(EXIT, 0, 0, 0, 0),
            ],
            &[],
        );
        let prog = Program::from_elf(&elf).unwrap();
        let cfg = Config {
            compute_limit: 500,
            ..Config::default()
        };
        assert_eq!(
            prog.run(&[], &cfg).unwrap_err(),
            SbpfError::ComputeLimitExceeded {
                limit: 500,
                used: 1
            }
        );
    }

    #[test]
    fn custom_handler_metering_hook() {
        struct Metered;
        impl SyscallHandler for Metered {
            fn syscall(
                &mut self,
                hash: u32,
                _regs: &mut [u64; 11],
                _m: &mut Memory,
            ) -> Result<u64, SbpfError> {
                if hash == 42 {
                    Ok(7)
                } else {
                    Err(SbpfError::UnknownSyscall { hash })
                }
            }
            fn syscall_compute_cost(
                &mut self,
                hash: u32,
                _regs: &[u64; 11],
                _m: &Memory,
            ) -> Result<u64, SbpfError> {
                Ok(if hash == 42 { 5 } else { 0 })
            }
        }
        let elf = make_elf(&[syscall_ins(42), ins(EXIT, 0, 0, 0, 0)], &[]);
        let prog = Program::from_elf(&elf).unwrap();
        let cfg = Config {
            compute_limit: 7,
            ..Config::default()
        };
        let out = prog.run_with_syscalls(&[], &cfg, &mut Metered).unwrap();
        assert_eq!(out.return_value, 7);
        assert_eq!(out.compute_used, 7);
        let cfg = Config {
            compute_limit: 5,
            ..Config::default()
        };
        assert_eq!(
            prog.run_with_syscalls(&[], &cfg, &mut Metered).unwrap_err(),
            SbpfError::ComputeLimitExceeded { limit: 5, used: 1 }
        );
    }

    #[test]
    fn compute_metering_limit() {
        // Infinite loop: ja -1 jumps to itself.
        let elf = make_elf(&[ins(JA, 0, 0, -1, 0)], &[]);
        let cfg = Config {
            compute_limit: 10,
            ..Config::default()
        };
        let err = Program::from_elf(&elf).unwrap().run(&[], &cfg).unwrap_err();
        assert_eq!(
            err,
            SbpfError::ComputeLimitExceeded {
                limit: 10,
                used: 10
            }
        );
        // Exact-limit success and one-under failure.
        let text = [
            ins(MOV64_IMM, 0, 0, 0, 1),
            ins(ADD64_IMM, 0, 0, 0, 1),
            ins(EXIT, 0, 0, 0, 0),
        ];
        let elf = make_elf(&text, &[]);
        let prog = Program::from_elf(&elf).unwrap();
        let cfg = Config {
            compute_limit: 3,
            ..Config::default()
        };
        assert_eq!(prog.run(&[], &cfg).unwrap().compute_used, 3);
        let cfg = Config {
            compute_limit: 2,
            ..Config::default()
        };
        assert_eq!(
            prog.run(&[], &cfg).unwrap_err(),
            SbpfError::ComputeLimitExceeded { limit: 2, used: 2 }
        );
    }

    #[test]
    fn lddw_loads_64_bit_immediate() {
        let [a, b] = lddw(0, 0x1_0000_0001);
        let out = run_text(&[a, b, ins(EXIT, 0, 0, 0, 0)]).unwrap();
        assert_eq!(out.return_value, 0x1_0000_0001);
        assert_eq!(out.compute_used, 3, "lddw costs 2 slots");
        assert_eq!(out.instructions_executed, 2);
        let (insn, slots) = decode_instruction(&[a, b].concat()).unwrap();
        assert_eq!(
            insn,
            Instruction::Lddw {
                dst: 0,
                imm: 0x1_0000_0001
            }
        );
        assert_eq!(slots, 2);
    }

    #[test]
    fn stack_store_load_all_sizes() {
        let [a, b] = lddw(1, 0x1122_3344_5566_7788);
        let out = run_text(&[
            a,
            b,
            ins(STXDW, 10, 1, -8, 0), // *(u64*)(r10-8) = r1
            ins(LDXB, 0, 10, -8, 0),  // 0x88
            ins(LDXH, 2, 10, -8, 0),  // 0x7788
            ins(LDXW, 3, 10, -8, 0),  // 0x55667788
            ins(LDXDW, 4, 10, -8, 0),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(out.return_value, 0x88);
        assert_eq!(out.registers[2], 0x7788);
        assert_eq!(out.registers[3], 0x5566_7788);
        assert_eq!(out.registers[4], 0x1122_3344_5566_7788);
        // Store-immediate then load.
        let out = run_text(&[
            ins(STDW, 10, 0, -8, 12345),
            ins(LDXDW, 0, 10, -8, 0),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(out.return_value, 12345);
    }

    #[test]
    fn memory_permissions_and_rodata() {
        // Load from rodata works; store to rodata is denied.
        let rodata = 0xcafe_u64.to_le_bytes();
        let [a, b] = lddw(1, RODATA_VADDR);
        let elf = make_elf(
            &[a, b, ins(LDXDW, 0, 1, 0, 0), ins(EXIT, 0, 0, 0, 0)],
            &rodata,
        );
        let out = Program::from_elf(&elf)
            .unwrap()
            .run(&[], &Config::default())
            .unwrap();
        assert_eq!(out.return_value, 0xcafe);
        let elf = make_elf(
            &[a, b, ins(STXDW, 1, 0, 0, 0), ins(EXIT, 0, 0, 0, 0)],
            &rodata,
        );
        assert_eq!(
            Program::from_elf(&elf)
                .unwrap()
                .run(&[], &Config::default())
                .unwrap_err(),
            SbpfError::MemoryPermissionDenied {
                addr: RODATA_VADDR,
                write: true
            }
        );
        // Store to the read-only input region (r1) is denied.
        let elf = make_elf(&[ins(STXDW, 1, 0, 0, 0), ins(EXIT, 0, 0, 0, 0)], &[]);
        let err = Program::from_elf(&elf)
            .unwrap()
            .run(&[0u8; 8], &Config::default())
            .unwrap_err();
        assert_eq!(
            err,
            SbpfError::MemoryPermissionDenied {
                addr: INPUT_BASE,
                write: true
            }
        );
        // Heap is writable.
        let [a, b] = lddw(1, HEAP_BASE);
        let out = run_text(&[
            a,
            b,
            ins(MOV64_IMM, 2, 0, 0, 77),
            ins(STXDW, 1, 2, 0, 0),
            ins(LDXDW, 0, 1, 0, 0),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(out.return_value, 77);
    }

    #[test]
    fn memory_bounds_and_alignment() {
        // Canonical stack: entry r10 is the top of the first
        // frame, so [r10] is the next frame's area and is mapped
        // (compiled programs store there); below the stack base
        // is out of bounds.
        let out = run_text(&[
            ins(MOV64_IMM, 1, 0, 0, 42),
            ins(STXDW, 10, 1, 0, 0),
            ins(LDXDW, 0, 10, 0, 0),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(out.return_value, 42);
        assert_eq!(
            out.registers[10],
            STACK_BASE + CANONICAL_STACK_FRAME_SIZE as u64
        );
        let [a, b] = lddw(1, STACK_BASE - 8);
        let err = run_text(&[a, b, ins(LDXDW, 0, 1, 0, 0), ins(EXIT, 0, 0, 0, 0)]).unwrap_err();
        assert!(matches!(err, SbpfError::MemoryOutOfBounds { .. }));
        // Unaligned 8-byte load/store succeed (canonical VM
        // behaviour; packed instruction-data fields rely on it).
        let out = run_text(&[
            ins(MOV64_IMM, 1, 0, 0, 0x0102_0304),
            ins(STXDW, 10, 1, -13, 0),
            ins(LDXDW, 0, 10, -13, 0),
            ins(EXIT, 0, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(out.return_value, 0x0102_0304);
        // Unmapped address.
        let [a, b] = lddw(1, 0xdead_0000);
        let err = run_text(&[a, b, ins(LDXDW, 0, 1, 0, 0), ins(EXIT, 0, 0, 0, 0)]).unwrap_err();
        assert!(matches!(err, SbpfError::MemoryOutOfBounds { .. }));
    }

    #[test]
    fn input_region_and_length() {
        let input = 0x1234_5678_u64.to_le_bytes();
        let elf = make_elf(&[ins(LDXDW, 0, 1, 0, 0), ins(EXIT, 0, 0, 0, 0)], &[]);
        let out = Program::from_elf(&elf)
            .unwrap()
            .run(&input, &Config::default())
            .unwrap();
        assert_eq!(out.return_value, 0x1234_5678);
        // Entry ABI: this buffer is not the canonical
        // serialized layout, so r2 starts at 0 (not input len);
        // a serialized buffer sets r2 to the instruction data
        // (covered in pf23_runtime_seams).
        let elf = make_elf(&[ins(MOV64_REG, 0, 2, 0, 0), ins(EXIT, 0, 0, 0, 0)], &[]);
        let out = Program::from_elf(&elf)
            .unwrap()
            .run(&input, &Config::default())
            .unwrap();
        assert_eq!(out.return_value, 0);
    }

    #[test]
    fn stack_bounds_call_depth_and_overflow() {
        // Self-recursive internal call.
        let elf = make_elf(&[ins(CALL, 0, 1, 0, -1), ins(EXIT, 0, 0, 0, 0)], &[]);
        let prog = Program::from_elf(&elf).unwrap();
        let cfg = Config {
            max_call_depth: 4,
            ..Config::default()
        };
        assert_eq!(
            prog.run(&[], &cfg).unwrap_err(),
            SbpfError::CallDepthExceeded { max_depth: 4 }
        );
        // Frame size == stack size: the entry frame fills the
        // region, so the first nested call overflows the stack.
        let cfg = Config {
            stack_size: 1024,
            stack_frame_size: 1024,
            max_call_depth: 1000,
            ..Config::default()
        };
        assert_eq!(prog.run(&[], &cfg).unwrap_err(), SbpfError::StackOverflow);
    }

    #[test]
    fn fell_off_end_and_bad_jump_targets() {
        let err = run_text(&[ins(MOV64_IMM, 0, 0, 0, 1)]).unwrap_err();
        assert_eq!(err, SbpfError::FellOffEnd { pc: 1 });
        // Jump out of text is rejected at load time.
        let elf = make_elf(&[ins(JA, 0, 0, 5, 0), ins(EXIT, 0, 0, 0, 0)], &[]);
        assert!(matches!(
            Program::from_elf(&elf).unwrap_err(),
            SbpfError::BadJumpTarget { .. }
        ));
        // Jump onto the second slot of an lddw is rejected.
        let [a, b] = lddw(0, 1);
        let elf = make_elf(&[ins(JA, 0, 0, 1, 0), a, b, ins(EXIT, 0, 0, 0, 0)], &[]);
        assert!(matches!(
            Program::from_elf(&elf).unwrap_err(),
            SbpfError::BadJumpTarget { .. }
        ));
    }

    #[test]
    fn decode_rejections() {
        assert_eq!(
            decode_instruction(&[0xff, 0, 0, 0, 0, 0, 0, 0]).unwrap_err(),
            SbpfError::UnsupportedOpcode(0xff)
        );
        // ALU32 class is implemented; unknown ALU codes still reject.
        assert!(decode_instruction(&ins(0x04, 0, 0, 0, 1)).is_ok());
        assert_eq!(
            decode_instruction(&ins(0xe4, 0, 0, 0, 1)).unwrap_err(),
            SbpfError::UnsupportedOpcode(0xe4)
        );
        // Register above r10, and write to r10.
        assert_eq!(
            decode_instruction(&ins(MOV64_IMM, 11, 0, 0, 1)).unwrap_err(),
            SbpfError::BadRegister(11)
        );
        assert_eq!(
            decode_instruction(&ins(MOV64_IMM, 10, 0, 0, 1)).unwrap_err(),
            SbpfError::BadRegister(10)
        );
        assert_eq!(
            decode_instruction(&[0xb7, 0, 0]).unwrap_err(),
            SbpfError::TruncatedInstruction
        );
        // lddw without its second slot.
        assert_eq!(
            decode_instruction(&ins(0x18, 0, 0, 0, 1)).unwrap_err(),
            SbpfError::TruncatedInstruction
        );
    }

    #[test]
    fn elf_validation_rejections() {
        let good = make_elf(
            &[ins(MOV64_IMM, 0, 0, 0, 1), ins(EXIT, 0, 0, 0, 0)],
            &[0u8; 16],
        );
        assert!(validate_elf(&good).is_ok());
        let check = |mutate: &dyn Fn(&mut Vec<u8>), want: SbpfError| {
            let mut b = good.clone();
            mutate(&mut b);
            assert_eq!(validate_elf(&b).unwrap_err(), want);
        };
        check(&|b| b[0] = 0, SbpfError::BadMagic);
        check(&|b| b[4] = 1, SbpfError::BadClass(1));
        check(&|b| b[5] = 2, SbpfError::BadDataEncoding(2));
        check(&|b| put_u16(b, 18, 62), SbpfError::BadMachine(62));
        check(
            &|b| put_u32(b, 48, 99),
            SbpfError::UnsupportedSbpfVersion(99),
        );
        check(&|b| put_u16(b, 52, 32), SbpfError::BadHeaderSize(32));
        check(&|b| put_u16(b, 54, 32), SbpfError::BadProgramHeaderSize(32));
        check(&|b| put_u16(b, 56, 0), SbpfError::BadProgramHeaderCount(0));
        check(
            &|b| put_u64(b, 32, 1_000_000),
            SbpfError::ProgramHeadersOutOfBounds,
        );
        check(
            &|b| put_u64(b, 24, TEXT_VADDR + 4),
            SbpfError::EntryNotExecutable {
                entry: TEXT_VADDR + 4,
            },
        );
        check(
            &|b| put_u64(b, 24, 0x1234_0000),
            SbpfError::EntryNotExecutable { entry: 0x1234_0000 },
        );
        // Text phdr is at 64+56=120; rodata phdr at 64.
        check(
            &|b| put_u32(b, 120 + 4, PF_R | PF_W | PF_X),
            SbpfError::WritableExecutableSegment,
        );
        check(
            &|b| put_u32(b, 120 + 4, PF_R | PF_X | 0x40),
            SbpfError::BadSegmentFlags(PF_R | PF_X | 0x40),
        );
        check(&|b| put_u64(b, 120 + 40, 8), SbpfError::FileszExceedsMemsz);
        check(
            &|b| {
                put_u64(b, 64 + 32, 1_000_000);
                put_u64(b, 64 + 40, 1_000_000);
            },
            SbpfError::SegmentFileOutOfBounds,
        );
        check(&|b| put_u64(b, 64 + 48, 3), SbpfError::BadSegmentAlignment);
        check(
            &|b| put_u32(b, 64, 6),
            SbpfError::UnsupportedProgramHeader(6),
        );
        // Make rodata executable and overlapping the text vaddr range.
        check(
            &|b| {
                put_u32(b, 64 + 4, PF_R | PF_X);
                put_u64(b, 64 + 16, TEXT_VADDR);
                put_u64(b, 64 + 32, 16);
                put_u64(b, 64 + 40, 16);
            },
            SbpfError::OverlappingSegments,
        );
        // Legacy EM_SBF machine is accepted.
        let mut b = good.clone();
        put_u16(&mut b, 18, EM_SBF);
        assert!(validate_elf(&b).is_ok());
    }

    #[test]
    fn fuzz_truncations_never_panic_and_always_reject() {
        let elf = make_elf(
            &[
                ins(MOV64_IMM, 0, 0, 0, 42),
                ins(ADD64_IMM, 0, 0, 0, 1),
                ins(EXIT, 0, 0, 0, 0),
            ],
            &[7u8; 16],
        );
        for len in 0..elf.len() {
            assert!(
                Program::from_elf(&elf[..len]).is_err(),
                "truncation to {len} bytes must be rejected"
            );
        }
        assert!(Program::from_elf(&elf).is_ok());
    }

    /// Deterministic LCG for fuzz-ish tests (no external crates).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 11
        }
    }

    #[test]
    fn fuzz_bitflips_deterministic_no_panic() {
        let elf = make_elf(
            &[
                ins(MOV64_IMM, 0, 0, 0, 42),
                ins(ADD64_IMM, 0, 0, 0, 1),
                ins(EXIT, 0, 0, 0, 0),
            ],
            &[7u8; 16],
        );
        let cfg = Config {
            compute_limit: 1000,
            ..Config::default()
        };
        let mut rng = Lcg(0x5eed);
        for _ in 0..1000 {
            let mut mutated = elf.clone();
            let flips = 1 + (rng.next() % 4) as usize;
            for _ in 0..flips {
                let byte = (rng.next() as usize) % mutated.len();
                let bit = (rng.next() % 8) as u32;
                mutated[byte] ^= 1u8 << bit;
            }
            // Same input twice must give the identical result; reaching
            // here at all proves no panic on malformed input.
            let run_once = |bytes: &[u8]| -> Result<(u64, u64), SbpfError> {
                let prog = Program::from_elf(bytes)?;
                let out = prog.run(&[1, 2, 3, 4, 5, 6, 7, 8], &cfg)?;
                Ok((out.return_value, out.compute_used))
            };
            assert_eq!(run_once(&mutated), run_once(&mutated));
        }
    }

    #[test]
    fn fuzz_random_instruction_decode_deterministic() {
        let mut rng = Lcg(0xabcd);
        for _ in 0..2000 {
            let mut bytes = [0u8; 16];
            for byte in bytes.iter_mut() {
                *byte = rng.next() as u8;
            }
            assert_eq!(decode_instruction(&bytes), decode_instruction(&bytes));
        }
    }
}
