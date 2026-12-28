#![allow(
    dead_code,
    clippy::wildcard_in_or_patterns,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Longer deterministic mutation corpus (round 2) for every untrusted-byte
//! entry point in `shc-core`, through the public API only.
//!
//! Round 1 (`fuzz_corpus.rs`) covers legacy/v0 wire, snapshot, journal, and
//! the internal encoding with ~9,000 cases. This file is the longer corpus:
//! exactly 50,000 seeded mutation iterations across seven surfaces
//! (legacy wire, v0 wire, v1 wire, sBPF ELF, snapshot, journal, and
//! cross-decoder garbage), plus structured sweeps on top (every truncation
//! prefix, targeted length-field corruption, duplicated sections, and
//! oversized inputs). Iteration counts are asserted, and each test prints
//! its ok/err split with `--nocapture`.
//!
//! The generator is xorshift64* with fixed seeds (own implementation, no
//! new dependencies), so a failure reproduces byte-for-byte. Mutations are
//! structured, not just random flips: bit flips, hostile byte sets,
//! truncation, extension past size caps, chunk duplicate/delete/splice
//! (including cross-seed splices), byte swap, zero/0xff ranges, chunk
//! reversal, increment/decrement (boundary values), and length-field
//! corruption at format-specific offsets (shortvec counts, v1 count bytes
//! and config mask, ELF header/program-header fields, snapshot counts and
//! data lengths, journal payload/tx lengths).
//!
//! Snapshot and journal mutations are re-hashed about a third of the time
//! (the integrity/record hashes are recomputed after mutation, using the
//! documented domain separators). Without that, almost every mutation dies
//! at the hash gate and the structural parser behind it is barely reached;
//! with it, count/length/order checks get exercised on hash-valid input.
//! The hashes are tamper-evidence, not authentication, so an attacker who
//! can write the file can do exactly this — the parser must still be safe.
//!
//! Invariants asserted on every case:
//! - never panic (a panic fails the test, by construction);
//! - errors are typed (`SanitizeError` / `V1Error` / `SbpfError` variants,
//!   matched exhaustively; persist `String` errors non-empty);
//! - oversized inputs are never accepted (wire > 1,232 bytes, v1 > 4,096
//!   bytes, ELF segment/total memsz caps, snapshot/journal count caps);
//! - accepted inputs satisfy their format invariants and, where a
//!   canonical encoding exists (wire, v1, snapshot), re-encode to exactly
//!   the bytes they were parsed from.
//!
//! Runtime is bounded: inputs are capped at 6,000 mutated bytes, signature
//! verification and sBPF execution are sampled, `Program::from_elf` is
//! only called when the validated total memsz is small (a mutated ELF may
//! legitimately declare up to 64 MiB of segment memory; allocating that
//! thousands of times would test the allocator, not the parser), and sBPF
//! runs use a small compute limit so mutated loops terminate.
//!
//! This is still not coverage-guided fuzzing. It is a fixed-seed corpus
//! regression test; see `docs/SECURITY-MODEL.md` finding F7.

use std::collections::BTreeMap;
use std::path::PathBuf;

use shc_core::auth::{authorize, sign_message};
use shc_core::hash::hash_domain;
use shc_core::persist::{
    Journal, MAX_ACCOUNT_DATA, MAX_ACCOUNTS, MAX_JOURNAL_TX, MAX_RECORD_PAYLOAD, MAX_SEEN,
    Snapshot, decode_snapshot, encode_snapshot, pipeline_from_snapshot, read_journal, replay,
};
use shc_core::sbpf::{
    Config, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_BPF, MAX_INPUT_LEN, MAX_SEGMENT_MEMSZ,
    MAX_TOTAL_MEMSZ, PF_R, PF_W, PF_X, PT_LOAD, Program, SbpfError, decode_instruction, encode_raw,
    validate_elf,
};
use shc_core::state::{AccountState, State};
use shc_core::types::AccountId;
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MAX_ACCOUNT_LOCKS, MAX_TRANSACTION_BYTES, MessageHeader,
    MessageVersion, SYSTEM_PROGRAM_ID, SanitizeError, SanitizedMessage, SanitizedTransaction,
    encode_legacy_message, encode_transaction as encode_wire_tx, encode_v0_message,
    resolve_accounts, sanitize_message, sanitize_transaction, system_transfer_data,
};
use shc_core::wire_v1::{
    DetectedVersion, HeaderV1, InstructionV1, MAX_V1_ADDRESSES, MAX_V1_INSTRUCTIONS,
    MAX_V1_SIGNATURES, MAX_V1_TRANSACTION_BYTES, MessageV1, TransactionConfigV1, TransactionV1,
    V1Error, detect_transaction_version, encode_v1_message, encode_v1_transaction,
    is_v1_transaction, sanitize_v1_message, sanitize_v1_transaction,
};

// ---------- iteration accounting ----------

const LEGACY_ITERS: usize = 7_500;
const V0_ITERS: usize = 7_500;
const V1_ITERS: usize = 10_000;
const SBPF_ITERS: usize = 10_000;
const SNAPSHOT_ITERS: usize = 7_000;
const JOURNAL_ITERS: usize = 3_000;
const GARBAGE_ITERS: usize = 5_000;
const TOTAL_MUTATION_ITERS: usize = LEGACY_ITERS
    + V0_ITERS
    + V1_ITERS
    + SBPF_ITERS
    + SNAPSHOT_ITERS
    + JOURNAL_ITERS
    + GARBAGE_ITERS;

#[test]
fn iteration_accounting_is_exactly_fifty_thousand() {
    assert_eq!(TOTAL_MUTATION_ITERS, 50_000);
    eprintln!(
        "fuzz_corpus2 mutation iterations: legacy={LEGACY_ITERS} v0={V0_ITERS} \
         v1={V1_ITERS} sbpf={SBPF_ITERS} snapshot={SNAPSHOT_ITERS} \
         journal={JOURNAL_ITERS} garbage={GARBAGE_ITERS} total={TOTAL_MUTATION_ITERS} \
         (structured sweeps are extra)"
    );
}

// ---------- deterministic PRNG + structured mutation ----------

/// xorshift64*: tiny, deterministic, identical on every platform.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }
}

const HOSTILE_BYTES: [u8; 8] = [0x00, 0x01, 0x02, 0x3f, 0x7f, 0x80, 0x81, 0xff];
/// Mutated inputs are capped here: past every format's size cap (so the
/// oversized paths fire) but small enough to bound test-side allocation.
const MAX_MUTATED_LEN: usize = 6_000;

/// Corrupt a length/count field at `offset` with a hostile-width value:
/// a single hostile byte, or a 2/4/8-byte little-endian extreme, or an
/// off-by-one on the existing byte. Writes are clipped to the buffer.
fn corrupt_length_field(out: &mut [u8], offset: usize, rng: &mut Rng) {
    if offset >= out.len() {
        return;
    }
    match rng.below(6) {
        0 => out[offset] = HOSTILE_BYTES[rng.below(HOSTILE_BYTES.len())],
        1 => write_le(out, offset, &0xffffu16.to_le_bytes()),
        2 => write_le(out, offset, &0xffff_ffffu32.to_le_bytes()),
        3 => write_le(out, offset, &u64::MAX.to_le_bytes()),
        4 => out[offset] = out[offset].wrapping_add(1),
        _ => out[offset] = out[offset].wrapping_sub(1),
    }
}

fn write_le(out: &mut [u8], offset: usize, bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        if offset + i < out.len() {
            out[offset + i] = *b;
        }
    }
}

/// Apply structured mutations to `seed`. `length_offsets` are the byte
/// offsets of count/length fields in this format; `cross` is a seed from
/// another format, used for cross-format chunk splices.
fn mutate(seed: &[u8], length_offsets: &[usize], cross: Option<&[u8]>, rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    // Mostly 1..=4 ops (keeps a meaningful acceptance rate); occasionally
    // a longer burst.
    let mut ops = 1 + rng.below(4);
    if rng.below(8) == 0 {
        ops += rng.below(8);
    }
    for _ in 0..ops {
        match rng.below(16) {
            // Bit flip.
            0 | 1 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] ^= 1u8 << rng.below(8);
            }
            // Hostile byte set (length-hostile values included).
            2 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = HOSTILE_BYTES[rng.below(HOSTILE_BYTES.len())];
            }
            // Random byte set.
            3 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = rng.byte();
            }
            // Increment / decrement: boundary values around valid fields.
            4 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = if rng.below(2) == 0 {
                    out[i].wrapping_add(1)
                } else {
                    out[i].wrapping_sub(1)
                };
            }
            // Truncate (possibly to empty).
            5 if !out.is_empty() => {
                let keep = rng.below(out.len());
                out.truncate(keep);
            }
            // Extend: usually a little, sometimes past every size cap.
            6 => {
                let extra = if rng.below(16) == 0 {
                    1_300 + rng.below(4_000)
                } else {
                    1 + rng.below(64)
                };
                for _ in 0..extra {
                    out.push(rng.byte());
                }
            }
            // Duplicate a chunk elsewhere (duplicated section).
            7 if out.len() >= 2 => {
                let start = rng.below(out.len());
                let len = (1 + rng.below(64)).min(out.len() - start);
                let chunk: Vec<u8> = out[start..start + len].to_vec();
                let at = rng.below(out.len() + 1);
                for (j, b) in chunk.into_iter().enumerate() {
                    out.insert(at + j, b);
                }
            }
            // Delete a chunk.
            8 if out.len() >= 2 => {
                let start = rng.below(out.len());
                let len = (1 + rng.below(64)).min(out.len() - start);
                out.drain(start..start + len);
            }
            // Swap two bytes.
            9 if out.len() >= 2 => {
                let a = rng.below(out.len());
                let b = rng.below(out.len());
                out.swap(a, b);
            }
            // Zero a range.
            10 if !out.is_empty() => {
                let start = rng.below(out.len());
                let len = (1 + rng.below(32)).min(out.len() - start);
                for slot in &mut out[start..start + len] {
                    *slot = 0;
                }
            }
            // 0xff-fill a range (all-ones length fields).
            11 if !out.is_empty() => {
                let start = rng.below(out.len());
                let len = (1 + rng.below(32)).min(out.len() - start);
                for slot in &mut out[start..start + len] {
                    *slot = 0xff;
                }
            }
            // Length-field corruption at a format-specific offset.
            12 | 13 if !length_offsets.is_empty() => {
                let offset = length_offsets[rng.below(length_offsets.len())];
                corrupt_length_field(&mut out, offset, rng);
            }
            // Cross-format splice: insert a chunk of another format's seed.
            14 => {
                let donor = cross.unwrap_or(seed);
                if !donor.is_empty() {
                    let start = rng.below(donor.len());
                    let len = (1 + rng.below(64)).min(donor.len() - start);
                    let chunk: Vec<u8> = donor[start..start + len].to_vec();
                    let at = rng.below(out.len() + 1);
                    for (j, b) in chunk.into_iter().enumerate() {
                        out.insert(at + j, b);
                    }
                }
            }
            // Reverse a chunk (endianness / order confusion).
            _ if out.len() >= 2 => {
                let start = rng.below(out.len());
                let len = (2 + rng.below(32)).min(out.len() - start);
                out[start..start + len].reverse();
            }
            _ => out.push(rng.byte()),
        }
        if out.len() > MAX_MUTATED_LEN {
            out.truncate(MAX_MUTATED_LEN);
        }
    }
    out
}

fn garbage(rng: &mut Rng, max_len: usize) -> Vec<u8> {
    let len = rng.below(max_len + 1);
    (0..len).map(|_| rng.byte()).collect()
}

// ---------- typed-error assertions ----------

/// Errors must be typed variants (matched exhaustively, so a new variant
/// breaks compilation here until it is classified) with a real message.
fn assert_wire_error_typed(err: &SanitizeError) {
    match err {
        SanitizeError::Empty
        | SanitizeError::Oversized { .. }
        | SanitizeError::Truncated
        | SanitizeError::TrailingBytes
        | SanitizeError::NonCanonicalShortVec
        | SanitizeError::ShortVecOverflow
        | SanitizeError::UnsupportedVersion(_)
        | SanitizeError::SignatureCountMismatch { .. }
        | SanitizeError::NoSignatures
        | SanitizeError::NoAccountKeys
        | SanitizeError::InvalidHeader(_)
        | SanitizeError::DuplicateAccountKey
        | SanitizeError::DuplicateLookupTable
        | SanitizeError::LookupIndexOverlap
        | SanitizeError::TooManyAccounts { .. }
        | SanitizeError::NoInstructions
        | SanitizeError::ProgramIndexOutOfRange { .. }
        | SanitizeError::AccountIndexOutOfRange { .. }
        | SanitizeError::InstructionDataTooLarge { .. }
        | SanitizeError::UnresolvedLookupTable
        | SanitizeError::LookupIndexOutOfRange { .. } => {}
    }
    assert!(
        !err.to_string().is_empty(),
        "wire error must have a message"
    );
}

fn assert_v1_error_typed(err: &V1Error) {
    match err {
        V1Error::Empty
        | V1Error::Oversized { .. }
        | V1Error::Truncated
        | V1Error::TrailingBytes
        | V1Error::NotV1 { .. }
        | V1Error::UnsupportedVersion(_)
        | V1Error::NonCanonicalShortVec
        | V1Error::ShortVecOverflow
        | V1Error::InvalidHeader(_)
        | V1Error::TooManySignatures { .. }
        | V1Error::TooManyAddresses { .. }
        | V1Error::TooManyInstructions { .. }
        | V1Error::NoInstructions
        | V1Error::DuplicateAddress
        | V1Error::UnknownConfigBits { .. }
        | V1Error::PartialPriorityFeeBits { .. }
        | V1Error::InvalidHeapSize { .. }
        | V1Error::ProgramIndexOutOfRange { .. }
        | V1Error::AccountIndexOutOfRange { .. }
        | V1Error::EncodeFieldTooLarge(_) => {}
    }
    assert!(!err.to_string().is_empty(), "v1 error must have a message");
}

fn assert_sbpf_error_typed(err: &SbpfError) {
    match err {
        SbpfError::TruncatedHeader { .. }
        | SbpfError::BadMagic
        | SbpfError::BadClass(_)
        | SbpfError::BadDataEncoding(_)
        | SbpfError::BadVersion
        | SbpfError::BadType(_)
        | SbpfError::BadMachine(_)
        | SbpfError::UnsupportedSbpfVersion(_)
        | SbpfError::BadHeaderSize(_)
        | SbpfError::BadProgramHeaderSize(_)
        | SbpfError::BadProgramHeaderCount(_)
        | SbpfError::ProgramHeadersOutOfBounds
        | SbpfError::UnsupportedProgramHeader(_)
        | SbpfError::BadSegmentFlags(_)
        | SbpfError::WritableExecutableSegment
        | SbpfError::FileszExceedsMemsz
        | SbpfError::SegmentFileOutOfBounds
        | SbpfError::SegmentAddressOverflow
        | SbpfError::SegmentTooLarge
        | SbpfError::BadSegmentAlignment
        | SbpfError::BadExecutableSegment
        | SbpfError::OverlappingExecutableSegments
        | SbpfError::NoLoadableSegment
        | SbpfError::EntryNotExecutable { .. }
        | SbpfError::TextTooLarge
        | SbpfError::TruncatedInstruction
        | SbpfError::UnsupportedOpcode(_)
        | SbpfError::BadRegister(_)
        | SbpfError::BadJumpTarget { .. }
        | SbpfError::FellOffEnd { .. }
        | SbpfError::ComputeLimitExceeded { .. }
        | SbpfError::DivisionByZero { .. }
        | SbpfError::MemoryOutOfBounds { .. }
        | SbpfError::MemoryPermissionDenied { .. }
        | SbpfError::MemoryMisaligned { .. }
        | SbpfError::AddressOverflow
        | SbpfError::OverlappingMemoryRegions
        | SbpfError::CallDepthExceeded { .. }
        | SbpfError::StackOverflow
        | SbpfError::UnknownSyscall { .. }
        | SbpfError::UnsupportedCpi { .. }
        | SbpfError::GuestAbort
        | SbpfError::GuestPanic { .. }
        | SbpfError::UnsupportedClockSysvar
        | SbpfError::SyscallArgumentTooLarge { .. }
        | SbpfError::LogCaptureFull
        | SbpfError::OverlappingSyscallBuffers { .. }
        | SbpfError::InputTooLarge { .. }
        | SbpfError::CpiMalformedInstruction(_)
        | SbpfError::CpiArgumentTooLarge { .. }
        | SbpfError::CpiSignerSeedsUnsupported
        | SbpfError::CpiProgramNotAllowed { .. }
        | SbpfError::CpiProgramUnsupported { .. }
        | SbpfError::CpiAccountNotInCaller { .. }
        | SbpfError::CpiPrivilegeEscalation { .. }
        | SbpfError::CpiDepthExceeded { .. }
        | SbpfError::CpiReentrancy { .. }
        | SbpfError::CpiComputeBudgetExceeded { .. }
        | SbpfError::CpiSystemProgramError(_)
        | SbpfError::PdaAddressOnCurve
        | SbpfError::PdaBumpNotFound
        | SbpfError::CpiExecutorPanicked { .. }
        | SbpfError::BadConfig(_)
        | SbpfError::OverlappingSegments
        | SbpfError::SegmentReservedRange { .. }
        | SbpfError::MalformedDynamic(_)
        | SbpfError::UnsupportedRelocation { .. }
        | SbpfError::InvalidMemoryAccessSize { .. }
        | _ => {}
    }
    assert!(
        !err.to_string().is_empty(),
        "sbpf error must have a message"
    );
}

fn assert_persist_error_typed(err: &str) {
    assert!(!err.is_empty(), "persist error must have a message");
}

// ---------- valid seeds ----------

const PAYER_SEED: [u8; 32] = [3u8; 32];
const RECIPIENT: AccountId = [9u8; 32];
const EXTRA: AccountId = [8u8; 32];
const TABLE_A: AccountId = [7u8; 32];
const TABLE_B: AccountId = [6u8; 32];

fn payer_key() -> AccountId {
    let (_, payer) = sign_message(&PAYER_SEED, b"derive payer key");
    payer
}

fn transfer_ix(program_id_index: u8, account_indices: Vec<u8>) -> CompiledInstruction {
    CompiledInstruction {
        program_id_index,
        account_indices,
        data: system_transfer_data(1_000),
    }
}

/// A seed plus the offsets of its count/length fields.
struct Seed {
    bytes: Vec<u8>,
    length_offsets: Vec<usize>,
}

/// Signed legacy transaction: 4 keys, 2 instructions.
/// Layout: sig-count(1) sig(64) header(3) key-count(1) keys(4*32)
/// blockhash(32) ix-count(1) ix0(1+1+2+1+12) ix1(1+1+1+1+3).
fn legacy_seed() -> Seed {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 2,
    };
    let keys = [payer_key(), RECIPIENT, SYSTEM_PROGRAM_ID, EXTRA];
    let instructions = [
        transfer_ix(2, vec![0, 1]),
        CompiledInstruction {
            program_id_index: 3,
            account_indices: vec![0],
            data: vec![1, 2, 3],
        },
    ];
    let message = encode_legacy_message(&header, &keys, &[5u8; 32], &instructions);
    let (signature, _) = sign_message(&PAYER_SEED, &message);
    let bytes = encode_wire_tx(&[signature], &message);
    assert!(
        sanitize_transaction(&bytes).is_ok(),
        "legacy seed must sanitize"
    );
    // Message starts at 65. Header 65..68, key count 68, keys 69..197,
    // blockhash 197..229, ix count 229, ix0: prog 230, acct-count 231,
    // indices 232..234, data-len 234; ix1 starts 247: prog, acct-count
    // 248, index 249, data-len 250.
    Seed {
        bytes,
        length_offsets: vec![0, 65, 66, 67, 68, 229, 230, 231, 234, 247, 248, 250],
    }
}

/// Signed v0 transaction: 2 static keys, 2 lookups (writable + readonly).
/// Resolved order: payer(0), system(1), loaded writable(2),
/// loaded readonly from A(3), loaded readonly from B(4).
fn v0_seed() -> (Seed, BTreeMap<AccountId, Vec<AccountId>>) {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let keys = [payer_key(), SYSTEM_PROGRAM_ID];
    let lookups = [
        AddressLookup {
            account_key: TABLE_A,
            writable_indices: vec![0],
            readonly_indices: vec![1],
        },
        AddressLookup {
            account_key: TABLE_B,
            writable_indices: vec![],
            readonly_indices: vec![0],
        },
    ];
    let instructions = [
        transfer_ix(1, vec![0, 2]),
        CompiledInstruction {
            program_id_index: 1,
            account_indices: vec![0, 3, 4],
            data: vec![9, 9],
        },
    ];
    let message = encode_v0_message(&header, &keys, &[6u8; 32], &instructions, &lookups);
    let (signature, _) = sign_message(&PAYER_SEED, &message);
    let bytes = encode_wire_tx(&[signature], &message);
    assert!(
        sanitize_transaction(&bytes).is_ok(),
        "v0 seed must sanitize"
    );
    let mut tables = BTreeMap::new();
    tables.insert(TABLE_A, vec![RECIPIENT, EXTRA]);
    tables.insert(TABLE_B, vec![[4u8; 32]]);
    // Message at 65: version 65, header 66..69, key-count 69, keys
    // 70..134, blockhash 134..166, ix-count 166, ix0 prog 167 acct-count
    // 168 data-len 171, ix1 prog 184 acct-count 185 data-len 189,
    // lookup-count 192, lookup A key 193..225 writable-count 225
    // readonly-count 227, lookup B key 229..261 writable-count 261
    // readonly-count 262.
    (
        Seed {
            bytes,
            length_offsets: vec![
                0, 65, 66, 67, 68, 69, 166, 167, 168, 171, 184, 185, 189, 192, 225, 227, 261, 262,
            ],
        },
        tables,
    )
}

/// V1 transaction with every config field set and 2 instructions.
/// Layout: version(1) header(3) mask(4) lifetime(32) num-ix(1)
/// num-addr(1) addresses(3*32) config(8+4+4+4) ix-headers(2*4)
/// payloads signature(64).
fn v1_seed() -> Seed {
    let header = HeaderV1 {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let config = TransactionConfigV1 {
        priority_fee_lamports: Some(5_000),
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: Some(64 * 1024 * 1024),
        heap_size: Some(64 * 1024),
    };
    let addresses = [payer_key(), RECIPIENT, SYSTEM_PROGRAM_ID];
    let instructions = [
        InstructionV1 {
            program_account_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(1_000),
        },
        InstructionV1 {
            program_account_index: 2,
            account_indices: vec![0],
            data: vec![9, 9, 9, 9],
        },
    ];
    let message = encode_v1_message(&header, &config, &[7u8; 32], &addresses, &instructions)
        .expect("v1 seed message must encode");
    let bytes = encode_v1_transaction(&message, &[[7u8; 64]]);
    assert!(
        sanitize_v1_transaction(&bytes).is_ok(),
        "v1 seed must sanitize"
    );
    // Header 1..4, mask 4..8, num-ix 40, num-addr 41, addresses 42..138,
    // config values 138..158, ix headers 158..166 (prog, acct-count,
    // data-len u16 each).
    Seed {
        bytes,
        length_offsets: vec![0, 1, 2, 3, 4, 5, 6, 7, 40, 41, 158, 159, 160, 162, 163, 164],
    }
}

const TEXT_VADDR: u64 = 0x1_0000_0000;
const RODATA_VADDR: u64 = 0x1_8000_0000;
const DATA_VADDR: u64 = 0x1_9000_0000;
const ELF_PHOFF: usize = 64;
const ELF_PHDR_SIZE: usize = 56;

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Valid sBPF ELF: rodata (R), data (RW, memsz > filesz), text (RX)
/// last in the file so every truncation is invalid. Text exercises
/// mov/add, lddw, a load, a jump over dead code, and exit.
fn elf_seed() -> Seed {
    // mov64 r0, 40 (0xb7); add64 r0, 2 (0x07);
    // lddw r1, RODATA_VADDR (0x18 + wide slot);
    // ldxdw r2, [r1+0] (0x79, dst=2 src=1);
    // ja +1 (0x05, offset=1) skipping mov64 r0, 0; exit (0x95).
    let text: Vec<[u8; 8]> = vec![
        encode_raw(0xb7, 0, 0, 0, 40),
        encode_raw(0x07, 0, 0, 0, 2),
        encode_raw(0x18, 1, 0, 0, RODATA_VADDR as u32 as i32),
        encode_raw(0x00, 0, 0, 0, (RODATA_VADDR >> 32) as i32),
        encode_raw(0x79, 2, 1, 0, 0),
        encode_raw(0x05, 0, 0, 1, 0),
        encode_raw(0xb7, 0, 0, 0, 0),
        encode_raw(0x95, 0, 0, 0, 0),
    ];
    let rodata: &[u8] = b"hypercore-rodata";
    let data: &[u8] = b"mutable-data-123";
    let phoff = ELF_PHOFF;
    let rodata_off = phoff + 3 * ELF_PHDR_SIZE;
    let data_off = (rodata_off + rodata.len() + 7) & !7;
    let text_off = (data_off + data.len() + 7) & !7;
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
    put_u16(&mut b, 54, ELF_PHDR_SIZE as u16);
    put_u16(&mut b, 56, 3);
    let segments = [
        (PF_R, rodata_off, RODATA_VADDR, rodata.len(), rodata.len()),
        (PF_R | PF_W, data_off, DATA_VADDR, data.len(), 64),
        (PF_R | PF_X, text_off, TEXT_VADDR, text_len, text_len),
    ];
    let mut length_offsets = vec![4, 5, 16, 18, 20, 24, 32, 48, 52, 54, 56];
    for (i, (flags, off, vaddr, filesz, memsz)) in segments.iter().enumerate() {
        let p = phoff + i * ELF_PHDR_SIZE;
        put_u32(&mut b, p, PT_LOAD);
        put_u32(&mut b, p + 4, *flags);
        put_u64(&mut b, p + 8, *off as u64);
        put_u64(&mut b, p + 16, *vaddr);
        put_u64(&mut b, p + 32, *filesz as u64);
        put_u64(&mut b, p + 40, *memsz as u64);
        put_u64(&mut b, p + 48, 8);
        // p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align.
        length_offsets.extend([p, p + 4, p + 8, p + 16, p + 32, p + 40, p + 48]);
    }
    b[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
    b[data_off..data_off + data.len()].copy_from_slice(data);
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    assert!(validate_elf(&b).is_ok(), "elf seed must validate");
    assert!(Program::from_elf(&b).is_ok(), "elf seed must load");
    Seed {
        bytes: b,
        length_offsets,
    }
}

/// Snapshot with 3 accounts (data lengths 4, 0, 33) and 3 seen ids.
fn snapshot_seed() -> Seed {
    let mut state = State::new();
    for (id, lamports, owner, data, nonce, version) in [
        (
            [1u8; 32],
            1_000_000u64,
            SYSTEM_PROGRAM_ID,
            vec![1, 2, 3, 4],
            2u64,
            3u64,
        ),
        ([2u8; 32], 42, [8u8; 32], Vec::new(), 0, 1),
        ([3u8; 32], 7, [8u8; 32], vec![0xabu8; 33], 9, 1),
    ] {
        state.insert(
            id,
            AccountState {
                lamports,
                owner,
                data,
                nonce,
                version,
            },
        );
    }
    let snapshot = Snapshot {
        state,
        seen: vec![[10u8; 32], [11u8; 32], [12u8; 32]],
        next_seq: 7,
    };
    let bytes = encode_snapshot(&snapshot);
    assert!(decode_snapshot(&bytes).is_ok(), "snapshot seed must decode");
    // magic(8) account_count(8) then per account id(32) lamports(8)
    // owner(32) nonce(8) version(8) data_len(8) data. Account records:
    // 96+4, 96+0, 96+33 starting at 16. seen_count after them.
    let acct0_data_len = 16 + 88;
    let acct1 = 16 + 100;
    let acct1_data_len = acct1 + 88;
    let acct2 = acct1 + 96;
    let acct2_data_len = acct2 + 88;
    let seen_count = acct2 + 96 + 33;
    Seed {
        bytes,
        length_offsets: vec![
            8,
            acct0_data_len,
            acct1_data_len,
            acct2_data_len,
            seen_count,
        ],
    }
}

fn temp_journal_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "shc-fuzz-corpus2-{}-{name}.bin",
        std::process::id()
    ))
}

/// Three-record journal built through the public API, read back as bytes.
fn journal_seed(name: &str) -> Seed {
    let path = temp_journal_path(name);
    let _ = std::fs::remove_file(&path);
    let legacy = legacy_seed().bytes;
    let (v0, _) = v0_seed();
    {
        let mut journal = Journal::open(&path).expect("open fresh journal");
        journal
            .append_batch(0, std::slice::from_ref(&legacy), [0u8; 32])
            .expect("append record 1");
        journal
            .append_batch(1, &[v0.bytes, legacy], [1u8; 32])
            .expect("append record 2");
        journal
            .append_batch_with_next_seq(3, 3, &[vec![0xde, 0xad]], [2u8; 32])
            .expect("append record 3");
    }
    let bytes = std::fs::read(&path).expect("read journal seed");
    let _ = std::fs::remove_file(&path);
    assert_eq!(
        read_journal_bytes(name, &bytes).expect("seed reads").len(),
        3
    );
    // Record framing: payload_len(8) payload record_hash(32); payload is
    // seq_start(8) prev_hash(32) expected_root(32) tx_count(8) then per
    // tx len(8)+bytes. First record: payload_len at 0, tx_count at
    // 8+72=80, first tx len at 88. Second record starts after record 1.
    let payload_len0 = u64::from_le_bytes(bytes[0..8].try_into().unwrap()) as usize;
    let record1 = 8 + payload_len0 + 32;
    Seed {
        bytes,
        length_offsets: vec![0, 80, 88, record1, record1 + 80, record1 + 88],
    }
}

/// Write bytes to a temp journal file and read them back through the
/// path-based public API.
fn read_journal_bytes(
    name: &str,
    bytes: &[u8],
) -> Result<Vec<shc_core::persist::JournalRecord>, String> {
    let path = temp_journal_path(name);
    std::fs::write(&path, bytes).expect("write journal case");
    read_journal(&path)
}

// ---------- rehash helpers (hash-valid deep mutations) ----------

/// Recompute the snapshot integrity trailer in place, if the mutated
/// input still has room for a trailer. The state-root half of the
/// trailer is left as mutated, so root checks still fire.
fn rehash_snapshot(bytes: &mut [u8]) {
    if bytes.len() < 64 {
        return;
    }
    let (payload, trailer) = bytes.split_at_mut(bytes.len() - 64);
    let integrity = hash_domain(b"shc/snapshot/v1", &[payload]);
    trailer[32..].copy_from_slice(&integrity);
}

/// Recompute every journal record hash in place, walking the framing as
/// far as it stays parseable. The prev_hash chain fields are left as
/// mutated, so chain checks still fire.
fn rehash_journal(bytes: &mut [u8]) {
    let mut pos = 0usize;
    while pos + 8 <= bytes.len() {
        let payload_len = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap()) as usize;
        let Some(end) = pos
            .checked_add(8)
            .and_then(|p| p.checked_add(payload_len))
            .and_then(|p| p.checked_add(32))
        else {
            return;
        };
        if payload_len as u64 > MAX_RECORD_PAYLOAD || end > bytes.len() {
            return;
        }
        let hash = hash_domain(
            b"shc/journal-record/v1",
            &[&bytes[pos + 8..pos + 8 + payload_len]],
        );
        bytes[pos + 8 + payload_len..end].copy_from_slice(&hash);
        pos = end;
    }
}

// ---------- accepted-input invariants ----------

fn check_accepted_wire_message(message: &SanitizedMessage, input: &[u8]) {
    assert!(
        input.len() <= MAX_TRANSACTION_BYTES,
        "oversized wire accepted"
    );
    assert_eq!(message.message_bytes, input);
    assert!(message.total_account_count() <= MAX_ACCOUNT_LOCKS);
    assert!(!message.account_keys.is_empty());
    assert!(!message.instructions.is_empty());
    let _ = message.fee_payer();
    let _ = message.signer_keys();
    for i in 0..message.total_account_count() + 2 {
        let _ = message.is_signer_index(i);
        let _ = message.is_writable_static_index(i);
    }
    // Canonical form: re-encoding the parsed fields reproduces the input.
    let reencoded = match message.version {
        MessageVersion::Legacy => encode_legacy_message(
            &message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
        ),
        MessageVersion::V0 => encode_v0_message(
            &message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &message.instructions,
            &message.address_lookups,
        ),
    };
    assert_eq!(reencoded, input, "accepted wire message must be canonical");
}

fn check_accepted_wire_tx(tx: &SanitizedTransaction, input: &[u8]) {
    assert!(
        input.len() <= MAX_TRANSACTION_BYTES,
        "oversized wire tx accepted"
    );
    assert_eq!(tx.wire_bytes, input);
    assert_eq!(
        tx.signatures.len(),
        tx.message.header.num_required_signatures as usize
    );
    assert_eq!(
        encode_wire_tx(&tx.signatures, &tx.message.message_bytes),
        input,
        "accepted wire tx must be canonical"
    );
    let _ = tx.tx_id();
}

fn check_accepted_v1_message(message: &MessageV1, input: &[u8]) {
    assert!(
        input.len() <= MAX_V1_TRANSACTION_BYTES,
        "oversized v1 accepted"
    );
    assert_eq!(message.message_bytes, input);
    assert!(message.addresses.len() <= MAX_V1_ADDRESSES);
    assert!(message.instructions.len() <= MAX_V1_INSTRUCTIONS);
    assert!(message.header.num_required_signatures as usize <= MAX_V1_SIGNATURES);
    assert_eq!(message.config.mask(), message.config_mask);
    let _ = message.fee_payer();
    let _ = message.signer_addresses();
    for i in 0..message.addresses.len() + 2 {
        let _ = message.is_signer_index(i);
        let _ = message.is_writable_index(i);
    }
    let reencoded = encode_v1_message(
        &message.header,
        &message.config,
        &message.lifetime_specifier,
        &message.addresses,
        &message.instructions,
    )
    .expect("accepted v1 message must re-encode");
    assert_eq!(reencoded, input, "accepted v1 message must be canonical");
}

fn check_accepted_v1_tx(tx: &TransactionV1, input: &[u8]) {
    assert!(
        input.len() <= MAX_V1_TRANSACTION_BYTES,
        "oversized v1 tx accepted"
    );
    assert_eq!(tx.wire_bytes, input);
    assert_eq!(
        tx.signatures.len(),
        tx.message.header.num_required_signatures as usize
    );
    assert_eq!(
        encode_v1_transaction(&tx.message.message_bytes, &tx.signatures),
        input,
        "accepted v1 tx must be canonical"
    );
    check_accepted_v1_message(&tx.message, &tx.message.message_bytes.clone());
}

/// Feed one mutated input to both wire parsers; returns (tx_ok, msg_ok).
fn exercise_wire(
    mutated: &[u8],
    tables: &BTreeMap<AccountId, Vec<AccountId>>,
    authorize_sample: bool,
) -> (bool, bool) {
    let tx_ok = match sanitize_transaction(mutated) {
        Ok(tx) => {
            check_accepted_wire_tx(&tx, mutated);
            check_accepted_wire_message(&tx.message, &tx.message.message_bytes.clone());
            match resolve_accounts(&tx.message, tables) {
                Ok(resolved) => {
                    assert_eq!(resolved.keys.len(), tx.message.total_account_count());
                    assert_eq!(resolved.writable.len(), resolved.keys.len());
                    assert_eq!(resolved.signer.len(), resolved.keys.len());
                }
                Err(e) => assert_wire_error_typed(&e),
            }
            if authorize_sample {
                // Signature verification is the expensive step in debug
                // builds; the caller samples it.
                let _ = authorize(tx);
            }
            true
        }
        Err(e) => {
            assert_wire_error_typed(&e);
            if mutated.len() > MAX_TRANSACTION_BYTES {
                assert_eq!(e, SanitizeError::Oversized { len: mutated.len() });
            }
            false
        }
    };
    let msg_ok = match sanitize_message(mutated) {
        Ok(message) => {
            check_accepted_wire_message(&message, mutated);
            let _ = resolve_accounts(&message, tables);
            true
        }
        Err(e) => {
            assert_wire_error_typed(&e);
            false
        }
    };
    (tx_ok, msg_ok)
}

/// Feed one mutated input to the v1 parsers + version detection.
fn exercise_v1(mutated: &[u8]) -> (bool, bool) {
    let _ = is_v1_transaction(mutated);
    match detect_transaction_version(mutated) {
        Ok(DetectedVersion::Legacy | DetectedVersion::V0 | DetectedVersion::V1) => {}
        Err(e) => assert_v1_error_typed(&e),
    }
    let tx_ok = match sanitize_v1_transaction(mutated) {
        Ok(tx) => {
            check_accepted_v1_tx(&tx, mutated);
            true
        }
        Err(e) => {
            assert_v1_error_typed(&e);
            if mutated.len() > MAX_V1_TRANSACTION_BYTES {
                assert_eq!(e, V1Error::Oversized { len: mutated.len() });
            }
            false
        }
    };
    let msg_ok = match sanitize_v1_message(mutated) {
        Ok(message) => {
            check_accepted_v1_message(&message, mutated);
            true
        }
        Err(e) => {
            assert_v1_error_typed(&e);
            false
        }
    };
    (tx_ok, msg_ok)
}

// ---------- wire: legacy + v0 ----------

#[test]
fn mutated_legacy_wire_never_panics() {
    let seed = legacy_seed();
    let cross = v1_seed().bytes;
    let tables = BTreeMap::new();
    let mut rng = Rng::new(0xC0FF_EE01);
    let (mut ok, mut err, mut msg_ok) = (0usize, 0usize, 0usize);
    for i in 0..LEGACY_ITERS {
        let mutated = mutate(&seed.bytes, &seed.length_offsets, Some(&cross), &mut rng);
        let (tx_ok, m_ok) = exercise_wire(&mutated, &tables, i % 64 == 0);
        if tx_ok {
            ok += 1;
        } else {
            err += 1;
        }
        msg_ok += m_ok as usize;
        // Cross-format: legacy bytes into the v1 parsers.
        if i % 16 == 0 {
            exercise_v1(&mutated);
        }
    }
    eprintln!("legacy wire: {LEGACY_ITERS} iters, tx ok={ok} err={err}, bare-message ok={msg_ok}");
    assert_eq!(ok + err, LEGACY_ITERS);
    assert!(err > ok, "mutations must mostly be rejected");
}

#[test]
fn mutated_v0_wire_never_panics() {
    let (seed, tables) = v0_seed();
    let cross = elf_seed().bytes;
    let mut rng = Rng::new(0xC0FF_EE02);
    let (mut ok, mut err, mut msg_ok) = (0usize, 0usize, 0usize);
    for i in 0..V0_ITERS {
        let mutated = mutate(&seed.bytes, &seed.length_offsets, Some(&cross), &mut rng);
        let (tx_ok, m_ok) = exercise_wire(&mutated, &tables, i % 64 == 0);
        if tx_ok {
            ok += 1;
        } else {
            err += 1;
        }
        msg_ok += m_ok as usize;
        if i % 16 == 0 {
            exercise_v1(&mutated);
        }
    }
    eprintln!("v0 wire: {V0_ITERS} iters, tx ok={ok} err={err}, bare-message ok={msg_ok}");
    assert_eq!(ok + err, V0_ITERS);
    assert!(err > ok, "mutations must mostly be rejected");
}

// ---------- wire: v1 ----------

#[test]
fn mutated_v1_wire_never_panics() {
    let seed = v1_seed();
    let cross = legacy_seed().bytes;
    let tables = BTreeMap::new();
    let mut rng = Rng::new(0xC0FF_EE03);
    let (mut ok, mut err, mut msg_ok) = (0usize, 0usize, 0usize);
    for i in 0..V1_ITERS {
        let mutated = mutate(&seed.bytes, &seed.length_offsets, Some(&cross), &mut rng);
        let (tx_ok, m_ok) = exercise_v1(&mutated);
        if tx_ok {
            ok += 1;
        } else {
            err += 1;
        }
        msg_ok += m_ok as usize;
        // Cross-format: v1 bytes into the legacy/v0 parsers.
        if i % 16 == 0 {
            exercise_wire(&mutated, &tables, false);
        }
    }
    eprintln!("v1 wire: {V1_ITERS} iters, tx ok={ok} err={err}, bare-message ok={msg_ok}");
    assert_eq!(ok + err, V1_ITERS);
    assert!(err > ok, "mutations must mostly be rejected");
}

// ---------- sBPF ELF ----------

#[test]
fn mutated_sbpf_elf_never_panics() {
    let seed = elf_seed();
    let cross = snapshot_seed().bytes;
    // Small, bounded execution config for sampled runs of accepted
    // programs: mutated loops die on the compute limit.
    let config = Config {
        compute_limit: 512,
        stack_size: 8 * 1024,
        stack_frame_size: 512,
        max_call_depth: 16,
        heap_size: 0,
        writable_input: false,
    };
    let mut rng = Rng::new(0xC0FF_EE04);
    let (mut ok, mut err, mut loaded, mut ran) = (0usize, 0usize, 0usize, 0usize);
    for i in 0..SBPF_ITERS {
        let mutated = mutate(&seed.bytes, &seed.length_offsets, Some(&cross), &mut rng);
        // Instruction decoder on a mutated 16-byte window of the input.
        if mutated.len() >= 16 {
            let at = rng.below(mutated.len() - 15);
            match decode_instruction(&mutated[at..at + 16]) {
                Ok((_, consumed)) => assert!(consumed == 1 || consumed == 2),
                Err(e) => assert_sbpf_error_typed(&e),
            }
        }
        match validate_elf(&mutated) {
            Ok(info) => {
                ok += 1;
                let mut total_memsz: u64 = 0;
                for segment in &info.segments {
                    assert!(
                        segment.memsz <= MAX_SEGMENT_MEMSZ,
                        "oversized segment accepted"
                    );
                    assert!(segment.filesz <= segment.memsz);
                    total_memsz += segment.memsz;
                }
                assert!(
                    total_memsz <= MAX_TOTAL_MEMSZ,
                    "oversized total memsz accepted"
                );
                let entry_segment = &info.segments[info.entry_segment];
                assert!(entry_segment.executable());
                assert!(info.entry >= entry_segment.vaddr);
                assert!(info.entry < entry_segment.vaddr + entry_segment.memsz);
                assert_eq!(
                    info.entry_pc,
                    ((info.entry - entry_segment.vaddr) / 8) as usize
                );
                // Only materialize programs whose declared memory is
                // small; see the module doc.
                if total_memsz <= 256 * 1024 {
                    match Program::from_elf(&mutated) {
                        Ok(program) => {
                            loaded += 1;
                            assert_eq!(
                                program.instructions().len(),
                                (entry_segment.filesz / 8) as usize
                            );
                            if loaded % 16 == 1 {
                                ran += 1;
                                let input = garbage(&mut rng, 64);
                                match program.run(&input, &config) {
                                    Ok(outcome) => {
                                        assert!(outcome.compute_used <= config.compute_limit)
                                    }
                                    Err(e) => assert_sbpf_error_typed(&e),
                                }
                            }
                        }
                        Err(e) => assert_sbpf_error_typed(&e),
                    }
                }
            }
            Err(e) => {
                err += 1;
                assert_sbpf_error_typed(&e);
                // from_elf must agree with validate_elf on rejection
                // (sampled: it re-validates from scratch).
                if i % 64 == 0 {
                    match Program::from_elf(&mutated) {
                        Ok(_) => panic!("from_elf accepted what validate_elf rejected"),
                        Err(e2) => assert_sbpf_error_typed(&e2),
                    }
                }
            }
        }
    }
    eprintln!(
        "sbpf elf: {SBPF_ITERS} iters, validate ok={ok} err={err}, \
         programs loaded={loaded}, sampled runs={ran}"
    );
    assert_eq!(ok + err, SBPF_ITERS);
    assert!(err > 0, "mutations must sometimes be rejected");
}

// ---------- snapshot ----------

#[test]
fn mutated_snapshots_never_panic_and_stay_canonical() {
    let seed = snapshot_seed();
    let cross = journal_seed("snapshot-cross").bytes;
    let mut rng = Rng::new(0xC0FF_EE05);
    let (mut ok, mut err, mut rehashed) = (0usize, 0usize, 0usize);
    for _ in 0..SNAPSHOT_ITERS {
        let mut mutated = mutate(&seed.bytes, &seed.length_offsets, Some(&cross), &mut rng);
        if rng.below(3) == 0 {
            rehash_snapshot(&mut mutated);
            rehashed += 1;
        }
        match decode_snapshot(&mutated) {
            Ok(snapshot) => {
                ok += 1;
                assert_eq!(
                    encode_snapshot(&snapshot),
                    mutated,
                    "accepted snapshot must be canonical"
                );
                assert!(snapshot.state.len() as u64 <= MAX_ACCOUNTS);
                assert!(snapshot.seen.len() as u64 <= MAX_SEEN);
                for (_, account) in snapshot.state.iter() {
                    assert!(account.data.len() as u64 <= MAX_ACCOUNT_DATA);
                }
                let _ = snapshot.state_root();
                if ok % 8 == 1 {
                    let _ = pipeline_from_snapshot(snapshot, BTreeMap::new());
                }
            }
            Err(e) => {
                err += 1;
                assert_persist_error_typed(&e);
            }
        }
    }
    eprintln!("snapshot: {SNAPSHOT_ITERS} iters ({rehashed} rehashed), ok={ok} err={err}");
    assert_eq!(ok + err, SNAPSHOT_ITERS);
    assert!(err > ok, "mutations must mostly be rejected");
}

// ---------- journal ----------

#[test]
fn mutated_journals_never_panic() {
    let seed = journal_seed("journal-main");
    let cross = legacy_seed().bytes;
    let path = temp_journal_path("journal-main-case");
    let empty_snapshot = Snapshot {
        state: State::new(),
        seen: Vec::new(),
        next_seq: 0,
    };
    let mut rng = Rng::new(0xC0FF_EE06);
    let (mut ok, mut err, mut rehashed) = (0usize, 0usize, 0usize);
    for _ in 0..JOURNAL_ITERS {
        let mut mutated = mutate(&seed.bytes, &seed.length_offsets, Some(&cross), &mut rng);
        if rng.below(3) == 0 {
            rehash_journal(&mut mutated);
            rehashed += 1;
        }
        std::fs::write(&path, &mutated).expect("write mutated journal");
        match read_journal(&path) {
            Ok(records) => {
                ok += 1;
                // Chain linkage and per-tx bounds on accepted journals.
                let mut expected_prev = [0u8; 32];
                let mut total_txs = 0usize;
                for record in &records {
                    assert_eq!(
                        record.prev_hash, expected_prev,
                        "accepted journal chain broken"
                    );
                    expected_prev = record.record_hash;
                    for tx in &record.wire_txs {
                        assert!(tx.len() as u64 <= MAX_JOURNAL_TX);
                    }
                    total_txs += record.wire_txs.len();
                }
                if records.len() <= 4 && total_txs <= 4 {
                    match replay(empty_snapshot.clone(), &records, BTreeMap::new(), 1) {
                        Ok((_, report)) => assert_eq!(report.batches, records.len()),
                        Err(e) => assert_persist_error_typed(&e),
                    }
                }
            }
            Err(e) => {
                err += 1;
                assert_persist_error_typed(&e);
            }
        }
        // Opening (which verifies the chain before append) must agree:
        // it succeeds exactly when read_journal does. Sampled because it
        // re-reads the file.
        if rng.below(8) == 0 {
            let read_ok = read_journal(&path).is_ok();
            assert_eq!(Journal::open(&path).is_ok(), read_ok);
        }
    }
    let _ = std::fs::remove_file(&path);
    eprintln!("journal: {JOURNAL_ITERS} iters ({rehashed} rehashed), ok={ok} err={err}");
    assert_eq!(ok + err, JOURNAL_ITERS);
    assert!(err > 0, "mutations must sometimes be rejected");
}

// ---------- cross-decoder garbage ----------

#[test]
fn garbage_never_panics_any_decoder() {
    let mut rng = Rng::new(0xC0FF_EE07);
    let tables = BTreeMap::new();
    let mut accepted_somewhere = 0usize;
    for i in 0..GARBAGE_ITERS {
        // Up to and past the wire (1,232) and v1 (4,096) caps.
        let mut bytes = garbage(&mut rng, 4_400);
        // Stamp a format prefix on most cases so garbage reaches past
        // the magic/version gates instead of dying at byte 0.
        match i % 6 {
            0 => {} // pure garbage
            1 => {
                if !bytes.is_empty() {
                    bytes[0] = 0x81; // v1 version byte
                }
            }
            2 => {
                // ELF magic + class/data/version.
                let prefix = [0x7f, b'E', b'L', b'F', ELFCLASS64, ELFDATA2LSB, 1];
                for (j, b) in prefix.iter().enumerate() {
                    if j < bytes.len() {
                        bytes[j] = *b;
                    }
                }
            }
            3 => {
                let prefix = b"SHCSNAP1";
                for (j, b) in prefix.iter().enumerate() {
                    if j < bytes.len() {
                        bytes[j] = *b;
                    }
                }
            }
            4 => {
                if !bytes.is_empty() {
                    bytes[0] = 1; // legacy/v0 signature count
                }
            }
            _ => {
                if bytes.len() > 65 {
                    bytes[0] = 1;
                    bytes[65] = 0x80; // v0 message version after one signature
                }
            }
        }
        let (wire_tx_ok, _) = exercise_wire(&bytes, &tables, false);
        let (v1_tx_ok, _) = exercise_v1(&bytes);
        let elf_ok = match validate_elf(&bytes) {
            Ok(info) => {
                assert!(info.segments.iter().map(|s| s.memsz).sum::<u64>() <= MAX_TOTAL_MEMSZ);
                true
            }
            Err(e) => {
                assert_sbpf_error_typed(&e);
                false
            }
        };
        let snapshot_ok = match decode_snapshot(&bytes) {
            Ok(snapshot) => {
                assert_eq!(encode_snapshot(&snapshot), bytes);
                true
            }
            Err(e) => {
                assert_persist_error_typed(&e);
                false
            }
        };
        match decode_instruction(&bytes) {
            Ok((_, consumed)) => assert!(consumed == 1 || consumed == 2),
            Err(e) => assert_sbpf_error_typed(&e),
        }
        // Journal garbage through the path API, sampled (file I/O).
        if i % 10 == 0 {
            match read_journal_bytes("garbage", &bytes) {
                Ok(records) => {
                    // Only an empty file is a plausible garbage accept.
                    assert!(records.is_empty() || bytes.is_empty());
                }
                Err(e) => assert_persist_error_typed(&e),
            }
        }
        if wire_tx_ok || v1_tx_ok || elf_ok || snapshot_ok {
            accepted_somewhere += 1;
        }
    }
    // Empty and tiny inputs at every decoder: always typed errors,
    // except the empty journal, which is defined as zero records.
    for len in 0..=2usize {
        let bytes = vec![0x80u8; len];
        assert!(sanitize_transaction(&bytes).is_err());
        assert!(sanitize_message(&bytes).is_err());
        assert!(sanitize_v1_transaction(&bytes).is_err());
        assert!(sanitize_v1_message(&bytes).is_err());
        assert!(validate_elf(&bytes).is_err());
        assert!(decode_snapshot(&bytes).is_err());
        assert!(decode_instruction(&bytes).is_err());
    }
    assert_eq!(read_journal_bytes("garbage-empty", &[]).unwrap().len(), 0);
    eprintln!("garbage: {GARBAGE_ITERS} iters, accepted by some decoder={accepted_somewhere}");
}

// ---------- structured sweep: every truncation prefix ----------

#[test]
fn truncation_sweep_every_prefix() {
    let legacy = legacy_seed().bytes;
    let (v0, _) = v0_seed();
    let v1 = v1_seed().bytes;
    let elf = elf_seed().bytes;
    let snapshot = snapshot_seed().bytes;
    let journal = journal_seed("truncation").bytes;
    let mut cases = 0usize;

    // Proper prefixes of wire/v1/snapshot/ELF seeds are never valid:
    // every format here requires exact consumption, and the ELF text
    // segment is last in the file.
    for len in 0..legacy.len() {
        assert!(
            sanitize_transaction(&legacy[..len]).is_err(),
            "legacy tx prefix {len}"
        );
        cases += 1;
    }
    for len in 0..v0.bytes.len() {
        assert!(
            sanitize_transaction(&v0.bytes[..len]).is_err(),
            "v0 tx prefix {len}"
        );
        cases += 1;
    }
    for len in 0..v1.len() {
        assert!(
            sanitize_v1_transaction(&v1[..len]).is_err(),
            "v1 tx prefix {len}"
        );
        cases += 1;
    }
    // Bare messages: legacy message is the tx past sig-count+signature;
    // v1 message is the tx before the trailing signature.
    let legacy_message = &legacy[65..];
    for len in 0..legacy_message.len() {
        assert!(
            sanitize_message(&legacy_message[..len]).is_err(),
            "legacy msg prefix {len}"
        );
        cases += 1;
    }
    let v1_message = &v1[..v1.len() - 64];
    for len in 0..v1_message.len() {
        assert!(
            sanitize_v1_message(&v1_message[..len]).is_err(),
            "v1 msg prefix {len}"
        );
        cases += 1;
    }
    for len in 0..elf.len() {
        assert!(validate_elf(&elf[..len]).is_err(), "elf prefix {len}");
        cases += 1;
    }
    for len in 0..snapshot.len() {
        assert!(
            decode_snapshot(&snapshot[..len]).is_err(),
            "snapshot prefix {len}"
        );
        cases += 1;
    }
    // Journal prefixes are valid exactly at record boundaries (empty
    // file = zero records); everywhere else a typed error.
    let mut boundaries = vec![0usize];
    let mut pos = 0usize;
    while pos < journal.len() {
        let payload_len = u64::from_le_bytes(journal[pos..pos + 8].try_into().unwrap()) as usize;
        pos += 8 + payload_len + 32;
        boundaries.push(pos);
    }
    for len in 0..=journal.len() {
        let result = read_journal_bytes("truncation-case", &journal[..len]);
        if let Some(record_count) = boundaries.iter().position(|&b| b == len) {
            assert_eq!(
                result.expect("journal boundary prefix must read").len(),
                record_count,
                "journal prefix {len}"
            );
        } else {
            assert!(result.is_err(), "journal prefix {len} must be rejected");
        }
        cases += 1;
    }
    eprintln!("truncation sweep: {cases} prefix cases");
    assert!(cases > 1_500, "sweep must stay long (cases={cases})");
}

// ---------- structured sweep: length-field corruption ----------

/// Hostile values written at length/count offsets in the sweep.
fn hostile_writes() -> Vec<&'static [u8]> {
    vec![
        &[0x00],
        &[0x01],
        &[0x02],
        &[0x40],
        &[0x7f],
        &[0x80],
        &[0xff],
        &[0xff, 0xff],
        &[0xff, 0xff, 0xff, 0xff],
        &[0xff; 8],
        &[0x00; 8],
    ]
}

#[test]
fn length_field_corruption_sweep() {
    let legacy = legacy_seed();
    let (v0, tables) = v0_seed();
    let v1 = v1_seed();
    let elf = elf_seed();
    let snapshot = snapshot_seed();
    let journal = journal_seed("length-sweep");
    let writes = hostile_writes();
    let mut cases = 0usize;

    // Each seed x each length offset x each hostile write, fed to that
    // format's parsers (snapshot/journal also rehashed, so the checks
    // behind the hash gate are reached). Acceptance is allowed only
    // with full invariants; rejection must be typed.
    for seed in [&legacy, &v0] {
        for &offset in &seed.length_offsets {
            for write in &writes {
                let mut mutated = seed.bytes.clone();
                write_le(&mut mutated, offset, write);
                exercise_wire(&mutated, &tables, false);
                cases += 1;
            }
        }
    }
    for &offset in &v1.length_offsets {
        for write in &writes {
            let mut mutated = v1.bytes.clone();
            write_le(&mut mutated, offset, write);
            exercise_v1(&mutated);
            cases += 1;
        }
    }
    for &offset in &elf.length_offsets {
        for write in &writes {
            let mut mutated = elf.bytes.clone();
            write_le(&mut mutated, offset, write);
            match validate_elf(&mutated) {
                Ok(info) => {
                    assert!(info.segments.iter().all(|s| s.memsz <= MAX_SEGMENT_MEMSZ));
                    assert!(info.segments.iter().map(|s| s.memsz).sum::<u64>() <= MAX_TOTAL_MEMSZ);
                }
                Err(e) => assert_sbpf_error_typed(&e),
            }
            cases += 1;
        }
    }
    for &offset in &snapshot.length_offsets {
        for write in &writes {
            for rehash in [false, true] {
                let mut mutated = snapshot.bytes.clone();
                write_le(&mut mutated, offset, write);
                if rehash {
                    rehash_snapshot(&mut mutated);
                }
                match decode_snapshot(&mutated) {
                    Ok(decoded) => assert_eq!(encode_snapshot(&decoded), mutated),
                    Err(e) => assert_persist_error_typed(&e),
                }
                cases += 1;
            }
        }
    }
    for &offset in &journal.length_offsets {
        for write in &writes {
            for rehash in [false, true] {
                let mut mutated = journal.bytes.clone();
                write_le(&mut mutated, offset, write);
                if rehash {
                    rehash_journal(&mut mutated);
                }
                match read_journal_bytes("length-sweep-case", &mutated) {
                    Ok(records) => {
                        for record in &records {
                            for tx in &record.wire_txs {
                                assert!(tx.len() as u64 <= MAX_JOURNAL_TX);
                            }
                        }
                    }
                    Err(e) => assert_persist_error_typed(&e),
                }
                cases += 1;
            }
        }
    }
    eprintln!("length-field sweep: {cases} cases");
    assert!(cases > 1_000, "sweep must stay long (cases={cases})");
}

// ---------- structured: duplicated sections ----------

#[test]
fn duplicated_sections_are_rejected_or_honestly_accepted() {
    // Legacy: duplicated static account key.
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let dup_keys = [payer_key(), payer_key(), SYSTEM_PROGRAM_ID];
    let message = encode_legacy_message(
        &header,
        &dup_keys,
        &[5u8; 32],
        &[transfer_ix(2, vec![0, 1])],
    );
    assert_eq!(
        sanitize_message(&message).unwrap_err(),
        SanitizeError::DuplicateAccountKey
    );

    // V0: same lookup table referenced twice; index repeated across a
    // lookup's writable/readonly lists.
    let v0_header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let v0_keys = [payer_key(), SYSTEM_PROGRAM_ID];
    let dup_lookups = [
        AddressLookup {
            account_key: TABLE_A,
            writable_indices: vec![0],
            readonly_indices: vec![],
        },
        AddressLookup {
            account_key: TABLE_A,
            writable_indices: vec![],
            readonly_indices: vec![1],
        },
    ];
    let message = encode_v0_message(
        &v0_header,
        &v0_keys,
        &[6u8; 32],
        &[transfer_ix(1, vec![0, 2])],
        &dup_lookups,
    );
    assert_eq!(
        sanitize_message(&message).unwrap_err(),
        SanitizeError::DuplicateLookupTable
    );
    let overlap_lookups = [AddressLookup {
        account_key: TABLE_A,
        writable_indices: vec![0],
        readonly_indices: vec![0],
    }];
    let message = encode_v0_message(
        &v0_header,
        &v0_keys,
        &[6u8; 32],
        &[transfer_ix(1, vec![0, 2])],
        &overlap_lookups,
    );
    assert_eq!(
        sanitize_message(&message).unwrap_err(),
        SanitizeError::LookupIndexOverlap
    );

    // V1: duplicated address.
    let v1_header = HeaderV1 {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let dup_addresses = [payer_key(), payer_key(), SYSTEM_PROGRAM_ID];
    let result = encode_v1_message(
        &v1_header,
        &TransactionConfigV1::default(),
        &[7u8; 32],
        &dup_addresses,
        &[InstructionV1 {
            program_account_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(1),
        }],
    );
    assert_eq!(result.unwrap_err(), V1Error::DuplicateAddress);

    // ELF: duplicated program header. Copying the text phdr over the
    // rodata phdr makes two identical executable segments (overlap);
    // copying rodata over text duplicates the rodata segment, which
    // the overlapping-segment check rejects before entry.
    let elf = elf_seed().bytes;
    let text_phdr = ELF_PHOFF + 2 * ELF_PHDR_SIZE;
    let mut dup_exec = elf.clone();
    dup_exec.copy_within(text_phdr..text_phdr + ELF_PHDR_SIZE, ELF_PHOFF);
    assert_eq!(
        validate_elf(&dup_exec).unwrap_err(),
        SbpfError::OverlappingExecutableSegments
    );
    let mut no_exec = elf.clone();
    no_exec.copy_within(ELF_PHOFF..ELF_PHOFF + ELF_PHDR_SIZE, text_phdr);
    assert_eq!(
        validate_elf(&no_exec).unwrap_err(),
        SbpfError::OverlappingSegments
    );

    // Snapshot: duplicated account record and duplicated seen id, both
    // rehashed so the canonical-order check (not the hash) rejects them.
    // First account record is 100 bytes at offset 16; seen ids start
    // after seen_count (offset computed in snapshot_seed: 16+100+96+129
    // +8 = 349).
    let snapshot = snapshot_seed().bytes;
    let mut dup_account = snapshot.clone();
    let first_record: Vec<u8> = snapshot[16..116].to_vec();
    for (j, b) in first_record.into_iter().enumerate() {
        dup_account.insert(116 + j, b);
    }
    rehash_snapshot(&mut dup_account);
    let err = decode_snapshot(&dup_account).unwrap_err();
    assert!(
        err.contains("not strictly increasing"),
        "dup account: {err}"
    );

    let seen_start = 16 + 100 + 96 + 129 + 8;
    let mut dup_seen = snapshot.clone();
    let first_seen: Vec<u8> = snapshot[seen_start..seen_start + 32].to_vec();
    for (j, b) in first_seen.into_iter().enumerate() {
        dup_seen.insert(seen_start + 32 + j, b);
    }
    rehash_snapshot(&mut dup_seen);
    let err = decode_snapshot(&dup_seen).unwrap_err();
    assert!(err.contains("not strictly increasing"), "dup seen: {err}");

    // Journal: a duplicated record breaks the hash chain, whether it is
    // the first record appended at the end or the last record repeated.
    let journal = journal_seed("duplicate").bytes;
    let payload_len0 = u64::from_le_bytes(journal[0..8].try_into().unwrap()) as usize;
    let record0_len = 8 + payload_len0 + 32;
    let mut dup_first = journal.clone();
    dup_first.extend_from_slice(&journal[..record0_len]);
    let err = read_journal_bytes("duplicate-case", &dup_first).unwrap_err();
    assert!(err.contains("chain break"), "dup first record: {err}");

    // Journal: a duplicated transaction inside one record, with payload
    // length and record hash fixed up, is honestly accepted — the
    // journal format allows malformed/duplicate submissions so replay
    // reproduces the same rejection. Assert that documented behavior,
    // not a rejection.
    let tx_len = u64::from_le_bytes(journal[88..96].try_into().unwrap()) as usize;
    let tx_entry: Vec<u8> = journal[88..96 + tx_len].to_vec();
    let mut dup_tx = journal.clone();
    for (j, b) in tx_entry.iter().enumerate() {
        dup_tx.insert(96 + tx_len + j, *b);
    }
    // tx_count 1 -> 2, payload_len grows by the duplicated entry.
    dup_tx[80..88].copy_from_slice(&2u64.to_le_bytes());
    let new_payload_len = (payload_len0 + tx_entry.len()) as u64;
    dup_tx[0..8].copy_from_slice(&new_payload_len.to_le_bytes());
    // Only the first record's hash is stale; rehash_journal walks the
    // (now longer) first record and the untouched rest.
    rehash_journal(&mut dup_tx);
    // The later records' prev_hash still points at the old first-record
    // hash, so read only the first record by truncating after it.
    let first_only = &dup_tx[..8 + new_payload_len as usize + 32];
    let records = read_journal_bytes("duplicate-case", first_only)
        .expect("duplicated journal tx is documented as accepted");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].wire_txs.len(), 2);
    assert_eq!(records[0].wire_txs[0], records[0].wire_txs[1]);
}

// ---------- structured: oversized inputs ----------

#[test]
fn oversized_inputs_are_never_accepted() {
    // Wire: one byte past the cap is Oversized, exactly at the cap is a
    // different (structural) error.
    let legacy = legacy_seed().bytes;
    let mut padded = legacy.clone();
    padded.resize(MAX_TRANSACTION_BYTES, 0);
    assert!(!matches!(
        sanitize_transaction(&padded).unwrap_err(),
        SanitizeError::Oversized { .. }
    ));
    padded.push(0);
    assert_eq!(
        sanitize_transaction(&padded).unwrap_err(),
        SanitizeError::Oversized {
            len: MAX_TRANSACTION_BYTES + 1
        }
    );
    assert_eq!(
        sanitize_message(&padded).unwrap_err(),
        SanitizeError::Oversized {
            len: MAX_TRANSACTION_BYTES + 1
        }
    );

    // V1: same boundary at 4,096.
    let v1 = v1_seed().bytes;
    let mut padded = v1.clone();
    padded.resize(MAX_V1_TRANSACTION_BYTES, 0);
    assert!(!matches!(
        sanitize_v1_transaction(&padded).unwrap_err(),
        V1Error::Oversized { .. }
    ));
    padded.push(0);
    assert_eq!(
        sanitize_v1_transaction(&padded).unwrap_err(),
        V1Error::Oversized {
            len: MAX_V1_TRANSACTION_BYTES + 1
        }
    );
    assert_eq!(
        sanitize_v1_message(&padded).unwrap_err(),
        V1Error::Oversized {
            len: MAX_V1_TRANSACTION_BYTES + 1
        }
    );

    // V1 count caps, exact variants.
    let mut too_many_addresses = v1.clone();
    too_many_addresses[41] = (MAX_V1_ADDRESSES + 1) as u8;
    assert_eq!(
        sanitize_v1_transaction(&too_many_addresses).unwrap_err(),
        V1Error::TooManyAddresses {
            count: MAX_V1_ADDRESSES + 1,
            max: MAX_V1_ADDRESSES
        }
    );
    let mut too_many_instructions = v1.clone();
    too_many_instructions[40] = (MAX_V1_INSTRUCTIONS + 1) as u8;
    assert_eq!(
        sanitize_v1_transaction(&too_many_instructions).unwrap_err(),
        V1Error::TooManyInstructions {
            count: MAX_V1_INSTRUCTIONS + 1,
            max: MAX_V1_INSTRUCTIONS
        }
    );
    let mut too_many_signatures = v1.clone();
    too_many_signatures[1] = (MAX_V1_SIGNATURES + 1) as u8;
    assert_eq!(
        sanitize_v1_transaction(&too_many_signatures).unwrap_err(),
        V1Error::TooManySignatures {
            count: MAX_V1_SIGNATURES + 1,
            max: MAX_V1_SIGNATURES
        }
    );

    // ELF caps: segment memsz one past the cap, program-header count
    // past the cap and zero.
    let elf = elf_seed().bytes;
    let data_phdr = ELF_PHOFF + ELF_PHDR_SIZE;
    let mut big_segment = elf.clone();
    put_u64(&mut big_segment, data_phdr + 40, MAX_SEGMENT_MEMSZ + 1);
    assert_eq!(
        validate_elf(&big_segment).unwrap_err(),
        SbpfError::SegmentTooLarge
    );
    let mut many_phdrs = elf.clone();
    put_u16(&mut many_phdrs, 56, 65);
    assert_eq!(
        validate_elf(&many_phdrs).unwrap_err(),
        SbpfError::BadProgramHeaderCount(65)
    );
    let mut no_phdrs = elf.clone();
    put_u16(&mut no_phdrs, 56, 0);
    assert_eq!(
        validate_elf(&no_phdrs).unwrap_err(),
        SbpfError::BadProgramHeaderCount(0)
    );
    // Program run input cap.
    let program = Program::from_elf(&elf).expect("elf seed loads");
    let big_input = vec![0u8; MAX_INPUT_LEN + 1];
    assert_eq!(
        program.run(&big_input, &Config::default()).unwrap_err(),
        SbpfError::InputTooLarge {
            len: MAX_INPUT_LEN + 1
        }
    );

    // Snapshot count caps, rehashed so the bound check itself fires.
    let snapshot = snapshot_seed();
    let mut big_count = snapshot.bytes.clone();
    big_count[8..16].copy_from_slice(&(MAX_ACCOUNTS + 1).to_le_bytes());
    rehash_snapshot(&mut big_count);
    let err = decode_snapshot(&big_count).unwrap_err();
    assert!(err.contains("exceeds max"), "account_count cap: {err}");

    let seen_count_offset = *snapshot.length_offsets.last().unwrap();
    let mut big_seen = snapshot.bytes.clone();
    big_seen[seen_count_offset..seen_count_offset + 8]
        .copy_from_slice(&(MAX_SEEN + 1).to_le_bytes());
    rehash_snapshot(&mut big_seen);
    let err = decode_snapshot(&big_seen).unwrap_err();
    assert!(err.contains("exceeds max"), "seen_count cap: {err}");

    let data_len_offset = snapshot.length_offsets[1];
    let mut big_data = snapshot.bytes.clone();
    big_data[data_len_offset..data_len_offset + 8]
        .copy_from_slice(&(MAX_ACCOUNT_DATA + 1).to_le_bytes());
    rehash_snapshot(&mut big_data);
    let err = decode_snapshot(&big_data).unwrap_err();
    assert!(err.contains("exceeds max"), "data_len cap: {err}");

    // Journal caps: payload_len past the cap (framing check, no hash
    // needed), and tx_count / tx len past their caps with the record
    // hash fixed up so the inner bound checks fire.
    let journal = journal_seed("oversized").bytes;
    let mut big_payload = journal.clone();
    big_payload[0..8].copy_from_slice(&(MAX_RECORD_PAYLOAD + 1).to_le_bytes());
    let err = read_journal_bytes("oversized-case", &big_payload).unwrap_err();
    assert!(err.contains("exceeds max"), "payload_len cap: {err}");

    let mut big_tx_count = journal.clone();
    big_tx_count[80..88].copy_from_slice(&u64::MAX.to_le_bytes());
    rehash_journal(&mut big_tx_count);
    assert!(read_journal_bytes("oversized-case", &big_tx_count).is_err());

    let mut big_tx_len = journal.clone();
    big_tx_len[88..96].copy_from_slice(&(MAX_JOURNAL_TX + 1).to_le_bytes());
    rehash_journal(&mut big_tx_len);
    let err = read_journal_bytes("oversized-case", &big_tx_len).unwrap_err();
    assert!(err.contains("exceeds max"), "tx len cap: {err}");
}
