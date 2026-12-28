#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Deterministic mutation corpus round 3: cross-format confusion,
//! structured/semantic mutation, and invariant oracles.
//!
//! Rounds 1-2 (`fuzz_corpus.rs`, `fuzz_corpus2.rs`) mutate *bytes* of one
//! format at a time and feed them to that format's parser. This round is
//! deliberately different, so the corpora compose instead of duplicating:
//!
//! 1. **Cross-format confusion** — mutated bytes from every seed format
//!    (legacy wire, v1 wire, sBPF ELF, snapshot) are fed to *every*
//!    decoder (wire, v1, ELF, snapshot, version detection). Invariants:
//!    version detection agrees with `is_v1_transaction`, a v1 acceptance
//!    implies the `0x81` version byte, a legacy/v0 detection never yields
//!    a v1 acceptance, accepted snapshots re-encode to exactly themselves,
//!    accepted wire transactions re-sanitize deterministically, and all
//!    accepted counts stay inside their documented caps.
//! 2. **Structured semantic mutation** — instead of flipping bytes, the
//!    *fields* are mutated and re-encoded through the public encoders:
//!    wire/v1 headers, key lists (duplicates, empty), instruction indices
//!    past the account list, v1 config values at extremes; sBPF raw
//!    instruction words, memory regions (overlap, wrapping bases,
//!    permission mixes), and run configs at/over their bounds; snapshot
//!    structs (duplicate seen ids, extreme balances/sequences) and journal
//!    records replayed against mutated snapshots.
//! 3. **Cluster semantic fuzz** — mutated genesis sets, fault plans
//!    (rates above 1000 per mille, faults for unknown nodes/batches,
//!    huge lag), and batches (empty, duplicate ids, self/zero/overflow
//!    transfers, unknown accounts) through the public cluster API, with
//!    the five-number accounting invariant (`reconciles`) and audit
//!    coherence checked after every operation, plus a determinism check
//!    (same seed scenario run twice gives identical roots/audit).
//! 4. **Invariant-checker oracles** — the `invariants` helpers are fed
//!    mutated states/outcomes/id-lists/diffs and their verdicts are
//!    compared against independent oracle computations in this file, so
//!    a checker that always passes (or always fails) is caught.
//!    `check_parallel_equals_sequential` must actually pass on mutated
//!    transaction batches at several worker counts.
//!
//! Everything is deterministic (xorshift64*, fixed seeds), public-API
//! only, no new dependencies. Runtime is bounded by construction:
//! mutated inputs are length-capped, sBPF runs use tiny compute limits
//! and capped stack/heap, cluster lag is advanced only a few rounds
//! (never `flush_pending` behind a huge lag — see the hazard note in
//! `cluster_huge_lag_is_bounded_by_caller_not_api`), and batch/account
//! counts are small. A panic anywhere fails the test by construction.
//!
//! Still not coverage-guided fuzzing; see `docs/SECURITY-MODEL.md`
//! finding F7. Passing proves these seeded cases do not panic and the
//! named invariants hold on them — nothing about unmutated crafted
//! inputs, mainnet, or production readiness.

use std::collections::BTreeMap;

use shc_core::auth::sign_message;
use shc_core::cluster::{
    Cluster, ClusterConfig, ClusterError, DistributionModel, Fault, FaultPlan, SimTx, sim_account,
    sim_tx,
};
use shc_core::invariants::{
    Invariant, InvariantReport, check_lamport_conservation, check_no_double_commit,
    check_parallel_equals_sequential, check_stale_diff_is_rejected,
    check_unauthorized_no_fee_no_state, compare_parallel_sequential,
};
use shc_core::persist::{JournalRecord, Snapshot, decode_snapshot, encode_snapshot, replay};
use shc_core::sbpf::{
    Config, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_BPF, Memory, MemoryRegion, PF_R, PF_X, PT_LOAD,
    Permissions, Program, decode_instruction, encode_raw, validate_elf,
};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::types::{AccountId, Transaction, Transfer, TxOutcome};
use shc_core::wire::{
    CompiledInstruction, MAX_ACCOUNT_LOCKS, MessageHeader, SYSTEM_PROGRAM_ID,
    encode_legacy_message, encode_transaction as encode_wire_tx, sanitize_message,
    sanitize_transaction, system_transfer_data,
};
use shc_core::wire_v1::{
    DetectedVersion, HeaderV1, InstructionV1, MAX_V1_ADDRESSES, MAX_V1_INSTRUCTIONS,
    MAX_V1_SIGNATURES, TransactionConfigV1, detect_transaction_version, encode_v1_message,
    encode_v1_transaction, is_v1_transaction, sanitize_v1_message, sanitize_v1_transaction,
};

// ---------- accounting ----------

const CROSS_ITERS: usize = 2_000;
const SEMANTIC_WIRE_ITERS: usize = 2_000;
const SBPF_ITERS: usize = 2_000;
const PERSIST_ITERS: usize = 1_000;
const CLUSTER_SCENARIOS: usize = 400;
const INVARIANT_ITERS: usize = 1_000;
/// Mutation/scenario iterations (each exercises several entry points).
const TOTAL_ITERS: usize = CROSS_ITERS
    + SEMANTIC_WIRE_ITERS
    + SBPF_ITERS
    + PERSIST_ITERS
    + CLUSTER_SCENARIOS
    + INVARIANT_ITERS;

#[test]
fn iteration_accounting() {
    assert_eq!(TOTAL_ITERS, 8_400);
    eprintln!(
        "fuzz_corpus3 iterations: cross={CROSS_ITERS} semantic_wire={SEMANTIC_WIRE_ITERS} \
         sbpf={SBPF_ITERS} persist={PERSIST_ITERS} cluster_scenarios={CLUSTER_SCENARIOS} \
         invariants={INVARIANT_ITERS} total={TOTAL_ITERS}"
    );
}

// ---------- deterministic PRNG + byte mutation ----------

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
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
    /// Extreme-biased u64: boundaries an attacker would choose.
    fn extreme_u64(&mut self) -> u64 {
        *self.pick(&[
            0,
            1,
            2,
            63,
            64,
            65,
            255,
            1_232,
            4_096,
            65_535,
            1_000_000,
            u32::MAX as u64,
            i64::MAX as u64,
            u64::MAX - 1,
            u64::MAX,
            0x0123_4567_89ab_cdef,
        ])
    }
}

const HOSTILE: [u8; 8] = [0x00, 0x01, 0x3f, 0x7f, 0x80, 0x81, 0x82, 0xff];

/// 1-6 mutation ops, output length capped so no case can allocate wildly.
fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    for _ in 0..1 + rng.below(6) {
        if out.is_empty() {
            out.push(rng.byte());
            continue;
        }
        match rng.below(6) {
            0 => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(out.len());
                out[i] = *rng.pick(&HOSTILE);
            }
            2 => out.truncate(rng.below(out.len() + 1)),
            3 => {
                // Splice a chunk from elsewhere in the same input.
                let from = rng.below(out.len());
                let len = (1 + rng.below(32)).min(out.len() - from);
                let chunk: Vec<u8> = out[from..from + len].to_vec();
                let at = rng.below(out.len() + 1);
                for (j, b) in chunk.into_iter().enumerate() {
                    if at + j < out.len() {
                        out[at + j] = b;
                    } else {
                        out.push(b);
                    }
                }
            }
            4 => {
                let i = rng.below(out.len());
                out[i] = out[i].wrapping_add(*rng.pick(&[1u8, 0xff, 0x80]));
            }
            _ => {
                let i = rng.below(out.len());
                let len = (1 + rng.below(16)).min(out.len() - i);
                let fill = *rng.pick(&HOSTILE);
                out[i..i + len].fill(fill);
            }
        }
        out.truncate(4_200);
    }
    out
}

// ---------- seeds (built through public encoders only) ----------

const PAYER_SEED: [u8; 32] = [42u8; 32];
const RECIPIENT: AccountId = [9u8; 32];

fn payer_key() -> AccountId {
    sign_message(&PAYER_SEED, b"derive payer key").1
}

fn legacy_seed() -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let keys = [payer_key(), RECIPIENT, SYSTEM_PROGRAM_ID];
    let ixs = [CompiledInstruction {
        program_id_index: 2,
        account_indices: vec![0, 1],
        data: system_transfer_data(1_000),
    }];
    let message = encode_legacy_message(&header, &keys, &[5u8; 32], &ixs);
    let (signature, _) = sign_message(&PAYER_SEED, &message);
    let bytes = encode_wire_tx(&[signature], &message);
    assert!(sanitize_transaction(&bytes).is_ok());
    bytes
}

fn v1_seed() -> Vec<u8> {
    let header = HeaderV1 {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let config = TransactionConfigV1 {
        priority_fee_lamports: Some(5_000),
        compute_unit_limit: Some(200_000),
        loaded_accounts_data_size_limit: None,
        heap_size: Some(64 * 1024),
    };
    let addresses = [payer_key(), RECIPIENT, SYSTEM_PROGRAM_ID];
    let ixs = [InstructionV1 {
        program_account_index: 2,
        account_indices: vec![0, 1],
        data: system_transfer_data(1_000),
    }];
    let message =
        encode_v1_message(&header, &config, &[7u8; 32], &addresses, &ixs).expect("v1 seed encodes");
    let bytes = encode_v1_transaction(&message, &[[7u8; 64]]);
    assert!(sanitize_v1_transaction(&bytes).is_ok());
    bytes
}

fn snapshot_seed() -> Vec<u8> {
    let mut state = State::new();
    state.insert(
        [1u8; 32],
        AccountState {
            lamports: 1_000_000,
            owner: SYSTEM_PROGRAM_ID,
            data: vec![1, 2, 3, 4],
            nonce: 2,
            version: 3,
        },
    );
    state.insert(
        [2u8; 32],
        AccountState {
            lamports: 42,
            owner: [8u8; 32],
            data: Vec::new(),
            nonce: 0,
            version: 1,
        },
    );
    let snapshot = Snapshot {
        state,
        seen: vec![[10u8; 32], [11u8; 32]],
        next_seq: 7,
    };
    let bytes = encode_snapshot(&snapshot);
    assert!(decode_snapshot(&bytes).is_ok());
    bytes
}

/// Minimal valid sBPF ELF: one RX text segment holding `exit`.
fn elf_seed() -> Vec<u8> {
    const TEXT_VADDR: u64 = 0x1_0000_0000;
    let text = encode_raw(0x95, 0, 0, 0, 0);
    let phoff = 64usize;
    let text_off = phoff + 56;
    let mut b = vec![0u8; text_off + 8];
    b[0..4].copy_from_slice(&ELF_MAGIC);
    b[4] = ELFCLASS64;
    b[5] = ELFDATA2LSB;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    let p = phoff;
    b[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    b[p + 4..p + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    b[p + 8..p + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
    b[p + 16..p + 24].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&8u64.to_le_bytes());
    b[p + 40..p + 48].copy_from_slice(&8u64.to_le_bytes());
    b[p + 48..p + 56].copy_from_slice(&8u64.to_le_bytes());
    b[text_off..text_off + 8].copy_from_slice(&text);
    assert!(validate_elf(&b).is_ok(), "elf seed must validate");
    b
}

// ---------- 1. cross-format confusion ----------

#[test]
fn cross_format_confusion_never_panics_and_detection_agrees() {
    let seeds = [legacy_seed(), v1_seed(), elf_seed(), snapshot_seed()];
    let mut rng = Rng::new(0xC305_0001);
    let (mut wire_ok, mut v1_ok, mut elf_ok, mut snap_ok) = (0usize, 0, 0, 0);
    for i in 0..CROSS_ITERS {
        let input = mutate(&seeds[i % seeds.len()], &mut rng);

        // Every decoder sees every mutated input.
        let wire = sanitize_transaction(&input);
        let _ = sanitize_message(&input);
        let v1 = sanitize_v1_transaction(&input);
        let _ = sanitize_v1_message(&input);
        let elf = validate_elf(&input);
        let snap = decode_snapshot(&input);
        let detected = detect_transaction_version(&input);

        // Detection coherence: is_v1 is exactly the 0x81 first byte, and
        // detect() returns V1 exactly then.
        assert_eq!(is_v1_transaction(&input), input.first() == Some(&0x81));
        match &detected {
            Ok(DetectedVersion::V1) => assert!(is_v1_transaction(&input)),
            Ok(DetectedVersion::Legacy | DetectedVersion::V0) => {
                assert!(!is_v1_transaction(&input));
                // A legacy/v0-detected envelope must never be accepted
                // as a v1 transaction (format confusion).
                assert!(v1.is_err(), "legacy/v0 bytes accepted as v1: {input:02x?}");
            }
            Err(_) => {}
        }
        if v1.is_ok() {
            assert!(is_v1_transaction(&input), "v1 accepted without 0x81");
            assert_eq!(detected, Ok(DetectedVersion::V1));
        }

        if let Ok(tx) = &wire {
            wire_ok += 1;
            assert!(tx.message.total_account_count() <= MAX_ACCOUNT_LOCKS);
            assert_eq!(
                tx.signatures.len(),
                tx.message.header.num_required_signatures as usize
            );
            // Deterministic: re-sanitizing the same bytes is identical.
            let again = sanitize_transaction(&input).expect("re-sanitize");
            assert_eq!(again.tx_id(), tx.tx_id());
            assert_eq!(again.wire_bytes, input);
        }
        if let Ok(tx) = &v1 {
            v1_ok += 1;
            assert!(tx.message.addresses.len() <= MAX_V1_ADDRESSES);
            assert!(tx.message.instructions.len() <= MAX_V1_INSTRUCTIONS);
            assert!(tx.signatures.len() <= MAX_V1_SIGNATURES);
            assert_eq!(
                tx.signatures.len(),
                tx.message.header.num_required_signatures as usize
            );
            assert_eq!(tx.message.config_mask, tx.message.config.mask());
            for ix in &tx.message.instructions {
                assert!((ix.program_account_index as usize) < tx.message.addresses.len());
                for &a in &ix.account_indices {
                    assert!((a as usize) < tx.message.addresses.len());
                }
            }
        }
        if elf.is_ok() {
            elf_ok += 1;
        }
        if let Ok(snapshot) = &snap {
            snap_ok += 1;
            // Canonical form: accepted snapshots re-encode to themselves.
            assert_eq!(encode_snapshot(snapshot), input);
        }
    }
    eprintln!(
        "cross-format: {CROSS_ITERS} inputs x 7 decoders; accepted wire={wire_ok} \
         v1={v1_ok} elf={elf_ok} snapshot={snap_ok}"
    );
}

// ---------- 2a. structured semantic wire/v1 mutation ----------

#[test]
fn semantic_wire_and_v1_fields_never_panic() {
    let mut rng = Rng::new(0xC305_0002);
    let key_pool: Vec<AccountId> = (0..6u8).map(|n| [n; 32]).collect();
    let (mut legacy_ok, mut v1_enc_ok, mut v1_ok) = (0usize, 0, 0);
    for _ in 0..SEMANTIC_WIRE_ITERS {
        // Mutated header counts (including lies vs the key list),
        // duplicate/empty key lists, out-of-range instruction indices.
        let valid_shape = rng.below(2) == 0;
        let header = if valid_shape {
            MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            }
        } else {
            MessageHeader {
                num_required_signatures: rng.byte() % 8,
                num_readonly_signed_accounts: rng.byte() % 8,
                num_readonly_unsigned_accounts: rng.byte() % 8,
            }
        };
        let (n_keys, keys): (usize, Vec<AccountId>) = if valid_shape {
            (3, vec![payer_key(), RECIPIENT, SYSTEM_PROGRAM_ID])
        } else {
            let n = rng.below(7);
            (n, (0..n).map(|_| *rng.pick(&key_pool)).collect())
        };
        let ixs: Vec<CompiledInstruction> = (0..rng.below(4))
            .map(|_| CompiledInstruction {
                program_id_index: if valid_shape { 2 } else { rng.byte() % 10 },
                account_indices: if valid_shape {
                    vec![0, 1]
                } else {
                    (0..rng.below(5)).map(|_| rng.byte() % 10).collect()
                },
                data: (0..rng.below(20)).map(|_| rng.byte()).collect(),
            })
            .collect();
        let message = encode_legacy_message(&header, &keys, &[3u8; 32], &ixs);
        if let Ok(parsed) = sanitize_message(&message) {
            legacy_ok += 1;
            assert!(parsed.total_account_count() <= MAX_ACCOUNT_LOCKS);
            assert_eq!(parsed.account_keys.len(), n_keys);
            for ix in &parsed.instructions {
                assert!((ix.program_id_index as usize) < parsed.account_keys.len());
                for &a in &ix.account_indices {
                    assert!((a as usize) < parsed.account_keys.len());
                }
            }
            // Fee payer is always a writable signer in accepted form.
            assert!(parsed.is_signer_index(0) && parsed.is_writable_static_index(0));
        }
        // Same fields through the transaction envelope with a mutated
        // signature count.
        let sigs: Vec<[u8; 64]> = (0..rng.below(4)).map(|_| [rng.byte(); 64]).collect();
        let _ = sanitize_transaction(&encode_wire_tx(&sigs, &message));

        // V1: mutated header + extreme config values. The encoder itself
        // must fail cleanly (Err), never panic, on unencodable fields.
        let header_v1 = if valid_shape {
            HeaderV1 {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            }
        } else {
            HeaderV1 {
                num_required_signatures: rng.byte() % 16,
                num_readonly_signed_accounts: rng.byte() % 16,
                num_readonly_unsigned_accounts: rng.byte() % 16,
            }
        };
        let opt = |rng: &mut Rng| {
            if rng.below(2) == 0 {
                None
            } else {
                Some(rng.extreme_u64())
            }
        };
        let config = TransactionConfigV1 {
            priority_fee_lamports: opt(&mut rng),
            compute_unit_limit: opt(&mut rng).map(|v| v as u32),
            loaded_accounts_data_size_limit: opt(&mut rng).map(|v| v as u32),
            heap_size: opt(&mut rng).map(|v| v as u32),
        };
        let addresses: Vec<AccountId> = (0..rng.below(8)).map(|_| *rng.pick(&key_pool)).collect();
        let ixs_v1: Vec<InstructionV1> = (0..rng.below(4))
            .map(|_| InstructionV1 {
                program_account_index: if valid_shape { 2 } else { rng.byte() % 12 },
                account_indices: if valid_shape {
                    vec![0, 1]
                } else {
                    (0..rng.below(5)).map(|_| rng.byte() % 12).collect()
                },
                data: (0..rng.below(20)).map(|_| rng.byte()).collect(),
            })
            .collect();
        if let Ok(encoded) = encode_v1_message(&header_v1, &config, &[4u8; 32], &addresses, &ixs_v1)
        {
            v1_enc_ok += 1;
            if let Ok(parsed) = sanitize_v1_message(&encoded) {
                v1_ok += 1;
                assert_eq!(parsed.config_mask, parsed.config.mask());
                assert!(parsed.addresses.len() <= MAX_V1_ADDRESSES);
                // Effective values are bounded functions of the config:
                // they must be computable without overflow/panic.
                let _ = parsed.config.effective_priority_fee_lamports();
                let _ = parsed.config.effective_compute_unit_limit();
                let _ = parsed.config.effective_heap_size();
            }
            let sigs: Vec<[u8; 64]> = (0..rng.below(14)).map(|_| [1u8; 64]).collect();
            let _ = sanitize_v1_transaction(&encode_v1_transaction(&encoded, &sigs));
        }
    }
    eprintln!(
        "semantic wire/v1: {SEMANTIC_WIRE_ITERS} cases; legacy accepted={legacy_ok} \
         v1 encoded={v1_enc_ok} v1 accepted={v1_ok}"
    );
}

// ---------- 2b. sBPF instruction / memory / config mutation ----------

#[test]
fn sbpf_instruction_memory_config_mutation_never_panics() {
    let mut rng = Rng::new(0xC305_0003);
    let program = Program::from_elf(&elf_seed()).expect("exit program");
    let (mut decode_ok, mut mem_ok, mut run_ok) = (0usize, 0, 0);
    for _ in 0..SBPF_ITERS {
        // Raw instruction words: fully random and encode_raw-shaped.
        let raw: Vec<u8> = (0..8 + 8 * rng.below(2)).map(|_| rng.byte()).collect();
        if let Ok((_, consumed)) = decode_instruction(&raw) {
            decode_ok += 1;
            // Consumed count is in 8-byte slots: 1, or 2 for lddw.
            assert!(consumed == 1 || consumed == 2, "consumed={consumed}");
            assert!(consumed * 8 <= raw.len());
        }
        let word = encode_raw(
            rng.byte(),
            rng.byte() % 16,
            rng.byte() % 16,
            rng.next_u64() as i16,
            rng.next_u64() as i32,
        );
        if let Ok((_, consumed)) = decode_instruction(&word) {
            assert_eq!(consumed, 1, "single slot in, single slot consumed");
        }
        // Truncated instruction bytes always error, never panic.
        for len in 0..8 {
            assert!(decode_instruction(&raw[..len]).is_err());
        }

        // Memory regions: overlapping, wrapping bases, permission mixes.
        let regions: Vec<MemoryRegion> = (0..rng.below(4))
            .map(|_| MemoryRegion {
                base: *rng.pick(&[
                    0,
                    0x1_0000_0000,
                    0x2_0000_0000,
                    u64::MAX - 8,
                    u64::MAX,
                    0xdead_beef_cafe_f00d,
                ]),
                data: vec![rng.byte(); rng.below(64)],
                permissions: Permissions {
                    readable: rng.below(2) == 0,
                    writable: rng.below(2) == 0,
                    executable: rng.below(2) == 0,
                },
            })
            .collect();
        if let Ok(mut memory) = Memory::new(regions) {
            mem_ok += 1;
            for _ in 0..4 {
                let addr = rng.extreme_u64();
                let len = rng.below(129);
                if let Ok(bytes) = memory.read_bytes(addr, len) {
                    assert_eq!(bytes.len(), len);
                }
                let _ = memory.read(addr, [1usize, 2, 4, 8][rng.below(4)]);
                let _ = memory.write(addr, [1usize, 2, 4, 8][rng.below(4)], rng.next_u64());
            }
        }

        // Run configs at/over bounds. Valid stack/heap are capped small
        // by the generator; invalid extremes must be rejected by config
        // validation before any allocation sized by them.
        let config = Config {
            compute_limit: *rng.pick(&[0u64, 1, 10, 1_000]),
            stack_size: *rng.pick(&[0usize, 1, 7, 8, 1_024, 65_536, usize::MAX - 7]),
            stack_frame_size: *rng.pick(&[0usize, 8, 1_024, 65_536, usize::MAX]),
            max_call_depth: *rng.pick(&[0usize, 1, 64, usize::MAX]),
            heap_size: *rng.pick(&[0usize, 1, 8, 65_536, usize::MAX - 7]),
            writable_input: false,
        };
        let input: Vec<u8> = (0..rng.below(64)).map(|_| rng.byte()).collect();
        if let Ok(outcome) = program.run(&input, &config) {
            run_ok += 1;
            assert!(outcome.compute_used <= config.compute_limit.max(1) + 2);
        }
    }
    eprintln!("sbpf: {SBPF_ITERS} cases; decode_ok={decode_ok} memory_ok={mem_ok} run_ok={run_ok}");
}

// ---------- 2c. persist semantic mutation ----------

#[test]
fn persist_struct_mutation_and_replay_never_panics() {
    let mut rng = Rng::new(0xC305_0004);
    let (mut snap_ok, mut replay_ok) = (0usize, 0);
    for _ in 0..PERSIST_ITERS {
        // Mutated snapshot struct -> encode -> decode. Acceptance must
        // be canonical and preserve seen/next_seq exactly.
        let mut state = State::new();
        for n in 0..rng.below(5) {
            state.insert(
                [n as u8; 32],
                AccountState {
                    lamports: rng.extreme_u64(),
                    owner: [rng.byte(); 32],
                    data: vec![rng.byte(); rng.below(40)],
                    nonce: rng.extreme_u64(),
                    version: rng.extreme_u64(),
                },
            );
        }
        let seen: Vec<[u8; 32]> = (0..rng.below(6))
            .map(|_| [rng.byte() % 4; 32]) // duplicates likely
            .collect();
        let snapshot = Snapshot {
            state,
            seen,
            next_seq: rng.extreme_u64(),
        };
        let encoded = encode_snapshot(&snapshot);
        if let Ok(decoded) = decode_snapshot(&encoded) {
            snap_ok += 1;
            assert_eq!(encode_snapshot(&decoded), encoded);
            assert_eq!(decoded.next_seq, snapshot.next_seq);
            // encode_snapshot normalizes seen (sort + dedup, documented
            // in persist.rs); decode must yield exactly that form.
            let mut normalized = snapshot.seen.clone();
            normalized.sort_unstable();
            normalized.dedup();
            assert_eq!(decoded.seen, normalized);
            assert_eq!(decoded.state_root(), snapshot.state_root());
        }

        // Mutated journal records replayed against a mutated snapshot:
        // hash/root mismatches must be clean errors, never panics, and
        // a successful replay reports exactly the records given.
        let records: Vec<JournalRecord> = (0..rng.below(3))
            .map(|_| JournalRecord {
                seq_start: rng.extreme_u64(),
                wire_txs: (0..rng.below(3))
                    .map(|_| mutate(&legacy_seed(), &mut rng))
                    .collect(),
                expected_root: [rng.byte(); 32],
                prev_hash: [rng.byte(); 32],
                record_hash: [rng.byte(); 32],
            })
            .collect();
        let n_records = records.len();
        let workers = rng.below(9); // includes 0
        if let Ok((_, report)) = replay(snapshot, &records, BTreeMap::new(), workers) {
            replay_ok += 1;
            assert_eq!(report.batches, n_records);
        }
    }
    eprintln!(
        "persist: {PERSIST_ITERS} cases; snapshot roundtrip ok={snap_ok} replay ok={replay_ok}"
    );
}

// ---------- 3. cluster semantic fuzz ----------

type ScenarioOutcome = Option<(Vec<([u8; 32], [u8; 32])>, usize)>;

fn cluster_scenario(rng: &mut Rng) -> ScenarioOutcome {
    let node_count = rng.below(6); // includes 0 -> clean error
    let genesis: Vec<([u8; 32], u64)> = (0..rng.below(6))
        .map(|_| (sim_account(rng.below(4) as u64), rng.extreme_u64()))
        .collect(); // duplicate genesis accounts likely
    let mut faults = FaultPlan::seeded(rng.next_u64());
    faults.drop_per_mille = (rng.below(1_400)) as u32; // may exceed 1000
    faults.duplicate_per_mille = (rng.below(1_400)) as u32;
    faults.lag_per_mille = (rng.below(1_400)) as u32;
    faults.lag_rounds = rng.below(4) as u64;
    for _ in 0..rng.below(4) {
        faults.explicit.push(match rng.below(3) {
            0 => Fault::Drop {
                node: rng.below(8) as u32, // may be unknown node
                batch_id: rng.below(8) as u64,
            },
            1 => Fault::Duplicate {
                node: rng.below(8) as u32,
                batch_id: rng.below(8) as u64,
            },
            _ => Fault::Lag {
                node: rng.below(8) as u32,
                batch_id: rng.below(8) as u64,
                rounds: rng.below(4) as u64,
            },
        });
    }
    let config = ClusterConfig {
        distribution: if rng.below(2) == 0 {
            DistributionModel::ReplicatedExecution
        } else {
            DistributionModel::LeaderDiffSync
        },
        faults,
    };
    let mut cluster = match Cluster::new(node_count, genesis, config) {
        Ok(c) => c,
        Err(ClusterError::ZeroNodes | ClusterError::DuplicateGenesisAccount(_)) => return None,
        Err(other) => panic!("unexpected cluster construction error: {other:?}"),
    };
    assert_eq!(cluster.node_count(), node_count);

    let mut seq = 0u64;
    for _ in 0..6 {
        // Mutated batch: empty, duplicate ids (same seq), self/zero/
        // overflow transfers, unknown accounts.
        let txs: Vec<SimTx> = (0..rng.below(5))
            .map(|_| {
                if rng.below(4) != 0 {
                    seq += 1;
                } // else reuse seq -> duplicate id
                sim_tx(
                    seq,
                    sim_account(rng.below(6) as u64),
                    sim_account(rng.below(6) as u64),
                    rng.extreme_u64(),
                )
            })
            .collect();
        match cluster.submit_batch(txs) {
            Ok(receipt) => {
                assert!((receipt.leader as usize) < node_count);
                assert_eq!(receipt.diff.batch_id, receipt.batch_id);
            }
            Err(ClusterError::EmptyBatch) => {}
            Err(other) => panic!("unexpected submit error: {other:?}"),
        }
        let _ = cluster.advance_rounds(rng.below(3) as u64);
        // Unknown-node operations are clean errors; known ones succeed.
        let node = rng.below(8) as u32;
        let known = (node as usize) < node_count;
        assert_eq!(cluster.accounting(node).is_ok(), known);
        assert_eq!(cluster.sync_missing_diffs(node).is_ok(), known);
        assert_eq!(
            cluster
                .inject_tamper(node, sim_account(0), rng.extreme_u64())
                .is_ok(),
            known
        );
        // Invariants after every operation.
        let audit = cluster.audit();
        assert_eq!(audit.nodes.len(), node_count);
        assert_eq!(audit.submitted_batches, cluster.submitted_batches());
        assert_eq!(audit.all_roots_identical, cluster.all_roots_identical());
        for node_audit in &audit.nodes {
            assert!(
                node_audit.accounting.reconciles(),
                "accounting does not reconcile: {:?}",
                node_audit.accounting
            );
            assert!(node_audit.applied_batches <= audit.submitted_batches);
        }
        assert_eq!(cluster.roots().len(), node_count);
    }
    let _ = cluster.flush_pending(); // lag is capped small in this generator
    let audit = cluster.audit();
    for node_audit in &audit.nodes {
        assert!(node_audit.accounting.reconciles());
    }
    Some((
        cluster
            .roots()
            .into_iter()
            .map(|(n, r)| ([n as u8; 32], r))
            .collect(),
        audit.submitted_txs,
    ))
}

#[test]
fn cluster_semantic_fuzz_never_panics_and_reconciles() {
    let mut built = 0usize;
    for scenario in 0..CLUSTER_SCENARIOS {
        let seed = 0xC305_1000 + scenario as u64;
        let first = cluster_scenario(&mut Rng::new(seed));
        // Determinism: identical seed -> identical outcome.
        let second = cluster_scenario(&mut Rng::new(seed));
        assert_eq!(
            first, second,
            "cluster scenario {scenario} not deterministic"
        );
        if first.is_some() {
            built += 1;
        }
    }
    eprintln!("cluster: {CLUSTER_SCENARIOS} scenarios x2 (determinism), {built} constructed");
    assert!(
        built > CLUSTER_SCENARIOS / 4,
        "too few scenarios constructed"
    );
}

/// Hazard documentation, bounded: `advance_rounds`/`flush_pending` loop
/// per round, so a fault plan with an enormous lag makes
/// `flush_pending` effectively unbounded — the API has no internal cap.
/// This test therefore advances only 3 rounds behind a `u64::MAX` lag
/// and asserts the batch stays pending/delayed rather than panicking;
/// it must never call `flush_pending` here. Callers accepting fault
/// plans (or round counts) from untrusted input must cap them.
#[test]
fn cluster_huge_lag_is_bounded_by_caller_not_api() {
    let faults = FaultPlan::none().with_lag(1, 0, u64::MAX);
    let mut cluster = Cluster::new(
        2,
        vec![(sim_account(0), 1_000)],
        ClusterConfig {
            distribution: DistributionModel::ReplicatedExecution,
            faults,
        },
    )
    .expect("cluster");
    cluster
        .submit_batch(vec![sim_tx(1, sim_account(0), sim_account(1), 10)])
        .expect("submit");
    let records = cluster.advance_rounds(3);
    assert!(records.len() <= 2);
    let audit = cluster.audit();
    assert!(audit.nodes.iter().all(|n| n.accounting.reconciles()));
    // Node 1 has not applied the lagged batch; node 0 has.
    assert_eq!(audit.nodes[0].applied_batches, 1);
    assert_eq!(audit.nodes[1].applied_batches, 0);
}

// ---------- 4. invariant-checker oracles ----------

fn mutated_state(rng: &mut Rng, accounts: usize) -> State {
    let mut state = State::new();
    for n in 0..accounts {
        state.insert(
            [n as u8; 32],
            AccountState {
                lamports: rng.below(1_000_000) as u64,
                owner: SYSTEM_PROGRAM_ID,
                data: Vec::new(),
                nonce: rng.below(4) as u64,
                version: rng.below(4) as u64,
            },
        );
    }
    state
}

#[test]
fn invariant_checkers_match_independent_oracles() {
    let mut rng = Rng::new(0xC305_0005);
    for _ in 0..INVARIANT_ITERS {
        let before = mutated_state(&mut rng, 4);
        let after = mutated_state(&mut rng, 4);
        let outcomes: Vec<TxOutcome> = (0..rng.below(5))
            .map(|n| TxOutcome {
                id: [n as u8; 32],
                seq: n as u64,
                success: rng.below(2) == 0,
                error: None,
                fee_charged: rng.below(10_000) as u64,
                compute_units: rng.below(1_000) as u64,
            })
            .collect();

        // Conservation oracle.
        let fees: i128 = outcomes.iter().map(|o| o.fee_charged as i128).sum();
        // Empty outcomes fail the precondition: no evidence, not a pass.
        let expect_pass = !outcomes.is_empty()
            && after.total_lamports() as i128 == before.total_lamports() as i128 - fees;
        let result = check_lamport_conservation(&before, &after, &outcomes);
        assert_eq!(result.passed, expect_pass);
        assert_eq!(result.passed, result.violations == 0);
        assert_eq!(result.checked, outcomes.len() as u64);
        assert!(!result.evidence.is_empty());

        // Unauthorized oracle: pass iff states equal and all fees zero.
        let fees_list: Vec<u64> = (0..rng.below(4)).map(|_| rng.below(3) as u64).collect();
        let result = check_unauthorized_no_fee_no_state(&before, &after, &fees_list);
        assert_eq!(
            result.passed,
            !fees_list.is_empty() && before == after && fees_list.iter().all(|&f| f == 0)
        );

        // No-double-commit oracle.
        let seen: Vec<[u8; 32]> = (0..rng.below(6)).map(|_| [rng.byte() % 4; 32]).collect();
        let committed: Vec<[u8; 32]> = (0..rng.below(6)).map(|_| [rng.byte() % 5; 32]).collect();
        let mut expect = seen.len() == seen.iter().collect::<std::collections::BTreeSet<_>>().len();
        let mut once = std::collections::BTreeSet::new();
        for id in &committed {
            if !once.insert(id) || !seen.contains(id) {
                expect = false;
            }
        }
        let result = check_no_double_commit(&seen, &committed);
        // Empty committed list fails the precondition.
        assert_eq!(result.passed, expect && !committed.is_empty());
        assert_eq!(result.passed, result.violations == 0);

        // Parallel-vs-sequential comparison oracle (roots + outcomes).
        let other: Vec<TxOutcome> = (0..rng.below(5))
            .map(|n| TxOutcome {
                id: [n as u8; 32],
                seq: n as u64,
                success: rng.below(2) == 0,
                error: None,
                fee_charged: rng.below(10_000) as u64,
                compute_units: 0,
            })
            .collect();
        let root_a = [rng.byte(); 32];
        let root_b = if rng.below(2) == 0 {
            root_a
        } else {
            [rng.byte(); 32]
        };
        let result = compare_parallel_sequential(root_a, &outcomes, root_b, &other);
        assert_eq!(
            result.passed,
            !(outcomes.is_empty() && other.is_empty()) && root_a == root_b && outcomes == other
        );

        // Stale-diff checker: never panics on mutated diffs; verdict is
        // internally consistent. (Exact oracle would duplicate the
        // implementation's commit attempt, so consistency + the
        // parallel check below carry the weight here.)
        let diff = StateDiff {
            tx_id: [1u8; 32],
            seq: rng.extreme_u64(),
            read_versions: (0..rng.below(4))
                .map(|n| ([n as u8; 32], rng.below(5) as u64))
                .collect(),
            writes: (0..rng.below(3))
                .map(|n| {
                    (
                        [n as u8; 32],
                        AccountState {
                            lamports: rng.extreme_u64(),
                            owner: SYSTEM_PROGRAM_ID,
                            data: Vec::new(),
                            nonce: 0,
                            version: rng.below(5) as u64,
                        },
                    )
                })
                .collect(),
            fee_charged: rng.extreme_u64(),
            success: rng.below(2) == 0,
        };
        let result = check_stale_diff_is_rejected(&before, &diff);
        assert_eq!(result.passed, result.violations == 0);

        // Report aggregation: empty report is not a pass; ordering is
        // canonical regardless of input order.
        let report = InvariantReport::from_results(vec![
            check_no_double_commit(&seen, &committed),
            check_lamport_conservation(&before, &after, &outcomes),
        ]);
        assert_eq!(report.results[0].invariant, Invariant::LamportConservation);
        assert_eq!(report.results[1].invariant, Invariant::NoDoubleCommit);
        assert_eq!(report.passed(), report.results.iter().all(|r| r.passed));
        assert_eq!(
            report.total_violations(),
            report.results.iter().map(|r| r.violations).sum::<u64>()
        );
    }
    assert!(
        !InvariantReport::default().passed(),
        "empty report must not pass"
    );
    eprintln!("invariants: {INVARIANT_ITERS} oracle-checked cases");
}

#[test]
fn parallel_equals_sequential_on_mutated_batches() {
    let mut rng = Rng::new(0xC305_0006);
    for case in 0..200 {
        let initial = mutated_state(&mut rng, 5);
        let txs: Vec<Transaction> = (0..rng.below(9))
            .map(|n| Transaction {
                id: [rng.byte() % 6; 32], // duplicates likely
                seq: if rng.below(3) == 0 {
                    rng.below(4) as u64
                } else {
                    n as u64
                },
                fee_payer: [rng.byte() % 6; 32],
                fee: *rng.pick(&[0u64, 1, 5_000, u64::MAX]),
                nonce: rng.below(3) as u64,
                recent_blockhash: [0u8; 32],
                transfers: (0..rng.below(3))
                    .map(|_| Transfer {
                        from: [rng.byte() % 6; 32],
                        to: [rng.byte() % 6; 32],
                        lamports: *rng.pick(&[0u64, 1, 500, u64::MAX]),
                    })
                    .collect(),
                read_accounts: (0..rng.below(3)).map(|_| [rng.byte() % 6; 32]).collect(),
                write_accounts: (0..rng.below(3)).map(|_| [rng.byte() % 6; 32]).collect(),
                compute_units: rng.below(10_000) as u64,
            })
            .collect();
        for workers in [0usize, 1, 2, 4, 8] {
            let result = check_parallel_equals_sequential(&initial, &txs, workers);
            // Empty batch fails the precondition; any real batch
            // must match sequential exactly.
            assert_eq!(
                result.passed,
                !txs.is_empty(),
                "case {case} workers {workers}: {}",
                result.evidence
            );
        }
    }
    eprintln!("parallel=sequential: 200 mutated batches x 5 worker counts");
}
