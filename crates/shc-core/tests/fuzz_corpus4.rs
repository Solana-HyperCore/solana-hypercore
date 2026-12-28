#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Deterministic mutation corpus round 4: the parsers rounds 1-3 did
//! not reach, plus exhaustive single-byte sweeps of wire/v1/ELF.
//!
//! Rounds 1-3 (`fuzz_corpus.rs` ~9,000, `fuzz_corpus2.rs` 50,000,
//! `fuzz_corpus3.rs` 8,400 iterations) cover legacy/v0/v1 wire, sBPF
//! ELF, snapshot, journal, internal encoding, cross-format confusion,
//! and cluster/invariant semantics. This round covers the remaining
//! untrusted-byte / untrusted-struct entry points in `shc-core`:
//!
//! 1. **Network model** — `net_runtime::decode_payload`,
//!    `FrameDecoder` (incremental, chunked feeding), and
//!    `decode_fragment_packet` / `PacketFragment::validate`.
//! 2. **State-sync codecs** — `diff_compression::decode_diff`,
//!    `snapshot_sync::decode_partial`,
//!    `persist_compact::decode_anchor` + `parse_retained_journal`.
//! 3. **Receipts/certificates** — `replay_certificate` decode/verify
//!    and `contribution` receipt validation/scoring/aggregation
//!    (semantic mutation: unchecked evidence must score zero, credit
//!    allocated must never exceed the pool).
//! 4. **Small parsers** — compute-budget, system-program, durable
//!    nonce (both layouts), Clock/Rent sysvars, hex/text helpers, and
//!    the sBPF CPI `sol_invoke_signed_c` boundary (mutated registers
//!    and guest memory; signer seeds must always be rejected).
//! 5. **Bundle-carried wire transactions** — hex transactions taken
//!    from `fixtures/wire-authorized-transfers.bundle`, mutated as
//!    text and as bytes. NOTE: the bundle *text parser* itself lives
//!    in `shc-oracle` (`block_bundle`/`fixture`/`wire_fixture`), which
//!    depends on `shc-core`, so it cannot be fuzzed from a `shc-core`
//!    test without a dependency cycle. That parser still needs its
//!    own corpus in `crates/shc-oracle/tests/`; this file does not
//!    claim to cover it.
//! 6. **Exhaustive sweeps** — every truncation prefix and every
//!    single-byte `0x00`/`0xff` corruption of the legacy-wire, v1-wire,
//!    and ELF seeds (deterministic and complete for those seeds,
//!    unlike sampled mutation).
//!
//! Hash-trailer formats (diff, partial, retained journal) are
//! re-hashed about a third of the time using the domain separators
//! from the source, for the same reason as round 2: otherwise almost
//! every mutation dies at the integrity gate and the structural
//! parser behind it is barely reached. The hashes are tamper
//! evidence, not authentication; an attacker who can write the bytes
//! can recompute them, so the parser must still be safe.
//!
//! Everything is deterministic (xorshift64*, fixed seeds), public-API
//! only, no new dependencies. Inputs are length-capped so no case
//! requests a huge allocation from the test side. A panic anywhere
//! fails the test by construction. Still not coverage-guided
//! fuzzing; see `docs/SECURITY-MODEL.md` finding F7.

use shc_core::blockhash_nonce::DurableNonceAccount;
use shc_core::cluster::{
    AccountWrite, BatchMessage, SimTx, StateDiffMessage, parse_meminfo_total_bytes, parse_root_hex,
};
use shc_core::compute_budget::{ComputeBudgetInstruction, parse_instruction};
use shc_core::contribution::{
    EpochConfig, RootEvidence, WorkReceipt, aggregate_epoch, receipt_score, validate_receipt,
};
use shc_core::diff_compression::{AccountDiff, PrevAccount, decode_diff, encode_diff};
use shc_core::hash::{from_hex, hash_domain, to_hex};
use shc_core::net_runtime::{
    Ack, AckOutcome, FrameDecoder, MAX_ERROR_MESSAGE_BYTES, MAX_FRAME_BYTES, NetMessage,
    decode_fragment_packet, decode_payload, encode_fragment_packet, encode_frame, fragment_message,
};
use shc_core::persist::{GENESIS_HASH, JournalRecord};
use shc_core::persist_compact::{
    AnchorProof, decode_anchor, encode_anchor, encode_retained_journal, parse_retained_journal,
};
use shc_core::rent_sysvar::{ClockSysvar, RentSysvar};
use shc_core::replay_certificate::{OutcomeCounts, ReplayCertificate};
use shc_core::sbpf::{
    ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_BPF, Memory, MemoryRegion, PF_R, PF_W, PF_X, PT_LOAD,
    Permissions, Program, encode_raw, parse_sol_invoke_signed_c, validate_elf,
};
use shc_core::small_operator::Role;
use shc_core::snapshot_sync::{
    BandwidthAccounting, PartialChunk, PartialState, ProofStep, ShardAssignment, SnapshotManifest,
    decode_partial, try_encode_partial,
};
use shc_core::system_program::{SystemInstruction, parse_nonce_state};
use shc_core::types::AccountId;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction as encode_wire_tx, sanitize_transaction, system_transfer_data,
};
use shc_core::wire_v1::{
    HeaderV1, InstructionV1, TransactionConfigV1, encode_v1_message, encode_v1_transaction,
    sanitize_v1_transaction,
};

// ---------- accounting ----------

const NET_ITERS: usize = 4_000;
const FRAGMENT_ITERS: usize = 3_000;
const DIFF_ITERS: usize = 3_000;
const PARTIAL_ITERS: usize = 3_000;
const CERT_ITERS: usize = 3_000;
const ANCHOR_JOURNAL_ITERS: usize = 3_000;
const SMALL_ITERS: usize = 4_000;
const RECEIPT_ITERS: usize = 3_000;
const BUNDLE_ITERS: usize = 2_000;
/// Sampled mutation iterations (exhaustive sweeps are counted in
/// their own test and added on top).
const TOTAL_ITERS: usize = NET_ITERS
    + FRAGMENT_ITERS
    + DIFF_ITERS
    + PARTIAL_ITERS
    + CERT_ITERS
    + ANCHOR_JOURNAL_ITERS
    + SMALL_ITERS
    + RECEIPT_ITERS
    + BUNDLE_ITERS;

#[test]
fn iteration_accounting() {
    assert_eq!(TOTAL_ITERS, 28_000);
    eprintln!("fuzz_corpus4 sampled mutation iterations: {TOTAL_ITERS} (+ exhaustive sweeps)");
}

// ---------- deterministic PRNG + mutation (same family as rounds 1-3) ----------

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
    fn pick_u64(&mut self) -> u64 {
        [
            0,
            1,
            2,
            3,
            7,
            10,
            100,
            1_000,
            65_535,
            1 << 20,
            u32::MAX as u64,
            u64::MAX - 1,
            u64::MAX,
        ][self.below(13)]
    }
}

fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    for _ in 0..1 + rng.below(8) {
        match rng.below(8) {
            0 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] ^= 1u8 << rng.below(8);
            }
            1 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = [0x00, 0x01, 0x7f, 0x80, 0xff][rng.below(5)];
            }
            2 if !out.is_empty() => {
                let keep = rng.below(out.len());
                out.truncate(keep);
            }
            3 => {
                for _ in 0..1 + rng.below(64) {
                    out.push(rng.byte());
                }
            }
            4 if out.len() >= 2 => {
                let start = rng.below(out.len());
                let len = (1 + rng.below(32)).min(out.len() - start);
                let chunk: Vec<u8> = out[start..start + len].to_vec();
                let at = rng.below(out.len() + 1);
                for (j, b) in chunk.into_iter().enumerate() {
                    out.insert(at + j, b);
                }
            }
            5 if out.len() >= 2 => {
                let (a, b) = (rng.below(out.len()), rng.below(out.len()));
                out.swap(a, b);
            }
            6 if !out.is_empty() => {
                let start = rng.below(out.len());
                let len = (1 + rng.below(16)).min(out.len() - start);
                let fill = [0x00, 0xff][rng.below(2)];
                out[start..start + len].fill(fill);
            }
            _ if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = rng.byte();
            }
            _ => {}
        }
        if out.len() > 6_000 {
            out.truncate(6_000);
        }
    }
    out
}

/// Recompute a 32-byte domain-separated hash trailer in place.
fn rehash_trailer(bytes: &mut [u8], domain: &[u8]) {
    if bytes.len() < 32 {
        return;
    }
    let split = bytes.len() - 32;
    let digest = hash_domain(domain, &[&bytes[..split]]);
    bytes[split..].copy_from_slice(&digest);
}

// ---------- 1. network model ----------

fn net_seeds() -> Vec<Vec<u8>> {
    let tx = |n: u8| SimTx {
        id: [n; 32],
        seq: u64::from(n),
        from: [1; 32],
        to: [2; 32],
        lamports: 100,
    };
    let diff = StateDiffMessage {
        batch_id: 7,
        producer: 3,
        tx_ids: vec![[9; 32], [10; 32]],
        committed_tx_ids: vec![[9; 32]],
        failed_tx_ids: vec![[10; 32]],
        duplicate_tx_ids: vec![],
        writes: vec![
            AccountWrite {
                account: [1; 32],
                balance: 900,
                version: 2,
            },
            AccountWrite {
                account: [2; 32],
                balance: 1_100,
                version: 2,
            },
        ],
        root_after: [5; 32],
    };
    let messages = [
        NetMessage::Hello { node_id: 1 },
        NetMessage::HelloAck {
            node_id: 2,
            next_batch: 8,
            root: [5; 32],
        },
        NetMessage::Batch(BatchMessage {
            batch_id: 7,
            txs: vec![tx(9), tx(10)],
        }),
        NetMessage::StateDiff(diff.clone()),
        NetMessage::Ack(Ack {
            batch_id: 7,
            outcome: AckOutcome::Applied,
            next_batch: 8,
            root: [5; 32],
        }),
        NetMessage::DiffReport {
            batch_id: 7,
            diff: Some(diff),
        },
        NetMessage::Error {
            code: 1,
            message: "malformed frame".to_string(),
        },
        NetMessage::RootQuery,
        NetMessage::Goodbye,
    ];
    messages
        .iter()
        .map(|m| encode_frame(m).expect("net seed encodes")[4..].to_vec())
        .collect()
}

#[test]
fn mutated_net_payloads_and_frames_never_panic() {
    let seeds = net_seeds();
    let mut rng = Rng::new(0x4E45_5400_0001);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..NET_ITERS {
        let mutated = mutate(&seeds[i % seeds.len()], &mut rng);
        match decode_payload(&mutated) {
            Ok(msg) => {
                ok += 1;
                // Deterministic re-decode and canonical re-encode:
                // an accepted payload re-encodes to exactly itself
                // (error strings are length-capped on decode, so the
                // encoder's truncation can never diverge here).
                assert_eq!(decode_payload(&mutated).unwrap(), msg);
                if let NetMessage::Error { message, .. } = &msg {
                    assert!(message.len() <= MAX_ERROR_MESSAGE_BYTES);
                }
                let frame = encode_frame(&msg).expect("accepted message re-encodes");
                assert_eq!(&frame[4..], mutated.as_slice(), "net payload not canonical");
            }
            Err(_) => err += 1,
        }
        // Incremental framing: feed the mutated bytes behind a
        // mutated length prefix, in small chunks. The decoder must
        // answer Ok(None)/Ok(Some)/Err, never panic, and an oversized
        // declared length must be rejected from the header alone.
        // NOTE (caller hazard, documented not fixed): `push` itself
        // is unbounded — a caller must cap chunk sizes and call
        // `try_next` between pushes, as done here.
        let mut framed = (mutated.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&mutated);
        if i % 7 == 0 && framed.len() >= 4 {
            framed[0] = 0xff; // hostile declared length
        }
        let mut decoder = FrameDecoder::new();
        let mut pos = 0;
        while pos < framed.len() {
            let step = (1 + rng.below(17)).min(framed.len() - pos);
            decoder.push(&framed[pos..pos + step]);
            pos += step;
            match decoder.try_next(MAX_FRAME_BYTES) {
                Ok(Some(_)) | Ok(None) => {}
                Err(_) => break, // stream untrustworthy; stop feeding
            }
            assert!(decoder.buffered_bytes() <= MAX_FRAME_BYTES + 17);
        }
    }
    eprintln!("net payload: ok={ok} err={err} of {NET_ITERS}");
    assert!(ok > 0 && err > 0);
    // Oversized payload is rejected by length, before parsing.
    assert!(decode_payload(&vec![1u8; MAX_FRAME_BYTES + 1]).is_err());
}

#[test]
fn mutated_fragments_never_panic_and_digest_gates() {
    let message: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
    let fragments = fragment_message(42, 1, &message, 100, 1).expect("fragment seed");
    assert_eq!(fragments.len(), 4); // 3 data + 1 parity
    let seeds: Vec<Vec<u8>> = fragments
        .iter()
        .map(|f| encode_fragment_packet(f).expect("fragment encodes"))
        .collect();
    let mut rng = Rng::new(0x4652_4147_0002);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..FRAGMENT_ITERS {
        let mutated = mutate(&seeds[i % seeds.len()], &mut rng);
        match decode_fragment_packet(&mutated) {
            Ok(fragment) => {
                ok += 1;
                fragment.validate().expect("accepted fragment validates");
                assert_eq!(
                    encode_fragment_packet(&fragment).expect("re-encodes"),
                    mutated,
                    "fragment packet not canonical"
                );
            }
            Err(_) => err += 1,
        }
        // Semantic mutation: corrupt struct fields directly; the
        // digest/shape validation must reject or accept cleanly.
        let mut fragment = fragments[i % fragments.len()].clone();
        match rng.below(6) {
            0 => fragment.index = rng.pick_u64() as u32,
            1 => fragment.data_count = rng.pick_u64() as u32,
            2 => fragment.chunk_len = rng.pick_u64() as u32,
            3 => fragment.message_len = rng.pick_u64() as u32,
            4 => fragment
                .payload
                .truncate(rng.below(fragment.payload.len() + 1)),
            _ => fragment.slot = rng.pick_u64(),
        }
        // Encoding validates first, so it can only succeed for a
        // fragment that still validates (e.g. slot change breaks the
        // digest, so this is almost always Err — never a panic).
        if let Ok(packet) = encode_fragment_packet(&fragment) {
            assert!(decode_fragment_packet(&packet).is_ok());
        }
    }
    eprintln!("fragment packet: ok={ok} err={err} of {FRAGMENT_ITERS}");
    assert!(err > 0);
}

// ---------- 2. state-sync codecs ----------

fn diff_seed() -> (Vec<u8>, Vec<PrevAccount>) {
    let prev = vec![
        PrevAccount {
            account_id: [1; 32],
            lamports: 1_000,
            data: vec![1, 2, 3, 4],
        },
        PrevAccount {
            account_id: [2; 32],
            lamports: 500,
            data: vec![],
        },
    ];
    let diffs = vec![
        AccountDiff {
            account_id: [1; 32],
            prev_lamports: 1_000,
            new_lamports: 900,
            prev_data: vec![1, 2, 3, 4],
            new_data: vec![1, 2, 9, 4, 5],
        },
        AccountDiff {
            account_id: [2; 32],
            prev_lamports: 500,
            new_lamports: 600,
            prev_data: vec![],
            new_data: vec![7; 40],
        },
        AccountDiff {
            account_id: [3; 32],
            prev_lamports: 0,
            new_lamports: 50,
            prev_data: vec![],
            new_data: vec![],
        },
    ];
    (encode_diff(&diffs).expect("diff seed encodes"), prev)
}

#[test]
fn mutated_diffs_never_panic() {
    let (seed, prev) = diff_seed();
    assert_eq!(decode_diff(&seed, &prev).unwrap().len(), 3);
    let mut rng = Rng::new(0x4449_4646_0003);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..DIFF_ITERS {
        let mut mutated = mutate(&seed, &mut rng);
        if i % 3 == 0 {
            rehash_trailer(&mut mutated, b"shc-diff-compression-v1-payload");
        }
        // Also mutate the receiver's prev state sometimes: unsorted,
        // duplicated, or oversized prev must be a clean error.
        let prev_arg;
        let prev_ref: &[PrevAccount] = if i % 5 == 0 {
            let mut p = prev.clone();
            match rng.below(3) {
                0 => p.reverse(),
                1 => p.push(p[0].clone()),
                _ => p[0].lamports = rng.pick_u64(),
            }
            prev_arg = p;
            &prev_arg
        } else {
            &prev
        };
        match decode_diff(&mutated, prev_ref) {
            Ok(writes) => {
                ok += 1;
                // Writes are strictly sorted and bounded by the input.
                assert!(writes.windows(2).all(|w| w[0].account_id < w[1].account_id));
                assert_eq!(decode_diff(&mutated, prev_ref).unwrap(), writes);
            }
            Err(_) => err += 1,
        }
    }
    eprintln!("diff: ok={ok} err={err} of {DIFF_ITERS}");
    assert!(err > 0);
}

fn partial_seed() -> Vec<u8> {
    let partial = PartialState {
        manifest: SnapshotManifest {
            root_hash: [3; 32],
            content_hash: [4; 32],
            total_len: 250,
            chunk_size: 100,
            chunk_count: 3,
        },
        assignment: Some(ShardAssignment::new(1, 4).unwrap()),
        chunks: vec![
            PartialChunk {
                index: 0,
                proof: vec![ProofStep {
                    sibling: [8; 32],
                    sibling_is_left: true,
                }],
                data: vec![1; 100],
            },
            PartialChunk {
                index: 2,
                proof: vec![],
                data: vec![2; 50],
            },
        ],
        accounting: BandwidthAccounting {
            chunks_transferred: 5,
            payload_bytes_transferred: 500,
            wire_bytes_transferred: 700,
            ..Default::default()
        },
    };
    try_encode_partial(&partial).unwrap()
}

#[test]
fn mutated_partial_state_never_panics_and_stays_canonical() {
    let seed = partial_seed();
    assert!(decode_partial(&seed).is_ok());
    let mut rng = Rng::new(0x5041_5254_0004);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..PARTIAL_ITERS {
        let mut mutated = mutate(&seed, &mut rng);
        if i % 3 == 0 {
            rehash_trailer(&mut mutated, b"shc/snapshot-sync/partial/v1");
        }
        match decode_partial(&mutated) {
            Ok(partial) => {
                ok += 1;
                assert!(partial.manifest.validate().is_ok());
                assert!(partial.chunks.len() <= partial.manifest.chunk_count as usize);
                assert!(
                    partial
                        .chunks
                        .iter()
                        .all(|c| c.index < partial.manifest.chunk_count)
                );
                // Canonical form: re-encoding reproduces the bytes.
                // (Accounting stored-counters decode as zero, which is
                // what the seed carries, so identity must hold.)
                assert_eq!(try_encode_partial(&partial).unwrap(), mutated);
            }
            Err(_) => err += 1,
        }
    }
    eprintln!("partial: ok={ok} err={err} of {PARTIAL_ITERS}");
    assert!(err > 0);
}

#[test]
fn mutated_anchor_and_retained_journal_never_panic() {
    let anchor = AnchorProof::new(2, [6; 32], [7; 32], 11);
    let anchor_seed = encode_anchor(&anchor);
    assert_eq!(decode_anchor(&anchor_seed).unwrap(), anchor);

    // Two-record retained journal chained from GENESIS_HASH. Record
    // hashes are computed the way the format defines them (domain
    // hash of the payload), via the public encoder's own framing:
    // build records, encode, and let parse verify. To get valid
    // hashes without private helpers, hash payloads reconstructed
    // here exactly as documented in persist_compact module docs.
    let make_record = |seq: u64, prev_hash: [u8; 32], txs: Vec<Vec<u8>>| {
        let mut payload = Vec::new();
        payload.extend_from_slice(&seq.to_le_bytes());
        payload.extend_from_slice(&prev_hash);
        payload.extend_from_slice(&[9u8; 32]);
        payload.extend_from_slice(&(txs.len() as u64).to_le_bytes());
        for tx in &txs {
            payload.extend_from_slice(&(tx.len() as u64).to_le_bytes());
            payload.extend_from_slice(tx);
        }
        JournalRecord {
            seq_start: seq,
            wire_txs: txs,
            expected_root: [9; 32],
            prev_hash,
            record_hash: hash_domain(b"shc/journal-record/v1", &[&payload]),
        }
    };
    let r0 = make_record(0, GENESIS_HASH, vec![vec![1, 2, 3]]);
    let r1 = make_record(1, r0.record_hash, vec![vec![4, 5], vec![6]]);
    let journal_seed = encode_retained_journal(&[r0, r1]);
    assert_eq!(
        parse_retained_journal(&journal_seed, GENESIS_HASH)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(parse_retained_journal(&[], GENESIS_HASH).unwrap().len(), 0);

    let mut rng = Rng::new(0x414E_4348_0005);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..ANCHOR_JOURNAL_ITERS {
        let mutated_anchor = mutate(&anchor_seed, &mut rng);
        match decode_anchor(&mutated_anchor) {
            Ok(decoded) => {
                ok += 1;
                decoded.verify_integrity().unwrap();
                assert_eq!(encode_anchor(&decoded), mutated_anchor);
            }
            Err(e) => {
                err += 1;
                assert!(!e.is_empty());
            }
        }
        let mut mutated_journal = mutate(&journal_seed, &mut rng);
        if i % 4 == 0 && mutated_journal.len() >= 40 {
            // Re-hash the first record so structural checks behind
            // the hash gate are reached: payload_len at [0..8],
            // payload, then record_hash.
            let payload_len =
                u64::from_le_bytes(mutated_journal[0..8].try_into().unwrap()) as usize;
            if payload_len <= mutated_journal.len().saturating_sub(40) {
                let digest = hash_domain(
                    b"shc/journal-record/v1",
                    &[&mutated_journal[8..8 + payload_len]],
                );
                mutated_journal[8 + payload_len..8 + payload_len + 32].copy_from_slice(&digest);
            }
        }
        let first_prev = if i % 6 == 0 { [0xAA; 32] } else { GENESIS_HASH };
        match parse_retained_journal(&mutated_journal, first_prev) {
            Ok(records) => {
                ok += 1;
                assert_eq!(encode_retained_journal(&records), mutated_journal);
            }
            Err(e) => {
                err += 1;
                assert!(!e.is_empty());
            }
        }
    }
    eprintln!(
        "anchor+journal: ok={ok} err={err} of {} checks",
        ANCHOR_JOURNAL_ITERS * 2
    );
    assert!(err > 0);
}

// ---------- 3. receipts / certificates ----------

fn cert_seed() -> Vec<u8> {
    // Enumerated sample: 3 of 10 replayed => 300 permille.
    let cert = ReplayCertificate::new(
        [1; 32],
        42,
        10,
        [2; 32],
        [3; 32],
        [4; 32],
        OutcomeCounts {
            succeeded: 2,
            failed: 1,
            skipped: 0,
        },
        300,
        b"operator-1".to_vec(),
        vec![0, 3, 9],
    )
    .expect("cert seed valid");
    cert.encode().expect("cert seed encodes")
}

#[test]
fn mutated_replay_certificates_never_panic() {
    let seed = cert_seed();
    assert!(ReplayCertificate::decode(&seed).is_ok());
    let mut rng = Rng::new(0x4345_5254_0006);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..CERT_ITERS {
        let mut mutated = mutate(&seed, &mut rng);
        if i % 3 == 0 {
            // Recompute the digest trailer so consistency checks
            // behind the digest gate are reached.
            rehash_trailer(&mut mutated, b"shc.replay-certificate.v1");
        }
        match ReplayCertificate::decode(&mutated) {
            Ok(cert) => {
                ok += 1;
                cert.verify().expect("accepted cert verifies");
                assert_eq!(cert.encode().unwrap(), mutated, "cert not canonical");
                assert!(cert.coverage_permille <= 1000);
                assert!(cert.sample_ids.windows(2).all(|w| w[0] < w[1]));
                assert!(cert.sample_ids.iter().all(|id| *id < cert.tx_count));
            }
            Err(_) => err += 1,
        }
    }
    eprintln!("replay cert: ok={ok} err={err} of {CERT_ITERS}");
    assert!(err > 0);
}

fn receipt_seed() -> (EpochConfig, WorkReceipt) {
    let mut config = EpochConfig::new(5, 1_000_000, 2);
    config.epoch_total_txs = Some(1_000_000);
    let receipt = WorkReceipt {
        receipt_id: 1,
        operator_id: 7,
        epoch: 5,
        role: Role::ReplayVerifier,
        coverage_permille: 500,
        txs_verified: 10_000,
        txs_relayed: 0,
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 3_600,
        work_key: [3; 32],
        root_evidence: Some(RootEvidence {
            hash: [4; 32],
            checked_against_canonical_root: true,
        }),
    };
    (config, receipt)
}

#[test]
fn mutated_receipts_never_panic_and_unchecked_evidence_scores_zero() {
    let (config, seed) = receipt_seed();
    validate_receipt(&config, &seed).unwrap();
    assert!(receipt_score(&config, &seed).unwrap() > 0);
    let roles = [
        Role::FullValidator,
        Role::ReplayVerifier,
        Role::StateDiffRelay,
        Role::ArchiveIndexContributor,
        Role::LightClientWatcher,
    ];
    let mut rng = Rng::new(0x5243_5054_0007);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..RECEIPT_ITERS {
        let mut receipt = seed;
        receipt.receipt_id = rng.pick_u64();
        receipt.operator_id = if rng.below(4) == 0 {
            rng.pick_u64()
        } else {
            1 + rng.below(20) as u64
        };
        receipt.epoch = if rng.below(4) == 0 { rng.pick_u64() } else { 5 };
        receipt.role = roles[rng.below(roles.len())];
        // Half plausible values (valid-path coverage), half extremes.
        let plausible = rng.below(2) == 0;
        let count = |rng: &mut Rng| {
            if plausible {
                rng.below(20_000) as u64
            } else {
                rng.pick_u64()
            }
        };
        receipt.coverage_permille = if plausible {
            1 + rng.below(1_000) as u64
        } else {
            rng.pick_u64() % 2_001
        };
        if receipt.role == Role::FullValidator && plausible {
            receipt.coverage_permille = 1_000;
        }
        receipt.txs_verified = count(&mut rng);
        receipt.txs_relayed = count(&mut rng) / 10;
        receipt.txs_archived = count(&mut rng) / 10;
        receipt.bytes_served = count(&mut rng).saturating_mul(10);
        receipt.duration_secs = if plausible {
            60 + rng.below(86_400) as u64
        } else {
            rng.pick_u64()
        };
        if plausible {
            // Zero claims the role cannot make, so the valid path is
            // exercised often (capability rejection is covered by
            // the extreme half).
            match receipt.role {
                Role::FullValidator => receipt.txs_archived = 0,
                Role::ReplayVerifier => {
                    receipt.txs_relayed = 0;
                    receipt.txs_archived = 0;
                    receipt.bytes_served = 0;
                    if receipt.txs_verified == 0 {
                        receipt.txs_verified = 1;
                    }
                }
                Role::StateDiffRelay => {
                    receipt.txs_verified = 0;
                    receipt.txs_archived = 0;
                    if receipt.txs_relayed == 0 && receipt.bytes_served == 0 {
                        receipt.txs_relayed = 1;
                    }
                }
                Role::ArchiveIndexContributor => {
                    receipt.txs_verified = 0;
                    if receipt.txs_archived == 0 {
                        receipt.txs_archived = 1;
                    }
                }
                Role::LightClientWatcher => {
                    receipt.txs_verified = 0;
                    receipt.txs_relayed = 0;
                    receipt.txs_archived = 0;
                    receipt.bytes_served = 0;
                }
            }
        }
        if rng.below(5) == 0 {
            receipt.work_key = [0; 32];
        }
        receipt.root_evidence = match rng.below(4) {
            0 => None,
            1 => Some(RootEvidence {
                hash: [0; 32],
                checked_against_canonical_root: true,
            }),
            2 => Some(RootEvidence {
                hash: [4; 32],
                checked_against_canonical_root: false,
            }),
            _ => Some(RootEvidence {
                hash: [4; 32],
                checked_against_canonical_root: true,
            }),
        };
        // Score oracle: no creditworthy evidence => exactly zero,
        // however large the claimed work.
        let creditworthy = receipt
            .root_evidence
            .map(|e| e.is_creditworthy())
            .unwrap_or(false);
        match receipt_score(&config, &receipt) {
            Ok(score) => {
                if !creditworthy {
                    assert_eq!(score, 0, "unchecked evidence scored {score}");
                }
            }
            Err(_) => err += 1,
        }
        match validate_receipt(&config, &receipt) {
            Ok(()) => ok += 1,
            Err(_) => err += 1,
        }
        // Aggregation over a small mutated set (sampled): credit
        // allocated never exceeds the pool, operators are sorted,
        // and duplicate receipt ids are rejected.
        if i % 10 == 0 {
            let mut set = vec![seed, receipt];
            set[1].receipt_id = if i % 20 == 0 { seed.receipt_id } else { 2 };
            match aggregate_epoch(&config, &set) {
                Ok(agg) => {
                    assert!(agg.allocated_credit_units <= agg.total_credit_units);
                    assert!(
                        agg.operators
                            .windows(2)
                            .all(|w| w[0].operator_id < w[1].operator_id)
                    );
                    let sum: u64 = agg.operators.iter().map(|o| o.credit_units).sum();
                    assert_eq!(sum, agg.allocated_credit_units);
                    if agg.total_raw_score == 0 {
                        assert_eq!(agg.allocated_credit_units, 0);
                    }
                }
                Err(_) => err += 1,
            }
        }
    }
    eprintln!("receipt: validate ok={ok} err-ish={err} of {RECEIPT_ITERS}");
    assert!(ok > 0 && err > 0);
}

// ---------- 4. small parsers + CPI boundary ----------

#[test]
fn mutated_small_parsers_never_panic() {
    let seeds: Vec<Vec<u8>> = vec![
        ComputeBudgetInstruction::SetComputeUnitPrice {
            micro_lamports: 5_000,
        }
        .encode(),
        ComputeBudgetInstruction::SetComputeUnitLimit { units: 200_000 }.encode(),
        SystemInstruction::Transfer { lamports: 1_000 }.encode(),
        SystemInstruction::CreateAccount {
            lamports: 1,
            space: 80,
            owner: [1; 32],
        }
        .encode(),
        SystemInstruction::InitializeNonceAccount { authority: [2; 32] }.encode(),
        ClockSysvar {
            slot: 9,
            epoch: 1,
            ..Default::default()
        }
        .to_bytes()
        .to_vec(),
        RentSysvar::default().to_bytes().to_vec(),
        RentSysvar::legacy().to_bytes().to_vec(),
        DurableNonceAccount::uninitialized().encode().to_vec(),
    ];
    let mut nonce_data = vec![0u8; 80];
    nonce_data[0..4].copy_from_slice(&1u32.to_le_bytes());
    nonce_data[4..8].copy_from_slice(&1u32.to_le_bytes());
    nonce_data[8..40].copy_from_slice(&[2u8; 32]);
    nonce_data[40..72].copy_from_slice(&[3u8; 32]);

    let mut rng = Rng::new(0x534D_414C_0008);
    let mut accepted = 0usize;
    for i in 0..SMALL_ITERS {
        let mutated = mutate(&seeds[i % seeds.len()], &mut rng);
        if let Ok(ix) = parse_instruction(&mutated) {
            accepted += 1;
            assert_eq!(ix.encode(), mutated, "compute-budget not canonical");
        }
        if let Ok(ix) = SystemInstruction::decode(&mutated) {
            accepted += 1;
            assert_eq!(ix.encode(), mutated, "system ix not canonical");
        }
        if let Ok(clock) = ClockSysvar::from_bytes(&mutated) {
            accepted += 1;
            assert_eq!(clock.to_bytes().as_slice(), mutated.as_slice());
        }
        if let Ok(rent) = RentSysvar::from_bytes(&mutated) {
            accepted += 1;
            rent.validate().unwrap();
            assert!(rent.burn_percent <= 100);
            assert_eq!(rent.to_bytes().as_slice(), mutated.as_slice());
            // Checked rent math at extremes must not panic.
            let _ = rent.try_minimum_balance(rng.pick_u64() as usize);
            let _ = rent.is_exempt(rng.pick_u64(), rng.below(20_000_000));
        }
        if let Ok(account) = DurableNonceAccount::decode(SYSTEM_PROGRAM_ID, &mutated) {
            accepted += 1;
            assert_eq!(account.encode().as_slice(), mutated.as_slice());
        }
        // Wrong owner is always rejected, whatever the bytes.
        assert!(DurableNonceAccount::decode([0xEE; 32], &mutated).is_err());
        let _ = parse_nonce_state(&[1; 32], &mutated);
        let mutated_nonce = mutate(&nonce_data, &mut rng);
        let _ = parse_nonce_state(&[1; 32], &mutated_nonce);

        // Hex / text helpers on mutated text.
        let text = to_hex(&mutated);
        assert_eq!(from_hex(&text).unwrap(), mutated);
        let mut chars: Vec<u8> = text.into_bytes();
        if !chars.is_empty() {
            let at = rng.below(chars.len());
            chars[at] = [b'g', b'Z', b' ', b'0', 0xff][rng.below(5)];
        }
        if let Ok(s) = std::str::from_utf8(&chars) {
            if let Ok(bytes) = from_hex(s) {
                assert_eq!(to_hex(&bytes).len(), s.len() - s.len() % 2);
            }
            let _ = parse_root_hex(s);
        }
        let meminfo = format!("MemTotal: {} kB\nMemFree: 1 kB\n", rng.pick_u64());
        let _ = parse_meminfo_total_bytes(&meminfo);
        let _ = parse_meminfo_total_bytes(&String::from_utf8_lossy(&mutated));
    }
    eprintln!(
        "small parsers: accepted={accepted} of {} checks",
        SMALL_ITERS * 6
    );
    assert!(accepted > 0);
}

#[test]
fn mutated_cpi_boundary_never_panics_and_signer_seeds_rejected() {
    // Guest memory: one writable region at 0x1_0000_0000 holding a
    // SolInstruction-shaped struct and friends; registers mutated.
    let base = 0x1_0000_0000u64;
    let mut data = vec![0u8; 4096];
    // program_id at +512, metas at +1024 (1 meta: ptr, flags),
    // meta pubkey at +1536, ix data at +2048, infos at +2560.
    let put = |data: &mut [u8], at: usize, v: u64| {
        data[at..at + 8].copy_from_slice(&v.to_le_bytes());
    };
    put(&mut data, 0, base + 512); // program_id ptr
    put(&mut data, 8, base + 1024); // accounts ptr
    put(&mut data, 16, 1); // account_len
    put(&mut data, 24, base + 2048); // data ptr
    put(&mut data, 32, 4); // data_len
    data[512..544].copy_from_slice(&[7u8; 32]);
    put(&mut data, 1024, base + 1536);
    data[1024 + 8] = 1; // writable
    data[1024 + 9] = 0; // signer
    data[1536..1568].copy_from_slice(&[8u8; 32]);
    data[2048..2052].copy_from_slice(&[1, 2, 3, 4]);
    put(&mut data, 2560, base + 1536); // info key ptr
    let memory = Memory::new(vec![MemoryRegion {
        base,
        data: data.clone(),
        permissions: Permissions {
            readable: true,
            writable: true,
            executable: false,
        },
    }])
    .expect("cpi memory");
    let good_regs = [0, base, base + 2560, 1, 0, 0, 0, 0, 0, 0, 0];
    assert!(
        parse_sol_invoke_signed_c(&memory, &good_regs).is_ok(),
        "cpi seed parses"
    );

    let mut rng = Rng::new(0x4350_4900_0009);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..2_000 {
        let mut regs = good_regs;
        for reg in regs.iter_mut().skip(1).take(5) {
            if rng.below(2) == 0 {
                *reg = match rng.below(4) {
                    0 => rng.pick_u64(),
                    1 => base.wrapping_add(rng.pick_u64() % 8192),
                    2 => rng.next_u64(),
                    _ => *reg,
                };
            }
        }
        // Signer seeds (r5 > 0) are rejected before any dereference:
        // no PDA derivation exists, so no privilege can be minted.
        if regs[5] > 0 {
            assert!(parse_sol_invoke_signed_c(&memory, &regs).is_err());
        }
        match parse_sol_invoke_signed_c(&memory, &regs) {
            Ok(ix) => {
                ok += 1;
                assert!(ix.accounts().len() <= 64);
                assert!(ix.data().len() <= 10 * 1024);
            }
            Err(_) => err += 1,
        }
        // Mutated guest memory behind good registers.
        if i % 4 == 0 {
            let mutated = mutate(&data[..1024], &mut rng);
            let mut full = mutated;
            full.resize(4096, 0);
            if let Ok(mem) = Memory::new(vec![MemoryRegion {
                base,
                data: full,
                permissions: Permissions {
                    readable: true,
                    writable: true,
                    executable: false,
                },
            }]) {
                let _ = parse_sol_invoke_signed_c(&mem, &good_regs);
            }
        }
    }
    eprintln!("cpi boundary: ok={ok} err={err} of 2000");
    assert!(err > 0);
}

// ---------- 5. bundle-carried wire transactions ----------

#[test]
fn mutated_bundle_carried_transactions_never_panic() {
    // The bundle text parser is in shc-oracle (see module docs); here
    // the transactions a bundle carries are mutated as hex text and
    // as bytes through the wire sanitizer they must survive.
    let bundle = include_str!("../../../fixtures/wire-authorized-transfers.bundle");
    let tx_hexes: Vec<&str> = bundle
        .lines()
        .filter_map(|line| line.strip_prefix("tx "))
        .collect();
    assert_eq!(tx_hexes.len(), 2, "fixture bundle carries 2 txs");
    let seeds: Vec<Vec<u8>> = tx_hexes.iter().map(|h| from_hex(h).unwrap()).collect();
    for seed in &seeds {
        assert!(sanitize_transaction(seed).is_ok(), "bundle tx sanitizes");
    }
    let mut rng = Rng::new(0x4255_4E44_000A);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..BUNDLE_ITERS {
        // Byte mutation.
        let mutated = mutate(&seeds[i % seeds.len()], &mut rng);
        match sanitize_transaction(&mutated) {
            Ok(_) => ok += 1,
            Err(_) => err += 1,
        }
        // Hex-text mutation: corrupt characters, truncate, extend.
        let mut text: Vec<u8> = tx_hexes[i % tx_hexes.len()].as_bytes().to_vec();
        for _ in 0..1 + rng.below(6) {
            match rng.below(3) {
                0 if !text.is_empty() => {
                    let at = rng.below(text.len());
                    text[at] = b"0123456789abcdefgxyz \t"[rng.below(22)];
                }
                1 if !text.is_empty() => text.truncate(rng.below(text.len())),
                _ => text.push(b"0123456789abcdef"[rng.below(16)]),
            }
        }
        if let Ok(s) = std::str::from_utf8(&text)
            && let Ok(bytes) = from_hex(s)
        {
            let _ = sanitize_transaction(&bytes);
        }
    }
    eprintln!("bundle-carried tx: ok={ok} err={err} of {BUNDLE_ITERS}");
    assert!(err > 0);
}

// ---------- 6. exhaustive single-byte sweeps ----------

fn legacy_seed() -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let keys: [AccountId; 3] = [[1; 32], [2; 32], SYSTEM_PROGRAM_ID];
    let instructions = [CompiledInstruction {
        program_id_index: 2,
        account_indices: vec![0, 1],
        data: system_transfer_data(1_000),
    }];
    let message = encode_legacy_message(&header, &keys, &[5u8; 32], &instructions);
    encode_wire_tx(&[[7u8; 64]], &message)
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
        heap_size: None,
    };
    let addresses: [AccountId; 3] = [[1; 32], [2; 32], SYSTEM_PROGRAM_ID];
    let instructions = [InstructionV1 {
        program_account_index: 2,
        account_indices: vec![0, 1],
        data: system_transfer_data(1_000),
    }];
    let message = encode_v1_message(&header, &config, &[7u8; 32], &addresses, &instructions)
        .expect("v1 seed encodes");
    encode_v1_transaction(&message, &[[7u8; 64]])
}

fn elf_seed() -> Vec<u8> {
    // Minimal sBPF ELF: rodata + data + text (mov64/exit), same shape
    // as round 2's seed.
    const TEXT_VADDR: u64 = 0x1_0000_0000;
    const RODATA_VADDR: u64 = 0x1_8000_0000;
    const DATA_VADDR: u64 = 0x1_9000_0000;
    let text = [encode_raw(0xb7, 0, 0, 0, 42), encode_raw(0x95, 0, 0, 0, 0)];
    let rodata: &[u8] = b"hypercore-rodata";
    let data: &[u8] = b"mutable-data-123";
    let phoff = 64usize;
    let phdr = 56usize;
    let rodata_off = phoff + 3 * phdr;
    let data_off = (rodata_off + rodata.len() + 7) & !7;
    let text_off = (data_off + data.len() + 7) & !7;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    let put16 =
        |b: &mut [u8], off: usize, v: u16| b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let put64 =
        |b: &mut [u8], off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    b[0..4].copy_from_slice(&ELF_MAGIC);
    b[4] = ELFCLASS64;
    b[5] = ELFDATA2LSB;
    b[6] = 1;
    put16(&mut b, 16, 3);
    put16(&mut b, 18, EM_BPF);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, TEXT_VADDR);
    put64(&mut b, 32, phoff as u64);
    put32(&mut b, 48, 3);
    put16(&mut b, 52, 64);
    put16(&mut b, 54, phdr as u16);
    put16(&mut b, 56, 3);
    let segments = [
        (PF_R, rodata_off, RODATA_VADDR, rodata.len(), rodata.len()),
        (PF_R | PF_W, data_off, DATA_VADDR, data.len(), 64),
        (PF_R | PF_X, text_off, TEXT_VADDR, text_len, text_len),
    ];
    for (i, (flags, off, vaddr, filesz, memsz)) in segments.iter().enumerate() {
        let p = phoff + i * phdr;
        put32(&mut b, p, PT_LOAD);
        put32(&mut b, p + 4, *flags);
        put64(&mut b, p + 8, *off as u64);
        put64(&mut b, p + 16, *vaddr);
        put64(&mut b, p + 32, *filesz as u64);
        put64(&mut b, p + 40, *memsz as u64);
        put64(&mut b, p + 48, 8);
    }
    b[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
    b[data_off..data_off + data.len()].copy_from_slice(data);
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    assert!(validate_elf(&b).is_ok(), "elf seed validates");
    b
}

#[test]
fn exhaustive_prefix_and_single_byte_sweeps_never_panic() {
    let legacy = legacy_seed();
    let v1 = v1_seed();
    let elf = elf_seed();
    assert!(sanitize_transaction(&legacy).is_ok());
    assert!(sanitize_v1_transaction(&v1).is_ok());
    let mut cases = 0usize;
    let mut accepted = 0usize;
    // Every truncation prefix of each seed.
    for len in 0..legacy.len() {
        cases += 1;
        if sanitize_transaction(&legacy[..len]).is_ok() {
            accepted += 1;
        }
    }
    for len in 0..v1.len() {
        cases += 1;
        if sanitize_v1_transaction(&v1[..len]).is_ok() {
            accepted += 1;
        }
    }
    for len in 0..elf.len() {
        cases += 1;
        if validate_elf(&elf[..len]).is_ok() {
            accepted += 1;
        }
    }
    // Every single-byte 0x00 / 0xff corruption (skipping no-ops).
    for (seed, kind) in [(&legacy, 0u8), (&v1, 1), (&elf, 2)] {
        for at in 0..seed.len() {
            for value in [0x00u8, 0xff] {
                if seed[at] == value {
                    continue;
                }
                let mut mutated = seed.clone();
                mutated[at] = value;
                cases += 1;
                let ok = match kind {
                    0 => sanitize_transaction(&mutated).is_ok(),
                    1 => sanitize_v1_transaction(&mutated).is_ok(),
                    _ => {
                        // validate first; only load small programs.
                        match validate_elf(&mutated) {
                            Ok(info)
                                if info.segments.iter().map(|s| s.memsz).sum::<u64>()
                                    <= 1 << 20 =>
                            {
                                let _ = Program::from_elf(&mutated);
                                true
                            }
                            Ok(_) => true,
                            Err(_) => false,
                        }
                    }
                };
                if ok {
                    accepted += 1;
                }
            }
        }
    }
    eprintln!(
        "exhaustive sweeps: cases={cases} accepted={accepted} \
         (legacy {}B, v1 {}B, elf {}B)",
        legacy.len(),
        v1.len(),
        elf.len()
    );
    // Exact accounting: prefixes + 2 corruptions per byte, minus
    // no-op corruptions where the seed byte already equals the value.
    let noop = [&legacy, &v1, &elf]
        .iter()
        .flat_map(|s| s.iter())
        .filter(|b| **b == 0x00 || **b == 0xff)
        .count();
    assert_eq!(
        cases,
        (legacy.len() + v1.len() + elf.len()) * 3 - noop,
        "sweep case accounting"
    );
    assert!(accepted > 0 && accepted < cases);
}
