#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Deterministic mutation ("fuzz corpus") tests for every untrusted-byte
//! entry point in `shc-core`, through the public API only.
//!
//! This is not a coverage-guided fuzzer. It is a fixed-seed corpus
//! regression test: valid seed inputs (legacy wire transaction, v0 wire
//! transaction with an address lookup, snapshot, journal file, internal
//! transaction encoding) are mutated by a deterministic pseudo-random
//! generator, and every mutated input must be handled as `Ok` or `Err` —
//! never a panic, abort, or unbounded allocation. Where an accepted
//! mutated input has a canonical form (snapshot, internal encoding), it
//! must re-encode to exactly itself.
//!
//! The generator is xorshift64* with fixed seeds, so a failure reproduces
//! byte-for-byte on every run and platform. Iteration counts are bounded
//! so the whole file stays fast (well under a second of mutation work;
//! journal cases also do small temp-file I/O because `read_journal` is a
//! path-based API).

use std::collections::BTreeMap;

use shc_core::auth::{authorize, sign_message, verify_signature};
use shc_core::encode::{decode_transaction, encode_transaction as encode_internal};
use shc_core::persist::{
    Journal, Snapshot, decode_snapshot, encode_snapshot, pipeline_from_snapshot, read_journal,
    replay,
};
use shc_core::state::{AccountState, State};
use shc_core::types::{AccountId, Transaction, Transfer};
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction as encode_wire, encode_v0_message, resolve_accounts, sanitize_message,
    sanitize_transaction, system_transfer_data,
};

// ---------- deterministic PRNG + mutation ----------

/// xorshift64*: tiny, deterministic, identical on every platform.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // Zero is a fixed point for xorshift; never allow it.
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

    /// Uniform-ish value in `0..n` (`n` must be non-zero).
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }
}

/// Apply 1..=8 deterministic mutations: bit flips, byte sets (including
/// length-hostile values `0x00`/`0x80`/`0xff`), truncation, extension,
/// chunk splice/duplicate, byte swap, and zeroing a range. Output length
/// is capped so no case can request a huge allocation from the test side.
fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    let ops = 1 + rng.below(8);
    for _ in 0..ops {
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
                let extra = 1 + rng.below(64);
                for _ in 0..extra {
                    out.push(rng.byte());
                }
            }
            4 if out.len() >= 2 => {
                // Duplicate a chunk elsewhere (splice).
                let start = rng.below(out.len());
                let len = (1 + rng.below(32)).min(out.len() - start);
                let chunk: Vec<u8> = out[start..start + len].to_vec();
                let at = rng.below(out.len() + 1);
                for (j, b) in chunk.into_iter().enumerate() {
                    out.insert(at + j, b);
                }
            }
            5 if out.len() >= 2 => {
                let a = rng.below(out.len());
                let b = rng.below(out.len());
                out.swap(a, b);
            }
            6 if !out.is_empty() => {
                let start = rng.below(out.len());
                let len = (1 + rng.below(16)).min(out.len() - start);
                for slot in &mut out[start..start + len] {
                    *slot = 0;
                }
            }
            _ if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = rng.byte();
            }
            _ => out.push(rng.byte()),
        }
        if out.len() > 4096 {
            out.truncate(4096);
        }
    }
    out
}

fn garbage(rng: &mut Rng, max_len: usize) -> Vec<u8> {
    let len = rng.below(max_len + 1);
    (0..len).map(|_| rng.byte()).collect()
}

// ---------- valid seeds ----------

const PAYER_SEED: [u8; 32] = [3u8; 32];
const RECIPIENT: AccountId = [9u8; 32];
const TABLE: AccountId = [7u8; 32];

fn transfer_ix(program_id_index: u8, to_index: u8) -> CompiledInstruction {
    CompiledInstruction {
        program_id_index,
        account_indices: vec![0, to_index],
        data: system_transfer_data(1_000),
    }
}

/// Valid signed legacy wire transaction (payer -> recipient, system program).
fn legacy_wire_seed() -> (Vec<u8>, Vec<u8>) {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    // Payer key is only known after signing once; sign a placeholder-free
    // message by first deriving the key from a dummy signature call.
    let (_, payer) = sign_message(&PAYER_SEED, b"derive payer key");
    let keys = [payer, RECIPIENT, SYSTEM_PROGRAM_ID];
    let message = encode_legacy_message(&header, &keys, &[5u8; 32], &[transfer_ix(2, 1)]);
    let (signature, payer_again) = sign_message(&PAYER_SEED, &message);
    assert_eq!(payer, payer_again);
    (encode_wire(&[signature], &message), message)
}

/// Valid signed v0 wire transaction loading the recipient from a lookup table.
fn v0_wire_seed() -> (Vec<u8>, BTreeMap<AccountId, Vec<AccountId>>) {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let (_, payer) = sign_message(&PAYER_SEED, b"derive payer key");
    let keys = [payer, SYSTEM_PROGRAM_ID];
    let lookups = [AddressLookup {
        account_key: TABLE,
        writable_indices: vec![0],
        readonly_indices: vec![],
    }];
    // Resolved order: payer(0), system(1), loaded recipient(2).
    let message = encode_v0_message(&header, &keys, &[6u8; 32], &[transfer_ix(1, 2)], &lookups);
    let (signature, _) = sign_message(&PAYER_SEED, &message);
    let mut tables = BTreeMap::new();
    tables.insert(TABLE, vec![RECIPIENT]);
    (encode_wire(&[signature], &message), tables)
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
    assert!(decode_snapshot(&bytes).is_ok(), "snapshot seed must decode");
    bytes
}

fn internal_tx_seed() -> Vec<u8> {
    let tx = Transaction {
        id: [12u8; 32],
        seq: 4,
        fee_payer: [1u8; 32],
        fee: 5_000,
        nonce: 2,
        recent_blockhash: [5u8; 32],
        transfers: vec![Transfer {
            from: [1u8; 32],
            to: [2u8; 32],
            lamports: 1_000,
        }],
        read_accounts: vec![[3u8; 32]],
        write_accounts: vec![[1u8; 32], [2u8; 32]],
        compute_units: 200_000,
    };
    let bytes = encode_internal(&tx);
    assert_eq!(decode_transaction(&bytes).unwrap(), tx);
    bytes
}

// ---------- wire format ----------

#[test]
fn mutated_wire_transactions_never_panic() {
    let (legacy, legacy_message) = legacy_wire_seed();
    let (v0, tables) = v0_wire_seed();
    // Seed sanity: both seeds sanitize and authorize before mutation.
    for seed in [&legacy, &v0] {
        let sanitized = sanitize_transaction(seed).expect("wire seed must sanitize");
        authorize(sanitized).expect("wire seed must authorize");
    }
    assert!(sanitize_message(&legacy_message).is_ok());

    let mut rng = Rng::new(0x5EED_0001);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..2_000 {
        let seed = if i % 2 == 0 { &legacy } else { &v0 };
        let mutated = mutate(seed, &mut rng);
        match sanitize_transaction(&mutated) {
            Ok(tx) => {
                ok += 1;
                // Everything downstream of an accepted mutation must also
                // be panic-free: id derivation, resolution, authorization,
                // and raw signature checks.
                let _ = tx.tx_id();
                let _ = resolve_accounts(&tx.message, &tables);
                // verify_strict is the expensive step in debug builds;
                // sample it (every 8th accepted case) to stay fast.
                if ok % 8 == 1 {
                    for (key, signature) in tx.message.signer_keys().iter().zip(&tx.signatures) {
                        let _ = verify_signature(key, signature, &tx.message.message_bytes);
                    }
                    let _ = authorize(tx);
                }
            }
            Err(_) => err += 1,
        }
        // The bare-message parser gets the same mutated bytes.
        if let Ok(message) = sanitize_message(&mutated) {
            let _ = message.fee_payer();
            let _ = message.signer_keys();
            let _ = resolve_accounts(&message, &tables);
        }
    }
    assert!(err > 0, "mutations must mostly be rejected (ok={ok})");
}

#[test]
fn mutated_wire_messages_never_panic() {
    let (_, legacy_message) = legacy_wire_seed();
    let mut rng = Rng::new(0x5EED_0002);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..2_000 {
        let mutated = mutate(&legacy_message, &mut rng);
        match sanitize_message(&mutated) {
            Ok(message) => {
                ok += 1;
                let _ = message.total_account_count();
                let _ = resolve_accounts(&message, &BTreeMap::new());
            }
            Err(_) => err += 1,
        }
    }
    assert!(err > 0, "mutations must mostly be rejected (ok={ok})");
}

// ---------- snapshot ----------

#[test]
fn mutated_snapshots_never_panic_and_stay_canonical() {
    let seed = snapshot_seed();
    let mut rng = Rng::new(0x5EED_0003);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..2_000 {
        let mutated = mutate(&seed, &mut rng);
        match decode_snapshot(&mutated) {
            Ok(snapshot) => {
                ok += 1;
                // Canonical form: an accepted snapshot re-encodes to
                // exactly the bytes it was decoded from.
                assert_eq!(
                    encode_snapshot(&snapshot),
                    mutated,
                    "accepted snapshot must be canonical"
                );
                let _ = snapshot.state_root();
                let _ = pipeline_from_snapshot(snapshot, BTreeMap::new());
            }
            Err(_) => err += 1,
        }
    }
    assert!(err > 0, "mutations must mostly be rejected (ok={ok})");
}

// ---------- journal (path-based API: small temp file) ----------

#[test]
fn mutated_journals_never_panic() {
    let (legacy, _) = legacy_wire_seed();
    let path = std::env::temp_dir().join(format!(
        "shc-fuzz-corpus-{}-journal.bin",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);

    // Build a valid two-record journal through the public API.
    let empty_snapshot = Snapshot {
        state: State::new(),
        seen: Vec::new(),
        next_seq: 0,
    };
    {
        let mut journal = Journal::open(&path).expect("open fresh journal");
        journal
            .append_batch(0, std::slice::from_ref(&legacy), [0u8; 32])
            .expect("append record 1");
        journal
            .append_batch_with_next_seq(1, 1, &[vec![0xde, 0xad]], [1u8; 32])
            .expect("append record 2");
    }
    let seed = std::fs::read(&path).expect("read journal seed");
    assert_eq!(read_journal(&path).expect("seed journal reads").len(), 2);

    let mut rng = Rng::new(0x5EED_0004);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..500 {
        let mutated = mutate(&seed, &mut rng);
        std::fs::write(&path, &mutated).expect("write mutated journal");
        match read_journal(&path) {
            Ok(records) => {
                ok += 1;
                // Replay of an accepted (hash-chain-valid) mutated journal
                // must also be panic-free; a root mismatch is an Err.
                let total_txs: usize = records.iter().map(|r| r.wire_txs.len()).sum();
                if total_txs <= 8 {
                    let _ = replay(empty_snapshot.clone(), &records, BTreeMap::new(), 1);
                }
            }
            Err(_) => err += 1,
        }
        // Opening (which verifies the chain before append) likewise.
        let _ = Journal::open(&path);
    }
    let _ = std::fs::remove_file(&path);
    assert!(err > 0, "mutations must mostly be rejected (ok={ok})");
}

// ---------- internal transaction encoding ----------

#[test]
fn mutated_internal_encodings_never_panic_and_stay_canonical() {
    let seed = internal_tx_seed();
    let mut rng = Rng::new(0x5EED_0005);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..2_000 {
        let mutated = mutate(&seed, &mut rng);
        match decode_transaction(&mutated) {
            Ok(tx) => {
                ok += 1;
                assert_eq!(
                    encode_internal(&tx),
                    mutated,
                    "accepted internal encoding must be canonical"
                );
            }
            Err(_) => err += 1,
        }
    }
    assert!(err > 0, "mutations must mostly be rejected (ok={ok})");
}

// ---------- pure garbage at every decoder ----------

#[test]
fn random_garbage_never_panics_any_decoder() {
    let mut rng = Rng::new(0x5EED_0006);
    for _ in 0..500 {
        // Up to and past the 1,232-byte wire cap.
        let bytes = garbage(&mut rng, 1_400);
        let _ = sanitize_transaction(&bytes);
        let _ = sanitize_message(&bytes);
        let _ = decode_snapshot(&bytes);
        let _ = decode_transaction(&bytes);
        // Raw signature verification over garbage keys/signatures/messages.
        let mut key = [0u8; 32];
        let mut signature = [0u8; 64];
        for slot in key.iter_mut().chain(signature.iter_mut()) {
            *slot = rng.byte();
        }
        let _ = verify_signature(&key, &signature, &bytes);
    }
    // Empty and single-byte inputs at every decoder.
    for len in 0..=1usize {
        let bytes = vec![0x80u8; len];
        assert!(sanitize_transaction(&bytes).is_err());
        assert!(sanitize_message(&bytes).is_err());
        assert!(decode_snapshot(&bytes).is_err());
        assert!(decode_transaction(&bytes).is_err());
    }
}
