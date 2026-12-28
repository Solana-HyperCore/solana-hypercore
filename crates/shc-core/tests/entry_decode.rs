#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Entry-batch decoding, PoH chain model, and block reconstruction
//! accounting. The module under test is standalone (not yet wired
//! into `lib.rs`), so it is included by path; the SHA-256 function
//! is the crate's existing `hash::sha256`, passed in exactly as the
//! integrated caller would. PoH known answers were computed
//! independently with Python `hashlib` from the source-pinned
//! formulas (tick = iterated sha256, record = sha256(prev||mixin),
//! mixin = signature Merkle root with 0x00/0x01 prefixes and odd
//! duplication).

#[path = "../src/entry_decode.rs"]
mod entry_decode;

use entry_decode::*;
use shc_core::hash::sha256;
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    encode_v0_message, sanitize_transaction,
};

fn limits() -> EntryDecodeLimits {
    EntryDecodeLimits::default()
}

fn hex32(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("bad hex"),
        };
        out[i] = (digit(pair[0]) << 4) | digit(pair[1]);
    }
    out
}

/// Start hash 0x00,0x01,...,0x1f used by the Python known answers.
fn start_hash() -> [u8; 32] {
    let mut hash = [0u8; 32];
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = i as u8;
    }
    hash
}

fn legacy_tx(signature_byte: u8) -> Vec<u8> {
    let message = encode_legacy_message(
        &MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        &[[1u8; 32], [2u8; 32]],
        &[7u8; 32],
        &[CompiledInstruction {
            program_id_index: 1,
            account_indices: vec![0],
            data: vec![9, 8, 7],
        }],
    );
    encode_transaction(&[[signature_byte; 64]], &message)
}

fn v0_tx(signature_byte: u8) -> Vec<u8> {
    let message = encode_v0_message(
        &MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        &[[1u8; 32], [2u8; 32]],
        &[7u8; 32],
        &[CompiledInstruction {
            program_id_index: 1,
            account_indices: vec![0, 2],
            data: vec![1, 2, 3, 4],
        }],
        &[AddressLookup {
            account_key: [3u8; 32],
            writable_indices: vec![0],
            readonly_indices: vec![1, 2],
        }],
    );
    encode_transaction(&[[signature_byte; 64]], &message)
}

fn two_sig_tx() -> Vec<u8> {
    let message = encode_legacy_message(
        &MessageHeader {
            num_required_signatures: 2,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        &[[1u8; 32], [4u8; 32], [2u8; 32]],
        &[7u8; 32],
        &[CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: vec![],
        }],
    );
    encode_transaction(&[[0x11u8; 64], [0x22u8; 64]], &message)
}

type EntrySpec = (u64, [u8; 32], Vec<Vec<u8>>);

fn batch_bytes(entries: &[EntrySpec]) -> Vec<u8> {
    let tx_refs: Vec<Vec<&[u8]>> = entries
        .iter()
        .map(|(_, _, txs)| txs.iter().map(|tx| tx.as_slice()).collect())
        .collect();
    let inputs: Vec<EntryEncodeInput<'_>> = entries
        .iter()
        .zip(&tx_refs)
        .map(|((num_hashes, hash, _), txs)| EntryEncodeInput {
            num_hashes: *num_hashes,
            hash: *hash,
            transactions: txs,
        })
        .collect();
    encode_entry_batch(&inputs, &limits()).unwrap()
}

fn tick_entry(num_hashes: u64, hash: [u8; 32]) -> DecodedEntry {
    DecodedEntry {
        index: 0,
        num_hashes,
        hash,
        kind: EntryKind::Tick,
        transactions: Vec::new(),
        range: 0..MIN_ENTRY_BYTES,
    }
}

// ---------- labels / honesty ----------

#[test]
fn labels_name_the_exact_blockers() {
    assert!(ENTRY_DECODE_LABEL.contains("not proven against a running reference client"));
    let joined = ENTRY_DECODE_MUST_PROVE.join("\n");
    for needle in [
        "serializer byte-identity",
        "v1 transactions",
        "component byte offsets",
        "ticks-per-slot",
        "signature verification",
        "differential proof",
    ] {
        assert!(joined.contains(needle), "missing blocker: {needle}");
    }
}

// ---------- decoding ----------

#[test]
fn decode_tick_and_transaction_entries_exact_ranges() {
    let tx_a = legacy_tx(0x11);
    let tx_b = v0_tx(0x22);
    let bytes = batch_bytes(&[
        (3, [0xaau8; 32], vec![]),
        (2, [0xbbu8; 32], vec![tx_a.clone(), tx_b.clone()]),
        (1, [0xccu8; 32], vec![]),
    ]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    assert_eq!(batch.byte_len, bytes.len());
    assert_eq!(batch.entries.len(), 3);
    assert_eq!(batch.tick_count, 2);
    assert_eq!(batch.transaction_entry_count, 1);
    assert_eq!(batch.transaction_count, 2);
    assert_eq!(batch.total_num_hashes, 6);
    assert_eq!(batch.final_hash(), Some([0xccu8; 32]));

    assert!(batch.entries[0].is_tick());
    assert_eq!(batch.entries[0].kind, EntryKind::Tick);
    assert_eq!(batch.entries[1].kind, EntryKind::Transactions);
    assert!(!batch.entries[1].is_tick());
    assert_eq!(batch.entries[1].num_hashes, 2);
    assert_eq!(batch.entries[1].hash, [0xbbu8; 32]);

    // Exact tx extents, versions, signatures; the crate's own wire
    // sanitizer independently accepts the located bytes.
    let located = &batch.entries[1].transactions;
    assert_eq!(&bytes[located[0].range.clone()], tx_a.as_slice());
    assert_eq!(&bytes[located[1].range.clone()], tx_b.as_slice());
    assert_eq!(located[0].version, EntryTxVersion::Legacy);
    assert_eq!(located[1].version, EntryTxVersion::V0);
    assert_eq!(located[0].signatures, vec![[0x11u8; 64]]);
    assert_eq!(located[1].signatures, vec![[0x22u8; 64]]);
    for tx in located {
        sanitize_transaction(&bytes[tx.range.clone()]).unwrap();
        assert!(tx.message_range.start > tx.range.start);
        assert_eq!(tx.message_range.end, tx.range.end);
    }
    // Entry ranges tile the batch after the 8-byte count.
    assert_eq!(batch.entries[0].range.start, 8);
    assert_eq!(batch.entries[0].range.end, batch.entries[1].range.start);
    assert_eq!(batch.entries[2].range.end, bytes.len());
}

#[test]
fn decode_empty_batch_and_reject_empty_input() {
    let batch = decode_entry_batch(&0u64.to_le_bytes(), &limits()).unwrap();
    assert!(batch.entries.is_empty());
    assert_eq!(batch.final_hash(), None);
    assert_eq!(
        decode_entry_batch(&[], &limits()),
        Err(EntryDecodeError::EmptyInput)
    );
    // Trailing bytes after an exact batch.
    let mut bytes = batch_bytes(&[(1, [1u8; 32], vec![])]);
    bytes.push(0);
    assert!(matches!(
        decode_entry_batch(&bytes, &limits()),
        Err(EntryDecodeError::TrailingBytes { extra: 1, .. })
    ));
}

#[test]
fn decode_counts_are_bounded_before_allocation() {
    // Entry count at u64::MAX: limit rejection, no allocation.
    assert!(matches!(
        decode_entry_batch(&u64::MAX.to_le_bytes(), &limits()),
        Err(EntryDecodeError::CountTooLarge {
            what: "entries",
            ..
        })
    ));
    // Within limit but impossible in the remaining bytes.
    let mut bytes = 1000u64.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0u8; 48]);
    assert!(matches!(
        decode_entry_batch(&bytes, &limits()),
        Err(EntryDecodeError::CountExceedsBytes {
            what: "entries",
            ..
        })
    ));
    // Transaction count likewise.
    let mut bytes = 1u64.to_le_bytes().to_vec();
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 32]);
    bytes.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        decode_entry_batch(&bytes, &limits()),
        Err(EntryDecodeError::CountTooLarge {
            what: "transactions per entry",
            ..
        })
    ));
    let mut bytes = 1u64.to_le_bytes().to_vec();
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 32]);
    bytes.extend_from_slice(&500u64.to_le_bytes());
    bytes.extend_from_slice(&legacy_tx(0x11));
    assert!(matches!(
        decode_entry_batch(&bytes, &limits()),
        Err(EntryDecodeError::CountExceedsBytes {
            what: "transactions per entry",
            ..
        })
    ));
    // Configured limits bite.
    let small = EntryDecodeLimits {
        max_entries: 1,
        max_batch_bytes: 16,
        ..limits()
    };
    let bytes = batch_bytes(&[(1, [1u8; 32], vec![]), (1, [2u8; 32], vec![])]);
    assert!(matches!(
        decode_entry_batch(&bytes, &small),
        Err(EntryDecodeError::BatchTooLarge { .. })
    ));
    let small = EntryDecodeLimits {
        max_entries: 1,
        ..limits()
    };
    assert!(matches!(
        decode_entry_batch(&bytes, &small),
        Err(EntryDecodeError::CountTooLarge {
            what: "entries",
            count: 2,
            limit: 1
        })
    ));
}

#[test]
fn decode_rejects_bad_shortvecs_and_versions() {
    let wrap = |tx: Vec<u8>| {
        let mut bytes = 1u64.to_le_bytes().to_vec();
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 32]);
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&tx);
        bytes
    };
    // Leading byte >= 0x80: v1 territory / sig count >= 128.
    assert!(matches!(
        decode_entry_batch(&wrap(vec![0x81u8; 100]), &limits()),
        Err(EntryDecodeError::UnsupportedTransactionVersion { byte: 0x81, .. })
    ));
    // Message version 0x81 after one signature.
    let mut tx = vec![1u8];
    tx.extend_from_slice(&[0x11u8; 64]);
    tx.push(0x81);
    assert!(matches!(
        decode_entry_batch(&wrap(tx), &limits()),
        Err(EntryDecodeError::UnsupportedTransactionVersion { byte: 0x81, .. })
    ));
    // Zero signatures.
    assert!(matches!(
        decode_entry_batch(&wrap(vec![0u8; 100]), &limits()),
        Err(EntryDecodeError::NoSignatures { .. })
    ));
    // Non-canonical shortvec for account-key count: 2 as [0x82, 0x00].
    let mut tx = vec![1u8];
    tx.extend_from_slice(&[0x11u8; 64]);
    tx.extend_from_slice(&[1, 0, 1]); // header
    tx.extend_from_slice(&[0x82, 0x00]); // non-canonical 2
    tx.extend_from_slice(&[1u8; 64]);
    assert!(matches!(
        decode_entry_batch(&wrap(tx), &limits()),
        Err(EntryDecodeError::NonCanonicalShortVec { .. })
    ));
    // Shortvec overflow in instruction data length.
    let mut tx = legacy_tx(0x11);
    let data_len_at = tx.len() - 4; // [len=3][9,8,7]
    tx.splice(data_len_at..data_len_at + 1, [0xff, 0xff, 0x7f]);
    assert!(matches!(
        decode_entry_batch(&wrap(tx), &limits()),
        Err(EntryDecodeError::ShortVecOverflow { .. })
    ));
}

#[test]
fn decode_rejects_header_and_structure_violations() {
    let wrap = |tx: Vec<u8>| batch_bytes_raw(tx);
    // Signature count != required signatures.
    let message = encode_legacy_message(
        &MessageHeader {
            num_required_signatures: 2,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        &[[1u8; 32], [4u8; 32], [2u8; 32]],
        &[7u8; 32],
        &[CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0],
            data: vec![],
        }],
    );
    let tx = encode_transaction(&[[0x11u8; 64]], &message);
    assert!(matches!(
        decode_entry_batch(&wrap(tx), &limits()),
        Err(EntryDecodeError::SignatureCountMismatch {
            signatures: 1,
            required: 2,
            ..
        })
    ));
    // Program index outside static keys.
    let message = encode_legacy_message(
        &MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        },
        &[[1u8; 32]],
        &[7u8; 32],
        &[CompiledInstruction {
            program_id_index: 5,
            account_indices: vec![],
            data: vec![],
        }],
    );
    let tx = encode_transaction(&[[0x11u8; 64]], &message);
    assert!(matches!(
        decode_entry_batch(&wrap(tx), &limits()),
        Err(EntryDecodeError::InvalidMessage { .. })
    ));
    // No instructions / no account keys (hand-built, builders allow).
    let message = encode_legacy_message(
        &MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        },
        &[[1u8; 32]],
        &[7u8; 32],
        &[],
    );
    let tx = encode_transaction(&[[0x11u8; 64]], &message);
    assert!(matches!(
        decode_entry_batch(&wrap(tx), &limits()),
        Err(EntryDecodeError::InvalidMessage { .. })
    ));
    // Oversized transaction: 1200 bytes of instruction data.
    let message = encode_legacy_message(
        &MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        &[[1u8; 32], [2u8; 32]],
        &[7u8; 32],
        &[CompiledInstruction {
            program_id_index: 1,
            account_indices: vec![0],
            data: vec![0u8; 1200],
        }],
    );
    let tx = encode_transaction(&[[0x11u8; 64]], &message);
    assert!(tx.len() > MAX_TRANSACTION_BYTES);
    assert!(matches!(
        decode_entry_batch(&wrap(tx), &limits()),
        Err(EntryDecodeError::TransactionTooLarge { .. })
    ));
}

/// Wraps one raw tx in a one-entry batch without encoder validation.
fn batch_bytes_raw(tx: Vec<u8>) -> Vec<u8> {
    let mut bytes = 1u64.to_le_bytes().to_vec();
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 32]);
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&tx);
    bytes
}

#[test]
fn every_truncated_prefix_is_rejected_without_panic() {
    let bytes = batch_bytes(&[
        (3, [0xaau8; 32], vec![]),
        (2, [0xbbu8; 32], vec![legacy_tx(0x11), v0_tx(0x22)]),
        (1, [0xccu8; 32], vec![]),
    ]);
    for cut in 0..bytes.len() {
        assert!(
            decode_entry_batch(&bytes[..cut], &limits()).is_err(),
            "prefix of {cut} bytes must not decode"
        );
    }
    assert!(decode_entry_batch(&bytes, &limits()).is_ok());
}

#[test]
fn mutated_inputs_never_panic() {
    let bytes = batch_bytes(&[
        (3, [0xaau8; 32], vec![]),
        (2, [0xbbu8; 32], vec![legacy_tx(0x11), v0_tx(0x22)]),
        (1, [0xccu8; 32], vec![]),
    ]);
    // Every single-byte flip.
    for at in 0..bytes.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut mutated = bytes.clone();
            mutated[at] ^= mask;
            let _ = decode_entry_batch(&mutated, &limits());
        }
    }
    // Deterministic pseudo-random multi-byte mutations; anything
    // that still decodes must survive chain/linkage handling with a
    // small hash budget.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2000 {
        let mut mutated = bytes.clone();
        for _ in 0..(next() % 8 + 1) {
            let at = (next() as usize) % mutated.len();
            mutated[at] = next() as u8;
        }
        if let Ok(batch) = decode_entry_batch(&mutated, &limits()) {
            let _ = verify_poh_chain(&batch.entries, &start_hash(), &sha256, 64);
            let _ = poh_linkage_only(&batch.entries, Some(&start_hash()));
        }
    }
}

#[test]
fn encode_roundtrips_and_validates_transactions() {
    let tx = legacy_tx(0x33);
    let bytes = batch_bytes(&[(5, [9u8; 32], vec![tx])]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    assert_eq!(batch.entries[0].num_hashes, 5);
    assert_eq!(batch.transaction_count, 1);

    // Encoder refuses a tx with trailing bytes and a v1-looking tx.
    let mut bad = legacy_tx(0x33);
    bad.push(0);
    let bad_ref: &[&[u8]] = &[bad.as_slice()];
    assert!(matches!(
        encode_entry_batch(
            &[EntryEncodeInput {
                num_hashes: 1,
                hash: [0u8; 32],
                transactions: bad_ref,
            }],
            &limits()
        ),
        Err(EntryDecodeError::EncodeTransactionInvalid { .. })
    ));
    let v1: &[&[u8]] = &[&[0x81, 1, 2]];
    assert!(matches!(
        encode_entry_batch(
            &[EntryEncodeInput {
                num_hashes: 1,
                hash: [0u8; 32],
                transactions: v1,
            }],
            &limits()
        ),
        Err(EntryDecodeError::EncodeTransactionInvalid { .. })
    ));
}

#[test]
fn many_entries_and_transactions_accounted() {
    let mut entries: Vec<EntrySpec> = (0..100u64).map(|i| (1, [i as u8; 32], vec![])).collect();
    entries.push((
        7,
        [0xeeu8; 32],
        (0..5u8).map(|i| legacy_tx(0x40 + i)).collect(),
    ));
    let bytes = batch_bytes(&entries);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    assert_eq!(batch.entries.len(), 101);
    assert_eq!(batch.tick_count, 100);
    assert_eq!(batch.transaction_count, 5);
    assert_eq!(batch.total_num_hashes, 107);
    assert_eq!(batch.entries[100].signatures().count(), 5);
}

// ---------- PoH known answers (Python hashlib) ----------

#[test]
fn poh_mixin_known_answers() {
    assert_eq!(poh_hash_transactions_mixin(&[], &sha256), [0u8; 32]);
    assert_eq!(
        poh_hash_transactions_mixin(&[[0x11u8; 64]], &sha256),
        hex32("f32c75ddbd7cda7e52f0689631abbb53d32eb204441a8da0609cd14e1135f5b4")
    );
    assert_eq!(
        poh_hash_transactions_mixin(&[[0x11u8; 64], [0x22u8; 64]], &sha256),
        hex32("53187a2b1527a1ef365e3bd75aca43f70c4f575565d4e7a12d1c3b6acbc38bba")
    );
    // Odd leaf count: last node duplicated.
    assert_eq!(
        poh_hash_transactions_mixin(&[[0x11u8; 64], [0x22u8; 64], [0x33u8; 64]], &sha256),
        hex32("2df2e66b3e025ec2041b06602c976fadd29cb245e27974d08206e088e4e7d59f")
    );
}

#[test]
fn poh_tick_and_transaction_entry_known_answers() {
    let start = start_hash();
    let tick3 = tick_entry(
        3,
        hex32("4e05063392f42b5180353ef82da86c714042155044d91ab3253f1bab08120a0a"),
    );
    assert_eq!(
        poh_entry_next_hash(&start, &tick3, &sha256, 100).unwrap(),
        tick3.hash
    );
    let tick1 = tick_entry(
        1,
        hex32("630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"),
    );
    assert_eq!(
        poh_entry_next_hash(&start, &tick1, &sha256, 100).unwrap(),
        tick1.hash
    );

    // Transaction entry, one tx with signature 0x11*64.
    for (num_hashes, expected) in [
        (
            2u64,
            "318a4476b507426a564688cbae5ee1fa24a385105f7ba3d64e00ab6d9e71b7b1",
        ),
        (
            1u64,
            "322ce20294a3db3b96d7f6c8d591a7a0fab0318494120918683bb1775ad9869d",
        ),
    ] {
        let bytes = batch_bytes(&[(num_hashes, hex32(expected), vec![legacy_tx(0x11)])]);
        let batch = decode_entry_batch(&bytes, &limits()).unwrap();
        let report = verify_poh_chain(&batch.entries, &start, &sha256, 100).unwrap();
        assert_eq!(report.final_hash, hex32(expected));
        // Entry work + 1 mixin leaf hash.
        assert_eq!(report.hashes_computed, num_hashes + 1);
        assert!(report.issues.is_empty());
    }

    // Two-signature tx: mixin over both signatures in order.
    let bytes = batch_bytes(&[(1, [0u8; 32], vec![two_sig_tx()])]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    let entry = &batch.entries[0];
    assert_eq!(entry.signatures().count(), 2);
    let mixin = poh_hash_transactions_mixin(&[[0x11u8; 64], [0x22u8; 64]], &sha256);
    let mut preimage = start.to_vec();
    preimage.extend_from_slice(&mixin);
    assert_eq!(
        poh_entry_next_hash(&start, entry, &sha256, 100).unwrap(),
        sha256(&preimage)
    );
}

#[test]
fn poh_chain_known_answer_and_report() {
    // tick(3) -> tx entry(2, sig 0x11) -> tick(1), Python-computed.
    let bytes = batch_bytes(&[
        (
            3,
            hex32("4e05063392f42b5180353ef82da86c714042155044d91ab3253f1bab08120a0a"),
            vec![],
        ),
        (
            2,
            hex32("b0156db8c4dbc9b3e3eb962842b284ef133cbcdae7053cb20daf0df225641253"),
            vec![legacy_tx(0x11)],
        ),
        (
            1,
            hex32("a58557b2ed7e9e5307ee30f39bf246be898e948a9f5693bb8781930bafadd243"),
            vec![],
        ),
    ]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    let report = verify_poh_chain(
        &batch.entries,
        &start_hash(),
        &sha256,
        DEFAULT_MAX_POH_HASHES,
    )
    .unwrap();
    assert_eq!(report.entries_verified, 3);
    assert_eq!(report.tick_count, 2);
    assert_eq!(report.transaction_entry_count, 1);
    assert_eq!(report.transaction_count, 1);
    assert_eq!(report.total_num_hashes, 6);
    assert_eq!(report.hashes_computed, 7); // +1 mixin leaf
    assert_eq!(
        report.final_hash,
        hex32("a58557b2ed7e9e5307ee30f39bf246be898e948a9f5693bb8781930bafadd243")
    );
    assert!(report.issues.is_empty());
}

#[test]
fn poh_mismatch_names_the_entry() {
    let start = start_hash();
    // Wrong start hash.
    let bytes = batch_bytes(&[(
        1,
        hex32("630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"),
        vec![],
    )]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    assert!(matches!(
        verify_poh_chain(&batch.entries, &[0u8; 32], &sha256, 100),
        Err(EntryDecodeError::PohMismatch { entry_index: 0, .. })
    ));
    // Tampered signature in the second entry.
    let bytes = batch_bytes(&[
        (
            3,
            hex32("4e05063392f42b5180353ef82da86c714042155044d91ab3253f1bab08120a0a"),
            vec![],
        ),
        (
            2,
            hex32("b0156db8c4dbc9b3e3eb962842b284ef133cbcdae7053cb20daf0df225641253"),
            vec![legacy_tx(0x99)],
        ),
    ]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    assert!(matches!(
        verify_poh_chain(&batch.entries, &start, &sha256, 100),
        Err(EntryDecodeError::PohMismatch { entry_index: 1, .. })
    ));
    // Tampered num_hashes.
    let bytes = batch_bytes(&[(
        4,
        hex32("4e05063392f42b5180353ef82da86c714042155044d91ab3253f1bab08120a0a"),
        vec![],
    )]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    assert!(verify_poh_chain(&batch.entries, &start, &sha256, 100).is_err());
}

#[test]
fn poh_zero_hash_shapes_are_reported_not_hidden() {
    let start = start_hash();
    // Zero-hash tick: identity, issue recorded.
    let bytes = batch_bytes(&[(0, start, vec![])]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    let report = verify_poh_chain(&batch.entries, &start, &sha256, 100).unwrap();
    assert_eq!(report.final_hash, start);
    assert_eq!(report.hashes_computed, 0);
    assert_eq!(
        report.issues,
        vec![PohIssue::ZeroHashTick { entry_index: 0 }]
    );
    // Zero-hash transaction entry: record hash still defined by
    // next_hash (same value as num_hashes=1), issue recorded.
    let expected = hex32("322ce20294a3db3b96d7f6c8d591a7a0fab0318494120918683bb1775ad9869d");
    let bytes = batch_bytes(&[(0, expected, vec![legacy_tx(0x11)])]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    let report = verify_poh_chain(&batch.entries, &start, &sha256, 100).unwrap();
    assert_eq!(report.final_hash, expected);
    assert_eq!(report.hashes_computed, 2); // record + mixin leaf
    assert_eq!(
        report.issues,
        vec![PohIssue::ZeroHashTransactionEntry { entry_index: 0 }]
    );
}

#[test]
fn poh_hash_budget_bounds_work() {
    let start = start_hash();
    // Hostile num_hashes: rejected before computing.
    let hostile = tick_entry(u64::MAX, [0u8; 32]);
    assert!(matches!(
        poh_entry_next_hash(&start, &hostile, &sha256, 1000),
        Err(EntryDecodeError::HashBudgetExceeded {
            needed: u64::MAX,
            limit: 1000
        })
    ));
    // Cumulative budget across entries; exact budget passes.
    let bytes = batch_bytes(&[
        (
            3,
            hex32("4e05063392f42b5180353ef82da86c714042155044d91ab3253f1bab08120a0a"),
            vec![],
        ),
        (
            2,
            hex32("b0156db8c4dbc9b3e3eb962842b284ef133cbcdae7053cb20daf0df225641253"),
            vec![legacy_tx(0x11)],
        ),
    ]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    assert!(matches!(
        verify_poh_chain(&batch.entries, &start, &sha256, 4),
        Err(EntryDecodeError::HashBudgetExceeded {
            needed: 6,
            limit: 4
        })
    ));
    assert!(verify_poh_chain(&batch.entries, &start, &sha256, 6).is_ok());
}

#[test]
fn linkage_only_never_claims_verification() {
    let bytes = batch_bytes(&[
        (3, [0xaau8; 32], vec![]),
        (2, [0xbbu8; 32], vec![legacy_tx(0x11)]),
    ]);
    let batch = decode_entry_batch(&bytes, &limits()).unwrap();
    let report = poh_linkage_only(&batch.entries, Some(&[0xbbu8; 32]));
    assert_eq!(report.matches_expected_final, Some(true));
    assert_eq!(report.claimed_final_hash, Some([0xbbu8; 32]));
    assert_eq!(report.entry_count, 2);
    assert_eq!(report.tick_count, 1);
    assert_eq!(report.transaction_count, 1);
    assert_eq!(report.total_num_hashes, 5);
    assert!(report.status.contains("must-prove"));
    assert!(report.status.contains("not chain verification"));
    assert_eq!(
        poh_linkage_only(&batch.entries, Some(&[0u8; 32])).matches_expected_final,
        Some(false)
    );
    assert_eq!(
        poh_linkage_only(&batch.entries, None).matches_expected_final,
        None
    );
    assert_eq!(
        poh_linkage_only(&[], Some(&[0u8; 32])).claimed_final_hash,
        None
    );
}

// ---------- block reconstruction ----------

fn component(
    slot: u64,
    first: u32,
    last: u32,
    data_complete: bool,
    last_in_slot: bool,
    bytes: &[u8],
) -> ComponentInput<'_> {
    ComponentInput {
        slot,
        first_shred_index: first,
        last_shred_index: last,
        data_complete_end: data_complete,
        last_in_slot,
        bytes,
    }
}

/// Two components, ticks at cumulative 10 hashes each.
fn complete_block_bytes() -> (Vec<u8>, Vec<u8>) {
    let first = batch_bytes(&[
        (4, [0x10u8; 32], vec![legacy_tx(0x11)]),
        (6, [0x20u8; 32], vec![]),
    ]);
    let second = batch_bytes(&[(10, [0x30u8; 32], vec![])]);
    (first, second)
}

#[test]
fn reconstruct_complete_block_accounting() {
    let (first, second) = complete_block_bytes();
    let report = reconstruct_block(
        &[
            component(42, 0, 31, true, false, &first),
            component(42, 32, 63, true, true, &second),
        ],
        &limits(),
        &BlockExpectations {
            expected_ticks: Some(2),
            hashes_per_tick: Some(10),
            require_final_tick: true,
        },
    )
    .unwrap();
    assert!(report.is_complete());
    assert_eq!(report.completeness, BlockCompleteness::Complete);
    assert!(report.issues.is_empty());
    assert!(report.gaps.is_empty());
    assert_eq!(report.slot, 42);
    assert_eq!(report.entry_count, 3);
    assert_eq!(report.tick_count, 2);
    assert_eq!(report.transaction_entry_count, 1);
    assert_eq!(report.transaction_count, 1);
    assert_eq!(report.total_num_hashes, 20);
    assert_eq!(report.shreds_present, 64);
    assert_eq!(report.first_shred_index, 0);
    assert_eq!(report.last_shred_index, 63);
    assert_eq!(report.final_entry_hash, Some([0x30u8; 32]));
    assert_eq!(report.components.len(), 2);
    assert!(report.components.iter().all(|c| c.is_complete()));
    assert_eq!(report.components[0].shred_count, 32);
    assert_eq!(report.components[0].entry_count, 2);
    assert_eq!(report.components[1].tick_count, 1);
    assert!(report.label.contains("subset only"));
}

#[test]
fn reconstruct_reports_gaps_without_false_tick_conclusions() {
    let (first, second) = complete_block_bytes();
    // Missing leading component: gap 0..=31.
    let report = reconstruct_block(
        &[component(42, 32, 63, true, true, &second)],
        &limits(),
        &BlockExpectations {
            expected_ticks: Some(99),
            hashes_per_tick: Some(7),
            require_final_tick: true,
        },
    )
    .unwrap();
    assert!(!report.is_complete());
    assert_eq!(report.gaps, vec![(0, 31)]);
    assert!(report.issues.contains(&BlockIssue::ShredGap {
        missing_first: 0,
        missing_last: 31
    }));
    // Tick rules are not judged under a gap.
    assert!(
        !report
            .issues
            .iter()
            .any(|issue| matches!(issue, BlockIssue::TickCountMismatch { .. }))
    );
    assert!(
        !report
            .issues
            .iter()
            .any(|issue| matches!(issue, BlockIssue::TickHashCountMismatch { .. }))
    );
    // Present accounting is still reported honestly.
    assert_eq!(report.entry_count, 1);
    assert_eq!(report.tick_count, 1);

    // Middle gap.
    let report = reconstruct_block(
        &[
            component(42, 0, 31, true, false, &first),
            component(42, 64, 95, true, true, &second),
        ],
        &limits(),
        &BlockExpectations::default(),
    )
    .unwrap();
    assert_eq!(report.gaps, vec![(32, 63)]);
    assert!(!report.is_complete());
}

#[test]
fn reconstruct_incomplete_shapes_are_issues_not_silence() {
    let (first, second) = complete_block_bytes();
    let check = |components: &[ComponentInput<'_>], expected: &BlockIssue| {
        let report =
            reconstruct_block(components, &limits(), &BlockExpectations::default()).unwrap();
        assert!(
            !report.is_complete(),
            "expected incomplete for {expected:?}"
        );
        assert!(
            report.issues.contains(expected),
            "missing {expected:?} in {:?}",
            report.issues
        );
    };
    // Not data-complete.
    check(
        &[
            component(1, 0, 31, false, false, &first),
            component(1, 32, 63, true, true, &second),
        ],
        &BlockIssue::ComponentNotDataComplete { component_index: 0 },
    );
    // Missing last-in-slot.
    check(
        &[
            component(1, 0, 31, true, false, &first),
            component(1, 32, 63, true, false, &second),
        ],
        &BlockIssue::MissingLastInSlot,
    );
    // Last-in-slot early.
    check(
        &[
            component(1, 0, 31, true, true, &first),
            component(1, 32, 63, true, true, &second),
        ],
        &BlockIssue::LastInSlotEarly { component_index: 0 },
    );
    // Empty (padding-only) component bytes.
    check(
        &[
            component(1, 0, 31, true, false, &[]),
            component(1, 32, 63, true, true, &second),
        ],
        &BlockIssue::EmptyComponent { component_index: 0 },
    );
    // Zero-entry batch component.
    let empty_batch = 0u64.to_le_bytes();
    check(
        &[
            component(1, 0, 31, true, false, &empty_batch),
            component(1, 32, 63, true, true, &second),
        ],
        &BlockIssue::EmptyComponent { component_index: 0 },
    );
    // Final entry not a tick.
    let tx_only = batch_bytes(&[(4, [0x10u8; 32], vec![legacy_tx(0x11)])]);
    check(
        &[component(1, 0, 31, true, true, &tx_only)],
        &BlockIssue::FinalEntryNotTick,
    );
    // Tick count mismatch under full coverage.
    let report = reconstruct_block(
        &[
            component(1, 0, 31, true, false, &first),
            component(1, 32, 63, true, true, &second),
        ],
        &limits(),
        &BlockExpectations {
            expected_ticks: Some(64),
            hashes_per_tick: None,
            require_final_tick: true,
        },
    )
    .unwrap();
    assert!(report.issues.contains(&BlockIssue::TickCountMismatch {
        expected: 64,
        got: 2
    }));
    // Tick hash-count mismatch under full coverage.
    let report = reconstruct_block(
        &[
            component(1, 0, 31, true, false, &first),
            component(1, 32, 63, true, true, &second),
        ],
        &limits(),
        &BlockExpectations {
            expected_ticks: None,
            hashes_per_tick: Some(9),
            require_final_tick: true,
        },
    )
    .unwrap();
    assert!(report.issues.iter().any(|issue| matches!(
        issue,
        BlockIssue::TickHashCountMismatch {
            entry_index: 1,
            expected: 9,
            got: 10
        }
    )));
}

#[test]
fn reconstruct_hard_errors_fail_closed() {
    let (first, second) = complete_block_bytes();
    assert_eq!(
        reconstruct_block(&[], &limits(), &BlockExpectations::default()),
        Err(EntryDecodeError::EmptyComponents)
    );
    assert!(matches!(
        reconstruct_block(
            &[
                component(1, 0, 31, true, false, &first),
                component(2, 32, 63, true, true, &second),
            ],
            &limits(),
            &BlockExpectations::default()
        ),
        Err(EntryDecodeError::SlotMismatch {
            component_index: 1,
            expected: 1,
            got: 2
        })
    ));
    assert!(matches!(
        reconstruct_block(
            &[component(1, 31, 0, true, true, &first)],
            &limits(),
            &BlockExpectations::default()
        ),
        Err(EntryDecodeError::InvalidComponentRange { .. })
    ));
    assert!(matches!(
        reconstruct_block(
            &[
                component(1, 0, 31, true, false, &first),
                component(1, 31, 63, true, true, &second),
            ],
            &limits(),
            &BlockExpectations::default()
        ),
        Err(EntryDecodeError::ComponentOverlap { component_index: 1 })
    ));
    assert!(matches!(
        reconstruct_block(
            &[
                component(1, 32, 63, true, false, &first),
                component(1, 0, 31, true, true, &second),
            ],
            &limits(),
            &BlockExpectations::default()
        ),
        Err(EntryDecodeError::ComponentOutOfOrder { component_index: 1 })
    ));
    // Undecodable component bytes name the component.
    let garbage = [0xffu8; 64];
    assert!(matches!(
        reconstruct_block(
            &[
                component(1, 0, 31, true, false, &first),
                component(1, 32, 63, true, true, &garbage),
            ],
            &limits(),
            &BlockExpectations::default()
        ),
        Err(EntryDecodeError::ComponentDecode {
            component_index: 1,
            ..
        })
    ));
}
