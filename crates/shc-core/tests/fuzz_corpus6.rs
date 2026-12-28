#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Deterministic mutation/invariant corpus round 6: the public
//! untrusted-input surfaces rounds 1-5 did not target.
//!
//! Rounds 1-5 cover wire/v1, sBPF ELF/CPI/PDA, snapshot/journal,
//! net_runtime frames/fragments/shreds, diff/partial/anchor codecs,
//! receipts/certificates, small-operator identity, and (in
//! `shc-oracle`) the PQ envelope. This round covers:
//!
//! 1. **Gossip CRDS** — signed CRDS values (contact-info, version,
//!    epoch-slots, duplicate-shred), push/pull-response values
//!    messages, pull requests (Bloom filter + caller), prune
//!    messages, and bare CRDS filters. Oracles: accepted values are
//!    exact-consumption with header/label/identity-hash agreement;
//!    signature verification succeeds only on a genuine seed;
//!    accepted filters re-encode to exactly their consumed prefix
//!    and their popcount matches; prune re-encoding succeeds iff
//!    the signature verifies, and then byte-identically.
//! 2. **Entry batches** — mutated batches under mutated (including
//!    extreme) decode limits. Oracles: accepted batches partition
//!    the input exactly (entry/tx/message ranges, counts,
//!    `total_num_hashes`, final hash), re-encode byte-identically
//!    under the same limits, and PoH verification under a small
//!    hash budget never exceeds that budget.
//! 3. **Erasure** — semantic mutation of params, shards
//!    (drop/corrupt/resize), and manifests. Oracles: parameter
//!    acceptance matches the documented scope exactly; any
//!    successful reconstruction returns the original bytes (a
//!    forged manifest/shard can only fail, never substitute data);
//!    with a genuine manifest and at most `m` lost/corrupt shards
//!    reconstruction always succeeds with the original bytes.
//! 4. **Native programs + Memo** — mutated Ed25519/Secp256k1
//!    precompile, Config-store, and discriminant-classified
//!    instruction data fed to every modelled program classifier,
//!    plus Memo validation/shape/CU oracles computed independently
//!    in this file.
//! 5. **Canonical repair** — all five signed repair variants and
//!    ancestor-hashes responses (hash list + ping). Oracles:
//!    accepted requests re-encode byte-identically inside their
//!    slot/index bounds; full verification succeeds only on a
//!    genuine signed seed; accepted ancestor lists are non-empty,
//!    strictly descending, bounded, and nonce-terminated.
//! 6. **UDP classification + QUIC boundary** — mutated datagrams
//!    through `classify_datagram` (empty/oversized/too-short and
//!    ambiguity oracles) and seeded QUIC admission/stream/expiry
//!    operation sequences with `check_invariants` and independent
//!    metric accounting after every operation.
//!
//! Plus exhaustive sweeps: every truncation prefix and every
//! single-byte `0x00`/`0xff` corruption of the entry-batch, repair,
//! Ed25519-precompile, and gossip contact-info seeds.
//!
//! Deterministic (xorshift64*, fixed seeds), public API only, no
//! new dependencies. Inputs are length-capped. A panic anywhere
//! fails the test by construction. Still not coverage-guided
//! fuzzing; see `docs/SECURITY-MODEL.md` finding F7. Passing
//! proves these seeded cases do not panic and the named invariants
//! hold on them — nothing about unmutated crafted inputs, mainnet,
//! or production readiness.

use std::net::SocketAddr;

use shc_core::auth::sign_message;
use shc_core::canonical_net::{
    AncestorHashesResponse, CanonicalRepairRequest, MAX_ANCESTOR_RESPONSES,
    REPAIR_SHRED_INDEX_EXCLUSIVE_MAX, REPAIR_SLOT_EXCLUSIVE_MAX, RepairRequestHeader,
    decode_ancestor_hashes_response, decode_canonical_repair_request,
    encode_canonical_repair_request, repair_signable_bytes, split_repair_response_nonce,
    verify_ancestor_ping, verify_canonical_repair_request,
};
use shc_core::entry_decode::{
    EntryDecodeLimits, EntryEncodeInput, EntryKind, decode_entry_batch, encode_entry_batch,
    verify_poh_chain,
};
use shc_core::erasure::{
    ErasureParams, MAX_DATA_LEN, MAX_K, MAX_M, encode as erasure_encode, expected_shard_len,
    reconstruct,
};
use shc_core::gossip_crds::{
    GossipValuesKind, MAX_FILTER_BIT_LEN, MAX_FILTER_KEYS, MAX_PRUNE_DATA_NODES,
    ParsedPruneMessage, build_crds_filter, crds_identity_hash, encode_crds_filter,
    encode_gossip_values_message, encode_prune_datagram, encode_pull_request_datagram,
    parse_any_crds_value, parse_any_crds_value_prefix, parse_crds_filter_prefix,
    parse_crds_value_header, parse_gossip_values_message, parse_prune_message, parse_pull_request,
    prune_signable_bytes, verify_any_crds_value_signature, verify_prune_signature,
};
use shc_core::hash::sha256;
use shc_core::memo_program::{
    MEMO_COVERED_MAX_ACCOUNTS, MEMO_COVERED_MAX_DATA_BYTES, MemoError, MemoShapeError,
    memo_covered_shape, memo_covered_shape_accounts, memo_minimum_compute_unit_limit_checked,
    validate_memo_instruction,
};
use shc_core::native_programs::{
    NativeInstructionClass, NativeProgram, check_secp256k1_shape, classify_native_instruction,
    parse_config_store, parse_ed25519_instruction, parse_secp256k1_instruction,
    verify_ed25519_self_contained,
};
use shc_core::udp_ingest::{
    DatagramClass, InvalidReason, QuicAdmissionRequest, QuicAdmissionVerdict, QuicBoundaryConfig,
    QuicBoundaryState, QuicEndpointKind, classify_datagram,
};
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    encode_v0_message,
};

// ---------- accounting ----------

const GOSSIP_ITERS: usize = 6_000;
const ENTRY_ITERS: usize = 6_000;
const ERASURE_ITERS: usize = 4_000;
const NATIVE_MEMO_ITERS: usize = 6_000;
const REPAIR_ITERS: usize = 4_000;
const UDP_QUIC_ITERS: usize = 4_000;
/// Sampled mutation/scenario iterations (exhaustive sweeps are
/// counted in their own test and added on top).
const TOTAL_ITERS: usize =
    GOSSIP_ITERS + ENTRY_ITERS + ERASURE_ITERS + NATIVE_MEMO_ITERS + REPAIR_ITERS + UDP_QUIC_ITERS;

#[test]
fn iteration_accounting() {
    assert_eq!(TOTAL_ITERS, 30_000);
    eprintln!(
        "fuzz_corpus6 sampled iterations: gossip={GOSSIP_ITERS} entry={ENTRY_ITERS} \
         erasure={ERASURE_ITERS} native_memo={NATIVE_MEMO_ITERS} repair={REPAIR_ITERS} \
         udp_quic={UDP_QUIC_ITERS} total={TOTAL_ITERS} (exhaustive sweeps extra)"
    );
}

// ---------- deterministic PRNG + mutation ----------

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
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    /// Hostile-ish scalar: boundaries and extremes over-represented.
    fn pick_u64(&mut self) -> u64 {
        match self.below(10) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => u64::MAX - 1,
            4 => 1 << 63,
            5 => self.below(64) as u64,
            6 => self.below(100_000) as u64,
            7 => 1_700_000_000_000 + self.below(10_000) as u64,
            _ => self.next_u64(),
        }
    }
}

/// 1..=8 structured mutations; output capped at 2,500 bytes so no
/// case requests a huge allocation from the test side.
fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    for _ in 0..1 + rng.below(8) {
        match rng.below(9) {
            0 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] ^= 1u8 << rng.below(8);
            }
            1 if !out.is_empty() => {
                // Header-biased hostile byte set.
                let i = rng.below(out.len().min(96));
                out[i] = [0x00, 0x01, 0x03, 0x7f, 0x80, 0xff][rng.below(6)];
            }
            2 => out.truncate(rng.below(out.len() + 1)),
            3 => {
                let n = 1 + rng.below(64);
                let extra = rng.bytes(n);
                out.extend_from_slice(&extra);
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
                let a = rng.below(out.len());
                let b = rng.below(out.len());
                out.swap(a, b);
            }
            6 if out.len() >= 8 => {
                // Length/count-field corruption with a hostile u64.
                let at = rng.below(out.len() - 7);
                let value = rng.pick_u64();
                let bytes = if rng.below(2) == 0 {
                    value.to_le_bytes()
                } else {
                    value.to_be_bytes()
                };
                out[at..at + 8].copy_from_slice(&bytes);
            }
            7 if !out.is_empty() => {
                let start = rng.below(out.len());
                let len = (1 + rng.below(32)).min(out.len() - start);
                let fill = [0x00, 0xff][rng.below(2)];
                out[start..start + len].fill(fill);
            }
            _ if out.len() >= 2 => {
                let start = rng.below(out.len());
                let len = (1 + rng.below(32)).min(out.len() - start);
                out.drain(start..start + len);
            }
            _ => {}
        }
        out.truncate(2_500);
    }
    out
}

fn pubkey_of(seed: [u8; 32]) -> [u8; 32] {
    sign_message(&seed, b"probe").1
}

fn signed_value(data: Vec<u8>, seed: [u8; 32]) -> Vec<u8> {
    let (signature, _) = sign_message(&seed, &data);
    let mut out = signature.to_vec();
    out.extend(data);
    out
}

const NOW: u64 = 1_700_000_000_000;

// ---------- 1. gossip CRDS ----------

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return out;
        }
    }
}

fn contact_info_value(seed: [u8; 32]) -> Vec<u8> {
    let pubkey = pubkey_of(seed);
    let mut d = Vec::new();
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&pubkey);
    d.extend(varint(NOW));
    d.extend_from_slice(&7u64.to_le_bytes()); // outset
    d.extend_from_slice(&42u16.to_le_bytes()); // shred version
    d.extend(varint(3)); // version major/minor/patch
    d.extend(varint(0));
    d.extend(varint(8));
    d.extend_from_slice(&0xdead_beefu32.to_le_bytes()); // feature set
    d.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // client id
    d.extend(varint(3)); // addrs len
    d.push(1); // addr tag: v4
    d.extend_from_slice(&0u32.to_le_bytes()); // addr offset
    d.extend_from_slice(&[1, 2, 3, 4]);
    d.push(1); // sockets len
    d.extend_from_slice(&[0, 0]); // socket key, addr index
    d.extend(varint(8000)); // port offset
    d.push(0); // extensions len
    signed_value(d, seed)
}

fn version_value(seed: [u8; 32]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&7u32.to_le_bytes());
    d.extend_from_slice(&pubkey_of(seed));
    d.extend_from_slice(&NOW.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&1u16.to_le_bytes());
    d.push(1);
    d.extend_from_slice(&0xabcd_u32.to_le_bytes());
    d.extend_from_slice(&0x1234_u32.to_le_bytes());
    signed_value(d, seed)
}

fn epoch_slots_value(seed: [u8; 32]) -> Vec<u8> {
    // One uncompressed entry: first_slot 100, num 8, blocks [0b1010_0101], bit_len 8.
    let mut entry = Vec::new();
    entry.extend_from_slice(&1u32.to_le_bytes());
    entry.extend_from_slice(&100u64.to_le_bytes());
    entry.extend_from_slice(&8u64.to_le_bytes());
    entry.push(1); // bitvec present
    entry.extend_from_slice(&1u64.to_le_bytes()); // one block byte
    entry.push(0b1010_0101);
    entry.extend_from_slice(&8u64.to_le_bytes()); // bit_len
    let mut d = Vec::new();
    d.extend_from_slice(&5u32.to_le_bytes());
    d.push(0); // index
    d.extend_from_slice(&pubkey_of(seed));
    d.extend_from_slice(&1u64.to_le_bytes()); // entry count
    d.extend(entry);
    d.extend_from_slice(&NOW.to_le_bytes());
    signed_value(d, seed)
}

fn dup_shred_value(seed: [u8; 32]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&9u32.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes()); // index
    d.extend_from_slice(&pubkey_of(seed));
    d.extend_from_slice(&NOW.to_le_bytes());
    d.extend_from_slice(&555u64.to_le_bytes()); // slot
    d.extend_from_slice(&0u32.to_le_bytes()); // unused
    d.push(90); // shred type
    d.push(3); // num_chunks
    d.push(1); // chunk_index
    d.extend_from_slice(&4u64.to_le_bytes());
    d.extend_from_slice(b"data");
    signed_value(d, seed)
}

struct GossipSeeds {
    values: Vec<Vec<u8>>,
    push: Vec<u8>,
    pull_request: Vec<u8>,
    prune: Vec<u8>,
    filter: Vec<u8>,
}

fn gossip_seeds() -> GossipSeeds {
    let seed_a = [11u8; 32];
    let seed_b = [22u8; 32];
    let values = vec![
        contact_info_value(seed_a),
        version_value(seed_b),
        epoch_slots_value(seed_a),
        dup_shred_value(seed_b),
    ];
    // Seeds must genuinely parse/verify, or every oracle below is vacuous.
    for value in &values {
        let parsed = parse_any_crds_value(value).expect("gossip value seed parses");
        verify_any_crds_value_signature(value, &parsed).expect("gossip value seed verifies");
    }
    let sender = pubkey_of([33u8; 32]);
    let push = encode_gossip_values_message(
        GossipValuesKind::PushMessage,
        &sender,
        &[values[0].as_slice(), values[1].as_slice()],
    )
    .expect("push seed encodes");
    let pull_request =
        encode_pull_request_datagram(&pubkey_of(seed_a), &values[0], &[[9u8; 32], [8u8; 32]])
            .expect("pull request seed encodes");
    let mut prune = ParsedPruneMessage {
        from: pubkey_of(seed_a),
        pubkey: pubkey_of(seed_a),
        prunes: vec![[1u8; 32], [2u8; 32]],
        signature: [0u8; 64],
        destination: pubkey_of(seed_b),
        wallclock: NOW,
    };
    prune.signature = sign_message(&seed_a, &prune_signable_bytes(&prune, false)).0;
    let prune = encode_prune_datagram(&prune).expect("prune seed encodes");
    let filter = encode_crds_filter(
        &build_crds_filter(&[[7u8; 32]], &[1, 2], 512).expect("filter seed builds"),
    );
    GossipSeeds {
        values,
        push,
        pull_request,
        prune,
        filter,
    }
}

fn check_filter_invariants(filter: &shc_core::gossip_crds::ParsedCrdsFilter) {
    assert!(!filter.keys.is_empty() && filter.keys.len() <= MAX_FILTER_KEYS);
    assert!(filter.bit_len >= 1 && filter.bit_len <= MAX_FILTER_BIT_LEN);
    assert!(filter.mask_bits <= 64);
    assert!(filter.blocks.len() as u64 <= filter.bit_len.div_ceil(64));
    // Popcount within bit_len equals num_bits_set; padding is zero.
    let mut popcount = 0u64;
    for (i, block) in filter.blocks.iter().enumerate() {
        let start = i as u64 * 64;
        if start + 64 <= filter.bit_len {
            popcount += u64::from(block.count_ones());
        } else if start < filter.bit_len {
            let valid = filter.bit_len - start;
            let mask = (1u64 << valid) - 1;
            assert_eq!(block & !mask, 0, "bloom padding bits set");
            popcount += u64::from((block & mask).count_ones());
        } else {
            assert_eq!(*block, 0);
        }
    }
    assert_eq!(popcount, filter.num_bits_set);
}

#[test]
fn gossip_crds_mutations_never_panic_and_hold_invariants() {
    let seeds = gossip_seeds();
    let mut rng = Rng::new(0x0006_0051);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..GOSSIP_ITERS {
        match rng.below(8) {
            0..=3 => {
                let seed = &seeds.values[rng.below(seeds.values.len())];
                let bytes = mutate(seed, &mut rng);
                // Header parse and value parse must agree on the discriminant.
                let header = parse_crds_value_header(&bytes);
                match parse_any_crds_value(&bytes) {
                    Ok(value) => {
                        ok += 1;
                        let (prefix, consumed) =
                            parse_any_crds_value_prefix(&bytes).expect("prefix agrees");
                        assert_eq!(consumed, bytes.len());
                        assert_eq!(prefix, value);
                        assert_eq!(value.signature, bytes[..64]);
                        assert_eq!(
                            value.identity_hash,
                            crds_identity_hash(&value.signature, &bytes[64..])
                        );
                        assert_eq!(value.data.label().pubkey(), value.data.pubkey());
                        assert_eq!(value.data.label().discriminant(), value.data.discriminant());
                        if let Ok(header) = header {
                            assert_eq!(header.discriminant, value.data.discriminant());
                        }
                        // Verification succeeds only on a genuine seed.
                        if verify_any_crds_value_signature(&bytes, &value).is_ok() {
                            assert!(seeds.values.contains(&bytes), "forged value verified");
                        }
                    }
                    Err(_) => err += 1,
                }
            }
            4 => {
                let bytes = mutate(&seeds.push, &mut rng);
                match parse_gossip_values_message(&bytes) {
                    Ok(msg) => {
                        ok += 1;
                        assert_eq!(
                            msg.kind.discriminant(),
                            u32::from_le_bytes(bytes[..4].try_into().unwrap())
                        );
                        assert_eq!(msg.sender, bytes[4..36]);
                        let count = u64::from_le_bytes(bytes[36..44].try_into().unwrap());
                        assert_eq!(count as usize, msg.values.len());
                        let mut joined = Vec::new();
                        for batch in &msg.values {
                            assert_eq!(parse_any_crds_value(&batch.bytes).unwrap(), batch.value);
                            joined.extend_from_slice(&batch.bytes);
                        }
                        assert_eq!(joined, bytes[44..]);
                    }
                    Err(_) => err += 1,
                }
            }
            5 => {
                let bytes = mutate(&seeds.pull_request, &mut rng);
                match parse_pull_request(&bytes) {
                    Ok(req) => {
                        ok += 1;
                        assert!(matches!(req.caller.data.discriminant(), 0 | 11));
                        check_filter_invariants(&req.filter);
                    }
                    Err(_) => err += 1,
                }
            }
            6 => {
                let bytes = mutate(&seeds.prune, &mut rng);
                match parse_prune_message(&bytes) {
                    Ok(prune) => {
                        ok += 1;
                        assert_eq!(prune.from, prune.pubkey);
                        assert!(prune.prunes.len() <= MAX_PRUNE_DATA_NODES);
                        // Re-encode succeeds iff signature verifies; then exact.
                        match encode_prune_datagram(&prune) {
                            Ok(encoded) => {
                                assert!(verify_prune_signature(&prune));
                                assert_eq!(encoded, bytes);
                                assert_eq!(bytes, seeds.prune, "forged prune verified");
                            }
                            Err(_) => assert!(!verify_prune_signature(&prune)),
                        }
                    }
                    Err(_) => err += 1,
                }
            }
            _ => {
                let bytes = mutate(&seeds.filter, &mut rng);
                match parse_crds_filter_prefix(&bytes) {
                    Ok((filter, consumed)) => {
                        ok += 1;
                        assert!(consumed <= bytes.len());
                        check_filter_invariants(&filter);
                        assert_eq!(encode_crds_filter(&filter), bytes[..consumed]);
                        // A known hash in the genuine filter stays suppressed
                        // only if this is still that filter; membership calls
                        // themselves must never panic on mutated filters.
                        let _ = filter.suppresses(&[7u8; 32]);
                        let _ = filter.bloom_contains(&[0u8; 32]);
                        let _ = filter.partition_matches(&[0xffu8; 32]);
                    }
                    Err(_) => err += 1,
                }
            }
        }
    }
    assert_eq!(ok + err, GOSSIP_ITERS);
    assert!(
        ok > 0 && err > 0,
        "corpus must hit both paths: ok={ok} err={err}"
    );
    eprintln!("gossip: {GOSSIP_ITERS} iterations ok={ok} err={err}");
}

// ---------- 2. entry batches ----------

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

fn entry_seed() -> Vec<u8> {
    let tx_a = legacy_tx(0x11);
    let tx_b = v0_tx(0x22);
    let inputs = [
        EntryEncodeInput {
            num_hashes: 3,
            hash: [0xaa; 32],
            transactions: &[],
        },
        EntryEncodeInput {
            num_hashes: 2,
            hash: [0xbb; 32],
            transactions: &[tx_a.as_slice(), tx_b.as_slice()],
        },
        EntryEncodeInput {
            num_hashes: 1,
            hash: [0xcc; 32],
            transactions: &[],
        },
    ];
    encode_entry_batch(&inputs, &EntryDecodeLimits::default()).expect("entry seed encodes")
}

fn mutated_limits(rng: &mut Rng) -> EntryDecodeLimits {
    let d = EntryDecodeLimits::default();
    match rng.below(5) {
        0 => d,
        1 => EntryDecodeLimits {
            max_batch_bytes: usize::MAX,
            max_entries: u64::MAX,
            max_transactions_per_entry: u64::MAX,
            max_transaction_bytes: usize::MAX,
            max_signatures_per_transaction: u64::MAX,
            max_account_keys: u64::MAX,
            max_instructions: u64::MAX,
            max_address_lookups: u64::MAX,
        },
        2 => EntryDecodeLimits {
            max_batch_bytes: rng.below(600),
            max_entries: rng.below(5) as u64,
            max_transactions_per_entry: rng.below(4) as u64,
            max_transaction_bytes: rng.below(300),
            max_signatures_per_transaction: rng.below(3) as u64,
            max_account_keys: rng.below(5) as u64,
            max_instructions: rng.below(4) as u64,
            max_address_lookups: rng.below(3) as u64,
        },
        3 => EntryDecodeLimits {
            max_batch_bytes: 0,
            max_entries: 0,
            max_transactions_per_entry: 0,
            max_transaction_bytes: 0,
            max_signatures_per_transaction: 0,
            max_account_keys: 0,
            max_instructions: 0,
            max_address_lookups: 0,
        },
        _ => EntryDecodeLimits {
            max_entries: rng.pick_u64(),
            max_transactions_per_entry: rng.pick_u64(),
            ..d
        },
    }
}

#[test]
fn entry_batch_mutations_never_panic_and_hold_invariants() {
    let seed = entry_seed();
    let mut rng = Rng::new(0x000E_1712);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..ENTRY_ITERS {
        let bytes = mutate(&seed, &mut rng);
        let limits = mutated_limits(&mut rng);
        // Clamping is monotone and idempotent for any caller limits.
        let clamped = limits.clamped();
        assert_eq!(clamped.clamped(), clamped);
        assert!(clamped.max_batch_bytes <= limits.max_batch_bytes);
        assert!(clamped.max_entries <= limits.max_entries);
        match decode_entry_batch(&bytes, &limits) {
            Ok(batch) => {
                ok += 1;
                assert_eq!(batch.byte_len, bytes.len());
                assert!(bytes.len() <= clamped.max_batch_bytes);
                assert!(batch.entries.len() as u64 <= clamped.max_entries);
                // Ranges partition the batch after the 8-byte count.
                let mut cursor = 8usize;
                let (mut ticks, mut tx_entries, mut txs, mut hashes) = (0u64, 0u64, 0u64, 0u128);
                for (i, entry) in batch.entries.iter().enumerate() {
                    assert_eq!(entry.index, i);
                    assert_eq!(entry.range.start, cursor);
                    assert!(entry.range.end <= bytes.len());
                    assert!(entry.kind_consistent());
                    assert_eq!(entry.is_tick(), entry.transactions.is_empty());
                    assert_eq!(
                        entry.kind,
                        if entry.transactions.is_empty() {
                            EntryKind::Tick
                        } else {
                            EntryKind::Transactions
                        }
                    );
                    // Entry header fields are read back from the bytes.
                    assert_eq!(
                        entry.num_hashes,
                        u64::from_le_bytes(
                            bytes[entry.range.start..entry.range.start + 8]
                                .try_into()
                                .unwrap()
                        )
                    );
                    assert_eq!(
                        entry.hash,
                        bytes[entry.range.start + 8..entry.range.start + 40]
                    );
                    let mut tx_cursor = entry.range.start + 48;
                    for tx in &entry.transactions {
                        assert_eq!(tx.range.start, tx_cursor);
                        assert!(tx.range.end <= entry.range.end);
                        assert!(tx.message_range.start >= tx.range.start);
                        assert!(tx.message_range.end == tx.range.end);
                        assert!(!tx.signatures.is_empty());
                        assert!(tx.range.len() <= clamped.max_transaction_bytes);
                        tx_cursor = tx.range.end;
                    }
                    assert_eq!(tx_cursor, entry.range.end);
                    cursor = entry.range.end;
                    if entry.transactions.is_empty() {
                        ticks += 1;
                    } else {
                        tx_entries += 1;
                    }
                    txs += entry.transactions.len() as u64;
                    hashes += u128::from(entry.num_hashes);
                }
                assert_eq!(cursor, bytes.len());
                assert_eq!(batch.tick_count, ticks);
                assert_eq!(batch.transaction_entry_count, tx_entries);
                assert_eq!(batch.transaction_count, txs);
                assert_eq!(batch.total_num_hashes, hashes);
                assert_eq!(batch.final_hash(), batch.entries.last().map(|e| e.hash));
                // Re-encoding the accepted batch reproduces it exactly.
                let tx_refs: Vec<Vec<&[u8]>> = batch
                    .entries
                    .iter()
                    .map(|e| {
                        e.transactions
                            .iter()
                            .map(|tx| &bytes[tx.range.clone()])
                            .collect()
                    })
                    .collect();
                let inputs: Vec<EntryEncodeInput<'_>> = batch
                    .entries
                    .iter()
                    .zip(&tx_refs)
                    .map(|(e, txs)| EntryEncodeInput {
                        num_hashes: e.num_hashes,
                        hash: e.hash,
                        transactions: txs,
                    })
                    .collect();
                assert_eq!(encode_entry_batch(&inputs, &limits).unwrap(), bytes);
                // PoH verification under a small budget stays in budget.
                if let Ok(report) = verify_poh_chain(&batch.entries, &[0u8; 32], &sha256, 128) {
                    assert!(report.hashes_computed <= 128);
                    assert_eq!(report.entries_verified as usize, batch.entries.len());
                    assert_eq!(report.transaction_count, batch.transaction_count);
                    assert_eq!(report.final_hash, batch.final_hash().unwrap_or([0u8; 32]));
                }
            }
            Err(_) => err += 1,
        }
    }
    assert_eq!(ok + err, ENTRY_ITERS);
    assert!(ok > 0 && err > 0, "ok={ok} err={err}");
    eprintln!("entry: {ENTRY_ITERS} iterations ok={ok} err={err}");
}

// ---------- 3. erasure ----------

fn is_prime(n: usize) -> bool {
    n >= 2
        && (2..n)
            .take_while(|d| d * d <= n)
            .all(|d| !n.is_multiple_of(d))
}

#[test]
fn erasure_semantic_mutations_never_panic_and_never_substitute() {
    let mut rng = Rng::new(0x00E1_2A5E);
    let (mut ok, mut err, mut params_rejected) = (0usize, 0usize, 0usize);
    for _ in 0..ERASURE_ITERS {
        // Parameter acceptance matches the documented scope exactly.
        // Mostly valid params (so reconstruction is exercised), with a
        // hostile minority for the acceptance oracle.
        let (k, m) = if rng.below(4) == 0 {
            (
                [0usize, 1, 2, 3, 4, 6, 10, 16, 32, 63, 64, 65, usize::MAX][rng.below(13)],
                [0usize, 1, 2, 3, usize::MAX][rng.below(5)],
            )
        } else {
            [
                (1, 1),
                (2, 1),
                (2, 2),
                (3, 1),
                (4, 2),
                (6, 2),
                (10, 2),
                (16, 1),
                (32, 1),
                (64, 1),
            ][rng.below(10)]
        };
        let params = ErasureParams::new(k, m);
        let expect_ok = (1..=MAX_K).contains(&k)
            && (1..=MAX_M).contains(&m)
            && m <= k
            && (m == 1 || is_prime(k + 1));
        assert_eq!(params.is_ok(), expect_ok, "params k={k} m={m}");
        let params = match params {
            Ok(p) => p,
            Err(_) => {
                params_rejected += 1;
                continue;
            }
        };
        assert_eq!(params.k(), k);
        assert_eq!(params.m(), m);
        assert_eq!(params.total_shards(), k + m);
        // expected_shard_len oracle, including out-of-range lengths.
        let probe_len = [
            0usize,
            1,
            17,
            300,
            MAX_DATA_LEN,
            MAX_DATA_LEN + 1,
            usize::MAX,
        ][rng.below(7)];
        match expected_shard_len(params, probe_len) {
            Ok(len) => {
                assert!((1..=MAX_DATA_LEN).contains(&probe_len));
                let raw = probe_len.div_ceil(k);
                let expect = if m == 2 { raw.div_ceil(k) * k } else { raw };
                assert_eq!(len, expect);
            }
            Err(_) => assert!(!(1..=MAX_DATA_LEN).contains(&probe_len)),
        }

        let data_len = 1 + rng.below(300);
        let data = rng.bytes(data_len);
        let encoded = erasure_encode(params, &data).expect("genuine encode");
        assert_eq!(encoded.shards.len(), k + m);
        assert!(
            encoded
                .shards
                .iter()
                .all(|s| s.len() == encoded.manifest.shard_len)
        );
        // Deterministic encoding.
        assert_eq!(erasure_encode(params, &data).unwrap(), encoded);

        // Mutate shard presentation and (sometimes) the manifest.
        let mut shards: Vec<Option<Vec<u8>>> = encoded.shards.iter().cloned().map(Some).collect();
        let mut lost = 0usize; // missing + corrupt (wrong-length is a hard error)
        let mut wrong_len = false;
        for slot in shards.iter_mut() {
            match rng.below(10) {
                0 => {
                    *slot = None;
                    lost += 1;
                }
                1 => {
                    if let Some(shard) = slot
                        && !shard.is_empty()
                    {
                        let i = rng.below(shard.len());
                        shard[i] ^= 1u8 << rng.below(8);
                        lost += 1;
                    }
                }
                2 => {
                    if let Some(shard) = slot {
                        shard.push(rng.byte());
                        wrong_len = true;
                    }
                }
                _ => {}
            }
        }
        let mut manifest = encoded.manifest.clone();
        let manifest_mutated = match rng.below(6) {
            0 => {
                manifest.original_len = manifest.original_len.wrapping_add(1);
                true
            }
            1 => {
                manifest.shard_len = manifest.shard_len.wrapping_add(1);
                true
            }
            2 => {
                manifest.content_hash[0] ^= 1;
                true
            }
            3 => {
                if !manifest.shard_hashes.is_empty() {
                    manifest.shard_hashes[0][0] ^= 1;
                }
                true
            }
            4 => {
                manifest.shard_hashes.pop();
                true
            }
            _ => false,
        };
        let presented: Vec<Option<&[u8]>> = shards.iter().map(|s| s.as_deref()).collect();
        match reconstruct(&manifest, &presented) {
            Ok(recovered) => {
                ok += 1;
                // Never substitute: success always means the original.
                assert_eq!(recovered, data);
                assert!(!wrong_len);
            }
            Err(_) => {
                err += 1;
                // Genuine manifest + within tolerance + well-formed
                // shards must have succeeded.
                assert!(
                    manifest_mutated || wrong_len || lost > m,
                    "within-tolerance reconstruction failed: k={k} m={m} lost={lost}"
                );
            }
        }
    }
    assert_eq!(ok + err + params_rejected, ERASURE_ITERS);
    assert!(ok > 0 && err > 0 && params_rejected > 0);
    eprintln!(
        "erasure: {ERASURE_ITERS} iterations ok={ok} err={err} params_rejected={params_rejected}"
    );
}

// ---------- 4. native programs + memo ----------

fn ed25519_seed() -> Vec<u8> {
    let message = b"hypercore fuzz";
    let (signature, pubkey) = sign_message(&[44u8; 32], message);
    // header(2) + offsets(14) = 16; sig 16..80, key 80..112, msg 112..
    let mut d = vec![1u8, 0];
    for value in [
        16u16,
        u16::MAX,
        80,
        u16::MAX,
        112,
        message.len() as u16,
        u16::MAX,
    ] {
        d.extend_from_slice(&value.to_le_bytes());
    }
    d.extend_from_slice(&signature);
    d.extend_from_slice(&pubkey);
    d.extend_from_slice(message);
    d
}

fn secp256k1_seed() -> Vec<u8> {
    let message = b"secp shape";
    // header(1) + offsets(11) = 12; sig 12..77, addr 77..97, msg 97..
    let mut d = vec![1u8];
    d.extend_from_slice(&12u16.to_le_bytes());
    d.push(u8::MAX);
    d.extend_from_slice(&77u16.to_le_bytes());
    d.push(u8::MAX);
    d.extend_from_slice(&97u16.to_le_bytes());
    d.extend_from_slice(&(message.len() as u16).to_le_bytes());
    d.push(u8::MAX);
    d.extend_from_slice(&[0xabu8; 64]);
    d.push(1); // recovery id
    d.extend_from_slice(&[0xcdu8; 20]);
    d.extend_from_slice(message);
    d
}

fn config_seed() -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&2u64.to_le_bytes());
    d.extend_from_slice(&[1u8; 32]);
    d.push(1);
    d.extend_from_slice(&[2u8; 32]);
    d.push(0);
    d.extend_from_slice(b"config-data");
    d
}

#[test]
fn native_and_memo_mutations_never_panic_and_hold_invariants() {
    let seeds: Vec<Vec<u8>> = vec![
        ed25519_seed(),
        secp256k1_seed(),
        config_seed(),
        // Discriminant-classified shapes: loader write, vote, stake, lookup.
        [1u32.to_le_bytes().as_slice(), &[0u8; 16]].concat(),
        [14u32.to_le_bytes().as_slice(), &[0u8; 40]].concat(),
        [2u32.to_le_bytes().as_slice(), &[0u8; 40]].concat(),
        [3u32.to_le_bytes().as_slice(), &[0u8; 40]].concat(),
    ];
    assert_eq!(verify_ed25519_self_contained(&seeds[0]).unwrap(), 1);
    assert_eq!(
        check_secp256k1_shape(&seeds[1], &[seeds[1].as_slice()], 0).unwrap(),
        1
    );
    let mut rng = Rng::new(0x000A_71E5);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..NATIVE_MEMO_ITERS {
        let seed = &seeds[rng.below(seeds.len())];
        let data = mutate(seed, &mut rng);
        // Every modelled program classifier on the same bytes.
        for program in NativeProgram::ALL {
            match classify_native_instruction(&program.program_id(), &data) {
                Ok(Some(class)) => {
                    assert_eq!(class.program(), program);
                    assert!(!class.label().is_empty());
                    if let NativeInstructionClass::UnknownDiscriminant { discriminant, .. } = class
                    {
                        assert!(!class.is_named_shape());
                        assert!(data.len() >= 4);
                        assert_eq!(
                            discriminant,
                            u32::from_le_bytes(data[..4].try_into().unwrap())
                        );
                    } else {
                        assert!(class.is_named_shape());
                    }
                }
                Ok(None) => panic!("modelled program classified as None"),
                Err(_) => {}
            }
        }
        // An unmodelled program is never classified, whatever the bytes.
        assert_eq!(
            classify_native_instruction(&[0xee; 32], &data).unwrap(),
            None
        );
        // Direct parsers.
        if let Ok(parsed) = parse_ed25519_instruction(&data) {
            assert!(!data.is_empty());
            assert_eq!(parsed.entries.len(), usize::from(data[0]));
            assert!(2 + parsed.entries.len() * 14 <= data.len());
            assert_eq!(
                parsed.all_self_contained(),
                parsed.entries.iter().all(|e| e.is_self_contained())
            );
        }
        match verify_ed25519_self_contained(&data) {
            Ok(count) => {
                ok += 1;
                assert_eq!(
                    count,
                    parse_ed25519_instruction(&data).unwrap().entries.len()
                );
            }
            Err(_) => err += 1,
        }
        if let Ok(parsed) = parse_secp256k1_instruction(&data) {
            assert_eq!(parsed.entries.len(), usize::from(data[0]));
            assert!(parsed.entries.len() * 11 < data.len());
        }
        if let Ok(count) = check_secp256k1_shape(&data, &[data.as_slice()], 0) {
            let parsed = parse_secp256k1_instruction(&data).unwrap();
            assert_eq!(count, parsed.entries.len());
            for entry in &parsed.entries {
                // Shape success with one instruction datum means every
                // referenced slice, incl. the recovery id, is in bounds.
                let sig = usize::from(entry.signature_offset);
                assert!(sig + 65 <= data.len());
                assert!(data[sig + 64] <= 3);
            }
        }
        if let Ok(shape) = parse_config_store(&data) {
            assert!(shape.signer_key_count <= shape.key_count);
            assert_eq!(8 + shape.key_count * 33 + shape.config_data_len, data.len());
        }
        // Memo oracles, computed independently.
        let signers: Vec<bool> = (0..rng.below(6)).map(|_| rng.below(2) == 0).collect();
        let expect_memo = match std::str::from_utf8(&data) {
            Err(e) => Err(MemoError::InvalidUtf8 {
                valid_up_to: e.valid_up_to(),
            }),
            Ok(_) => match signers.iter().position(|s| !s) {
                Some(account_position) => {
                    Err(MemoError::MissingRequiredSignature { account_position })
                }
                None => Ok(()),
            },
        };
        assert_eq!(validate_memo_instruction(&data, &signers), expect_memo);
        let account_count = rng.below(8);
        let expect_shape = if data.len() > MEMO_COVERED_MAX_DATA_BYTES {
            Err(MemoShapeError::DataTooLong { len: data.len() })
        } else if account_count > MEMO_COVERED_MAX_ACCOUNTS {
            Err(MemoShapeError::TooManyAccounts {
                count: account_count,
            })
        } else if std::str::from_utf8(&data).is_ok() && !data.is_ascii() {
            Err(MemoShapeError::NonAsciiMemo)
        } else if std::str::from_utf8(&data).is_ok() {
            match data
                .iter()
                .find(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n' | b'\r'))
            {
                Some(&byte) => Err(MemoShapeError::ControlCharacter { byte }),
                None => Ok(()),
            }
        } else {
            Ok(())
        };
        assert_eq!(memo_covered_shape(&data, account_count), expect_shape);
        let accounts: Vec<([u8; 32], bool)> = (0..rng.below(6))
            .map(|_| ([rng.byte(); 32], rng.below(2) == 0))
            .collect();
        if memo_covered_shape_accounts(&data, &accounts).is_ok() {
            assert!(accounts.iter().all(|(_, writable)| !writable));
            for (i, (key, _)) in accounts.iter().enumerate() {
                assert!(accounts[..i].iter().all(|(k, _)| k != key));
            }
        }
        // Memo CU bound oracle (u128 arithmetic, checked conversion).
        let (memo_count, other_count) = (rng.pick_u64() as usize, rng.pick_u64() as usize);
        let expect_cu = 200_000u128 * memo_count as u128 + 150u128 * other_count as u128;
        assert_eq!(
            memo_minimum_compute_unit_limit_checked(memo_count, other_count),
            u64::try_from(expect_cu).ok()
        );
    }
    assert_eq!(ok + err, NATIVE_MEMO_ITERS);
    assert!(ok > 0 && err > 0, "ok={ok} err={err}");
    eprintln!("native_memo: {NATIVE_MEMO_ITERS} iterations ed25519_verify_ok={ok} err={err}");
}

// ---------- 5. canonical repair + ancestor hashes ----------

struct RepairSeeds {
    requests: Vec<Vec<u8>>,
    ancestor_hashes: Vec<u8>,
    ancestor_ping: Vec<u8>,
    nonce: u32,
}

fn repair_seeds() -> RepairSeeds {
    let sender_seed = [55u8; 32];
    let sender = pubkey_of(sender_seed);
    let recipient = pubkey_of([66u8; 32]);
    let header = RepairRequestHeader {
        signature: [0u8; 64],
        sender,
        recipient,
        timestamp_ms: NOW,
        nonce: 0x1234_5678,
    };
    let unsigned = [
        CanonicalRepairRequest::WindowIndex {
            header,
            slot: 1000,
            shred_index: 17,
        },
        CanonicalRepairRequest::HighestWindowIndex {
            header,
            slot: 1000,
            shred_index: 0,
        },
        CanonicalRepairRequest::Orphan { header, slot: 999 },
        CanonicalRepairRequest::AncestorHashes { header, slot: 1000 },
    ];
    let mut requests = Vec::new();
    for request in unsigned {
        let mut datagram = encode_canonical_repair_request(&request);
        let signable = repair_signable_bytes(&datagram).expect("signable bytes");
        let (signature, _) = sign_message(&sender_seed, &signable);
        datagram[4..68].copy_from_slice(&signature);
        // Genuine seed must decode and verify.
        let decoded = decode_canonical_repair_request(&datagram).expect("repair seed decodes");
        verify_canonical_repair_request(&datagram, &decoded, &recipient, NOW)
            .expect("repair seed verifies");
        requests.push(datagram);
    }
    // Pong: signature over the token hash.
    let hash = [0x77u8; 32];
    let (signature, _) = sign_message(&sender_seed, &hash);
    let pong = encode_canonical_repair_request(&CanonicalRepairRequest::Pong {
        from: sender,
        hash,
        signature,
    });
    requests.push(pong);

    let nonce: u32 = 0x0bad_f00d;
    let mut ancestor_hashes = Vec::new();
    ancestor_hashes.extend_from_slice(&0u32.to_le_bytes());
    ancestor_hashes.extend_from_slice(&3u64.to_le_bytes());
    for (slot, byte) in [(1000u64, 1u8), (999, 2), (997, 3)] {
        ancestor_hashes.extend_from_slice(&slot.to_le_bytes());
        ancestor_hashes.extend_from_slice(&[byte; 32]);
    }
    ancestor_hashes.extend_from_slice(&nonce.to_le_bytes());
    // Ping: disc 1 || from || token || signature over token.
    let token = [0x88u8; 32];
    let (signature, _) = sign_message(&sender_seed, &token);
    let mut ancestor_ping = Vec::new();
    ancestor_ping.extend_from_slice(&1u32.to_le_bytes());
    ancestor_ping.extend_from_slice(&sender);
    ancestor_ping.extend_from_slice(&token);
    ancestor_ping.extend_from_slice(&signature);
    RepairSeeds {
        requests,
        ancestor_hashes,
        ancestor_ping,
        nonce,
    }
}

#[test]
fn repair_mutations_never_panic_and_hold_invariants() {
    let seeds = repair_seeds();
    let mut rng = Rng::new(0x012E_9A12);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..REPAIR_ITERS {
        match rng.below(7) {
            0..=4 => {
                let bytes = mutate(&seeds.requests[rng.below(seeds.requests.len())], &mut rng);
                match decode_canonical_repair_request(&bytes) {
                    Ok(request) => {
                        ok += 1;
                        assert_eq!(encode_canonical_repair_request(&request), bytes);
                        assert_eq!(request.serialized_len(), bytes.len());
                        assert_eq!(
                            request.discriminant(),
                            u32::from_le_bytes(bytes[..4].try_into().unwrap())
                        );
                        let (my_id, now) = match &request {
                            CanonicalRepairRequest::Pong { .. } => ([1u8; 32], NOW),
                            CanonicalRepairRequest::WindowIndex {
                                header,
                                slot,
                                shred_index,
                            }
                            | CanonicalRepairRequest::HighestWindowIndex {
                                header,
                                slot,
                                shred_index,
                            } => {
                                assert!(*slot < REPAIR_SLOT_EXCLUSIVE_MAX);
                                assert!(*shred_index < REPAIR_SHRED_INDEX_EXCLUSIVE_MAX);
                                (header.recipient, header.timestamp_ms)
                            }
                            CanonicalRepairRequest::Orphan { header, slot }
                            | CanonicalRepairRequest::AncestorHashes { header, slot } => {
                                assert!(*slot < REPAIR_SLOT_EXCLUSIVE_MAX);
                                (header.recipient, header.timestamp_ms)
                            }
                        };
                        // Signable bytes exist exactly for signed-header variants.
                        assert_eq!(
                            repair_signable_bytes(&bytes).is_some(),
                            request.header().is_some()
                        );
                        if verify_canonical_repair_request(&bytes, &request, &my_id, now).is_ok() {
                            assert!(seeds.requests.contains(&bytes), "forged repair verified");
                        }
                    }
                    Err(_) => err += 1,
                }
            }
            5 => {
                let bytes = mutate(&seeds.ancestor_hashes, &mut rng);
                let nonce = if rng.below(4) == 0 {
                    rng.next_u64() as u32
                } else {
                    seeds.nonce
                };
                match decode_ancestor_hashes_response(&bytes, nonce) {
                    Ok(AncestorHashesResponse::Hashes(hashes)) => {
                        ok += 1;
                        assert!(!hashes.is_empty() && hashes.len() <= MAX_ANCESTOR_RESPONSES);
                        assert_eq!(bytes.len(), 4 + 8 + hashes.len() * 40 + 4);
                        assert_eq!(
                            u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap()),
                            nonce
                        );
                        for pair in hashes.windows(2) {
                            assert!(pair[0].0 > pair[1].0, "slots strictly descending");
                        }
                        for (slot, hash) in &hashes {
                            assert!(*slot < REPAIR_SLOT_EXCLUSIVE_MAX);
                            assert_ne!(*hash, [0u8; 32]);
                        }
                        assert_eq!(
                            split_repair_response_nonce(&bytes, nonce).unwrap().len(),
                            bytes.len() - 4
                        );
                    }
                    Ok(AncestorHashesResponse::Ping(_)) => {
                        ok += 1;
                        assert_eq!(bytes.len(), 132);
                    }
                    Err(_) => err += 1,
                }
            }
            _ => {
                let bytes = mutate(&seeds.ancestor_ping, &mut rng);
                match decode_ancestor_hashes_response(&bytes, seeds.nonce) {
                    Ok(AncestorHashesResponse::Ping(ping)) => {
                        ok += 1;
                        assert_eq!(bytes.len(), 132);
                        assert_eq!(&ping[..], &bytes[4..]);
                        let from: [u8; 32] = ping[..32].try_into().unwrap();
                        if verify_ancestor_ping(&ping, &from).is_ok() {
                            assert_eq!(bytes, seeds.ancestor_ping, "forged ping verified");
                        }
                    }
                    Ok(AncestorHashesResponse::Hashes(_)) => ok += 1,
                    Err(_) => err += 1,
                }
            }
        }
    }
    assert_eq!(ok + err, REPAIR_ITERS);
    assert!(ok > 0 && err > 0, "ok={ok} err={err}");
    eprintln!("repair: {REPAIR_ITERS} iterations ok={ok} err={err}");
}

// ---------- 6. UDP classification + QUIC boundary ----------

#[test]
fn udp_and_quic_mutations_never_panic_and_hold_invariants() {
    let gossip = gossip_seeds();
    let mut rng = Rng::new(0x000D_9011);
    let classify_iters = UDP_QUIC_ITERS / 2;
    let quic_scenarios = UDP_QUIC_ITERS - classify_iters;
    let (mut classified, mut invalid) = (0usize, 0usize);
    for _ in 0..classify_iters {
        let bytes = match rng.below(4) {
            0 => mutate(&gossip.push, &mut rng),
            1 => mutate(&gossip.pull_request, &mut rng),
            2 => {
                let n = rng.below(1_400);
                rng.bytes(n)
            }
            _ => {
                // Shred-shaped: variant byte at offset 64.
                let n = 65 + rng.below(1_200);
                let mut b = rng.bytes(n);
                b[64] = [0x96, 0xb6, 0x66, 0x76][rng.below(4)];
                b
            }
        };
        let max_bytes = [0usize, 4, 100, 1_232, usize::MAX][rng.below(5)];
        let version = [None, Some(0), Some(42), Some(u16::MAX)][rng.below(4)];
        let result = classify_datagram(&bytes, max_bytes, version);
        // Deterministic: same input, same classification.
        assert_eq!(result, classify_datagram(&bytes, max_bytes, version));
        if bytes.is_empty() {
            assert_eq!(result.class, DatagramClass::Invalid(InvalidReason::Empty));
            assert!(!result.ambiguous_both);
        } else if bytes.len() > max_bytes {
            assert_eq!(
                result.class,
                DatagramClass::Invalid(InvalidReason::Oversized { len: bytes.len() })
            );
            assert!(!result.ambiguous_both);
        } else if bytes.len() < 4 {
            assert_eq!(
                result.class,
                DatagramClass::Invalid(InvalidReason::TooShort { len: bytes.len() })
            );
            assert!(!result.ambiguous_both);
        }
        match result.class {
            DatagramClass::Shred { .. } => classified += 1,
            DatagramClass::Gossip { .. } => {
                classified += 1;
                assert!(!result.ambiguous_both);
                let disc = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                assert!(disc <= 5, "gossip discriminant {disc}");
            }
            DatagramClass::Invalid(reason) => {
                invalid += 1;
                assert!(!result.ambiguous_both);
                let len = match reason {
                    InvalidReason::Empty => 0,
                    InvalidReason::Oversized { len }
                    | InvalidReason::TooShort { len }
                    | InvalidReason::ShredParseFailed { len }
                    | InvalidReason::GossipParseFailed { len }
                    | InvalidReason::Unrecognized { len } => len,
                };
                assert_eq!(len, bytes.len());
            }
        }
        if result.ambiguous_both {
            assert!(matches!(result.class, DatagramClass::Shred { .. }));
        }
    }

    // QUIC boundary: seeded operation sequences, invariants per op.
    let mut quic_ops = 0usize;
    for _ in 0..quic_scenarios {
        let endpoint = QuicEndpointKind::ALL[rng.below(QuicEndpointKind::ALL.len())];
        assert_eq!(
            QuicEndpointKind::from_contact_info_key(endpoint.contact_info_key()),
            Some(endpoint)
        );
        // Mutated config: state construction agrees with validate().
        let mut probe = QuicBoundaryConfig::new(endpoint);
        probe.max_connections = [0, 1, 4, 4_096, 4_097, usize::MAX][rng.below(6)];
        probe.max_streams_per_connection = [0, 1, 3, 1_024, 1_025][rng.below(5)];
        probe.idle_timeout_ms = [0, 10, 600_000, 600_001, u64::MAX][rng.below(5)];
        probe.handshake_timeout_ms = [0, 5, 600_001][rng.below(3)];
        assert_eq!(
            QuicBoundaryState::new(probe).is_ok(),
            probe.validate().is_ok()
        );
        // Live scenario always uses a small valid config.
        let config = QuicBoundaryConfig {
            max_connections: 1 + rng.below(4),
            max_streams_per_connection: 1 + rng.below(3),
            idle_timeout_ms: [10, 100, 10_000][rng.below(3)],
            handshake_timeout_ms: 5,
            require_staked_identity: rng.below(2) == 0,
            ..QuicBoundaryConfig::new(endpoint)
        };
        let mut state = QuicBoundaryState::new(config).expect("valid config");
        let sources: Vec<SocketAddr> = (0..6)
            .map(|i| format!("10.0.0.{}:{}", i + 1, 9_000 + i).parse().unwrap())
            .collect();
        let (mut admitted, mut rejected) = (0u64, 0u64);
        let mut now = NOW;
        for _ in 0..8 {
            quic_ops += 1;
            now = now.saturating_add([0, 1, 50, 20_000][rng.below(4)]);
            let source = sources[rng.below(sources.len())];
            match rng.below(5) {
                0 | 1 => {
                    let request = QuicAdmissionRequest {
                        peer: if rng.below(4) == 0 {
                            None
                        } else {
                            Some([rng.byte(); 32])
                        },
                        stake: [0, 1, u64::MAX][rng.below(3)],
                        source,
                    };
                    match state.admit(&request, now) {
                        QuicAdmissionVerdict::WouldAdmit { endpoint: got, .. } => {
                            admitted += 1;
                            assert_eq!(got, endpoint);
                            assert!(state.connection(&source).is_some());
                            if config.require_staked_identity {
                                assert!(request.peer.is_some() && request.stake > 0);
                            }
                        }
                        QuicAdmissionVerdict::Reject(_) => rejected += 1,
                    }
                }
                2 => {
                    let _ = state.open_stream(&source, now);
                }
                3 => {
                    let _ = state.close_stream(&source, now);
                }
                _ => {
                    if rng.below(2) == 0 {
                        let _ = state.release(&source);
                    } else {
                        let _ = state.expire_idle(now);
                    }
                }
            }
            assert!(state.check_invariants());
            assert!(state.connection_count() <= config.max_connections);
            assert!(
                state.streams_open_total()
                    <= config.max_connections * config.max_streams_per_connection
            );
            let metrics = state.metrics();
            assert_eq!(metrics.would_admit, admitted);
            assert_eq!(metrics.admission_rejected, rejected);
            assert_eq!(
                metrics.would_admit,
                state.connection_count() as u64
                    + metrics.connections_released
                    + metrics.connections_expired
            );
        }
    }
    assert_eq!(classified + invalid, classify_iters);
    assert_eq!(quic_ops, quic_scenarios * 8);
    eprintln!(
        "udp_quic: {UDP_QUIC_ITERS} iterations classify={classify_iters} \
         (classified={classified} invalid={invalid}) quic_scenarios={quic_scenarios} \
         quic_ops={quic_ops}"
    );
}

// ---------- exhaustive sweeps ----------

#[test]
fn exhaustive_truncation_and_single_byte_sweeps_never_panic() {
    let gossip = gossip_seeds();
    let repair = repair_seeds();
    let entry = entry_seed();
    let ed = ed25519_seed();
    let seeds: Vec<(&[u8], &str)> = vec![
        (&entry, "entry"),
        (&repair.requests[0], "repair"),
        (&ed, "ed25519"),
        (&gossip.values[0], "gossip-contact"),
    ];
    let mut cases = 0usize;
    for (seed, name) in &seeds {
        // Every truncation prefix, empty through full length.
        for cut in 0..=seed.len() {
            cases += 1;
            let prefix = &seed[..cut];
            match *name {
                "entry" => {
                    let result = decode_entry_batch(prefix, &EntryDecodeLimits::default());
                    if cut < seed.len() {
                        assert!(result.is_err(), "proper entry prefix accepted at {cut}");
                    } else {
                        assert!(result.is_ok());
                    }
                }
                "repair" => {
                    let result = decode_canonical_repair_request(prefix);
                    assert_eq!(result.is_ok(), cut == seed.len());
                }
                "ed25519" => {
                    if let Ok(parsed) = parse_ed25519_instruction(prefix) {
                        assert_eq!(parsed.entries.len(), usize::from(prefix[0]));
                    }
                    let _ = verify_ed25519_self_contained(prefix);
                }
                _ => {
                    let result = parse_any_crds_value(prefix);
                    if cut < seed.len() {
                        assert!(result.is_err(), "proper gossip prefix accepted at {cut}");
                    } else {
                        assert!(result.is_ok());
                    }
                }
            }
        }
        // Every single-byte 0x00 / 0xff corruption.
        for i in 0..seed.len() {
            for fill in [0x00u8, 0xff] {
                cases += 1;
                let mut mutated = seed.to_vec();
                mutated[i] = fill;
                match *name {
                    "entry" => {
                        if let Ok(batch) =
                            decode_entry_batch(&mutated, &EntryDecodeLimits::default())
                        {
                            assert_eq!(batch.byte_len, mutated.len());
                            assert_eq!(
                                batch.entries.last().map(|e| e.range.end),
                                Some(mutated.len())
                            );
                        }
                    }
                    "repair" => {
                        if let Ok(request) = decode_canonical_repair_request(&mutated) {
                            assert_eq!(encode_canonical_repair_request(&request), mutated);
                        }
                    }
                    "ed25519" => {
                        let _ = parse_ed25519_instruction(&mutated);
                        if let Ok(count) = verify_ed25519_self_contained(&mutated) {
                            assert_eq!(
                                count,
                                parse_ed25519_instruction(&mutated).unwrap().entries.len()
                            );
                        }
                    }
                    _ => {
                        if let Ok(value) = parse_any_crds_value(&mutated) {
                            assert_eq!(
                                value.identity_hash,
                                crds_identity_hash(&value.signature, &mutated[64..])
                            );
                            if verify_any_crds_value_signature(&mutated, &value).is_ok() {
                                assert_eq!(mutated, *seed, "forged contact value verified");
                            }
                        }
                    }
                }
            }
        }
    }
    let expected: usize = seeds.iter().map(|(seed, _)| 3 * seed.len() + 1).sum();
    assert_eq!(cases, expected);
    eprintln!(
        "fuzz_corpus6 exhaustive sweeps: {cases} cases \
         (seed lens: {})",
        seeds
            .iter()
            .map(|(seed, name)| format!("{name}={}", seed.len()))
            .collect::<Vec<_>>()
            .join(" ")
    );
}
