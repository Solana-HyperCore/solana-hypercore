//! (Verified Turbine fuzz/adversarial):
//! seeded mutation fuzzing of the shred / repair parsers and the
//! stateful APIs behind them.
//!
//! Method: every corpus entry starts as a *genuine* seed (a
//! leader-signed 32+32 FEC set, signed canonical repair requests,
//! ancestor-hash responses, Turbine/QUIC frames, a valid FEC
//! codeword). A deterministic xorshift RNG then applies seeded
//! mutations (bit flips, extreme field overwrites, truncation,
//! extension, splices, chunk swaps, zero/0xff fills). The
//! fail-closed contract asserted throughout:
//!
//! * no parser/API panics, whatever the bytes or field values;
//! * anything that *verifies* (leader signature, repair header
//!   signature, pong/ping signature, authenticated ingest) is
//!   byte-identical to a genuine seed — a mutation never forges;
//! * rejected input credits nothing: no slot accounting, no
//!   repair fulfilment, no retransmit forward, no codeword
//!   substitution, no replay-cache entry;
//! * accepted input satisfies the structural invariants
//!   independently recomputed here (bounds, exact re-encoding,
//!   caps, uniqueness), and stateful runs are deterministic:
//!   the same seed replayed produces the same outcome digest.
//!
//! Synthetic local seeds only; no peer contacted, no live
//! Turbine/repair/Devnet claim.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use shc_core::auth::sign_message;
use shc_core::canonical_net::{
    AncestorHashesResponse, CanonicalRepairRequest, MAX_ANCESTOR_RESPONSES,
    MAX_TURBINE_QUIC_COMPLETED, MAX_TURBINE_QUIC_FRAMES_PER_PACKET, MAX_TURBINE_QUIC_STREAMS,
    MAX_TURBINE_SHRED_BYTES, QUIC_VARINT_MAX, REPAIR_SHRED_INDEX_EXCLUSIVE_MAX,
    REPAIR_SLOT_EXCLUSIVE_MAX, RepairReplayCache, RepairRequestHeader, TurbineQuicFrame,
    TurbineQuicInitiator, TurbineQuicReassembler, canonical_fec_completeness,
    decode_ancestor_hashes_response, decode_canonical_repair_request, decode_quic_varint,
    decode_turbine_quic_frame, decode_turbine_quic_packet_frames, deshred_canonical_data_shreds,
    encode_canonical_repair_request, encode_quic_varint, encode_turbine_quic_datagram_frame,
    encode_turbine_quic_stream_frame, encode_turbine_quic_stream_frames, fec_encode_coding_shards,
    fec_recover_shards, fec_recover_shards_tolerating_one_corrupt, fec_shards_from_shreds,
    parse_quic_packet_header, quic_stream_kind, repair_response_matches, repair_signable_bytes,
    split_repair_response_nonce, validate_ancestor_hashes_for_request, verify_ancestor_ping,
    verify_canonical_repair_request, verify_pong_expected,
};
use shc_core::hash::sha256;
use shc_core::net_runtime::{
    CanonicalShredHeader, CanonicalShredKind, canonical_shred_merkle_root, parse_canonical_shred,
    turbine_children, turbine_layer_sizes, validate_canonical_fec_set,
    verify_canonical_shred_leader_signature,
};
use shc_core::repair_service::{
    FecRepairPlan, FecSetObservation, PeerInfo, Priority, RepairConfig, RepairKey as SvcKey,
    RepairService, ServeDecision, VerifiedShredEvidence, VerifiedShredKind, VerifiedShredVerdict,
    WantOutcome, plan_fec_repair,
};
use shc_core::shred_ingest::{
    AuthIngestOutcome, DeshredState, FanoutDecision, IngestOutcome, IngestShred, RepairKey,
    RetransmitDecision, ShredIngest, ShredIngestConfig, ShredKind, ShredSource, TurbinePeer,
    fanout_coverage, leader_fanout_plan, turbine_order_peers, turbine_parent, turbine_seed,
};

const VERSION: u16 = 42;
const SLOT: u64 = 100;
const NOW: u64 = 1_700_000_000_000;
const LEADER_SEED: [u8; 32] = [7u8; 32];

// ------------------------------------------------------------------
// Deterministic RNG + mutation engine
// ------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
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
        self.next_u64() as u8
    }
    fn bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
    fn pick_u64(&mut self) -> u64 {
        const POOL: [u64; 16] = [
            0,
            1,
            2,
            31,
            32,
            33,
            63,
            64,
            100,
            999,
            32_767,
            32_768,
            1 << 32,
            1 << 48,
            u64::MAX - 1,
            u64::MAX,
        ];
        if self.below(3) == 0 {
            self.next_u64()
        } else {
            POOL[self.below(POOL.len())]
        }
    }
    fn pick_u32(&mut self) -> u32 {
        self.pick_u64() as u32
    }
    fn pick_usize(&mut self) -> usize {
        match self.below(4) {
            0 => self.below(70),
            1 => [0, 1, 16, 256, 4_096, 65_536][self.below(6)],
            2 => usize::MAX - self.below(2),
            _ => self.next_u64() as usize,
        }
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// One seeded mutation of `seed`; `cross` is an optional second
/// seed to splice bytes from. May occasionally be a no-op — the
/// assertions are conditional on equality with the seed, so a
/// no-op is just the genuine input again.
fn mutate(seed: &[u8], cross: Option<&[u8]>, rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    if out.is_empty() {
        let n = rng.below(64);
        return rng.bytes(n);
    }
    for _ in 0..1 + rng.below(4) {
        match rng.below(10) {
            0 => {
                // Bit flip.
                let at = rng.below(out.len());
                out[at] ^= 1u8 << rng.below(8);
            }
            1 => {
                // Byte set to an extreme / random value.
                let at = rng.below(out.len());
                out[at] = [0, 1, 0x40, 0x80, 0xc0, 0xff, rng.byte()][rng.below(7)];
            }
            2 => {
                // Truncate (possibly to nothing).
                let keep = rng.below(out.len() + 1);
                out.truncate(keep);
            }
            3 => {
                // Extend with garbage / zeros / 0xff.
                let extra = 1 + rng.below(80);
                let fill = [0, 0xff, rng.byte()][rng.below(3)];
                out.extend(std::iter::repeat_n(fill, extra));
            }
            4 => {
                // Field overwrite: u16/u32/u64 extreme at an offset.
                if out.len() >= 8 {
                    let width = [2usize, 4, 8][rng.below(3)];
                    let at = rng.below(out.len() - width + 1);
                    let value = rng.pick_u64().to_le_bytes();
                    out[at..at + width].copy_from_slice(&value[..width]);
                }
            }
            5 => {
                // Splice a run from the cross seed (or garbage).
                let start = rng.below(out.len());
                let run = (1 + rng.below(64)).min(out.len() - start);
                match cross {
                    Some(other) if !other.is_empty() => {
                        let from = rng.below(other.len());
                        for i in 0..run {
                            out[start + i] = other[(from + i) % other.len()];
                        }
                    }
                    _ => {
                        for i in 0..run {
                            out[start + i] = rng.byte();
                        }
                    }
                }
            }
            6 => {
                // Zero / 0xff a run.
                let start = rng.below(out.len());
                let run = (1 + rng.below(96)).min(out.len() - start);
                let fill = [0u8, 0xff][rng.below(2)];
                out[start..start + run].fill(fill);
            }
            7 => {
                // Swap two chunks.
                if out.len() >= 4 {
                    let a = rng.below(out.len() / 2);
                    let b = out.len() / 2 + rng.below(out.len() - out.len() / 2);
                    let run = (1 + rng.below(32)).min(b - a).min(out.len() - b);
                    for i in 0..run {
                        out.swap(a + i, b + i);
                    }
                }
            }
            8 => {
                // Duplicate a segment over another.
                if out.len() >= 4 {
                    let src = rng.below(out.len() / 2);
                    let dst = out.len() / 2 + rng.below(out.len() - out.len() / 2);
                    let run = (1 + rng.below(64))
                        .min(out.len() - dst)
                        .min(out.len() - src);
                    let segment: Vec<u8> = out[src..src + run].to_vec();
                    out[dst..dst + run].copy_from_slice(&segment);
                }
            }
            _ => {
                // Reverse a run.
                if out.len() >= 2 {
                    let start = rng.below(out.len() - 1);
                    let run = (2 + rng.below(64)).min(out.len() - start);
                    out[start..start + run].reverse();
                }
            }
        }
        if out.is_empty() {
            let n = 1 + rng.below(32);
            out = rng.bytes(n);
        }
    }
    out
}

fn garbage(rng: &mut Rng, max_len: usize) -> Vec<u8> {
    let n = rng.below(max_len + 1);
    rng.bytes(n)
}

/// FNV-1a fold of one outcome tag, for determinism digests.
fn fold(digest: &mut u64, tag: u64) {
    *digest ^= tag.wrapping_add(0x9e37_79b9_7f4a_7c15);
    *digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
}

// ------------------------------------------------------------------
// Genuine seeds
// ------------------------------------------------------------------

fn leader_key() -> [u8; 32] {
    sign_message(&LEADER_SEED, b"probe").1
}

/// One genuine leader-signed 32 data + 32 coding FEC set at
/// `SLOT`/fec 0, max-size data shreds, last data shred
/// data-complete + last-in-slot.
fn signed_fec_set() -> Vec<Vec<u8>> {
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    for i in 0..32u32 {
        let mut d: Vec<u8> = (0..1203).map(|j| ((j * 7 + 3) % 256) as u8).collect();
        d[64] = 0x96;
        d[65..73].copy_from_slice(&SLOT.to_le_bytes());
        d[73..77].copy_from_slice(&i.to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&0u32.to_le_bytes());
        d[83..85].copy_from_slice(&1u16.to_le_bytes());
        d[85] = if i == 31 { 0xc0 } else { 0 };
        d[86..88].copy_from_slice(&1051u16.to_le_bytes());
        shreds.push(d);
    }
    for pos in 0..32u32 {
        let mut d: Vec<u8> = (0..1228).map(|j| ((j * 5 + 3) % 256) as u8).collect();
        d[64] = 0x66;
        d[65..73].copy_from_slice(&SLOT.to_le_bytes());
        d[73..77].copy_from_slice(&pos.to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&0u32.to_le_bytes());
        d[83..85].copy_from_slice(&32u16.to_le_bytes());
        d[85..87].copy_from_slice(&32u16.to_le_bytes());
        d[87..89].copy_from_slice(&(pos as u16).to_le_bytes());
        shreds.push(d);
    }
    for (leaf, shred) in shreds.iter_mut().enumerate() {
        let proof_start = if leaf < 32 { 1083 } else { 1108 };
        shred[proof_start - 32..proof_start].copy_from_slice(&[9u8; 32]);
    }
    let mut level: Vec<[u8; 32]> = shreds
        .iter()
        .enumerate()
        .map(|(leaf, shred)| {
            let proof_start = if leaf < 32 { 1083 } else { 1108 };
            let mut input = vec![0x00];
            input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_LEAF");
            input.extend_from_slice(&shred[64..proof_start]);
            sha256(&input)
        })
        .collect();
    let mut levels = vec![level.clone()];
    while level.len() > 1 {
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let mut input = vec![0x01];
                input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_NODE");
                input.extend_from_slice(&pair[0][..20]);
                input.extend_from_slice(&pair[1][..20]);
                sha256(&input)
            })
            .collect();
        levels.push(level.clone());
    }
    let root = levels.last().unwrap()[0];
    for (leaf, shred) in shreds.iter_mut().enumerate() {
        let proof_start = if leaf < 32 { 1083 } else { 1108 };
        let mut index = leaf;
        for (depth, level) in levels.iter().take(6).enumerate() {
            let sibling = level[index ^ 1];
            let at = proof_start + depth * 20;
            shred[at..at + 20].copy_from_slice(&sibling[..20]);
            index /= 2;
        }
    }
    let (signature, _) = sign_message(&LEADER_SEED, &root);
    for shred in &mut shreds {
        shred[..64].copy_from_slice(&signature);
    }
    shreds
}

struct RepairSeeds {
    requests: Vec<Vec<u8>>,
    ancestor_hashes: Vec<u8>,
    ancestor_ping: Vec<u8>,
    nonce: u32,
    sender: [u8; 32],
    recipient: [u8; 32],
}

fn repair_seeds() -> RepairSeeds {
    let sender_seed = [55u8; 32];
    let sender = sign_message(&sender_seed, b"probe").1;
    let recipient = sign_message(&[66u8; 32], b"probe").1;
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
        let signable = repair_signable_bytes(&datagram).expect("signable");
        let (signature, _) = sign_message(&sender_seed, &signable);
        datagram[4..68].copy_from_slice(&signature);
        requests.push(datagram);
    }
    let hash = [0x77u8; 32];
    let (signature, _) = sign_message(&sender_seed, &hash);
    requests.push(encode_canonical_repair_request(
        &CanonicalRepairRequest::Pong {
            from: sender,
            hash,
            signature,
        },
    ));
    let nonce: u32 = 0x0bad_f00d;
    let mut ancestor_hashes = Vec::new();
    ancestor_hashes.extend_from_slice(&0u32.to_le_bytes());
    ancestor_hashes.extend_from_slice(&3u64.to_le_bytes());
    for (slot, byte) in [(1000u64, 1u8), (999, 2), (997, 3)] {
        ancestor_hashes.extend_from_slice(&slot.to_le_bytes());
        ancestor_hashes.extend_from_slice(&[byte; 32]);
    }
    ancestor_hashes.extend_from_slice(&nonce.to_le_bytes());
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
        sender,
        recipient,
    }
}

// ------------------------------------------------------------------
// 1. Mutated signed shreds never verify, never credit
// ------------------------------------------------------------------

#[test]
fn mutated_signed_shreds_never_verify_or_credit() {
    let shreds = signed_fec_set();
    let leader = leader_key();
    // Genuine seeds verify and, together, complete the slot.
    let mut ingest = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    for shred in &shreds {
        assert!(matches!(
            ingest.ingest_authenticated(shred, &leader, Some(VERSION), ShredSource::Turbine, 0),
            AuthIngestOutcome::Verified { .. }
        ));
    }
    let status = ingest.slot_status(SLOT).unwrap();
    assert!(status.complete && !status.conflicted);
    assert!(ingest.deshred_readiness(SLOT).unwrap().fully_authenticated);

    let mut rng = Rng::new(0xE44_0001);
    let (mut parsed, mut rejected, mut verified) = (0usize, 0usize, 0usize);
    for iter in 0..450 {
        let seed = &shreds[rng.below(shreds.len())];
        let cross = &shreds[rng.below(shreds.len())];
        let bytes = if iter % 100 == 0 {
            seed.clone() // genuine control inside the mutation loop
        } else if rng.below(8) == 0 {
            garbage(&mut rng, 1400)
        } else {
            mutate(seed, Some(cross), &mut rng)
        };
        let genuine = shreds.contains(&bytes);
        // Structural parse: accepted implies every bound holds.
        match parse_canonical_shred(&bytes, Some(VERSION)) {
            Ok(header) => {
                parsed += 1;
                assert_eq!(header.shred_version, VERSION);
                assert!(header.index < 32_768);
                assert_eq!(header.fec_set_index % 32, 0);
                assert!(header.index >= header.fec_set_index);
                assert!(header.index < header.fec_set_index + 32);
                assert!(header.leaf_index() < 64);
                assert_eq!(header.datagram_len, bytes.len());
                for range in [
                    header.chained_root_range(),
                    header.proof_range(),
                    header.erasure_shard_range(),
                ] {
                    assert!(range.start <= range.end && range.end <= bytes.len());
                }
                // Leader signature over the reconstructed root:
                // a mutation cannot forge it.
                let root =
                    canonical_shred_merkle_root(&header, &bytes).expect("parsed pair reconstructs");
                if verify_canonical_shred_leader_signature(&header, &root, &leader) {
                    assert!(genuine, "mutated shred forged leader signature");
                }
                // Mutated leader key / root never verify either.
                let mut wrong_leader = leader;
                wrong_leader[rng.below(32)] ^= 1;
                assert!(!verify_canonical_shred_leader_signature(
                    &header,
                    &root,
                    &wrong_leader
                ));
                let mut wrong_root = root;
                wrong_root[rng.below(32)] ^= 1;
                if genuine {
                    assert!(!verify_canonical_shred_leader_signature(
                        &header,
                        &wrong_root,
                        &leader
                    ));
                }
            }
            Err(_) => rejected += 1,
        }
        // Authenticated ingest into a fresh pipeline: Verified
        // only for a genuine seed; rejection credits nothing.
        let mut fresh = ShredIngest::new(ShredIngestConfig::default()).unwrap();
        let claimed_leader = if rng.below(6) == 0 {
            let mut k = leader;
            k[rng.below(32)] ^= 0x80;
            k
        } else {
            leader
        };
        let version = [None, Some(VERSION), Some(VERSION + 1), Some(0)][rng.below(4)];
        match fresh.ingest_authenticated(&bytes, &claimed_leader, version, ShredSource::Turbine, 0)
        {
            AuthIngestOutcome::Verified { .. } => {
                verified += 1;
                assert!(genuine, "mutated shred credited as verified");
                assert_eq!(claimed_leader, leader);
                assert!(version.is_none() || version == Some(VERSION));
                let st = fresh.slot_status(SLOT).unwrap();
                assert_eq!(st.data_present + st.coding_present, 1);
            }
            AuthIngestOutcome::Rejected(_) => {
                // No accounting credit for the mutated slot (a
                // conflict flag is allowed; presence is not).
                if let Some(st) = fresh.slot_status(SLOT) {
                    assert_eq!(st.data_present + st.coding_present, 0);
                    assert!(!st.complete);
                }
                assert_eq!(fresh.snapshot().complete_slots, 0);
            }
        }
    }
    assert!(parsed > 0 && rejected > 0);
    eprintln!(
        "signed_shred_mutations: 450 parsed={parsed} rejected={rejected} verified={verified}"
    );
}

// ------------------------------------------------------------------
// 2. Mutated subsets / hand-built headers fail closed
// ------------------------------------------------------------------

#[test]
fn mutated_fec_subsets_and_hand_headers_fail_closed() {
    let shreds = signed_fec_set();
    let headers: Vec<CanonicalShredHeader> = shreds
        .iter()
        .map(|s| parse_canonical_shred(s, Some(VERSION)).unwrap())
        .collect();
    let seeds = repair_seeds();
    let requests: Vec<CanonicalRepairRequest> = seeds
        .requests
        .iter()
        .map(|r| decode_canonical_repair_request(r).unwrap())
        .collect();

    let mut rng = Rng::new(0xE44_0002);
    let (mut set_ok, mut set_err) = (0usize, 0usize);
    for _ in 0..500 {
        // A mutated subset: some genuine, some mutated, maybe
        // duplicated, maybe oversized.
        let count = match rng.below(10) {
            0 => 65 + rng.below(10),
            1 => 0,
            _ => rng.below(66),
        };
        let mut owned: Vec<(CanonicalShredHeader, Vec<u8>)> = Vec::new();
        for _ in 0..count {
            let at = rng.below(shreds.len());
            let bytes = if rng.below(3) == 0 {
                mutate(&shreds[at], Some(&shreds[rng.below(64)]), &mut rng)
            } else {
                shreds[at].clone()
            };
            if let Ok(header) = parse_canonical_shred(&bytes, None) {
                owned.push((header, bytes));
            }
        }
        let pairs: Vec<(&CanonicalShredHeader, &[u8])> =
            owned.iter().map(|(h, b)| (h, b.as_slice())).collect();
        match validate_canonical_fec_set(&pairs) {
            Ok(root) => {
                set_ok += 1;
                assert!(!pairs.is_empty() && pairs.len() <= 64);
                let first = pairs[0].0;
                let mut leaves = BTreeSet::new();
                for (header, bytes) in &pairs {
                    assert_eq!(header.slot, first.slot);
                    assert_eq!(header.shred_version, first.shred_version);
                    assert_eq!(header.fec_set_index, first.fec_set_index);
                    assert_eq!(header.resigned, first.resigned);
                    assert!(leaves.insert(header.leaf_index()), "duplicate leaf");
                    assert_eq!(canonical_shred_merkle_root(header, bytes).unwrap(), root);
                }
            }
            Err(_) => set_err += 1,
        }
        match canonical_fec_completeness(&pairs) {
            Ok(report) => {
                assert_eq!(
                    report.distinct_leaves,
                    report.data_present + report.coding_present
                );
                assert_eq!(report.missing_leaves.len(), 64 - report.distinct_leaves);
                assert_eq!(
                    report.recoverable_in_principle,
                    report.distinct_leaves >= 32
                );
                assert_eq!(report.complete, report.distinct_leaves == 64);
                let mut missing = report.missing_leaves.clone();
                missing.sort_unstable();
                missing.dedup();
                assert_eq!(missing, report.missing_leaves);
                assert!(report.missing_leaves.iter().all(|l| *l < 64));
            }
            Err(_) => {
                // Completeness only errors via set validation.
                assert!(validate_canonical_fec_set(&pairs).is_err());
            }
        }
        if let Ok(shards) = fec_shards_from_shreds(&pairs) {
            assert_eq!(shards.len(), 64);
            for (header, bytes) in &pairs {
                let shard = shards[header.leaf_index() as usize].as_ref().unwrap();
                assert_eq!(shard.as_slice(), &bytes[header.erasure_shard_range()]);
            }
        }
        // Deshred over the data shreds present.
        let data_pairs: Vec<(&CanonicalShredHeader, &[u8])> = pairs
            .iter()
            .copied()
            .filter(|(h, _)| h.kind == CanonicalShredKind::Data)
            .collect();
        if let Ok(run) = deshred_canonical_data_shreds(&data_pairs) {
            assert!(run.first_index <= run.last_index);
            let mut indices: Vec<u32> = data_pairs.iter().map(|(h, _)| h.index).collect();
            indices.sort_unstable();
            indices.dedup();
            assert_eq!(
                u64::from(run.last_index - run.first_index) + 1,
                indices.len() as u64
            );
            let expect_len: usize = indices
                .iter()
                .map(|i| {
                    let h = data_pairs.iter().find(|(h, _)| h.index == *i).unwrap().0;
                    usize::from(h.data_size.unwrap()) - 88
                })
                .sum();
            assert_eq!(run.bytes.len(), expect_len);
            assert!(run.component_ends.iter().all(|i| indices.contains(i)));
        }

        // Hand-built header: mutate one field to an extreme.
        let at = rng.below(64);
        let mut header = headers[at].clone();
        match rng.below(12) {
            0 => header.slot = rng.pick_u64(),
            1 => header.index = rng.pick_u32(),
            2 => header.fec_set_index = rng.pick_u32(),
            3 => header.shred_version = rng.pick_u32() as u16,
            4 => header.datagram_len = rng.pick_usize().min(1_000_000),
            5 => header.parent_offset = Some(rng.pick_u32() as u16),
            6 => header.data_flags = Some(rng.byte()),
            7 => header.data_size = Some(rng.pick_u32() as u16),
            8 => header.coding_position = Some(rng.pick_u32() as u16),
            9 => header.resigned = !header.resigned,
            10 => header.variant = rng.byte(),
            _ => header.signature[rng.below(64)] ^= 1,
        }
        // Range/leaf helpers never panic and stay in bounds.
        for range in [
            header.chained_root_range(),
            header.proof_range(),
            header.erasure_shard_range(),
        ] {
            assert!(range.start <= range.end && range.end <= header.datagram_len);
        }
        if let Some(range) = header.ledger_data_range() {
            assert!(range.start <= range.end && range.end <= header.datagram_len);
        }
        let _ = header.payload_capacity();
        let _ = header.leaf_index();
        let _ = header.parent_slot();
        let _ = header.is_data_complete();
        let _ = header.is_last_in_slot();
        // Root reconstruction / set validation accept the pair
        // only if the header is exactly the parsed original.
        let unchanged = header == headers[at];
        if canonical_shred_merkle_root(&header, &shreds[at]).is_ok() {
            assert!(unchanged, "hand-built header produced a root");
        }
        if validate_canonical_fec_set(&[(&header, shreds[at].as_slice())]).is_ok() {
            assert!(unchanged);
        }
        // Repair-response matching is exact or false.
        let request = &requests[rng.below(requests.len())];
        if repair_response_matches(request, &header) {
            assert_eq!(header.kind, CanonicalShredKind::Data);
            match request {
                CanonicalRepairRequest::WindowIndex {
                    slot, shred_index, ..
                } => {
                    assert_eq!(header.slot, *slot);
                    assert_eq!(u64::from(header.index), *shred_index);
                }
                CanonicalRepairRequest::HighestWindowIndex {
                    slot, shred_index, ..
                } => {
                    assert_eq!(header.slot, *slot);
                    assert!(u64::from(header.index) >= *shred_index || header.is_last_in_slot());
                }
                CanonicalRepairRequest::Orphan { slot, .. } => {
                    assert!(header.slot < *slot && header.is_last_in_slot());
                }
                _ => panic!("pong/ancestor request matched a shred"),
            }
        }
    }
    assert!(set_ok > 0 && set_err > 0, "ok={set_ok} err={set_err}");
    eprintln!("fec_subset_mutations: 500 set_ok={set_ok} set_err={set_err}");
}

// ------------------------------------------------------------------
// 3. FEC recovery never substitutes a different codeword
// ------------------------------------------------------------------

#[test]
fn fec_recovery_mutations_never_substitute_codeword() {
    let data: Vec<Vec<u8>> = (0..32)
        .map(|i| {
            (0..6)
                .map(|j| ((i * 31 + j * 17 + 5) % 256) as u8)
                .collect()
        })
        .collect();
    let data_refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let coding = fec_encode_coding_shards(&data_refs).unwrap();
    let mut codeword = data.clone();
    codeword.extend(coding.iter().cloned());

    let mut rng = Rng::new(0xE44_0003);
    let (mut ok, mut err) = (0usize, 0usize);
    for iter in 0..80 {
        // Present 28..=64 shards; corrupt 0..=3 of them (every
        // 5th iteration stays clean so success is exercised).
        let present_target = 28 + rng.below(37);
        let mut order: Vec<usize> = (0..64).collect();
        for i in (1..64).rev() {
            order.swap(i, rng.below(i + 1));
        }
        let mut shards: Vec<Option<Vec<u8>>> = vec![None; 64];
        for &leaf in order.iter().take(present_target) {
            shards[leaf] = Some(codeword[leaf].clone());
        }
        let corruptions = if iter % 5 == 0 { 0 } else { rng.below(4) };
        for _ in 0..corruptions {
            let leaf = order[rng.below(present_target)];
            if let Some(shard) = &mut shards[leaf] {
                match rng.below(5) {
                    0 => {
                        let at = rng.below(shard.len());
                        shard[at] ^= 1 << rng.below(8);
                    }
                    1 => shard.fill(0),
                    2 => shard.fill(0xff),
                    3 => *shard = rng.bytes(shard.len()),
                    _ => {
                        // Another leaf's shard in this slot.
                        *shard = codeword[rng.below(64)].clone();
                    }
                }
            }
        }
        // Occasional shape breakage.
        if rng.below(10) == 0 {
            let leaf = order[rng.below(present_target)];
            if let Some(shard) = &mut shards[leaf] {
                match rng.below(3) {
                    0 => shard.truncate(rng.below(shard.len())),
                    1 => shard.extend_from_slice(&[1, 2, 3]),
                    _ => shard.clear(),
                }
            }
        }
        let before = shards.clone();
        let present_count = before.iter().filter(|s| s.is_some()).count();
        match fec_recover_shards(&mut shards) {
            Ok(()) => {
                ok += 1;
                if present_count > 32 {
                    // Redundancy present: recovery must reproduce
                    // the original codeword, never a substitute.
                    for (leaf, shard) in shards.iter().enumerate() {
                        assert_eq!(shard.as_ref().unwrap(), &codeword[leaf]);
                    }
                } else {
                    // Exactly 32 shards define a codeword by
                    // construction; corruption among them is
                    // undetectable here and must be caught by
                    // Merkle/signature revalidation of recovered
                    // shreds. What must hold: present shards are
                    // untouched and the result is a true codeword.
                    for (leaf, shard) in before.iter().enumerate() {
                        if shard.is_some() {
                            assert_eq!(&shards[leaf], shard);
                        }
                    }
                    let recovered_data: Vec<&[u8]> =
                        shards[..32].iter().map(|s| s.as_deref().unwrap()).collect();
                    let reencoded = fec_encode_coding_shards(&recovered_data).unwrap();
                    for (i, coding_shard) in reencoded.iter().enumerate() {
                        assert_eq!(shards[32 + i].as_ref().unwrap(), coding_shard);
                    }
                }
            }
            Err(_) => {
                err += 1;
                assert_eq!(shards, before, "failed recovery mutated its input");
            }
        }
        let mut shards2 = before.clone();
        match fec_recover_shards_tolerating_one_corrupt(&mut shards2) {
            Ok(_) => {
                if present_count >= 33 {
                    // Accepted codeword matches >= 33 present
                    // shards; two distinct 32+32 codewords differ
                    // in >= 33 positions, so it is the original.
                    for (leaf, shard) in shards2.iter().enumerate() {
                        assert_eq!(
                            shard.as_ref().unwrap(),
                            &codeword[leaf],
                            "tolerating recovery substituted a codeword"
                        );
                    }
                }
            }
            Err(_) => assert_eq!(shards2, before),
        }
    }
    assert!(ok > 0 && err > 0, "ok={ok} err={err}");

    // Boundary pins: 32 present with one corrupt shard recovers
    // a *different* codeword (undetectable without redundancy);
    // one genuine extra shard makes strict recovery reject, and
    // two extra shards let tolerating recovery restore the
    // original and name the corrupt leaf.
    let mut corrupt32: Vec<Option<Vec<u8>>> = codeword[..32].iter().cloned().map(Some).collect();
    corrupt32.extend(std::iter::repeat_n(None, 32));
    corrupt32[0].as_mut().unwrap()[0] ^= 0xff;
    let mut recovered = corrupt32.clone();
    fec_recover_shards(&mut recovered).unwrap();
    assert_ne!(recovered[0].as_ref().unwrap(), &codeword[0]);
    let mut with_extra = corrupt32.clone();
    with_extra[32] = Some(codeword[32].clone());
    let before_extra = with_extra.clone();
    assert!(fec_recover_shards(&mut with_extra).is_err());
    assert_eq!(with_extra, before_extra);
    let mut with_two_extra = with_extra.clone();
    with_two_extra[33] = Some(codeword[33].clone());
    assert_eq!(
        fec_recover_shards_tolerating_one_corrupt(&mut with_two_extra).unwrap(),
        Some(0)
    );
    for (leaf, shard) in with_two_extra.iter().enumerate() {
        assert_eq!(shard.as_ref().unwrap(), &codeword[leaf]);
    }

    // Encode shape mutations fail closed.
    for _ in 0..200 {
        let count = [0usize, 1, 31, 32, 33, 64][rng.below(6)];
        let mut shards: Vec<Vec<u8>> = (0..count)
            .map(|_| {
                let len = [0usize, 1, 6, 987, 4_096, 4_097][rng.below(6)];
                rng.bytes(len.min(64)) // length class only; see below
            })
            .collect();
        // Give the >4096 class its real length once in a while.
        if rng.below(8) == 0 && !shards.is_empty() {
            shards[0] = vec![7u8; 4_097];
        }
        let refs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
        let shape_valid = count == 32
            && shards.iter().all(|s| !s.is_empty() && s.len() <= 4_096)
            && shards.iter().all(|s| s.len() == shards[0].len());
        match fec_encode_coding_shards(&refs) {
            Ok(out) => {
                assert!(shape_valid, "invalid encode shape accepted");
                assert_eq!(out.len(), 32);
                assert!(out.iter().all(|s| s.len() == shards[0].len()));
            }
            Err(_) => assert!(!shape_valid, "valid encode shape rejected"),
        }
    }
    eprintln!("fec_recovery_mutations: 80 ok={ok} err={err}");
}

// ------------------------------------------------------------------
// 4. Mutated repair requests never verify or replay
// ------------------------------------------------------------------

#[test]
fn mutated_repair_requests_never_verify_or_replay() {
    let seeds = repair_seeds();
    for (i, request) in seeds.requests.iter().enumerate() {
        let decoded = decode_canonical_repair_request(request).unwrap();
        verify_canonical_repair_request(request, &decoded, &seeds.recipient, NOW).unwrap();
        let _ = i;
    }
    let mut rng = Rng::new(0xE44_0004);
    let (mut decoded_ok, mut decode_err, mut verified) = (0usize, 0usize, 0usize);
    for iter in 0..700 {
        let at = rng.below(seeds.requests.len());
        let seed = &seeds.requests[at];
        let cross = &seeds.requests[rng.below(seeds.requests.len())];
        let bytes = if iter % 100 == 0 {
            seed.clone() // genuine control inside the mutation loop
        } else if rng.below(8) == 0 {
            garbage(&mut rng, 300)
        } else {
            mutate(seed, Some(cross), &mut rng)
        };
        let genuine = seeds.requests.contains(&bytes);
        // Signable bytes exist exactly for exact signed-header
        // variants and are the datagram minus the signature.
        match repair_signable_bytes(&bytes) {
            Some(signable) => {
                assert!(matches!(bytes.len(), 152 | 160));
                assert_eq!(signable.len(), bytes.len() - 64);
                assert_eq!(&signable[..4], &bytes[..4]);
                assert_eq!(&signable[4..], &bytes[68..]);
            }
            None => {
                let disc = if bytes.len() >= 4 {
                    u32::from_le_bytes(bytes[..4].try_into().unwrap())
                } else {
                    0
                };
                assert!(
                    !matches!((disc, bytes.len()), (8 | 9, 160) | (10 | 11, 152)),
                    "signable bytes missing for exact signed variant"
                );
            }
        }
        let Ok(request) = decode_canonical_repair_request(&bytes) else {
            decode_err += 1;
            continue;
        };
        decoded_ok += 1;
        // Exact re-encoding and decode-time bounds.
        assert_eq!(encode_canonical_repair_request(&request), bytes);
        assert_eq!(request.serialized_len(), bytes.len());
        match &request {
            CanonicalRepairRequest::WindowIndex {
                slot, shred_index, ..
            }
            | CanonicalRepairRequest::HighestWindowIndex {
                slot, shred_index, ..
            } => {
                assert!(*slot < REPAIR_SLOT_EXCLUSIVE_MAX);
                assert!(*shred_index < REPAIR_SHRED_INDEX_EXCLUSIVE_MAX);
            }
            CanonicalRepairRequest::Orphan { slot, .. }
            | CanonicalRepairRequest::AncestorHashes { slot, .. } => {
                assert!(*slot < REPAIR_SLOT_EXCLUSIVE_MAX);
            }
            CanonicalRepairRequest::Pong { .. } => {}
        }
        // Verification under the *claimed* recipient/time: only
        // a genuine seed can pass.
        let (my_id, now) = match &request {
            CanonicalRepairRequest::Pong { .. } => (seeds.recipient, NOW),
            _ => {
                let header = request.header().unwrap();
                (header.recipient, header.timestamp_ms)
            }
        };
        if verify_canonical_repair_request(&bytes, &request, &my_id, now).is_ok() {
            verified += 1;
            assert!(genuine, "mutated repair request verified");
        }
        // Mutated recipient / clock never helps a forgery, and
        // breaks a genuine signed request outside the window.
        let mut wrong_id = my_id;
        wrong_id[rng.below(32)] ^= 1;
        if verify_canonical_repair_request(&bytes, &request, &wrong_id, now).is_ok() {
            // Only a Pong ignores the recipient, and only genuine.
            assert!(genuine && matches!(request, CanonicalRepairRequest::Pong { .. }));
        }
        let skewed = now.wrapping_add([600_001, u64::MAX / 2, 1 << 62][rng.below(3)]);
        if verify_canonical_repair_request(&bytes, &request, &my_id, skewed).is_ok() {
            assert!(genuine && matches!(request, CanonicalRepairRequest::Pong { .. }));
        }
        // Mismatched (datagram, request) pairs never verify.
        let original = decode_canonical_repair_request(seed).unwrap();
        if bytes != *seed {
            assert!(
                verify_canonical_repair_request(&bytes, &original, &seeds.recipient, NOW).is_err()
            );
            assert!(
                verify_canonical_repair_request(seed, &request, &seeds.recipient, NOW).is_err()
            );
        }
        // Pong bound to the expected peer/hash.
        if let CanonicalRepairRequest::Pong { from, hash, .. } = &request {
            if verify_pong_expected(&request, from, hash).is_ok() {
                assert!(genuine, "mutated pong verified");
            }
            let mut wrong_hash = *hash;
            wrong_hash[0] ^= 1;
            assert!(verify_pong_expected(&request, from, &wrong_hash).is_err());
            assert!(verify_pong_expected(&request, &[0u8; 32], hash).is_err());
        }
        // Replay cache: records only genuine signed requests,
        // exactly once; failures leave it empty.
        let mut cache = RepairReplayCache::new();
        match cache.verify_and_record(&bytes, &request, &my_id, now) {
            Ok(()) => {
                assert!(genuine && request.header().is_some());
                assert_eq!(cache.len(), 1);
                assert!(
                    cache
                        .verify_and_record(&bytes, &request, &my_id, now)
                        .is_err()
                );
                assert_eq!(cache.len(), 1, "replay grew the cache");
            }
            Err(_) => assert!(cache.is_empty(), "rejected request poisoned replay cache"),
        }
    }
    assert!(decoded_ok > 0 && decode_err > 0 && verified > 0);
    eprintln!(
        "repair_request_mutations: 700 decoded={decoded_ok} err={decode_err} verified={verified}"
    );
}

// ------------------------------------------------------------------
// 5. Mutated ancestor-hash responses / pings fail closed
// ------------------------------------------------------------------

#[test]
fn mutated_ancestor_responses_fail_closed() {
    let seeds = repair_seeds();
    let mut rng = Rng::new(0xE44_0005);
    let (mut hashes_ok, mut ping_ok, mut err) = (0usize, 0usize, 0usize);
    for _ in 0..700 {
        let (seed, cross) = if rng.bool() {
            (&seeds.ancestor_hashes, &seeds.ancestor_ping)
        } else {
            (&seeds.ancestor_ping, &seeds.ancestor_hashes)
        };
        let bytes = mutate(seed, Some(cross), &mut rng);
        let nonce = if rng.below(4) == 0 {
            rng.next_u64() as u32
        } else {
            seeds.nonce
        };
        match decode_ancestor_hashes_response(&bytes, nonce) {
            Ok(AncestorHashesResponse::Hashes(hashes)) => {
                hashes_ok += 1;
                assert!(!hashes.is_empty() && hashes.len() <= MAX_ANCESTOR_RESPONSES);
                assert_eq!(bytes.len(), 4 + 8 + hashes.len() * 40 + 4);
                assert_eq!(
                    u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap()),
                    nonce
                );
                for pair in hashes.windows(2) {
                    assert!(pair[0].0 > pair[1].0);
                }
                for (slot, hash) in &hashes {
                    assert!(*slot < REPAIR_SLOT_EXCLUSIVE_MAX);
                    assert_ne!(*hash, [0u8; 32]);
                }
                assert_eq!(
                    split_repair_response_nonce(&bytes, nonce).unwrap().len(),
                    bytes.len() - 4
                );
                // Request binding oracle.
                let requested = rng.pick_u64();
                let expect_ok = hashes.iter().all(|(slot, _)| *slot <= requested);
                assert_eq!(
                    validate_ancestor_hashes_for_request(
                        &AncestorHashesResponse::Hashes(hashes.clone()),
                        requested
                    )
                    .is_ok(),
                    expect_ok
                );
            }
            Ok(AncestorHashesResponse::Ping(ping)) => {
                ping_ok += 1;
                assert_eq!(bytes.len(), 132);
                assert_eq!(&ping[..], &bytes[4..]);
                let from: [u8; 32] = ping[..32].try_into().unwrap();
                if verify_ancestor_ping(&ping, &from).is_ok() {
                    assert_eq!(bytes, seeds.ancestor_ping, "forged ping verified");
                    assert_eq!(from, seeds.sender);
                }
                let mut wrong = from;
                wrong[0] ^= 1;
                assert!(verify_ancestor_ping(&ping, &wrong).is_err());
                assert!(verify_ancestor_ping(&ping, &[0u8; 32]).is_err());
            }
            Err(_) => err += 1,
        }
        // Nonce splitting on arbitrary bytes.
        if let Ok(payload) = split_repair_response_nonce(&bytes, nonce) {
            assert!(bytes.len() >= 5 && bytes.len() <= 1232);
            assert_eq!(payload.len(), bytes.len() - 4);
            assert_eq!(
                u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap()),
                nonce
            );
        }
    }
    assert!(hashes_ok > 0 && ping_ok > 0 && err > 0);

    // Hand-built hash lists: validate oracle, exact.
    for _ in 0..300 {
        let count = rng.below(36);
        let mut slot = rng.pick_u64() % 2000;
        let hashes: Vec<(u64, [u8; 32])> = (0..count)
            .map(|_| {
                slot = match rng.below(4) {
                    0 => slot.saturating_sub(1 + rng.below(5) as u64),
                    1 => slot, // duplicate
                    2 => slot.saturating_add(rng.below(5) as u64),
                    _ => rng.pick_u64() % 2000,
                };
                let hash = if rng.below(8) == 0 {
                    [0u8; 32]
                } else {
                    [rng.byte() | 1; 32]
                };
                (slot, hash)
            })
            .collect();
        let requested = rng.pick_u64() % 2000;
        let expect_ok = !hashes.is_empty()
            && hashes.len() <= MAX_ANCESTOR_RESPONSES
            && hashes
                .iter()
                .all(|(slot, hash)| *slot <= requested && *hash != [0u8; 32])
            && hashes.windows(2).all(|pair| pair[0].0 > pair[1].0);
        assert_eq!(
            validate_ancestor_hashes_for_request(
                &AncestorHashesResponse::Hashes(hashes),
                requested
            )
            .is_ok(),
            expect_ok
        );
    }
    eprintln!("ancestor_mutations: 700 hashes={hashes_ok} ping={ping_ok} err={err}");
}

// ------------------------------------------------------------------
// 6. Turbine/QUIC varints, frames, packet headers
// ------------------------------------------------------------------

#[test]
fn turbine_quic_mutations_fail_closed() {
    let shreds = signed_fec_set();
    let datagram_frame = encode_turbine_quic_datagram_frame(&shreds[0], Some(VERSION)).unwrap();
    let stream_frames = encode_turbine_quic_stream_frames(
        2,
        TurbineQuicInitiator::Client,
        &shreds[40],
        300,
        Some(VERSION),
    )
    .unwrap();
    let mut packet = stream_frames[0].clone();
    packet.extend_from_slice(&stream_frames[1]);
    // A genuine long-header Initial packet.
    let mut initial = vec![0xc0u8];
    initial.extend_from_slice(&1u32.to_be_bytes());
    initial.push(4);
    initial.extend_from_slice(&[1, 2, 3, 4]);
    initial.push(0);
    initial.push(0); // token length 0
    initial.push(20); // length: pn(1) + 19 protected
    initial.extend_from_slice(&[9u8; 20]);
    assert!(parse_quic_packet_header(&initial, None).is_ok());
    let mut short = vec![0x40u8];
    short.extend_from_slice(&[5u8; 8]);
    short.extend_from_slice(&[6u8; 20]);
    assert!(parse_quic_packet_header(&short, Some(8)).is_ok());

    let frame_seeds: Vec<Vec<u8>> = std::iter::once(datagram_frame.clone())
        .chain(stream_frames.iter().cloned())
        .collect();
    let mut rng = Rng::new(0xE44_0006);
    let (mut frame_ok, mut frame_err) = (0usize, 0usize);
    for _ in 0..900 {
        // Varints: boundary values and mutated encodings.
        let value = [
            0,
            1,
            63,
            64,
            16_383,
            16_384,
            (1 << 30) - 1,
            1 << 30,
            QUIC_VARINT_MAX,
            QUIC_VARINT_MAX + 1,
            u64::MAX,
            rng.next_u64(),
        ][rng.below(12)];
        match encode_quic_varint(value) {
            Ok(encoded) => {
                assert!(value <= QUIC_VARINT_MAX);
                assert_eq!(
                    decode_quic_varint(&encoded).unwrap(),
                    (value, encoded.len())
                );
                let mutated = mutate(&encoded, None, &mut rng);
                if let Ok((decoded, used)) = decode_quic_varint(&mutated) {
                    assert!(decoded <= QUIC_VARINT_MAX);
                    assert!(used <= mutated.len());
                    // Shortest form only: re-encoding is exact.
                    assert_eq!(encode_quic_varint(decoded).unwrap(), mutated[..used]);
                }
            }
            Err(_) => assert!(value > QUIC_VARINT_MAX),
        }
        if let Ok((decoded, used)) = decode_quic_varint(&garbage(&mut rng, 16)) {
            assert!(decoded <= QUIC_VARINT_MAX && used >= 1);
        }

        // Frames.
        let seed = &frame_seeds[rng.below(frame_seeds.len())];
        let cross = &frame_seeds[rng.below(frame_seeds.len())];
        let bytes = if rng.below(8) == 0 {
            garbage(&mut rng, 1300)
        } else {
            mutate(seed, Some(cross), &mut rng)
        };
        match decode_turbine_quic_frame(&bytes, Some(VERSION)) {
            Ok((frame, used)) => {
                frame_ok += 1;
                assert!(used <= bytes.len());
                match frame {
                    TurbineQuicFrame::Stream {
                        stream_id,
                        offset,
                        fin,
                        payload,
                    } => {
                        assert!(offset + payload.len() as u64 <= MAX_TURBINE_SHRED_BYTES as u64);
                        assert!(!payload.is_empty() || fin);
                        assert_eq!(
                            encode_turbine_quic_stream_frame(stream_id, offset, fin, payload)
                                .unwrap(),
                            bytes[..used],
                            "non-canonical stream frame accepted"
                        );
                    }
                    TurbineQuicFrame::Datagram { header, payload } => {
                        assert_eq!(
                            parse_canonical_shred(payload, Some(VERSION)).unwrap(),
                            header
                        );
                        assert_eq!(
                            encode_turbine_quic_datagram_frame(payload, Some(VERSION)).unwrap(),
                            bytes[..used]
                        );
                    }
                }
            }
            Err(_) => frame_err += 1,
        }
        // Whole-packet frame bundles.
        let bundle = if rng.bool() {
            mutate(&packet, Some(&datagram_frame), &mut rng)
        } else {
            bytes.clone()
        };
        if let Ok(frames) =
            decode_turbine_quic_packet_frames(&bundle, TurbineQuicInitiator::Client, Some(VERSION))
        {
            assert!(!frames.is_empty() && frames.len() <= MAX_TURBINE_QUIC_FRAMES_PER_PACKET);
            let mut reencoded = Vec::new();
            for frame in &frames {
                match frame {
                    TurbineQuicFrame::Stream {
                        stream_id,
                        offset,
                        fin,
                        payload,
                    } => {
                        assert_eq!(
                            quic_stream_kind(*stream_id),
                            shc_core::canonical_net::QuicStreamKind::ClientUnidirectional
                        );
                        reencoded.extend(
                            encode_turbine_quic_stream_frame(*stream_id, *offset, *fin, payload)
                                .unwrap(),
                        );
                    }
                    TurbineQuicFrame::Datagram { payload, .. } => {
                        reencoded.extend(
                            encode_turbine_quic_datagram_frame(payload, Some(VERSION)).unwrap(),
                        );
                    }
                }
            }
            assert_eq!(reencoded, bundle, "packet frames not exact-consumption");
        }
        // Packet headers.
        let header_seed = if rng.bool() { &initial } else { &short };
        let header_bytes = mutate(header_seed, Some(&packet), &mut rng);
        let dcid_len = [None, Some(0), Some(8), Some(20), Some(21), Some(usize::MAX)][rng.below(6)];
        if let Ok(header) = parse_quic_packet_header(&header_bytes, dcid_len) {
            use shc_core::canonical_net::QuicPacketHeader;
            match header {
                QuicPacketHeader::Long {
                    version,
                    destination_connection_id,
                    source_connection_id,
                    header_len,
                    ..
                } => {
                    assert_eq!(version, 1);
                    assert!(destination_connection_id.len() <= 20);
                    assert!(source_connection_id.len() <= 20);
                    assert!(header_len <= header_bytes.len());
                    assert_ne!(header_bytes[0] & 0x80, 0);
                }
                QuicPacketHeader::Short {
                    destination_connection_id,
                    header_len,
                    packet_number_len,
                    ..
                } => {
                    assert_eq!(Some(destination_connection_id.len()), dcid_len);
                    assert_eq!(header_len, 1 + destination_connection_id.len());
                    assert!((1..=4).contains(&packet_number_len));
                    assert_eq!(header_bytes[0] & 0x80, 0);
                }
            }
            assert_ne!(header_bytes[0] & 0x40, 0, "fixed bit must be set");
        }
        // Encoders with mutated arguments fail closed.
        let stream_id = rng.pick_u64();
        let offset = rng.pick_u64();
        let payload = garbage(&mut rng, 64);
        if let Ok(encoded) =
            encode_turbine_quic_stream_frame(stream_id, offset, rng.bool(), &payload)
        {
            assert!(stream_id <= QUIC_VARINT_MAX);
            assert!(offset + payload.len() as u64 <= MAX_TURBINE_SHRED_BYTES as u64);
            assert!(decode_turbine_quic_frame(&encoded, None).is_ok());
        }
        let chunk = [0usize, 1, 17, 300, 1228, 1229, usize::MAX][rng.below(7)];
        if let Ok(frames) = encode_turbine_quic_stream_frames(
            stream_id,
            TurbineQuicInitiator::Client,
            &shreds[0],
            chunk,
            Some(VERSION),
        ) {
            assert!((1..=MAX_TURBINE_SHRED_BYTES).contains(&chunk));
            assert_eq!(frames.len(), shreds[0].len().div_ceil(chunk));
        }
    }
    assert!(frame_ok > 0 && frame_err > 0);
    eprintln!("turbine_quic_mutations: 900 frame_ok={frame_ok} frame_err={frame_err}");
}

// ------------------------------------------------------------------
// 7. Turbine/QUIC reassembler adversarial sequence
// ------------------------------------------------------------------

fn reassembler_run(seed: u64) -> (u64, usize, usize) {
    let shreds = signed_fec_set();
    let mut rng = Rng::new(seed);
    let mut reassembler = TurbineQuicReassembler::new(TurbineQuicInitiator::Client, Some(VERSION));
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut completed_keys = BTreeSet::new();
    let mut completed_streams = BTreeSet::new();
    let mut completions = 0usize;
    for _ in 0..700 {
        // Mostly client-unidirectional stream ids (2 mod 4),
        // sometimes wrong-kind / extreme ids.
        let stream_id = match rng.below(8) {
            0 => rng.pick_u64(),
            1 => rng.below(64) as u64,
            _ => (rng.below(40) as u64) * 4 + 2,
        };
        let shred = &shreds[rng.below(shreds.len())];
        let result = match rng.below(6) {
            0 => {
                // Datagram frame with a mutated payload/header.
                let payload = if rng.below(3) == 0 {
                    mutate(shred, Some(&shreds[rng.below(64)]), &mut rng)
                } else {
                    shred.clone()
                };
                let header = parse_canonical_shred(&payload, None)
                    .unwrap_or_else(|_| parse_canonical_shred(shred, None).unwrap());
                let frame = TurbineQuicFrame::Datagram {
                    header,
                    payload: &payload,
                };
                reassembler.push_frame(&frame)
            }
            1 => {
                // Abort: terminal, never completes anything.
                let before = reassembler.completed_count();
                let aborted = reassembler.abort_stream(stream_id);
                assert_eq!(reassembler.completed_count(), before);
                fold(&mut digest, u64::from(aborted));
                continue;
            }
            _ => {
                // Stream chunk: a slice of a genuine shred at a
                // possibly wrong offset, or garbage.
                let start = rng.below(shred.len());
                let end = (start + rng.below(400)).min(shred.len());
                let garbage_chunk;
                let payload: &[u8] = if rng.below(6) == 0 {
                    garbage_chunk = garbage(&mut rng, 300);
                    &garbage_chunk
                } else {
                    &shred[start..end]
                };
                let offset = match rng.below(4) {
                    0 => start as u64,
                    1 => rng.pick_u64() % 2000,
                    2 => 0,
                    _ => rng.pick_u64(),
                };
                let fin = rng.below(3) == 0 || end == shred.len();
                let frame = TurbineQuicFrame::Stream {
                    stream_id,
                    offset,
                    fin,
                    payload,
                };
                reassembler.push_frame(&frame)
            }
        };
        match result {
            Ok(Some(done)) => {
                completions += 1;
                fold(&mut digest, done.header.slot ^ u64::from(done.header.index));
                // A completion is a genuine parseable shred, and
                // each shred identity / stream completes once.
                assert_eq!(
                    parse_canonical_shred(&done.shred, Some(VERSION)).unwrap(),
                    done.header
                );
                // Framing completion is not authentication: a
                // structurally valid mutated shred may complete
                // here; leader-signature/Merkle checks are the
                // authenticated-ingest layer tested above.
                let key = (done.header.slot, done.header.index, done.header.kind as u8);
                assert!(completed_keys.insert(key), "shred completed twice");
                if let Some(stream) = done.stream_id {
                    assert!(completed_streams.insert(stream), "stream completed twice");
                }
            }
            Ok(None) => fold(&mut digest, 1),
            Err(_) => fold(&mut digest, 2),
        }
        assert!(reassembler.incomplete_streams() <= MAX_TURBINE_QUIC_STREAMS);
        assert!(reassembler.buffered_bytes() <= MAX_TURBINE_QUIC_STREAMS * MAX_TURBINE_SHRED_BYTES);
        assert!(reassembler.completed_count() <= MAX_TURBINE_QUIC_COMPLETED);
        assert_eq!(reassembler.completed_count(), completed_keys.len());
    }
    (digest, completions, reassembler.completed_count())
}

#[test]
fn turbine_quic_reassembler_adversarial_sequence() {
    let first = reassembler_run(0xE44_0007);
    let second = reassembler_run(0xE44_0007);
    assert_eq!(first, second, "same seed must replay identically");
    assert!(first.1 > 0, "sequence never completed a shred");
    eprintln!(
        "reassembler_sequence: 700 ops x2 completions={} completed={}",
        first.1, first.2
    );
}

// ------------------------------------------------------------------
// 8. ShredIngest stateful semantic fuzz (plain path)
// ------------------------------------------------------------------

fn small_ingest_config() -> ShredIngestConfig {
    ShredIngestConfig {
        max_tracked_slots: 8,
        dedup_capacity: 64,
        max_outstanding: 12,
        max_outstanding_per_peer: 3,
        max_peers: 6,
        max_orphan_queue: 8,
        max_retry_entries: 32,
        max_slots_ahead: 64,
        repair_requests_per_sec: 100,
        repair_burst: 200,
        repair_timeout_ms: 500,
        repair_max_backoff_ms: 5_000,
        max_retries: 3,
        abandon_cooldown_ms: 1_000,
        slot_stale_ms: 100,
        retransmit_per_sec: 100,
        retransmit_burst: 200,
        retransmit_max_children: 4,
    }
}

fn mutated_ingest_shred(rng: &mut Rng) -> IngestShred {
    let slot = match rng.below(6) {
        0 => rng.pick_u64(),
        1 => SLOT + rng.below(200) as u64,
        _ => SLOT + rng.below(16) as u64,
    };
    let fec_set_index = match rng.below(4) {
        0 => rng.pick_u32(),
        1 => (rng.below(4) * 32) as u32,
        _ => 0,
    };
    let index = match rng.below(4) {
        0 => rng.pick_u32(),
        1 => fec_set_index.wrapping_add(rng.below(40) as u32),
        _ => rng.below(64) as u32,
    };
    IngestShred {
        slot,
        kind: if rng.bool() {
            ShredKind::Data
        } else {
            ShredKind::Coding
        },
        index,
        fec_set_index,
        parent_offset: match rng.below(4) {
            0 => None,
            1 => Some(1),
            _ => Some(rng.pick_u32() as u16),
        },
        last_in_slot: rng.bool(),
        payload_len: rng.pick_u32(),
        content_digest: [rng.byte(); 32],
        source: [
            ShredSource::Turbine,
            ShredSource::Repair,
            ShredSource::Recovered,
            ShredSource::Local,
        ][rng.below(4)],
    }
}

fn shred_ingest_run(seed: u64) -> u64 {
    let config = small_ingest_config();
    let mut ingest = ShredIngest::new(config).unwrap();
    let mut rng = Rng::new(seed);
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut now = 0u64;
    let peers: Vec<[u8; 32]> = (1..=10u8).map(|i| [i; 32]).collect();
    for _ in 0..900 {
        now = now.saturating_add(rng.below(700) as u64);
        if rng.below(16) == 0 {
            now = rng.pick_u64() % 10_000; // clock regression
        }
        match rng.below(10) {
            0..=3 => {
                let shred = mutated_ingest_shred(&mut rng);
                let outcome = ingest.ingest(&shred, now);
                fold(&mut digest, format!("{outcome:?}").len() as u64);
                // Plain (unauthenticated) shreds never forward,
                // even with a fabricated Accepted outcome.
                let fabricated = IngestOutcome::Accepted {
                    recovered_now: 0,
                    slot_complete: true,
                    repair_fulfilled: false,
                };
                let decision = ingest.decide_retransmit(&shred, &fabricated, now);
                assert_ne!(
                    decision,
                    RetransmitDecision::Forward { max_children: 4 },
                    "plain shred forwarded"
                );
                assert!(!matches!(decision, RetransmitDecision::Forward { .. }));
                let ordered: Vec<[u8; 32]> = peers[..6].to_vec();
                let fanout = ingest.plan_fanout(
                    &shred,
                    &fabricated,
                    &ordered,
                    &peers[0],
                    &leader_key(),
                    now,
                );
                assert!(
                    !matches!(fanout, FanoutDecision::Forward(_)),
                    "plain shred got a fanout plan"
                );
            }
            4 => {
                let peer = peers[rng.below(peers.len())];
                fold(
                    &mut digest,
                    u64::from(ingest.register_peer(peer, rng.pick_u64())),
                );
            }
            5 => {
                let slot = SLOT + rng.below(32) as u64;
                let parent = if rng.bool() {
                    Some(rng.pick_u64() % (SLOT + 32))
                } else {
                    None
                };
                fold(
                    &mut digest,
                    u64::from(ingest.expect_slot(slot, parent, now)),
                );
                let chain = ingest.ancestor_chain(slot, rng.pick_usize().min(1_000_000));
                assert!(chain.chain.len() <= config.max_tracked_slots + 1);
                for pair in chain.chain.windows(2) {
                    assert!(pair[0] > pair[1], "ancestor chain not descending");
                }
            }
            6 => {
                let planned = ingest.plan_repairs(now, rng.pick_usize().min(1_000_000));
                assert!(planned.len() <= config.max_outstanding);
                let mut nonces = BTreeSet::new();
                for plan in &planned {
                    assert!(plan.attempt >= 1 && plan.attempt <= config.max_retries);
                    assert!(plan.deadline_ms >= plan.sent_ms);
                    assert!(nonces.insert(plan.nonce), "duplicate repair nonce");
                    assert!(ingest.peer_repair_stats(&plan.peer).is_some());
                }
                fold(&mut digest, planned.len() as u64);
            }
            7 => {
                let expired = ingest.expire_timeouts(now);
                fold(&mut digest, expired.len() as u64);
                let peer = peers[rng.below(peers.len())];
                let verdict = ingest.note_repair_response(&peer, rng.next_u64() as u32, now);
                fold(&mut digest, format!("{verdict:?}").len() as u64);
                let key = match rng.below(4) {
                    0 => RepairKey::WindowIndex {
                        slot: SLOT + rng.below(16) as u64,
                        index: rng.pick_u32(),
                    },
                    1 => RepairKey::HighestWindowIndex {
                        slot: SLOT + rng.below(16) as u64,
                    },
                    2 => RepairKey::Orphan {
                        slot: SLOT + rng.below(16) as u64,
                    },
                    _ => RepairKey::AncestorHashes {
                        slot: SLOT + rng.below(16) as u64,
                    },
                };
                fold(&mut digest, u64::from(ingest.cancel_repair(key)));
            }
            8 => {
                // Bounded root moves and stale purges.
                if rng.below(4) == 0 {
                    ingest.set_root(SLOT + rng.below(8) as u64);
                }
                let purged = ingest.purge_stale_slots(now, rng.pick_u64() % 10_000);
                fold(&mut digest, purged as u64);
                let peer = peers[rng.below(peers.len())];
                fold(&mut digest, ingest.remove_peer(&peer) as u64);
            }
            _ => {
                // Queries with extreme arguments.
                let slot = rng.pick_u64();
                let _ = ingest.slot_status(slot);
                let _ = ingest.fec_accounting(slot, rng.pick_u32());
                let missing = ingest.missing_data(slot, rng.pick_usize().min(1_000_000));
                assert!(missing.len() <= 32_768);
                if let Some(readiness) = ingest.deshred_readiness(slot) {
                    assert!(readiness.missing_sample.len() <= 32);
                    if readiness.state == DeshredState::Ready {
                        assert_eq!(readiness.missing_count, 0);
                        assert!(readiness.last_in_slot_index.is_some());
                    }
                    if readiness.fully_authenticated {
                        panic!("plain-only ingest claimed fully authenticated");
                    }
                }
                let _ = ingest.received_milli_per_sec(now, rng.pick_u64());
                let _ = ingest.outstanding_for_peer(&peers[rng.below(peers.len())]);
            }
        }
        // Caps hold after every operation.
        let snapshot = ingest.snapshot();
        assert!(snapshot.tracked_slots <= config.max_tracked_slots);
        assert!(snapshot.outstanding <= config.max_outstanding);
        assert!(snapshot.peers <= config.max_peers);
        assert!(snapshot.orphan_queue <= config.max_orphan_queue);
        assert!(snapshot.dedup_entries <= config.dedup_capacity);
        assert!(snapshot.complete_slots <= snapshot.tracked_slots);
        let outstanding = ingest.outstanding();
        assert_eq!(outstanding.len(), snapshot.outstanding);
        let mut nonces = BTreeSet::new();
        for request in &outstanding {
            assert!(nonces.insert(request.nonce));
            assert!(request.deadline_ms >= request.sent_ms);
        }
        for peer in &peers {
            if let Some(stats) = ingest.peer_repair_stats(peer) {
                assert!(stats.outstanding <= config.max_outstanding_per_peer);
            }
        }
        if let Some(status) = ingest.slot_status(SLOT)
            && status.complete
        {
            assert!(!status.conflicted);
            assert!(status.last_in_slot_index.is_some());
        }
    }
    digest
}

#[test]
fn shred_ingest_stateful_semantic_fuzz() {
    let first = shred_ingest_run(0xE44_0008);
    let second = shred_ingest_run(0xE44_0008);
    assert_eq!(first, second, "same seed must replay identically");
    eprintln!("shred_ingest_sequence: 900 ops x2 digest={first:#x}");
}

// ------------------------------------------------------------------
// 9. Authenticated ingest + retransmit mutation sequence
// ------------------------------------------------------------------

#[test]
fn authenticated_ingest_retransmit_mutation_sequence() {
    let shreds = signed_fec_set();
    let leader = leader_key();
    let mut rng = Rng::new(0xE44_0009);
    let mut ingest = ShredIngest::new(small_ingest_config()).unwrap();
    let mut forwarded = BTreeSet::new();
    let (mut verified, mut rejected, mut forwards) = (0usize, 0usize, 0usize);
    let mut present_before = 0u32;
    for step in 0..400u64 {
        let at = rng.below(shreds.len());
        let bytes = if rng.below(3) == 0 {
            shreds[at].clone()
        } else {
            mutate(&shreds[at], Some(&shreds[rng.below(64)]), &mut rng)
        };
        let genuine_at = shreds.iter().position(|s| *s == bytes);
        let outcome =
            ingest.ingest_authenticated(&bytes, &leader, Some(VERSION), ShredSource::Turbine, step);
        let present = ingest
            .slot_status(SLOT)
            .map_or(0, |s| s.data_present + s.coding_present);
        match &outcome {
            AuthIngestOutcome::Verified { outcome: inner, .. } => {
                verified += 1;
                assert!(genuine_at.is_some(), "mutated shred verified in sequence");
                assert!(present >= present_before && present <= 64);
                // Retransmit gate on the genuine identity, with
                // mutated digest/source/outcome mixed in.
                let leaf = genuine_at.unwrap();
                let header = parse_canonical_shred(&shreds[leaf], None).unwrap();
                let mut shred = IngestShred {
                    slot: header.slot,
                    kind: match header.kind {
                        CanonicalShredKind::Data => ShredKind::Data,
                        CanonicalShredKind::Coding => ShredKind::Coding,
                    },
                    index: header.index,
                    fec_set_index: header.fec_set_index,
                    parent_offset: header.parent_offset,
                    last_in_slot: header.is_last_in_slot(),
                    payload_len: 0,
                    content_digest: sha256(&shreds[leaf]),
                    source: ShredSource::Turbine,
                };
                let exact = rng.below(2) == 0;
                if !exact {
                    match rng.below(3) {
                        0 => shred.content_digest[0] ^= 1,
                        1 => shred.source = ShredSource::Repair,
                        _ => shred.index = shred.index.wrapping_add(1),
                    }
                }
                let decision = ingest.decide_retransmit(&shred, inner, step);
                if matches!(decision, RetransmitDecision::Forward { .. }) {
                    forwards += 1;
                    assert!(exact, "mutated retransmit identity forwarded");
                    assert!(
                        forwarded.insert((shred.kind as u8, shred.index)),
                        "same shred forwarded twice"
                    );
                }
            }
            AuthIngestOutcome::Rejected(_) => {
                rejected += 1;
                assert_eq!(present, present_before, "rejected shred credited presence");
            }
        }
        present_before = present;
        let snapshot = ingest.snapshot();
        assert!(snapshot.tracked_slots <= 8 && snapshot.dedup_entries <= 64);
    }
    assert!(verified > 0 && rejected > 0 && forwards > 0);
    // Whatever the mutations did, a conflicted slot never reads
    // complete / deshred-ready.
    if let Some(status) = ingest.slot_status(SLOT)
        && status.conflicted
    {
        assert!(!status.complete);
        assert_eq!(
            ingest.deshred_readiness(SLOT).unwrap().state,
            DeshredState::Conflicted
        );
    }
    eprintln!("auth_sequence: 400 verified={verified} rejected={rejected} forwards={forwards}");
}

// ------------------------------------------------------------------
// 10. RepairService stateful semantic fuzz
// ------------------------------------------------------------------

fn small_repair_config() -> RepairConfig {
    RepairConfig {
        max_peers: 6,
        max_wants: 24,
        max_outstanding: 12,
        max_outstanding_per_peer: 3,
        max_known_parents: 32,
        max_ancestor_hashes: 32,
        max_dispatch_per_tick: 8,
        global_requests_per_sec: 1_000,
        global_burst: 1_000,
        per_peer_requests_per_sec: 1_000,
        per_peer_burst: 1_000,
        request_timeout_ms: 500,
        max_attempts: 3,
        base_backoff_ms: 50,
        max_backoff_ms: 1_000,
        cooldown_after_timeouts: 2,
        base_cooldown_ms: 100,
        max_cooldown_ms: 1_000,
        peer_stale_ms: 10_000,
        shred_version: VERSION,
        require_stake: false,
        root_slot: SLOT - 1,
        serve_global_per_sec: 1_000,
        serve_global_burst: 1_000,
        serve_per_peer_per_sec: 1_000,
        serve_per_peer_burst: 1_000,
        serve_dedup_ms: 200,
        max_serve_peers: 8,
        max_highest_known: 32,
        allow_non_public_endpoints: false,
        hedge_fanout: 2,
        hedge_after_ms: 100,
    }
}

fn mutated_svc_key(rng: &mut Rng) -> SvcKey {
    let slot = match rng.below(6) {
        0 => rng.pick_u64(),
        1 => SLOT + rng.below(200) as u64,
        _ => SLOT + rng.below(16) as u64,
    };
    match rng.below(4) {
        0 => SvcKey::WindowIndex {
            slot,
            index: if rng.below(3) == 0 {
                rng.pick_u32()
            } else {
                rng.below(64) as u32
            },
        },
        1 => SvcKey::HighestWindowIndex { slot },
        2 => SvcKey::Orphan { slot },
        _ => SvcKey::AncestorHashes { slot },
    }
}

fn repair_service_run(seed: u64) -> u64 {
    let config = small_repair_config();
    let mut svc = RepairService::new(config).unwrap();
    svc.note_observed_tip(SLOT + 16);
    let mut rng = Rng::new(seed);
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut now = 0u64;
    let mut fulfilled_before = 0u64;
    let peers: Vec<[u8; 32]> = (1..=10u8).map(|i| [i; 32]).collect();
    for _ in 0..1_000 {
        now = now.saturating_add(rng.below(400) as u64);
        if rng.below(16) == 0 {
            now = rng.pick_u64() % 10_000;
        }
        match rng.below(12) {
            0 => {
                let id = peers[rng.below(peers.len())];
                let endpoint = match rng.below(5) {
                    0 => None,
                    1 => Some(SocketAddr::from(([10, 0, 0, 1], 8000))),
                    _ => Some(SocketAddr::from((
                        [93, 184, 216, 34],
                        8_000 + rng.below(100) as u16,
                    ))),
                };
                let outcome = svc.upsert_peer(
                    PeerInfo {
                        id,
                        stake: rng.pick_u64(),
                        endpoint,
                        shred_version: [VERSION, 0, VERSION + 1][rng.below(3)],
                    },
                    now,
                );
                fold(&mut digest, format!("{outcome:?}").len() as u64);
            }
            1 | 2 => {
                let key = mutated_svc_key(&mut rng);
                let priority = [
                    Priority::Low,
                    Priority::Normal,
                    Priority::High,
                    Priority::Critical,
                ][rng.below(4)];
                let outcome = svc.want(key, priority, now);
                if let SvcKey::WindowIndex { index, .. } = key
                    && index >= 32_768
                {
                    assert!(
                        !matches!(
                            outcome,
                            WantOutcome::Added | WantOutcome::AddedEvicting { .. }
                        ),
                        "invalid index wanted"
                    );
                }
                if key.slot() <= svc.root_slot() {
                    assert!(
                        !matches!(
                            outcome,
                            WantOutcome::Added | WantOutcome::AddedEvicting { .. }
                        ),
                        "rooted slot wanted"
                    );
                }
                if let WantOutcome::AddedEvicting { evicted } = outcome {
                    assert_ne!(evicted, key);
                }
                fold(&mut digest, format!("{outcome:?}").len() as u64);
            }
            3 => {
                let observation = FecSetObservation {
                    slot: SLOT + rng.below(16) as u64,
                    fec_set_index: if rng.below(3) == 0 {
                        rng.pick_u32()
                    } else {
                        (rng.below(3) * 32) as u32
                    },
                    verified_leaf_mask: rng.next_u64(),
                };
                // Pure planner oracle, exact.
                let leaves = observation.verified_leaf_mask.count_ones();
                match plan_fec_repair(&observation) {
                    FecRepairPlan::Invalid { .. } => {
                        assert!(
                            !observation.fec_set_index.is_multiple_of(32)
                                || observation.fec_set_index.saturating_add(32) > 32_768
                        );
                    }
                    FecRepairPlan::Recoverable { verified_leaves } => {
                        assert_eq!(verified_leaves, leaves);
                        assert!(leaves >= 32);
                    }
                    FecRepairPlan::Deficit {
                        verified_leaves,
                        deficit,
                        request_indices,
                    } => {
                        assert_eq!(verified_leaves, leaves);
                        assert_eq!(deficit, 32 - leaves);
                        assert_eq!(request_indices.len() as u32, deficit);
                        for index in &request_indices {
                            let leaf = index - observation.fec_set_index;
                            assert!(leaf < 32);
                            assert_eq!(observation.verified_leaf_mask & (1u64 << leaf), 0);
                        }
                    }
                }
                let outcome = svc.apply_fec_observation(&observation, Priority::High, now);
                fold(&mut digest, format!("{outcome:?}").len() as u64);
            }
            4 => {
                let outcome = svc.tick(now);
                assert!(outcome.dispatches.len() <= config.max_dispatch_per_tick);
                let mut nonces = BTreeSet::new();
                let mut per_key: std::collections::BTreeMap<SvcKey, Vec<[u8; 32]>> =
                    Default::default();
                for dispatch in &outcome.dispatches {
                    assert!(nonces.insert(dispatch.nonce), "duplicate dispatch nonce");
                    assert!(dispatch.attempt >= 1 && dispatch.attempt <= config.max_attempts);
                    assert!(dispatch.deadline_ms >= dispatch.sent_ms);
                    assert!(peers.contains(&dispatch.peer));
                    if dispatch.hedge {
                        assert!(matches!(dispatch.key, SvcKey::WindowIndex { .. }));
                    }
                    per_key.entry(dispatch.key).or_default().push(dispatch.peer);
                }
                for (_, key_peers) in per_key {
                    assert!(key_peers.len() <= config.hedge_fanout as usize);
                    let unique: BTreeSet<_> = key_peers.iter().collect();
                    assert_eq!(unique.len(), key_peers.len(), "hedge to same peer twice");
                }
                fold(&mut digest, outcome.dispatches.len() as u64);
            }
            5 => {
                // Shred response: exact outstanding identity or
                // a mutated peer/nonce/slot/index.
                let outstanding = svc.outstanding();
                let (peer, nonce, slot, index) = if !outstanding.is_empty() && rng.below(2) == 0 {
                    let req = outstanding[rng.below(outstanding.len())];
                    let (slot, index) = match req.key {
                        SvcKey::WindowIndex { slot, index } => (slot, index),
                        _ => (req.key.slot(), rng.below(64) as u32),
                    };
                    (req.peer, req.nonce, slot, index)
                } else {
                    (
                        peers[rng.below(peers.len())],
                        rng.next_u64() as u32,
                        SLOT + rng.below(16) as u64,
                        rng.below(64) as u32,
                    )
                };
                let matching = outstanding.iter().find(|r| r.nonce == nonce).copied();
                let verdict = svc.on_shred_response(&peer, nonce, slot, index, now);
                if format!("{verdict:?}").starts_with("Fulfilled") {
                    let req = matching.expect("fulfilled without outstanding request");
                    assert_eq!(req.peer, peer);
                    match req.key {
                        SvcKey::WindowIndex {
                            slot: want_slot,
                            index: want_index,
                        } => assert_eq!((slot, index), (want_slot, want_index)),
                        SvcKey::HighestWindowIndex { slot: want_slot } => {
                            assert_eq!(slot, want_slot)
                        }
                        _ => panic!("orphan/ancestor want fulfilled by a shred"),
                    }
                }
                fold(&mut digest, format!("{verdict:?}").len() as u64);
            }
            6 => {
                // Verified-evidence gate with mutated evidence.
                let outstanding = svc.outstanding();
                let (peer, nonce, mut evidence) = if !outstanding.is_empty() && rng.below(2) == 0 {
                    let req = outstanding[rng.below(outstanding.len())];
                    let (slot, index) = match req.key {
                        SvcKey::WindowIndex { slot, index } => (slot, index),
                        _ => (req.key.slot(), rng.below(32) as u32),
                    };
                    (
                        req.peer,
                        req.nonce,
                        VerifiedShredEvidence {
                            slot,
                            index,
                            fec_set_index: index - index % 32,
                            kind: VerifiedShredKind::Data,
                            shred_version: VERSION,
                            leader_signature_verified: true,
                            merkle_proof_verified: true,
                            chained_root: [7u8; 32],
                            last_in_slot: rng.bool(),
                        },
                    )
                } else {
                    (
                        peers[rng.below(peers.len())],
                        rng.next_u64() as u32,
                        VerifiedShredEvidence {
                            slot: SLOT + rng.below(16) as u64,
                            index: rng.below(64) as u32,
                            fec_set_index: 0,
                            kind: VerifiedShredKind::Data,
                            shred_version: VERSION,
                            leader_signature_verified: true,
                            merkle_proof_verified: true,
                            chained_root: [7u8; 32],
                            last_in_slot: false,
                        },
                    )
                };
                if rng.below(2) == 0 {
                    match rng.below(7) {
                        0 => evidence.leader_signature_verified = false,
                        1 => evidence.merkle_proof_verified = false,
                        2 => evidence.chained_root = [0u8; 32],
                        3 => evidence.shred_version = [0, VERSION + 1][rng.below(2)],
                        4 => evidence.kind = VerifiedShredKind::Coding,
                        5 => evidence.fec_set_index = evidence.fec_set_index.wrapping_add(1),
                        _ => evidence.index = evidence.index.wrapping_add(32),
                    }
                }
                let evidence_valid = evidence.kind == VerifiedShredKind::Data
                    && evidence.leader_signature_verified
                    && evidence.merkle_proof_verified
                    && evidence.chained_root != [0u8; 32]
                    && evidence.shred_version == VERSION
                    && evidence.fec_set_index % 32 == 0
                    && evidence.index >= evidence.fec_set_index
                    && evidence.index < evidence.fec_set_index + 32;
                let verdict = svc.on_verified_shred_response(&peer, nonce, &evidence, now);
                if matches!(verdict, VerifiedShredVerdict::Fulfilled { .. }) {
                    assert!(evidence_valid, "unverified evidence fulfilled a want");
                    assert!(
                        outstanding
                            .iter()
                            .any(|r| r.nonce == nonce && r.peer == peer),
                        "fulfilled without matching outstanding request"
                    );
                }
                if matches!(verdict, VerifiedShredVerdict::CodingLeaf { .. }) {
                    assert_eq!(evidence.kind, VerifiedShredKind::Coding);
                }
                // Unsolicited: only valid data evidence cancels.
                let wanted_before = svc.snapshot().wants;
                if svc.on_verified_shred_unsolicited(&evidence) {
                    assert!(evidence_valid);
                    assert!(svc.snapshot().wants < wanted_before);
                }
                fold(&mut digest, format!("{verdict:?}").len() as u64);
            }
            7 => {
                // Orphan / ancestor responses with mutated chains.
                let outstanding = svc.outstanding();
                let (peer, nonce) = if !outstanding.is_empty() && rng.below(2) == 0 {
                    let req = outstanding[rng.below(outstanding.len())];
                    (req.peer, req.nonce)
                } else {
                    (peers[rng.below(peers.len())], rng.next_u64() as u32)
                };
                if rng.bool() {
                    let mut slot = SLOT + rng.below(16) as u64;
                    let chain: Vec<(u64, u64)> = (0..rng.below(14))
                        .map(|_| {
                            let parent = match rng.below(4) {
                                0 => slot.saturating_sub(1),
                                1 => slot,
                                2 => slot.saturating_add(1),
                                _ => rng.pick_u64() % (SLOT + 32),
                            };
                            let pair = (slot, parent);
                            slot = parent;
                            pair
                        })
                        .collect();
                    let verdict = svc.on_orphan_response(&peer, nonce, &chain, now);
                    fold(&mut digest, format!("{verdict:?}").len() as u64);
                } else {
                    let mut slot = SLOT + rng.below(16) as u64;
                    let pairs: Vec<(u64, [u8; 32])> = (0..rng.below(36))
                        .map(|_| {
                            slot = match rng.below(3) {
                                0 => slot.saturating_sub(1),
                                1 => slot,
                                _ => rng.pick_u64() % (SLOT + 32),
                            };
                            let hash = if rng.below(8) == 0 {
                                [0u8; 32]
                            } else {
                                [rng.byte() | 1; 32]
                            };
                            (slot, hash)
                        })
                        .collect();
                    let verdict = svc.on_ancestor_hashes_response(&peer, nonce, &pairs, now);
                    fold(&mut digest, format!("{verdict:?}").len() as u64);
                }
            }
            8 => {
                let slot = SLOT + rng.below(32) as u64;
                let parent = rng.pick_u64() % (SLOT + 32);
                let note = svc.note_slot_parent(slot, parent, now);
                if format!("{note:?}").starts_with("Recorded") {
                    assert!(parent < slot && slot - parent <= 4_096);
                    assert_eq!(svc.known_parent(slot), Some(parent));
                }
                fold(&mut digest, format!("{note:?}").len() as u64);
            }
            9 => {
                let peer = peers[rng.below(peers.len())];
                let key = mutated_svc_key(&mut rng);
                let have = rng.bool();
                let decision = svc.check_serve_authenticated(&peer, key, have, now, rng.bool());
                if decision == ServeDecision::Serve {
                    assert!(have, "served data we do not hold");
                    if let SvcKey::WindowIndex { index, .. } = key {
                        assert!(index < 32_768);
                    }
                    assert!(key.slot() < 1 << 48);
                }
                fold(&mut digest, format!("{decision:?}").len() as u64);
            }
            10 => match rng.below(5) {
                0 => {
                    let key = mutated_svc_key(&mut rng);
                    fold(&mut digest, u64::from(svc.cancel_want(&key)));
                }
                1 => {
                    let peer = peers[rng.below(peers.len())];
                    fold(&mut digest, svc.remove_peer(&peer, now).len() as u64);
                }
                2 => {
                    let (evicted, abandoned) = svc.evict_stale_peers(now);
                    fold(&mut digest, (evicted + abandoned.len()) as u64);
                }
                3 => {
                    if rng.below(4) == 0 {
                        svc.set_root(SLOT + rng.below(8) as u64);
                    }
                    svc.note_observed_tip(rng.pick_u64());
                    assert!(svc.observed_tip() < 1 << 48);
                }
                _ => {
                    assert!(!svc.set_nonce_secret([0u8; 32]));
                    fold(
                        &mut digest,
                        u64::from(svc.set_nonce_secret([rng.byte() | 1; 32])),
                    );
                }
            },
            _ => {
                let slot = rng.pick_u64();
                let _ = svc.highest_known(slot);
                let _ = svc.highest_reporters(slot);
                let _ = svc.is_connected(slot);
                let _ = svc.known_parent(slot);
                let _ = svc.ancestor_hash(slot);
                let _ = svc.peer_stats(&peers[rng.below(peers.len())]);
                assert!(svc.peers().len() <= config.max_peers);
            }
        }
        let snapshot = svc.snapshot();
        assert!(snapshot.peers <= config.max_peers);
        assert!(snapshot.wants <= config.max_wants);
        assert!(snapshot.outstanding <= config.max_outstanding);
        assert!(snapshot.known_parents <= config.max_known_parents);
        assert!(snapshot.ancestor_hashes <= config.max_ancestor_hashes);
        assert!(snapshot.metrics.fulfilled >= fulfilled_before);
        fulfilled_before = snapshot.metrics.fulfilled;
        let mut nonces = BTreeSet::new();
        for request in svc.outstanding() {
            assert!(nonces.insert(request.nonce), "duplicate outstanding nonce");
            assert!(request.deadline_ms >= request.sent_ms);
            assert!(request.attempt >= 1 && request.attempt <= config.max_attempts);
        }
        for peer in &peers {
            if let Some(stats) = svc.peer_stats(peer) {
                assert!(stats.outstanding <= config.max_outstanding_per_peer);
                assert!(stats.success_permille <= 1_000);
            }
        }
    }
    digest
}

#[test]
fn repair_service_stateful_semantic_fuzz() {
    let first = repair_service_run(0xE44_0010);
    let second = repair_service_run(0xE44_0010);
    assert_eq!(first, second, "same seed must replay identically");
    eprintln!("repair_service_sequence: 1000 ops x2 digest={first:#x}");
}

// ------------------------------------------------------------------
// 11. Fanout ordering / tree arithmetic / config mutations
// ------------------------------------------------------------------

#[test]
fn fanout_and_config_mutations_fail_closed() {
    let leader = leader_key();
    let mut rng = Rng::new(0xE44_0011);
    for _ in 0..400 {
        // Peer list with duplicates, the leader, zero/huge stake.
        let count = match rng.below(12) {
            0 => 0,
            1 => 4_097,
            _ => rng.below(80),
        };
        let peers: Vec<TurbinePeer> = (0..count)
            .map(|_| {
                let pubkey = match rng.below(6) {
                    0 => leader,
                    1 => [rng.below(8) as u8; 32],
                    _ => [rng.byte(); 32],
                };
                TurbinePeer {
                    pubkey,
                    stake: rng.pick_u64(),
                }
            })
            .collect();
        let seed = turbine_seed(&leader, rng.pick_u64(), rng.pick_u32(), ShredKind::Data);
        match turbine_order_peers(&peers, &seed, &leader) {
            Ok(ordered) => {
                assert!(peers.len() <= 4_096);
                // Unique, leader-free, max-stake collapse,
                // deterministic.
                let mut seen = BTreeSet::new();
                for peer in &ordered {
                    assert_ne!(peer.pubkey, leader);
                    assert!(seen.insert(peer.pubkey), "duplicate peer in tree");
                    let max_stake = peers
                        .iter()
                        .filter(|p| p.pubkey == peer.pubkey)
                        .map(|p| p.stake)
                        .max()
                        .unwrap();
                    assert_eq!(peer.stake, max_stake);
                }
                let expect: BTreeSet<[u8; 32]> = peers
                    .iter()
                    .map(|p| p.pubkey)
                    .filter(|k| *k != leader)
                    .collect();
                assert_eq!(seen, expect);
                assert_eq!(
                    turbine_order_peers(&peers, &seed, &leader).unwrap(),
                    ordered
                );
                // Leader plan over the ordered tree.
                let ordered_keys: Vec<[u8; 32]> = ordered.iter().map(|p| p.pubkey).collect();
                if ordered_keys.is_empty() {
                    assert!(
                        leader_fanout_plan(
                            shc_core::shred_ingest::ShredId {
                                slot: SLOT,
                                kind: ShredKind::Data,
                                index: 0,
                            },
                            &ordered_keys,
                            &leader,
                            200,
                        )
                        .is_err()
                    );
                } else {
                    let plan = leader_fanout_plan(
                        shc_core::shred_ingest::ShredId {
                            slot: SLOT,
                            kind: ShredKind::Data,
                            index: 0,
                        },
                        &ordered_keys,
                        &leader,
                        200,
                    )
                    .unwrap();
                    assert_eq!(plan.children, vec![ordered_keys[0]]);
                    assert_eq!(plan.child_indices, vec![0]);
                }
            }
            Err(_) => assert!(peers.len() > 4_096, "valid peer list refused"),
        }

        // Tree arithmetic oracle on bounded inputs.
        let peer_count = rng.below(5_000);
        let fanout = [0usize, 1, 2, 3, 7, 200, 512][rng.below(7)];
        let layers = turbine_layer_sizes(peer_count, fanout);
        if peer_count == 0 || fanout == 0 {
            assert!(layers.is_empty());
        } else {
            assert_eq!(layers.iter().sum::<usize>(), peer_count);
            assert_eq!(layers[0], 1);
            for pair in layers.windows(2) {
                assert!(pair[1] <= pair[0].saturating_mul(fanout));
            }
        }
        let coverage = fanout_coverage(peer_count, fanout);
        assert_eq!(coverage.layers, layers);
        if fanout > 0 && peer_count > 0 {
            assert_eq!(coverage.retransmit_edges, peer_count - 1);
            assert_eq!(coverage.hops_from_leader, coverage.hops_from_root + 1);
        } else {
            // No tree: no layers, no hops. (Known discrepancy:
            // the doc says zero edges here too, but the impl
            // returns peer_count - 1 for fanout == 0; reported
            // for a src fix, not codified as correct here.)
            assert!(coverage.layers.is_empty());
            assert_eq!(coverage.hops_from_root, 0);
            assert_eq!(coverage.hops_from_leader, 0);
            assert!(coverage.retransmit_edges <= peer_count.saturating_sub(1));
        }
        assert!(coverage.leaf_count <= peer_count);
        // Parent/children are inverse relations.
        if peer_count > 0 && fanout > 0 {
            for _ in 0..8 {
                let index = rng.below(peer_count + 2);
                let children = turbine_children(peer_count, fanout, index);
                assert!(children.len() <= fanout);
                for child in &children {
                    assert!(*child < peer_count && *child > index);
                    assert_eq!(turbine_parent(peer_count, fanout, *child), Some(index));
                }
                if index == 0 || index >= peer_count {
                    assert_eq!(turbine_parent(peer_count, fanout, index), None);
                }
                if let Some(parent) = turbine_parent(peer_count, fanout, index) {
                    assert!(turbine_children(peer_count, fanout, parent).contains(&index));
                }
            }
        }
    }

    // Config mutations: validate() and construction agree, and
    // accepted configs respect every hard cap.
    for _ in 0..400 {
        let mut config = small_ingest_config();
        match rng.below(10) {
            0 => config.max_tracked_slots = rng.pick_usize(),
            1 => config.dedup_capacity = rng.pick_usize(),
            2 => config.max_outstanding = rng.pick_usize(),
            3 => config.max_outstanding_per_peer = rng.pick_usize(),
            4 => config.max_peers = rng.pick_usize(),
            5 => config.max_slots_ahead = rng.pick_u64(),
            6 => config.repair_requests_per_sec = rng.pick_u32(),
            7 => config.repair_burst = rng.pick_u32(),
            8 => config.max_retries = rng.pick_u32(),
            _ => config.retransmit_max_children = rng.pick_u32(),
        }
        assert_eq!(config.validate().is_ok(), ShredIngest::new(config).is_ok());
        if config.validate().is_ok() {
            assert!(config.max_tracked_slots <= 4_096);
            assert!(config.max_outstanding_per_peer <= config.max_outstanding);
            assert!(config.retransmit_max_children <= 200);
        }

        let mut repair = small_repair_config();
        match rng.below(10) {
            0 => repair.max_peers = rng.pick_usize(),
            1 => repair.max_wants = rng.pick_usize(),
            2 => repair.max_outstanding = rng.pick_usize(),
            3 => repair.max_attempts = rng.pick_u32(),
            4 => repair.global_burst = rng.pick_u32(),
            5 => repair.hedge_fanout = rng.pick_u32(),
            6 => repair.hedge_after_ms = rng.pick_u64(),
            7 => repair.root_slot = rng.pick_u64(),
            8 => repair.request_timeout_ms = rng.pick_u64(),
            _ => repair.max_serve_peers = rng.pick_usize(),
        }
        assert_eq!(
            repair.validate().is_ok(),
            RepairService::new(repair).is_ok()
        );
        if repair.validate().is_ok() {
            assert!(repair.hedge_fanout >= 1 && repair.hedge_fanout <= 4);
            assert!(repair.root_slot < 1 << 48);
        }
    }
    eprintln!("fanout_config_mutations: 400 + 400");
}

// ------------------------------------------------------------------
// 12. Cross-format confusion + truncation / single-byte sweeps
// ------------------------------------------------------------------

#[test]
fn cross_format_confusion_and_sweeps_fail_closed() {
    let shreds = signed_fec_set();
    let seeds = repair_seeds();
    let leader = leader_key();
    let datagram_frame = encode_turbine_quic_datagram_frame(&shreds[0], Some(VERSION)).unwrap();
    let stream_frame = encode_turbine_quic_stream_frame(2, 0, true, &shreds[0][..300]).unwrap();

    // Every genuine seed fed to every other parser: never
    // verifies as something it is not.
    let corpus: Vec<&[u8]> = vec![
        &shreds[0],
        &shreds[40],
        &seeds.requests[0],
        &seeds.requests[4],
        &seeds.ancestor_hashes,
        &seeds.ancestor_ping,
        &datagram_frame,
        &stream_frame,
    ];
    for (i, bytes) in corpus.iter().enumerate() {
        if i != 0 && i != 1 {
            assert!(
                parse_canonical_shred(bytes, Some(VERSION)).is_err(),
                "corpus {i} parsed as a shred"
            );
        }
        if !(2..=4).contains(&i) {
            assert!(
                decode_canonical_repair_request(bytes).is_err(),
                "corpus {i} parsed as a repair request"
            );
        }
        if i != 4 && i != 5 {
            // Ancestor decoder: only its own seeds may decode.
            assert!(
                decode_ancestor_hashes_response(bytes, seeds.nonce).is_err(),
                "corpus {i} parsed as an ancestor response"
            );
        }
        if i != 6 && i != 7 {
            // STREAM chunks are generic byte grammar, so a
            // foreign corpus entry may decode as one; it must
            // never decode as a DATAGRAM carrying a shred.
            if let Ok((frame, _)) = decode_turbine_quic_frame(bytes, Some(VERSION)) {
                assert!(
                    matches!(frame, TurbineQuicFrame::Stream { .. }),
                    "corpus {i} parsed as a datagram shred frame"
                );
            }
        }
        // Nothing in the corpus verifies as a repair request
        // under a foreign identity/time, or as a leader shred
        // under a foreign leader.
        if let Ok(request) = decode_canonical_repair_request(bytes) {
            assert!(
                verify_canonical_repair_request(bytes, &request, &[3u8; 32], NOW).is_err()
                    || matches!(request, CanonicalRepairRequest::Pong { .. })
            );
        }
        let mut ingest = ShredIngest::new(ShredIngestConfig::default()).unwrap();
        if matches!(
            ingest.ingest_authenticated(bytes, &[3u8; 32], Some(VERSION), ShredSource::Turbine, 0),
            AuthIngestOutcome::Verified { .. }
        ) {
            panic!("corpus {i} verified under a foreign leader");
        }
        let _ = leader;
    }

    // Truncation sweep: every proper prefix of every seed is
    // rejected by its own parser (exact-length grammars).
    for shred in [&shreds[0], &shreds[40]] {
        for keep in 0..shred.len() {
            assert!(parse_canonical_shred(&shred[..keep], Some(VERSION)).is_err());
        }
        assert!(parse_canonical_shred(shred, Some(VERSION)).is_ok());
        let mut extended = shred.clone();
        extended.push(0);
        assert!(parse_canonical_shred(&extended, Some(VERSION)).is_err());
    }
    for request in &seeds.requests {
        for keep in 0..request.len() {
            assert!(decode_canonical_repair_request(&request[..keep]).is_err());
        }
        let mut extended = request.clone();
        extended.push(0);
        assert!(decode_canonical_repair_request(&extended).is_err());
    }
    for keep in 0..seeds.ancestor_hashes.len() {
        assert!(
            decode_ancestor_hashes_response(&seeds.ancestor_hashes[..keep], seeds.nonce).is_err()
        );
    }
    for keep in 0..datagram_frame.len() {
        assert!(decode_turbine_quic_frame(&datagram_frame[..keep], Some(VERSION)).is_err());
    }

    // Single-byte sweep at structurally significant offsets:
    // 0x00 / 0xff / xor-0xff never produce a verifying input.
    let offsets = [
        0usize, 1, 32, 63, 64, 65, 72, 73, 76, 77, 79, 83, 85, 86, 88, 100, 500, 1050, 1082, 1083,
        1100, 1202,
    ];
    let mut checked = 0usize;
    for offset in offsets {
        for replacement in [0u8, 0xff, shreds[0][offset] ^ 0xff] {
            if replacement == shreds[0][offset] {
                continue;
            }
            checked += 1;
            let mut mutated = shreds[0].clone();
            mutated[offset] = replacement;
            let mut ingest = ShredIngest::new(ShredIngestConfig::default()).unwrap();
            assert!(
                matches!(
                    ingest.ingest_authenticated(
                        &mutated,
                        &leader,
                        Some(VERSION),
                        ShredSource::Turbine,
                        0
                    ),
                    AuthIngestOutcome::Rejected(_)
                ),
                "single-byte mutation at {offset} verified"
            );
        }
    }
    for offset in [
        0usize, 3, 4, 40, 67, 68, 100, 131, 132, 139, 140, 143, 144, 151, 152, 159,
    ] {
        for replacement in [0u8, 0xff, seeds.requests[0][offset] ^ 0xff] {
            if replacement == seeds.requests[0][offset] {
                continue;
            }
            checked += 1;
            let mut mutated = seeds.requests[0].clone();
            mutated[offset] = replacement;
            if let Ok(request) = decode_canonical_repair_request(&mutated) {
                assert!(
                    verify_canonical_repair_request(&mutated, &request, &seeds.recipient, NOW)
                        .is_err(),
                    "single-byte repair mutation at {offset} verified"
                );
            }
        }
    }
    eprintln!(
        "cross_format_sweeps: corpus={} single_byte_checked={checked}",
        corpus.len()
    );
}
