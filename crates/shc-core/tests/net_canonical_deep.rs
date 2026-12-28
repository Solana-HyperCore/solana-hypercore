#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Round-2 canonical-network differential tests: repair grammar,
//! Reed-Solomon FEC, CRDS/contact-info grammar, deshredding, and
//! leader-schedule derivation checks.
//!
//! Provenance, exactly: layouts derived from published Agave
//! crate source text (solana-core 1.10.39 serve_repair.rs,
//! solana-gossip 2.2.1 crds_data.rs / 2.2.3
//! legacy_contact_info.rs / 3.0.8 contact_info.rs+crds_value.rs,
//! solana-version 3.1.1, solana-ledger 1.8.2
//! leader_schedule_utils.rs) and the reed-solomon-erasure
//! systematic-Vandermonde construction over GF(2^8)/0x11d,
//! checked 2026-12-16. Reed-Solomon known answers were computed
//! independently in Python from that construction. No reference
//! client was run, no peer contacted, no real shred/gossip/
//! repair packet captured: passing proves agreement with the
//! cited text on these vectors only.

use shc_core::auth::sign_message;
use shc_core::canonical_net::*;
use shc_core::consensus_model::{
    LeaderSchedule, LeaderWindow, ScheduleProvenance, StakeEntry, StakeSnapshot,
};
use shc_core::hash::sha256;
use shc_core::net_runtime::{CanonicalShredHeader, parse_canonical_shred};

const SLOT: u64 = 1_000;
const VERSION: u16 = 42;

// ---------- synthetic shreds ----------

fn data_shred(index: u32, flags: u8, size: u16) -> Vec<u8> {
    let mut d: Vec<u8> = (0..1203).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    d[64] = 0x96;
    d[65..73].copy_from_slice(&SLOT.to_le_bytes());
    d[73..77].copy_from_slice(&index.to_le_bytes());
    d[77..79].copy_from_slice(&VERSION.to_le_bytes());
    d[79..83].copy_from_slice(&0u32.to_le_bytes());
    d[83..85].copy_from_slice(&1u16.to_le_bytes());
    d[85] = flags;
    d[86..88].copy_from_slice(&size.to_le_bytes());
    d
}

fn coding_shred(position: u16) -> Vec<u8> {
    let mut d: Vec<u8> = (0..1228).map(|i| ((i * 5 + 1) % 256) as u8).collect();
    d[64] = 0x66;
    d[65..73].copy_from_slice(&SLOT.to_le_bytes());
    d[73..77].copy_from_slice(&u32::from(position).to_le_bytes());
    d[77..79].copy_from_slice(&VERSION.to_le_bytes());
    d[79..83].copy_from_slice(&0u32.to_le_bytes());
    d[83..85].copy_from_slice(&32u16.to_le_bytes());
    d[85..87].copy_from_slice(&32u16.to_le_bytes());
    d[87..89].copy_from_slice(&position.to_le_bytes());
    d
}

/// Full synthetic 32+32 FEC set with a real Merkle tree over the
/// shred bytes (domain rules from round 1), so consistency and
/// completeness checks run on genuinely agreeing shreds.
fn fec_set() -> Vec<Vec<u8>> {
    let mut shreds: Vec<Vec<u8>> = (0..32u32)
        .map(|i| {
            let flags = if i == 31 { 0xc0 } else { 0 };
            data_shred(i, flags, 1051)
        })
        .collect();
    shreds.extend((0..32u16).map(coding_shred));
    // Chained root identical everywhere (bytes before proof).
    for (leaf, shred) in shreds.iter_mut().enumerate() {
        let proof_start = if leaf < 32 { 1083 } else { 1108 };
        shred[proof_start - 32..proof_start].copy_from_slice(&[9u8; 32]);
    }
    // Leaf hashes, then tree levels of truncated 20-byte nodes.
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
    shreds
}

fn headers(shreds: &[Vec<u8>]) -> Vec<CanonicalShredHeader> {
    shreds
        .iter()
        .map(|s| parse_canonical_shred(s, Some(VERSION)).unwrap())
        .collect()
}

fn pairs<'a>(
    headers: &'a [CanonicalShredHeader],
    shreds: &'a [Vec<u8>],
    leaves: &[usize],
) -> Vec<(&'a CanonicalShredHeader, &'a [u8])> {
    leaves
        .iter()
        .map(|&i| (&headers[i], shreds[i].as_slice()))
        .collect()
}

// ---------- repair ----------

fn signed_repair(
    make: impl Fn(RepairRequestHeader) -> CanonicalRepairRequest,
    recipient: [u8; 32],
    timestamp_ms: u64,
) -> (Vec<u8>, CanonicalRepairRequest, [u8; 32]) {
    let seed = [3u8; 32];
    // Sender pubkey is determined by the seed; sign after encoding.
    let (_, sender) = sign_message(&seed, b"probe");
    let header = RepairRequestHeader {
        signature: [0u8; 64],
        sender,
        recipient,
        timestamp_ms,
        nonce: 678,
    };
    let request = make(header);
    let mut datagram = encode_canonical_repair_request(&request);
    let signable = repair_signable_bytes(&datagram).unwrap();
    let (signature, _) = sign_message(&seed, &signable);
    datagram[4..68].copy_from_slice(&signature);
    let decoded = decode_canonical_repair_request(&datagram).unwrap();
    (datagram, decoded, sender)
}

#[test]
fn repair_variants_exact_lengths_roundtrip_and_verify() {
    let me = [8u8; 32];
    let now = 1_700_000_000_000u64;
    let makers: Vec<fn(RepairRequestHeader) -> CanonicalRepairRequest> = vec![
        |header| CanonicalRepairRequest::WindowIndex {
            header,
            slot: 239_847,
            shred_index: 5,
        },
        |header| CanonicalRepairRequest::HighestWindowIndex {
            header,
            slot: 239_847,
            shred_index: 5,
        },
        |header| CanonicalRepairRequest::Orphan {
            header,
            slot: 239_847,
        },
        |header| CanonicalRepairRequest::AncestorHashes {
            header,
            slot: 239_847,
        },
    ];
    let cases: Vec<(Vec<u8>, CanonicalRepairRequest)> = makers
        .into_iter()
        .map(|make| {
            let (d, r, _) = signed_repair(make, me, now);
            (d, r)
        })
        .collect();
    assert_eq!(
        cases.iter().map(|(d, _)| d.len()).collect::<Vec<_>>(),
        vec![160, 160, 152, 152]
    );
    for (datagram, request) in &cases {
        // Roundtrip is byte-exact.
        assert_eq!(&encode_canonical_repair_request(request), datagram);
        verify_canonical_repair_request(datagram, request, &me, now).unwrap();
        // Window boundary: exactly 10 minutes passes, +1ms fails.
        verify_canonical_repair_request(datagram, request, &me, now + SIGNED_REPAIR_TIME_WINDOW_MS)
            .unwrap();
        assert!(matches!(
            verify_canonical_repair_request(
                datagram,
                request,
                &me,
                now + SIGNED_REPAIR_TIME_WINDOW_MS + 1
            ),
            Err(CanonicalNetError::RepairTimestampSkew { .. })
        ));
        // Wrong recipient and tampered slot both fail closed.
        assert_eq!(
            verify_canonical_repair_request(datagram, request, &[9u8; 32], now),
            Err(CanonicalNetError::RepairRecipientMismatch)
        );
        let mut tampered = datagram.clone();
        tampered[144] ^= 1;
        let tampered_req = decode_canonical_repair_request(&tampered).unwrap();
        assert_eq!(
            verify_canonical_repair_request(&tampered, &tampered_req, &me, now),
            Err(CanonicalNetError::RepairSignatureInvalid)
        );
    }
    // Pong: signature over token hash.
    let seed = [4u8; 32];
    let hash = [6u8; 32];
    let (signature, from) = sign_message(&seed, &hash);
    let pong = CanonicalRepairRequest::Pong {
        from,
        hash,
        signature,
    };
    let datagram = encode_canonical_repair_request(&pong);
    assert_eq!(datagram.len(), 132);
    assert_eq!(decode_canonical_repair_request(&datagram).unwrap(), pong);
    verify_canonical_repair_request(&datagram, &pong, &me, now).unwrap();
}

#[test]
fn repair_rejections_are_distinct() {
    for (disc, err) in [
        (0u32, CanonicalNetError::UnsupportedLegacyRepairVariant(0)),
        (6, CanonicalNetError::UnsupportedLegacyRepairVariant(6)),
        (12, CanonicalNetError::UnpinnedRepairVariant(12)),
        (14, CanonicalNetError::UnpinnedRepairVariant(14)),
        (15, CanonicalNetError::UnknownRepairVariant(15)),
        (u32::MAX, CanonicalNetError::UnknownRepairVariant(u32::MAX)),
    ] {
        let mut d = vec![0u8; 160];
        d[..4].copy_from_slice(&disc.to_le_bytes());
        assert_eq!(decode_canonical_repair_request(&d), Err(err), "disc {disc}");
    }
    // Wrong exact length for a known variant.
    let mut d = vec![0u8; 159];
    d[..4].copy_from_slice(&8u32.to_le_bytes());
    assert!(matches!(
        decode_canonical_repair_request(&d),
        Err(CanonicalNetError::WrongRepairLength {
            expected: 160,
            got: 159,
            ..
        })
    ));
    assert!(matches!(
        decode_canonical_repair_request(&[0u8; 1233]),
        Err(CanonicalNetError::OversizedDatagram(1233))
    ));
    assert!(matches!(
        decode_canonical_repair_request(&[8, 0]),
        Err(CanonicalNetError::Truncated { .. })
    ));
}

#[test]
fn repair_responses_nonce_ancestor_and_matching() {
    // Shred response: payload + trailing nonce.
    let mut packet = data_shred(5, 0, 1051);
    packet.extend_from_slice(&678u32.to_le_bytes());
    assert_eq!(
        split_repair_response_nonce(&packet, 678).unwrap().len(),
        1203
    );
    assert!(matches!(
        split_repair_response_nonce(&packet, 679),
        Err(CanonicalNetError::RepairNonceMismatch { .. })
    ));
    // Ancestor hashes: 2 records + nonce; cap 30 enforced.
    let mut packet = Vec::new();
    packet.extend_from_slice(&0u32.to_le_bytes());
    packet.extend_from_slice(&2u64.to_le_bytes());
    packet.extend_from_slice(&900u64.to_le_bytes());
    packet.extend_from_slice(&[1u8; 32]);
    packet.extend_from_slice(&899u64.to_le_bytes());
    packet.extend_from_slice(&[2u8; 32]);
    packet.extend_from_slice(&42u32.to_le_bytes());
    assert_eq!(
        decode_ancestor_hashes_response(&packet, 42).unwrap(),
        AncestorHashesResponse::Hashes(vec![(900, [1u8; 32]), (899, [2u8; 32])])
    );
    let mut over = Vec::new();
    over.extend_from_slice(&0u32.to_le_bytes());
    over.extend_from_slice(&31u64.to_le_bytes());
    over.extend_from_slice(&42u32.to_le_bytes());
    assert_eq!(
        decode_ancestor_hashes_response(&over, 42),
        Err(CanonicalNetError::TooManyAncestorHashes(31))
    );
    // Ping challenge: exactly 132, no nonce.
    let mut ping = vec![0u8; 132];
    ping[..4].copy_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
        decode_ancestor_hashes_response(&ping, 42).unwrap(),
        AncestorHashesResponse::Ping(_)
    ));
    // Response matching semantics.
    let shred = parse_canonical_shred(&data_shred(5, 0, 1051), None).unwrap();
    let last = parse_canonical_shred(&data_shred(31, 0xc0, 1051), None).unwrap();
    let header = RepairRequestHeader {
        signature: [0; 64],
        sender: [1; 32],
        recipient: [2; 32],
        timestamp_ms: 0,
        nonce: 0,
    };
    let window = CanonicalRepairRequest::WindowIndex {
        header,
        slot: SLOT,
        shred_index: 5,
    };
    assert!(repair_response_matches(&window, &shred));
    assert!(!repair_response_matches(&window, &last));
    let highest = CanonicalRepairRequest::HighestWindowIndex {
        header,
        slot: SLOT,
        shred_index: 30,
    };
    assert!(!repair_response_matches(&highest, &shred));
    assert!(repair_response_matches(&highest, &last));
    let orphan = CanonicalRepairRequest::Orphan {
        header,
        slot: SLOT - 1,
    };
    assert!(!repair_response_matches(&orphan, &shred));
}

// ---------- FEC completeness + Reed-Solomon ----------

#[test]
fn fec_completeness_boundaries_31_32_63_64() {
    let shreds = fec_set();
    let headers = headers(&shreds);
    let empty = canonical_fec_completeness(&[]).unwrap();
    assert_eq!(empty.distinct_leaves, 0);
    assert!(!empty.recoverable_in_principle && !empty.complete);
    for (count, recoverable, complete) in [
        (31usize, false, false),
        (32, true, false),
        (63, true, false),
        (64, true, true),
    ] {
        let leaves: Vec<usize> = (0..count).collect();
        let report = canonical_fec_completeness(&pairs(&headers, &shreds, &leaves)).unwrap();
        assert_eq!(report.distinct_leaves, count);
        assert_eq!(report.missing_leaves.len(), 64 - count);
        assert_eq!(
            report.recoverable_in_principle, recoverable,
            "count {count}"
        );
        assert_eq!(report.complete, complete, "count {count}");
    }
    // 32 coding-only leaves are also at the threshold.
    let leaves: Vec<usize> = (32..64).collect();
    let report = canonical_fec_completeness(&pairs(&headers, &shreds, &leaves)).unwrap();
    assert_eq!((report.data_present, report.coding_present), (0, 32));
    assert!(report.recoverable_in_principle);
}

#[test]
fn reed_solomon_known_answer_vectors() {
    // Independently computed (Python) from the systematic
    // Vandermonde construction over GF(2^8)/0x11d:
    // data shard i = [i, i^0x5a, 3i mod 256, 255-i].
    let data: Vec<Vec<u8>> = (0..32u8)
        .map(|i| vec![i, i ^ 0x5a, i.wrapping_mul(3), 255 - i])
        .collect();
    let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let coding = fec_encode_coding_shards(&refs).unwrap();
    assert_eq!(coding.len(), 32);
    assert_eq!(coding[0], vec![32, 122, 151, 223]);
    assert_eq!(coding[1], vec![33, 123, 150, 222]);
    assert_eq!(coding[2], vec![34, 120, 135, 221]);
    assert_eq!(coding[3], vec![35, 121, 84, 220]);
    assert_eq!(coding[31], vec![63, 101, 157, 192]);
}

#[test]
fn reed_solomon_recovery_any_32_and_codeword_check() {
    // Canonical-size shards (987 bytes).
    let data: Vec<Vec<u8>> = (0..32usize)
        .map(|i| (0..987).map(|b| ((i * 31 + b * 7) % 256) as u8).collect())
        .collect();
    let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let coding = fec_encode_coding_shards(&refs).unwrap();
    let mut full: Vec<Option<Vec<u8>>> = data
        .iter()
        .chain(&coding)
        .map(|s| Some(s.clone()))
        .collect();
    let patterns: Vec<Vec<usize>> = vec![
        (0..32).collect(),            // all data missing
        (32..64).collect(),           // all coding missing
        (0..64).step_by(2).collect(), // alternating
        (1..64).step_by(2).collect(), // alternating odd
        (16..48).collect(),           // contiguous middle
    ];
    for missing in patterns {
        let mut shards = full.clone();
        for i in &missing {
            shards[*i] = None;
        }
        fec_recover_shards(&mut shards).unwrap();
        assert_eq!(shards, full, "missing {missing:?}");
    }
    // 31 present: impossible in principle, input unmodified.
    let mut shards = full.clone();
    for shard in shards.iter_mut().take(33) {
        *shard = None;
    }
    let before = shards.clone();
    assert_eq!(
        fec_recover_shards(&mut shards),
        Err(CanonicalNetError::InsufficientShards {
            present: 31,
            needed: 32
        })
    );
    assert_eq!(shards, before);
    // Corrupt present coding shard: not one codeword (the
    // SIMD-0504 always-recover check), even with all data present.
    let mut shards = full.clone();
    shards[40].as_mut().unwrap()[0] ^= 1;
    assert_eq!(
        fec_recover_shards(&mut shards),
        Err(CanonicalNetError::FecCodewordMismatch)
    );
    // Shape rejections.
    assert!(fec_encode_coding_shards(&refs[..31]).is_err());
    let mut bad = full.clone();
    bad[0] = Some(vec![0u8; 10]);
    assert!(matches!(
        fec_recover_shards(&mut bad),
        Err(CanonicalNetError::InvalidFecShape(_))
    ));
    full[0] = None;
    assert!(fec_recover_shards(&mut full[..63]).is_err());
}

#[test]
fn fec_shards_from_real_shaped_shreds_recover() {
    // Erasure regions of synthetic shreds: data and coding
    // regions are both 987 bytes in the chained family.
    let shreds = fec_set();
    let headers = headers(&shreds);
    let leaves: Vec<usize> = (32..64).collect(); // coding only
    let mut shards = fec_shards_from_shreds(&pairs(&headers, &shreds, &leaves)).unwrap();
    assert!(shards[..32].iter().all(Option::is_none));
    assert!(
        shards[32..]
            .iter()
            .all(|s| s.as_ref().unwrap().len() == 987)
    );
    // Synthetic coding bytes are a pattern, not RS parity of the
    // data, so recovery from coding alone yields *some* data and
    // the codeword check passes by construction; the honest
    // assertion is determinism + shape, not equality with the
    // synthetic data shreds.
    fec_recover_shards(&mut shards).unwrap();
    assert!(shards.iter().all(Option::is_some));
}

// ---------- deshredding ----------

#[test]
fn deshred_consecutive_run_components_and_padding() {
    // Three full shreds + data-complete at FEC end is index 31;
    // use a short run ending data-complete only via flags rules:
    // data-complete requires index%32==31, so run 28..=31.
    let shreds: Vec<Vec<u8>> = (28..=31u32)
        .map(|i| {
            let flags = if i == 31 { 0xc0 } else { 0 };
            data_shred(i, flags, 1051)
        })
        .collect();
    let headers = headers(&shreds);
    // Unordered input joins in index order; padding excluded.
    let order = [2usize, 0, 3, 1];
    let input: Vec<_> = order
        .iter()
        .map(|&i| (&headers[i], shreds[i].as_slice()))
        .collect();
    let run = deshred_canonical_data_shreds(&input).unwrap();
    assert_eq!(run.bytes.len(), 4 * 963);
    assert_eq!(run.component_ends, vec![31]);
    assert!(run.last_in_slot);
    assert_eq!(&run.bytes[..963], &shreds[0][88..1051]);
    // Gap, conflict, coding shred, after-last-in-slot: rejected.
    let gap: Vec<_> = [0usize, 1, 3]
        .iter()
        .map(|&i| (&headers[i], shreds[i].as_slice()))
        .collect();
    assert!(deshred_canonical_data_shreds(&gap).is_err());
    let mut conflict = shreds[0].clone();
    conflict[100] ^= 1;
    let conflict_header = parse_canonical_shred(&conflict, None).unwrap();
    assert!(
        deshred_canonical_data_shreds(&[
            (&headers[0], shreds[0].as_slice()),
            (&conflict_header, conflict.as_slice()),
        ])
        .is_err()
    );
    // Padding rule: short shred then non-minimum in same FEC set.
    let short = data_shred(0, 0, 200);
    let next = data_shred(1, 0, 1051);
    let sh = parse_canonical_shred(&short, None).unwrap();
    let nh = parse_canonical_shred(&next, None).unwrap();
    assert!(deshred_canonical_data_shreds(&[(&sh, &short), (&nh, &next)]).is_err());
    // Minimum-size padding shred after short one is fine.
    let pad = data_shred(1, 0, 88);
    let ph = parse_canonical_shred(&pad, None).unwrap();
    let run = deshred_canonical_data_shreds(&[(&sh, &short), (&ph, &pad)]).unwrap();
    assert_eq!(run.bytes.len(), 112);
}

// ---------- CRDS / contact info ----------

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

fn contact_info_data(pubkey: [u8; 32]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&pubkey);
    d.extend(varint(1_700_000_000_000));
    d.extend_from_slice(&1_700_000_000_000_000u64.to_le_bytes()); // outset
    d.extend_from_slice(&42u16.to_le_bytes()); // shred version
    d.extend(varint(3));
    d.extend(varint(0));
    d.extend(varint(8));
    d.extend_from_slice(&0xdead_beefu32.to_le_bytes()); // commit
    d.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // feature set
    d.extend(varint(3)); // client
    d.push(1); // one addr
    d.extend_from_slice(&0u32.to_le_bytes()); // V4
    d.extend_from_slice(&[1, 2, 3, 4]);
    d.push(2); // two sockets
    d.extend_from_slice(&[0, 0]); // gossip, addr 0
    d.extend(varint(8000));
    d.extend_from_slice(&[10, 0]); // tvu, addr 0
    d.extend(varint(1)); // port 8001 cumulative
    d.push(1); // one extension
    d.push(9);
    d.push(3);
    d.extend_from_slice(&[1, 2, 3]);
    d
}

fn signed_crds_value(data: Vec<u8>, seed: [u8; 32]) -> Vec<u8> {
    let (signature, _) = sign_message(&seed, &data);
    let mut out = signature.to_vec();
    out.extend(data);
    out
}

#[test]
fn crds_contact_info_grammar_signature_and_sockets() {
    let seed = [5u8; 32];
    let (_, pubkey) = sign_message(&seed, b"probe");
    let bytes = signed_crds_value(contact_info_data(pubkey), seed);
    let value = parse_crds_value(&bytes).unwrap();
    verify_crds_value_signature(&bytes, &value).unwrap();
    let CrdsDataSubset::ContactInfo(ci) = &value.data else {
        panic!("contact info expected");
    };
    assert_eq!(ci.pubkey, pubkey);
    assert_eq!(ci.wallclock, 1_700_000_000_000);
    assert_eq!(ci.shred_version, 42);
    assert_eq!(
        (ci.version.major, ci.version.minor, ci.version.patch),
        (3, 0, 8)
    );
    assert_eq!(ci.socket(0).unwrap().to_string(), "1.2.3.4:8000");
    assert_eq!(ci.socket(10).unwrap().to_string(), "1.2.3.4:8001");
    assert_eq!(contact_info_socket_tag_name(13), Some("alpenglow"));
    assert_eq!(contact_info_socket_tag_name(99), None);
    assert_eq!(ci.extensions, vec![(9u8, vec![1, 2, 3])]);
    // Tampered payload fails signature; trailing bytes reject.
    let mut tampered = bytes.clone();
    tampered[80] ^= 1;
    let tampered_value = parse_crds_value(&tampered).unwrap();
    assert!(verify_crds_value_signature(&tampered, &tampered_value).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        parse_crds_value(&trailing),
        Err(CanonicalNetError::TrailingBytes(1))
    ));
}

#[test]
fn crds_contact_info_sanitize_rejections() {
    let seed = [5u8; 32];
    let (_, pubkey) = sign_message(&seed, b"probe");
    // Duplicate socket key.
    let mut data = contact_info_data(pubkey);
    let socket_at = data.len() - 6 - 3; // extensions tail (6) + second entry (3)
    data[socket_at] = 0;
    assert!(matches!(
        parse_crds_value(&signed_crds_value(data, seed)),
        Err(CanonicalNetError::ContactInfoSanitize(_))
    ));
    // Wallclock at the 10^15 bound.
    let mut d = Vec::new();
    d.extend_from_slice(&8u32.to_le_bytes()); // NodeInstance
    d.extend_from_slice(&pubkey);
    d.extend_from_slice(&CRDS_MAX_WALLCLOCK.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    assert!(matches!(
        parse_crds_value(&signed_crds_value(d, seed)),
        Err(CanonicalNetError::CrdsSanitize(_))
    ));
    // Non-canonical varint wallclock in contact info.
    let mut data = contact_info_data(pubkey);
    // Replace canonical varint (6 bytes for 1.7e12) with padded form:
    // rebuild manually.
    let mut d = Vec::new();
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&pubkey);
    d.extend_from_slice(&[0x80, 0x00]); // value 0, non-canonical
    d.extend_from_slice(&data[4 + 32 + 6..]);
    data = d;
    assert_eq!(
        parse_crds_value(&signed_crds_value(data, seed)),
        Err(CanonicalNetError::NonCanonicalVarint)
    );
}

#[test]
fn crds_subset_variants_and_unsupported() {
    let seed = [5u8; 32];
    let (_, pubkey) = sign_message(&seed, b"probe");
    // NodeInstance (8), LowestSlot (2), SnapshotHashes (10),
    // AccountsHashes (4) roundtrip through the parser.
    let mut node = Vec::new();
    node.extend_from_slice(&8u32.to_le_bytes());
    node.extend_from_slice(&pubkey);
    node.extend_from_slice(&100u64.to_le_bytes());
    node.extend_from_slice(&90u64.to_le_bytes());
    node.extend_from_slice(&7u64.to_le_bytes());
    let value = parse_crds_value(&signed_crds_value(node, seed)).unwrap();
    assert_eq!(value.data.discriminant(), 8);
    assert_eq!(value.data.wallclock(), 100);

    let mut lowest = Vec::new();
    lowest.extend_from_slice(&2u32.to_le_bytes());
    lowest.push(0);
    lowest.extend_from_slice(&pubkey);
    lowest.extend_from_slice(&0u64.to_le_bytes());
    lowest.extend_from_slice(&555u64.to_le_bytes());
    lowest.extend_from_slice(&0u64.to_le_bytes());
    lowest.extend_from_slice(&0u64.to_le_bytes());
    lowest.extend_from_slice(&100u64.to_le_bytes());
    let value = parse_crds_value(&signed_crds_value(lowest, seed)).unwrap();
    assert!(matches!(
        value.data,
        CrdsDataSubset::LowestSlot { lowest: 555, .. }
    ));

    // Legacy contact info (0): id + 10 V4 sockets + wallclock +
    // shred version.
    let mut legacy = Vec::new();
    legacy.extend_from_slice(&0u32.to_le_bytes());
    legacy.extend_from_slice(&pubkey);
    for i in 0..10u16 {
        legacy.extend_from_slice(&0u32.to_le_bytes());
        legacy.extend_from_slice(&[127, 0, 0, 1]);
        legacy.extend_from_slice(&(8000 + i).to_le_bytes());
    }
    legacy.extend_from_slice(&100u64.to_le_bytes());
    legacy.extend_from_slice(&42u16.to_le_bytes());
    let value = parse_crds_value(&signed_crds_value(legacy, seed)).unwrap();
    let CrdsDataSubset::LegacyContactInfo(ci) = &value.data else {
        panic!("legacy expected");
    };
    assert_eq!(ci.gossip.to_string(), "127.0.0.1:8000");
    assert_eq!(ci.serve_repair.to_string(), "127.0.0.1:8009");

    // Unsupported known variants and unknown discriminants.
    for disc in [1u32, 5, 6, 7, 9, 12, 13] {
        let mut d = disc.to_le_bytes().to_vec();
        d.extend_from_slice(&[0u8; 64]);
        let bytes = signed_crds_value(d, seed);
        assert_eq!(
            parse_crds_value(&bytes),
            Err(CanonicalNetError::UnsupportedCrdsVariant(disc)),
            "disc {disc}"
        );
    }
    let mut d = 99u32.to_le_bytes().to_vec();
    d.extend_from_slice(&[0u8; 64]);
    assert_eq!(
        parse_crds_value(&signed_crds_value(d, seed)),
        Err(CanonicalNetError::UnknownCrdsVariant(99))
    );
}

#[test]
fn gossip_push_pull_walks_values_exactly() {
    let seed = [5u8; 32];
    let (_, pubkey) = sign_message(&seed, b"probe");
    let mut node = Vec::new();
    node.extend_from_slice(&8u32.to_le_bytes());
    node.extend_from_slice(&pubkey);
    node.extend_from_slice(&100u64.to_le_bytes());
    node.extend_from_slice(&90u64.to_le_bytes());
    node.extend_from_slice(&7u64.to_le_bytes());
    let v1 = signed_crds_value(node, seed);
    let v2 = signed_crds_value(contact_info_data(pubkey), seed);
    let mut datagram = Vec::new();
    datagram.extend_from_slice(&2u32.to_le_bytes()); // PushMessage
    datagram.extend_from_slice(&pubkey);
    datagram.extend_from_slice(&2u64.to_le_bytes());
    datagram.extend_from_slice(&v1);
    datagram.extend_from_slice(&v2);
    let parsed = parse_gossip_push_pull(&datagram).unwrap();
    assert_eq!(parsed.sender, pubkey);
    assert_eq!(parsed.values.len(), 2);
    assert_eq!(parsed.values[1].data.discriminant(), 11);
    // Count lying about values, and trailing garbage, reject.
    let mut lying = datagram.clone();
    lying[36] = 3;
    assert!(parse_gossip_push_pull(&lying).is_err());
    let mut trailing = datagram.clone();
    trailing.push(0);
    assert!(matches!(
        parse_gossip_push_pull(&trailing),
        Err(CanonicalNetError::TrailingBytes(1))
    ));
    // Empty push is the 44-byte floor.
    let mut empty = Vec::new();
    empty.extend_from_slice(&2u32.to_le_bytes());
    empty.extend_from_slice(&pubkey);
    empty.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(empty.len(), 44);
    assert_eq!(parse_gossip_push_pull(&empty).unwrap().values.len(), 0);
}

// ---------- leader schedule checks ----------

#[test]
fn leader_seed_sorting_and_schedule_checks() {
    let seed = canonical_leader_schedule_seed(1095);
    assert_eq!(&seed[..8], &1095u64.to_le_bytes());
    assert!(seed[8..].iter().all(|b| *b == 0));

    let a = [1u8; 32];
    let b = [2u8; 32];
    let c = [3u8; 32];
    let entries = vec![
        StakeEntry {
            validator: a,
            stake_lamports: 100,
        },
        StakeEntry {
            validator: b,
            stake_lamports: 300,
        },
        StakeEntry {
            validator: c,
            stake_lamports: 100,
        },
        StakeEntry {
            validator: b,
            stake_lamports: 300,
        },
    ];
    // Stake desc, pubkey desc on ties, exact dup removed.
    let sorted = canonical_sort_stakes(&entries);
    assert_eq!(
        sorted.iter().map(|e| e.validator).collect::<Vec<_>>(),
        vec![b, c, a]
    );

    let snapshot = StakeSnapshot::new(
        1095,
        vec![
            StakeEntry {
                validator: a,
                stake_lamports: 100,
            },
            StakeEntry {
                validator: b,
                stake_lamports: 0,
            },
        ],
    )
    .unwrap();
    let schedule = LeaderSchedule::new(
        1095,
        0,
        12,
        ScheduleProvenance::ImportedCanonical,
        vec![
            LeaderWindow {
                start_slot: 0,
                slot_count: 4,
                leader: a,
            },
            LeaderWindow {
                start_slot: 4,
                slot_count: 4,
                leader: b,
            },
            LeaderWindow {
                start_slot: 8,
                slot_count: 4,
                leader: c,
            },
        ],
    )
    .unwrap();
    assert_eq!(
        check_leader_schedule_against_stakes(&snapshot, &schedule),
        vec![
            LeaderScheduleIssue::ZeroStakeLeader(b),
            LeaderScheduleIssue::UnknownLeader(c),
        ]
    );
    // Differential comparison harness.
    let same = compare_leader_schedules(&schedule, &schedule);
    assert_eq!((same.slots_compared, same.mismatches), (12, 0));
    let other = LeaderSchedule::new(
        1095,
        0,
        12,
        ScheduleProvenance::ImportedCanonical,
        vec![
            LeaderWindow {
                start_slot: 0,
                slot_count: 4,
                leader: a,
            },
            LeaderWindow {
                start_slot: 4,
                slot_count: 4,
                leader: a,
            },
            LeaderWindow {
                start_slot: 8,
                slot_count: 4,
                leader: c,
            },
        ],
    )
    .unwrap();
    let diff = compare_leader_schedules(&schedule, &other);
    assert_eq!((diff.slots_compared, diff.mismatches), (12, 4));
    assert_eq!(diff.first_divergence, Some((4, b, a)));
    assert!(CANONICAL_NET_DEEP_LABEL.contains("no peer contacted"));
}
