#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Reference-vector tests for the networking/consensus model.
//!
//! Provenance, exactly: every vector below is *derived from cited
//! specification text* (SIMD-0326, SIMD-0504, SIMD-0317) or from
//! published Agave crate source (`solana-ledger` 2.2.7
//! `shred/merkle.rs`, `solana-gossip` 2.2.1 `protocol.rs`,
//! `solana-turbine` 4.2.2 `cluster_nodes.rs`, via docs.rs), checked
//! 2026-12-16. The Merkle known answers were computed independently
//! of this crate (Python `hashlib`, domain strings from Agave
//! source) over synthetic datagrams built in this file.
//!
//! What this is NOT: no vector was captured from a running Agave or
//! Firedancer client, no reference client was executed, and no peer
//! was contacted. Passing proves agreement with the cited text on
//! these vectors only — not canonical wire compatibility, which
//! still needs differential proof against a pinned reference client
//! (see `docs/ARCHITECTURE.md`).

use shc_core::consensus_model::{
    ALPENGLOW_MODEL_LABEL, AlpenglowCertificateKind, AlpenglowFinalityModel, AlpenglowVote,
    AlpenglowVoteKind, BlockRoot, StakeEntry, StakeSnapshot, evaluate_alpenglow_certificates,
    sim_validator,
};
use shc_core::hash::sha256;
use shc_core::net_runtime::{
    CANONICAL_NET_LABEL, CanonicalShredError, GossipMessageKind, NET_SIMULATION_LABEL,
    TURBINE_DATA_PLANE_FANOUT, canonical_shred_merkle_root, classify_gossip_datagram,
    parse_canonical_shred, turbine_children, turbine_layer_sizes, validate_canonical_fec_set,
};

const SLOT: u64 = 1_000;
const VERSION: u16 = 42;

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

/// Minimal chained/resigned data shred with caller-chosen fields.
/// Payload bytes are a fixed pattern; only header fields matter for
/// the structural vectors.
fn data_shred(
    resigned: bool,
    slot: u64,
    index: u32,
    fec_set_index: u32,
    parent_offset: u16,
    flags: u8,
    size: u16,
) -> Vec<u8> {
    let mut d: Vec<u8> = (0..1203).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    d[64] = if resigned { 0xb6 } else { 0x96 };
    d[65..73].copy_from_slice(&slot.to_le_bytes());
    d[73..77].copy_from_slice(&index.to_le_bytes());
    d[77..79].copy_from_slice(&VERSION.to_le_bytes());
    d[79..83].copy_from_slice(&fec_set_index.to_le_bytes());
    d[83..85].copy_from_slice(&parent_offset.to_le_bytes());
    d[85] = flags;
    d[86..88].copy_from_slice(&size.to_le_bytes());
    d
}

fn coding_shred(resigned: bool, index: u32, fec_set_index: u32, position: u16) -> Vec<u8> {
    let mut d: Vec<u8> = (0..1228).map(|i| ((i * 5 + 1) % 256) as u8).collect();
    d[64] = if resigned { 0x76 } else { 0x66 };
    d[65..73].copy_from_slice(&SLOT.to_le_bytes());
    d[73..77].copy_from_slice(&index.to_le_bytes());
    d[77..79].copy_from_slice(&VERSION.to_le_bytes());
    d[79..83].copy_from_slice(&fec_set_index.to_le_bytes());
    d[83..85].copy_from_slice(&32u16.to_le_bytes());
    d[85..87].copy_from_slice(&32u16.to_le_bytes());
    d[87..89].copy_from_slice(&position.to_le_bytes());
    d
}

/// Known answers: Agave `solana-ledger` 2.2.7 `shred/merkle.rs`
/// defines leaf prefix `\x00SOLANA_MERKLE_SHREDS_LEAF`, node prefix
/// `\x01SOLANA_MERKLE_SHREDS_NODE`, 20-byte proof entries, leaf
/// material `datagram[64..proof_offset]`, data payload 1203 bytes.
/// Roots below were computed with Python hashlib from those rules,
/// not by this crate.
#[test]
fn merkle_root_known_answer_vectors() {
    // Chained data, index 35 in FEC set 32 => leaf 3, proof at 1083.
    let d = data_shred(false, SLOT, 35, 32, 1, 0, 1051);
    let header = parse_canonical_shred(&d, Some(VERSION)).unwrap();
    assert_eq!(header.leaf_index(), 3);
    assert_eq!(header.payload_capacity(), 963);
    assert_eq!(header.erasure_shard_range(), 64..1051);
    assert_eq!(header.chained_root_range(), 1051..1083);
    assert_eq!(header.proof_range(), 1083..1203);
    assert_eq!(header.trailer_range(), None);
    assert_eq!(
        canonical_shred_merkle_root(&header, &d).unwrap(),
        hex32("019a693d1290c78414c761aab0f7af8a218e9a226799becc305c222b1e6cf069")
    );

    // Chained coding, position 5 => leaf 32 + 5 = 37, proof at 1108.
    let c = coding_shred(false, 37, 32, 5);
    let header = parse_canonical_shred(&c, Some(VERSION)).unwrap();
    assert_eq!(header.leaf_index(), 37);
    assert_eq!(header.erasure_shard_range(), 89..1076);
    assert_eq!(header.chained_root_range(), 1076..1108);
    assert_eq!(header.proof_range(), 1108..1228);
    assert_eq!(
        canonical_shred_merkle_root(&header, &c).unwrap(),
        hex32("d671bf0771c0923b082a7c26b8bb7948e6a149d7443e46116d5a5ca4dc612ada")
    );

    // Chained-resigned data: 64-byte retransmitter trailer eats
    // payload; size max drops 1051 -> 987 (SIMD-0504 check 12).
    let r = data_shred(true, SLOT, 35, 32, 1, 0, 987);
    let header = parse_canonical_shred(&r, Some(VERSION)).unwrap();
    assert_eq!(header.payload_capacity(), 899);
    assert_eq!(header.erasure_shard_range(), 64..987);
    assert_eq!(header.chained_root_range(), 987..1019);
    assert_eq!(header.proof_range(), 1019..1139);
    assert_eq!(header.trailer_range(), Some(1139..1203));
    assert_eq!(
        canonical_shred_merkle_root(&header, &r).unwrap(),
        hex32("05d94862d75ea872ee0fe04d09d9de9a0522d29389a8c1f79136bc3dc83758d3")
    );
}

/// SIMD-0504 family-1 boundary vectors (proposal text, mirror
/// checked 2026-12-16): each check at its exact edge, both sides.
#[test]
fn simd0504_family1_boundary_vectors() {
    let ok = |d: &[u8]| parse_canonical_shred(d, Some(VERSION)).is_ok();
    let err = |d: &[u8]| parse_canonical_shred(d, Some(VERSION)).unwrap_err();

    // Checks 2-5: last legal FEC set is [32736, 32768).
    assert!(ok(&data_shred(false, SLOT, 32_767, 32_736, 1, 0xc0, 1051)));
    assert_eq!(
        err(&data_shred(false, SLOT, 32_768, 32_736, 1, 0, 1051)),
        CanonicalShredError::IndexTooLarge(32_768)
    );
    // Adversarial fec_set_index near u32::MAX must reject, not
    // overflow-panic on `fec_set_index + 32`.
    assert!(matches!(
        err(&data_shred(
            false,
            SLOT,
            u32::MAX,
            4_294_967_264,
            1,
            0,
            1051
        )),
        CanonicalShredError::IndexTooLarge(_) | CanonicalShredError::FecSetIndexMismatch { .. }
    ));
    assert!(matches!(
        err(&data_shred(false, SLOT, 100, 4_294_967_264, 1, 0, 1051)),
        CanonicalShredError::FecSetIndexMismatch { .. }
    ));

    // Checks 8-9: tick bits (low 6) free; 0x40/0xc0 only at index%32==31.
    assert!(ok(&data_shred(false, SLOT, 32, 32, 1, 0x3f, 1051)));
    assert!(ok(&data_shred(false, SLOT, 63, 32, 1, 0x40, 1051)));
    assert!(ok(&data_shred(false, SLOT, 63, 32, 1, 0xc0, 1051)));
    assert!(ok(&data_shred(false, SLOT, 63, 32, 1, 0xff, 1051)));
    assert_eq!(
        err(&data_shred(false, SLOT, 63, 32, 1, 0x80, 1051)),
        CanonicalShredError::InvalidDataFlags(0x80)
    );

    // Checks 10-11: parent_offset <= slot; slot 0 requires 0,
    // every other slot requires nonzero. parent_offset == slot
    // (parent is slot 0) is legal.
    assert!(ok(&data_shred(false, 5, 0, 0, 5, 0, 1051)));
    assert!(matches!(
        err(&data_shred(false, 5, 0, 0, 6, 0, 1051)),
        CanonicalShredError::InvalidParentOffset { .. }
    ));
    assert!(ok(&data_shred(false, 0, 0, 0, 0, 0, 1051)));
    assert!(matches!(
        err(&data_shred(false, 0, 0, 0, 1, 0, 1051)),
        CanonicalShredError::InvalidParentOffset { .. }
    ));

    // Check 12: size edges, chained 88..=1051, resigned 88..=987.
    for (resigned, max) in [(false, 1051u16), (true, 987)] {
        assert!(ok(&data_shred(resigned, SLOT, 0, 0, 1, 0, 88)));
        assert!(ok(&data_shred(resigned, SLOT, 0, 0, 1, 0, max)));
        assert!(matches!(
            err(&data_shred(resigned, SLOT, 0, 0, 1, 0, 87)),
            CanonicalShredError::InvalidDataSize { .. }
        ));
        assert!(matches!(
            err(&data_shred(resigned, SLOT, 0, 0, 1, 0, max + 1)),
            CanonicalShredError::InvalidDataSize { .. }
        ));
    }

    // Checks 13-16: coding position edges.
    assert!(ok(&coding_shred(false, 63, 32, 31)));
    assert!(matches!(
        err(&coding_shred(false, 63, 32, 32)),
        CanonicalShredError::InvalidCodingHeader { .. }
    ));
    assert!(matches!(
        err(&coding_shred(false, 32, 32, 1)),
        CanonicalShredError::InvalidCodingHeader { .. }
    ));
}

/// A header must describe the datagram it is paired with. Mismatched
/// or hand-crafted headers are errors, never panics or silently
/// wrong roots.
#[test]
fn merkle_root_rejects_mismatched_header() {
    let chained = data_shred(false, SLOT, 35, 32, 1, 0, 1051);
    let resigned = data_shred(true, SLOT, 35, 32, 1, 0, 987);
    let header = parse_canonical_shred(&chained, Some(VERSION)).unwrap();
    // Same length, different variant family: proof offsets differ.
    assert!(canonical_shred_merkle_root(&header, &resigned).is_err());
    // Hand-crafted header fields (pub struct) must not panic.
    let mut crafted = header.clone();
    crafted.datagram_len = 10;
    assert!(canonical_shred_merkle_root(&crafted, &chained[..10]).is_err());
    let mut crafted = header;
    crafted.index = 36;
    assert!(canonical_shred_merkle_root(&crafted, &chained).is_err());
}

/// Builds a full synthetic 32+32 FEC set (same construction as
/// `net_consensus_compat.rs`, unsigned: signature bytes are zero,
/// which family-2 consistency does not inspect).
fn build_fec_set(resigned: bool) -> Vec<Vec<u8>> {
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    for i in 0..32u32 {
        let size = if resigned { 987 } else { 1051 };
        let flags = if i == 31 { 0xc0 } else { 0 };
        shreds.push(data_shred(resigned, SLOT, i, 0, 1, flags, size));
    }
    for i in 0..32u32 {
        shreds.push(coding_shred(resigned, i, 0, i as u16));
    }
    for d in &mut shreds {
        let header = parse_canonical_shred(d, Some(VERSION)).unwrap();
        let range = header.chained_root_range();
        d[range].copy_from_slice(&[7u8; 32]);
    }
    let leaf = |d: &[u8]| -> [u8; 32] {
        let header = parse_canonical_shred(d, Some(VERSION)).unwrap();
        let mut input = vec![0x00];
        input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_LEAF");
        input.extend_from_slice(&d[64..header.proof_range().start]);
        sha256(&input)
    };
    let node = |l: &[u8; 32], r: &[u8; 32]| -> [u8; 32] {
        let mut input = vec![0x01];
        input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_NODE");
        input.extend_from_slice(&l[..20]);
        input.extend_from_slice(&r[..20]);
        sha256(&input)
    };
    let mut levels: Vec<Vec<[u8; 32]>> = vec![shreds.iter().map(|d| leaf(d)).collect()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        levels.push(
            prev.chunks(2)
                .map(|p| node(&p[0], p.get(1).unwrap_or(&p[0])))
                .collect(),
        );
    }
    for (index, d) in shreds.iter_mut().enumerate() {
        let header = parse_canonical_shred(d, Some(VERSION)).unwrap();
        let proof = header.proof_range();
        let mut position = index;
        for (depth, level) in levels[..levels.len() - 1].iter().enumerate() {
            let at = proof.start + depth * 20;
            d[at..at + 20].copy_from_slice(&level[position ^ 1][..20]);
            position /= 2;
        }
    }
    shreds
}

fn validate(shreds: &[Vec<u8>]) -> Result<[u8; 32], CanonicalShredError> {
    let headers: Vec<_> = shreds
        .iter()
        .map(|d| parse_canonical_shred(d, Some(VERSION)).unwrap())
        .collect();
    let refs: Vec<_> = headers
        .iter()
        .zip(shreds.iter())
        .map(|(h, d)| (h, d.as_slice()))
        .collect();
    validate_canonical_fec_set(&refs)
}

/// SIMD-0504 family-2 vectors: same variant family across the set,
/// different-but-valid signatures tolerated, and the exact scope of
/// this validator (consistency of the shreds given — a partial set
/// passing is NOT proof of a complete 32+32 set).
#[test]
fn fec_set_family2_reference_vectors() {
    let chained = build_fec_set(false);
    let resigned = build_fec_set(true);
    assert!(validate(&chained).is_ok());
    assert!(validate(&resigned).is_ok());

    // Mixed chained + chained-resigned members: erasure shard
    // lengths differ (987 vs 923), so no single Reed-Solomon
    // codeword contains both. Rejected as a variant-family
    // disagreement (family-2 check 2, "same shred type", read as
    // same variant family — data+coding must coexist in one set,
    // so it cannot mean data-vs-coding).
    let mut mixed = chained.clone();
    mixed[40] = resigned[40].clone();
    assert_eq!(
        validate(&mixed),
        Err(CanonicalShredError::FecSetInconsistent(
            "variant family disagreement"
        ))
    );

    // SIMD-0504 note: different valid signatures for the same
    // Merkle root must be processable. Signature bytes are outside
    // the leaf material, so consistency is unaffected; leader
    // signature validity is a separate per-shred check.
    let mut resigned_sigs = chained.clone();
    for (i, d) in resigned_sigs.iter_mut().enumerate() {
        d[..64].copy_from_slice(&[i as u8; 64]);
    }
    assert_eq!(validate(&resigned_sigs), validate(&chained));

    // Scope label, pinned: a partial subset is consistency-checked
    // only. This must never be read as "complete FEC set" or
    // SIMD-0317 32+32 completeness.
    assert!(validate(&chained[..10]).is_ok());
    assert!(validate(&chained[32..]).is_ok());
}

/// Gossip framing vectors from Agave `solana-gossip` 2.2.1
/// `protocol.rs`: `Protocol` enum order fixes discriminants 0..=5;
/// bincode layout gives exact/minimum lengths — Push/PullResponse
/// empty = 4 + 32 (pubkey) + 8 (vec len) = 44 (the source's
/// `PUSH_MESSAGE_MAX_PAYLOAD_SIZE = PACKET_DATA_SIZE - 44` confirms
/// it); Prune = 4 + 32 + PruneData(32 + 8 + 32*n + 64 + 32 + 8);
/// Ping/Pong = 4 + 128 (from[32] + token[32] + signature[64]).
/// Payload contents remain unexamined by the classifier.
#[test]
fn gossip_framing_reference_vectors() {
    let datagram = |disc: u32, len: usize| {
        let mut d = vec![0u8; len];
        d[..4].copy_from_slice(&disc.to_le_bytes());
        d
    };
    // Push / PullResponse: 43 too short, 44 = empty vec, a vec
    // count that cannot fit is framing-invalid.
    for disc in [1u32, 2] {
        assert!(classify_gossip_datagram(&datagram(disc, 43)).is_err());
        let kind = classify_gossip_datagram(&datagram(disc, 44)).unwrap();
        assert_eq!(
            kind,
            if disc == 1 {
                GossipMessageKind::PullResponse
            } else {
                GossipMessageKind::PushMessage
            }
        );
        let mut lying = datagram(disc, 44);
        lying[36..44].copy_from_slice(&1u64.to_le_bytes());
        assert!(classify_gossip_datagram(&lying).is_err());
        let mut one_value = datagram(disc, 44 + 68);
        one_value[36..44].copy_from_slice(&1u64.to_le_bytes());
        assert!(classify_gossip_datagram(&one_value).is_ok());
    }
    // Prune: exact length 180 + 32 * prunes count (count at 68).
    assert!(classify_gossip_datagram(&datagram(3, 179)).is_err());
    assert_eq!(
        classify_gossip_datagram(&datagram(3, 180)).unwrap(),
        GossipMessageKind::PruneMessage
    );
    let mut prune2 = datagram(3, 180 + 64);
    prune2[68..76].copy_from_slice(&2u64.to_le_bytes());
    assert!(classify_gossip_datagram(&prune2).is_ok());
    let mut prune_lying = datagram(3, 180);
    prune_lying[68..76].copy_from_slice(&2u64.to_le_bytes());
    assert!(classify_gossip_datagram(&prune_lying).is_err());
    // Ping/Pong exact 132.
    for disc in [4u32, 5] {
        assert!(classify_gossip_datagram(&datagram(disc, 131)).is_err());
        assert!(classify_gossip_datagram(&datagram(disc, 132)).is_ok());
        assert!(classify_gossip_datagram(&datagram(disc, 133)).is_err());
    }
    // PullRequest floor: discriminant + CrdsFilter + one CrdsValue
    // cannot fit in a handful of bytes (secondary-spec encoding:
    // filter >= 37, value >= 68, total >= 109).
    assert!(classify_gossip_datagram(&datagram(0, 108)).is_err());
    assert_eq!(
        classify_gossip_datagram(&datagram(0, 109)).unwrap(),
        GossipMessageKind::PullRequest
    );
    // Discriminant is u32 LE: 0x01000000 is not PullResponse.
    let mut be = datagram(0, 200);
    be[3] = 1;
    assert!(classify_gossip_datagram(&be).is_err());
}

/// Turbine vectors: `DATA_PLANE_FANOUT = 200` and layer layout
/// root [0], layer 1 [1..=fanout], layer 2 neighborhoods of fanout
/// (Agave `solana-turbine` 4.2.2 `cluster_nodes.rs`). The peer
/// ordering (stake-weighted per-shred shuffle) is NOT reproduced;
/// these vectors cover indexing arithmetic over a caller ordering.
#[test]
fn turbine_fanout_reference_vectors() {
    assert_eq!(TURBINE_DATA_PLANE_FANOUT, 200);
    // 2,000 ordered peers (leader already excluded by caller).
    assert_eq!(
        turbine_layer_sizes(2_000, TURBINE_DATA_PLANE_FANOUT),
        vec![1, 200, 1_799]
    );
    assert_eq!(
        turbine_children(2_000, TURBINE_DATA_PLANE_FANOUT, 0),
        (1..=200).collect::<Vec<_>>()
    );
    // First layer-1 node owns the first layer-2 neighborhood.
    assert_eq!(
        turbine_children(2_000, TURBINE_DATA_PLANE_FANOUT, 1),
        (201..=400).collect::<Vec<_>>()
    );
    // Layer-1 node 200's neighborhood starts past the peer list:
    // empty, exactly as the Agave block layout implies.
    assert!(turbine_children(2_000, TURBINE_DATA_PLANE_FANOUT, 200).is_empty());
}

fn snapshot(stakes: &[u64]) -> StakeSnapshot {
    StakeSnapshot::new(
        7,
        stakes
            .iter()
            .enumerate()
            .map(|(i, stake)| StakeEntry {
                validator: sim_validator(i as u64 + 1),
                stake_lamports: *stake,
            })
            .collect(),
    )
    .unwrap()
}

fn vote(n: u64, kind: AlpenglowVoteKind, root: Option<BlockRoot>) -> AlpenglowVote {
    AlpenglowVote {
        validator: sim_validator(n),
        slot: SLOT,
        kind,
        root,
    }
}

/// SIMD-0326 certificate table, one isolated vector per type plus
/// exact-boundary arithmetic where total stake does not divide by
/// 100 (thresholds are `>= 60%` / `>= 80%` of total stake).
#[test]
fn alpenglow_certificate_table_vectors() {
    let root: BlockRoot = [3u8; 32];
    // Total 100: 59 / 60 / 79 / 80 boundaries per certificate.
    let snap = snapshot(&[59, 1, 19, 1, 20]);
    let notarize = |ns: &[u64]| {
        let votes: Vec<_> = ns
            .iter()
            .map(|n| vote(*n, AlpenglowVoteKind::Notarize, Some(root)))
            .collect();
        evaluate_alpenglow_certificates(&snap, SLOT, root, &votes).unwrap()
    };
    let r = notarize(&[1]); // 59%
    assert!(r.certificates_met.is_empty());
    assert_eq!(r.outcome, AlpenglowFinalityModel::Undecided);
    let r = notarize(&[1, 2]); // exactly 60%
    assert_eq!(
        r.certificates_met,
        vec![
            AlpenglowCertificateKind::Notarization,
            AlpenglowCertificateKind::NotarFallback
        ]
    );
    assert_eq!(r.outcome, AlpenglowFinalityModel::Undecided);
    let r = notarize(&[1, 3, 4]); // 79%: notarization, not fast
    assert!(
        !r.certificates_met
            .contains(&AlpenglowCertificateKind::FastFinalization)
    );
    let r = notarize(&[1, 2, 5]); // exactly 80%
    assert!(
        r.certificates_met
            .contains(&AlpenglowCertificateKind::FastFinalization)
    );
    assert_eq!(r.outcome, AlpenglowFinalityModel::FastThresholdMet);

    // Finalization is gated on Notarization; 60% finalize
    // with no notarize lists no certificate and does not decide.
    let votes = [
        vote(1, AlpenglowVoteKind::Finalize, Some(root)),
        vote(2, AlpenglowVoteKind::Finalize, Some(root)),
    ];
    let r = evaluate_alpenglow_certificates(&snap, SLOT, root, &votes).unwrap();
    assert!(r.certificates_met.is_empty());
    assert_eq!(r.finalize_stake, 60);
    assert_eq!(r.outcome, AlpenglowFinalityModel::Undecided);

    // Non-dividing totals: total 3 => 60% needs 2, 80% needs 3.
    let snap3 = snapshot(&[1, 1, 1]);
    let votes = [vote(1, AlpenglowVoteKind::Skip, None)];
    let r = evaluate_alpenglow_certificates(&snap3, SLOT, root, &votes).unwrap();
    assert!(r.certificates_met.is_empty());
    let votes = [
        vote(1, AlpenglowVoteKind::Skip, None),
        vote(2, AlpenglowVoteKind::SkipFallback, None),
    ];
    let r = evaluate_alpenglow_certificates(&snap3, SLOT, root, &votes).unwrap();
    assert_eq!(r.certificates_met, vec![AlpenglowCertificateKind::Skip]);
    assert_eq!(r.outcome, AlpenglowFinalityModel::SkipThresholdMet);
    let votes = [
        vote(1, AlpenglowVoteKind::Notarize, Some(root)),
        vote(2, AlpenglowVoteKind::Notarize, Some(root)),
    ];
    let r = evaluate_alpenglow_certificates(&snap3, SLOT, root, &votes).unwrap();
    assert!(
        !r.certificates_met
            .contains(&AlpenglowCertificateKind::FastFinalization)
    );

    // Huge stakes: cross-multiplication stays exact (no float).
    let snap_big = snapshot(&[u64::MAX / 2, u64::MAX / 2, 2]);
    let votes = [
        vote(1, AlpenglowVoteKind::Notarize, Some(root)),
        vote(2, AlpenglowVoteKind::Notarize, Some(root)),
    ];
    let r = evaluate_alpenglow_certificates(&snap_big, SLOT, root, &votes).unwrap();
    assert_eq!(r.outcome, AlpenglowFinalityModel::FastThresholdMet);
}

/// Simulation vs canonical-shaped labelling, pinned exactly so a
/// future edit cannot quietly upgrade a claim.
#[test]
fn simulation_vs_canonical_labels_are_exact() {
    assert!(NET_SIMULATION_LABEL.contains("simulation only"));
    assert!(NET_SIMULATION_LABEL.contains("not Solana gossip/Turbine"));
    assert!(CANONICAL_NET_LABEL.contains("model only"));
    assert!(CANONICAL_NET_LABEL.contains("not proven Agave-compatible"));
    assert!(ALPENGLOW_MODEL_LABEL.contains("unauthenticated votes"));
    assert!(ALPENGLOW_MODEL_LABEL.contains("no BLS certificate verified"));
    assert!(ALPENGLOW_MODEL_LABEL.contains("not finality evidence"));
}
