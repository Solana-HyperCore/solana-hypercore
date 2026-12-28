#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Canonical networking/consensus compatibility subset tests.
//!
//! Everything here is local and synthetic: shreds are built in-test
//! to the chained-Merkle layout described in
//! `docs/ARCHITECTURE.md`, signed with a test key, and
//! checked against the structural model. Passing proves the model
//! is self-consistent and rejects the malformed shapes it claims
//! to; it does not prove Agave/Firedancer compatibility, which
//! needs differential tests against a pinned reference client.

use shc_core::auth::sign_message;
use shc_core::consensus_model::{
    AlpenglowCertificateKind, AlpenglowFinalityModel, AlpenglowVote, AlpenglowVoteKind, BlockRoot,
    ForkBlock, ForkTree, LeaderValidation, StakeEntry, StakeSnapshot, ValidatorId,
    decide_indirectly, evaluate_alpenglow_certificates, import_leader_schedule,
    sample_weighted_index_rejection, sim_validator, validate_leader_for_slot,
};
use shc_core::hash::sha256;
use shc_core::net_runtime::{
    CanonicalShredError, CanonicalShredKind, GossipMessageKind, canonical_shred_merkle_root,
    classify_gossip_datagram, parse_canonical_shred, turbine_children, turbine_layer_sizes,
    validate_canonical_fec_set, verify_canonical_shred_leader_signature,
};
use std::collections::BTreeMap;

const SLOT: u64 = 1_000;
const SHRED_VERSION: u16 = 42;

/// Builds a full synthetic 32+32 FEC set at `fec_set_index`, with
/// data `size` fields from `data_sizes` (32 entries), a Merkle tree
/// over the 64 shreds, and the leader signature over its root.
/// Returns (datagrams, merkle_root, leader_pubkey).
fn build_fec_set(
    fec_set_index: u32,
    resigned: bool,
    data_sizes: &[u16; 32],
) -> (Vec<Vec<u8>>, [u8; 32], [u8; 32]) {
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    for i in 0..32u32 {
        let mut d = vec![0u8; 1203];
        d[64] = if resigned { 0xb6 } else { 0x96 };
        d[65..73].copy_from_slice(&SLOT.to_le_bytes());
        d[73..77].copy_from_slice(&(fec_set_index + i).to_le_bytes());
        d[77..79].copy_from_slice(&SHRED_VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&fec_set_index.to_le_bytes());
        d[83..85].copy_from_slice(&1u16.to_le_bytes()); // parent_offset
        // Last data shred of the set is data-complete + last-in-slot.
        d[85] = if i == 31 { 0xc0 } else { 0 };
        d[86..88].copy_from_slice(&data_sizes[i as usize].to_le_bytes());
        for (j, byte) in d[88..1051].iter_mut().enumerate() {
            *byte = (i as u8).wrapping_add(j as u8);
        }
        shreds.push(d);
    }
    for i in 0..32u32 {
        let mut d = vec![0u8; 1228];
        d[64] = if resigned { 0x76 } else { 0x66 };
        d[65..73].copy_from_slice(&SLOT.to_le_bytes());
        d[73..77].copy_from_slice(&(fec_set_index + i).to_le_bytes());
        d[77..79].copy_from_slice(&SHRED_VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&fec_set_index.to_le_bytes());
        d[83..85].copy_from_slice(&32u16.to_le_bytes());
        d[85..87].copy_from_slice(&32u16.to_le_bytes());
        d[87..89].copy_from_slice(&(i as u16).to_le_bytes());
        for (j, byte) in d[89..1076].iter_mut().enumerate() {
            *byte = 0xa5 ^ (i as u8).wrapping_add(j as u8);
        }
        shreds.push(d);
    }
    // Chained root field: fixed stand-in, same across the set.
    for d in &mut shreds {
        let header = parse_canonical_shred(d, Some(SHRED_VERSION)).unwrap();
        let range = header.chained_root_range();
        d[range].copy_from_slice(&[7u8; 32]);
    }
    // Merkle tree over leaves, then embed proofs.
    let leaf = |d: &[u8]| -> [u8; 32] {
        let header = parse_canonical_shred(d, Some(SHRED_VERSION)).unwrap();
        let proof_start = header.proof_range().start;
        let mut input = vec![0x00];
        input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_LEAF");
        input.extend_from_slice(&d[64..proof_start]);
        sha256(&input)
    };
    let node = |left: &[u8; 32], right: &[u8; 32]| -> [u8; 32] {
        let mut input = vec![0x01];
        input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_NODE");
        input.extend_from_slice(&left[..20]);
        input.extend_from_slice(&right[..20]);
        sha256(&input)
    };
    let mut levels: Vec<Vec<[u8; 32]>> = vec![shreds.iter().map(|d| leaf(d)).collect()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        levels.push(
            prev.chunks(2)
                .map(|pair| node(&pair[0], pair.get(1).unwrap_or(&pair[0])))
                .collect(),
        );
    }
    let root = levels.last().unwrap()[0];
    for (index, d) in shreds.iter_mut().enumerate() {
        let header = parse_canonical_shred(d, Some(SHRED_VERSION)).unwrap();
        let proof_range = header.proof_range();
        let mut position = index;
        for (depth, level) in levels[..levels.len() - 1].iter().enumerate() {
            let sibling = level[position ^ 1];
            let at = proof_range.start + depth * 20;
            d[at..at + 20].copy_from_slice(&sibling[..20]);
            position /= 2;
        }
    }
    let (signature, leader) = sign_message(&[9u8; 32], &root);
    for d in &mut shreds {
        d[..64].copy_from_slice(&signature);
    }
    (shreds, root, leader)
}

fn full_sizes() -> [u16; 32] {
    [1051; 32]
}

#[test]
fn canonical_fec_set_parses_roots_and_leader_signature() {
    for resigned in [false, true] {
        let sizes = if resigned { [987; 32] } else { full_sizes() };
        let (shreds, root, leader) = build_fec_set(64, resigned, &sizes);
        let mut parsed = Vec::new();
        for (i, datagram) in shreds.iter().enumerate() {
            let header = parse_canonical_shred(datagram, Some(SHRED_VERSION)).unwrap();
            assert_eq!(header.slot, SLOT);
            assert_eq!(header.fec_set_index, 64);
            assert_eq!(header.resigned, resigned);
            assert_eq!(header.leaf_index(), i as u32);
            if i < 32 {
                assert_eq!(header.kind, CanonicalShredKind::Data);
                assert_eq!(header.parent_slot(), Some(SLOT - 1));
                let ledger = header.ledger_data_range().unwrap();
                assert_eq!(ledger.start, 88);
                assert_eq!(ledger.end, sizes[i] as usize);
            } else {
                assert_eq!(header.kind, CanonicalShredKind::Coding);
                assert_eq!(header.coding_position, Some((i - 32) as u16));
            }
            // Erasure shard lengths agree across kinds per family.
            assert_eq!(
                header.erasure_shard_range().len(),
                if resigned { 923 } else { 987 }
            );
            assert_eq!(
                canonical_shred_merkle_root(&header, datagram).unwrap(),
                root
            );
            assert!(verify_canonical_shred_leader_signature(
                &header, &root, &leader
            ));
            // Wrong leader key never verifies.
            assert!(!verify_canonical_shred_leader_signature(
                &header,
                &root,
                &sim_validator(123)
            ));
            parsed.push(header);
        }
        let refs: Vec<_> = parsed
            .iter()
            .zip(shreds.iter())
            .map(|(h, d)| (h, d.as_slice()))
            .collect();
        assert_eq!(validate_canonical_fec_set(&refs).unwrap(), root);
        // One tampered payload byte breaks root reconstruction.
        let mut tampered = shreds[0].clone();
        tampered[100] ^= 1;
        let header = parse_canonical_shred(&tampered, Some(SHRED_VERSION)).unwrap();
        assert_ne!(
            canonical_shred_merkle_root(&header, &tampered).unwrap(),
            root
        );
        assert!(!verify_canonical_shred_leader_signature(
            &header,
            &canonical_shred_merkle_root(&header, &tampered).unwrap(),
            &leader
        ));
    }
}

#[test]
fn simd0504_structural_rejections() {
    let (shreds, _, _) = build_fec_set(0, false, &full_sizes());
    let data = &shreds[0];
    let coding = &shreds[32];
    let err = |d: &[u8]| parse_canonical_shred(d, Some(SHRED_VERSION)).unwrap_err();

    // Legacy / unchained / wrong-height variants rejected.
    for variant in [0xa5u8, 0x5a, 0x95, 0x86, 0x46] {
        let mut d = data.clone();
        d[64] = variant;
        assert_eq!(err(&d), CanonicalShredError::UnsupportedVariant(variant));
    }
    // Exact length enforced.
    assert!(matches!(
        err(&data[..1202]),
        CanonicalShredError::WrongLength { .. }
    ));
    let mut long = data.clone();
    long.push(0);
    assert!(matches!(
        err(&long),
        CanonicalShredError::WrongLength { .. }
    ));
    // Shred version gate.
    let mut d = data.clone();
    d[77..79].copy_from_slice(&43u16.to_le_bytes());
    assert!(matches!(
        err(&d),
        CanonicalShredError::ShredVersionMismatch { .. }
    ));
    // Index at cap, fec_set_index not multiple of 32, index outside set.
    let mut d = data.clone();
    d[73..77].copy_from_slice(&32_768u32.to_le_bytes());
    assert_eq!(err(&d), CanonicalShredError::IndexTooLarge(32_768));
    let mut d = data.clone();
    d[79..83].copy_from_slice(&16u32.to_le_bytes());
    assert!(matches!(
        err(&d),
        CanonicalShredError::FecSetIndexMismatch { .. }
    ));
    let mut d = data.clone();
    d[73..77].copy_from_slice(&32u32.to_le_bytes());
    assert!(matches!(
        err(&d),
        CanonicalShredError::FecSetIndexMismatch { .. }
    ));
    // Flags: 0x80 without 0x40; data-complete not at FEC end.
    let mut d = data.clone();
    d[85] = 0x80;
    assert_eq!(err(&d), CanonicalShredError::InvalidDataFlags(0x80));
    let mut d = data.clone();
    d[85] = 0x40;
    assert_eq!(err(&d), CanonicalShredError::DataCompleteNotAtFecEnd(0));
    // Parent offset: zero for nonzero slot; larger than slot.
    let mut d = data.clone();
    d[83..85].copy_from_slice(&0u16.to_le_bytes());
    assert!(matches!(
        err(&d),
        CanonicalShredError::InvalidParentOffset { .. }
    ));
    let mut d = data.clone();
    d[83..85].copy_from_slice(&1001u16.to_le_bytes());
    assert!(matches!(
        err(&d),
        CanonicalShredError::InvalidParentOffset { .. }
    ));
    // Size below header and above capacity.
    for size in [87u16, 1052] {
        let mut d = data.clone();
        d[86..88].copy_from_slice(&size.to_le_bytes());
        assert!(matches!(
            err(&d),
            CanonicalShredError::InvalidDataSize { .. }
        ));
    }
    // Coding header: counts and position.
    for (at, value) in [(83usize, 31u16), (85, 33), (87, 1)] {
        let mut d = coding.clone();
        d[at..at + 2].copy_from_slice(&value.to_le_bytes());
        assert!(matches!(
            err(&d),
            CanonicalShredError::InvalidCodingHeader { .. }
        ));
    }
}

#[test]
fn fec_set_consistency_rejections() {
    let (shreds, root, _) = build_fec_set(0, false, &full_sizes());
    let parse_all = |set: &[Vec<u8>]| {
        set.iter()
            .map(|d| parse_canonical_shred(d, Some(SHRED_VERSION)).unwrap())
            .collect::<Vec<_>>()
    };
    // Duplicate leaf position.
    let mut dup = shreds.clone();
    dup[1] = dup[0].clone();
    let headers = parse_all(&dup);
    let refs: Vec<_> = headers
        .iter()
        .zip(dup.iter())
        .map(|(h, d)| (h, d.as_slice()))
        .collect();
    assert!(matches!(
        validate_canonical_fec_set(&refs),
        Err(CanonicalShredError::FecSetInconsistent(_))
    ));
    // Shred from another FEC set mixed in (different root/chain).
    let (other, _, _) = build_fec_set(32, false, &full_sizes());
    let mut mixed = shreds.clone();
    mixed[40] = other[40].clone();
    let headers = parse_all(&mixed);
    let refs: Vec<_> = headers
        .iter()
        .zip(mixed.iter())
        .map(|(h, d)| (h, d.as_slice()))
        .collect();
    assert!(validate_canonical_fec_set(&refs).is_err());
    // Empty set.
    assert!(validate_canonical_fec_set(&[]).is_err());
    // Padding rule: a short data shred followed by a full one is
    // inconsistent; short-then-minimum with data-complete last is ok.
    let mut bad_sizes = full_sizes();
    bad_sizes[5] = 500;
    let (bad, _, _) = build_fec_set(0, false, &bad_sizes);
    let headers = parse_all(&bad);
    let refs: Vec<_> = headers
        .iter()
        .zip(bad.iter())
        .map(|(h, d)| (h, d.as_slice()))
        .collect();
    assert!(validate_canonical_fec_set(&refs).is_err());

    let mut ok_sizes = full_sizes();
    ok_sizes[30] = 500;
    ok_sizes[31] = 88;
    let (ok, ok_root, _) = build_fec_set(0, false, &ok_sizes);
    let headers = parse_all(&ok);
    let refs: Vec<_> = headers
        .iter()
        .zip(ok.iter())
        .map(|(h, d)| (h, d.as_slice()))
        .collect();
    assert_eq!(validate_canonical_fec_set(&refs).unwrap(), ok_root);
    assert_ne!(ok_root, root);
}

#[test]
fn gossip_datagram_classification() {
    let kinds = [
        GossipMessageKind::PullRequest,
        GossipMessageKind::PullResponse,
        GossipMessageKind::PushMessage,
        GossipMessageKind::PruneMessage,
        GossipMessageKind::PingMessage,
        GossipMessageKind::PongMessage,
    ];
    for (disc, kind) in kinds.iter().enumerate() {
        // Framing minima per kind (see reference-vector tests):
        // pull-request floor, push/pull-response empty vec, prune
        // base, ping/pong exact.
        let len = match disc {
            0 => 200,
            1 | 2 => 44,
            3 => 180,
            _ => 132,
        };
        let mut d = vec![0u8; len];
        d[..4].copy_from_slice(&(disc as u32).to_le_bytes());
        assert_eq!(classify_gossip_datagram(&d).unwrap(), *kind);
    }
    // Bad discriminant, oversized, truncated, wrong ping length.
    let mut d = vec![0u8; 64];
    d[..4].copy_from_slice(&6u32.to_le_bytes());
    assert!(classify_gossip_datagram(&d).is_err());
    assert!(classify_gossip_datagram(&vec![0u8; 1233]).is_err());
    assert!(classify_gossip_datagram(&[0u8; 3]).is_err());
    let mut ping = vec![0u8; 100];
    ping[..4].copy_from_slice(&4u32.to_le_bytes());
    assert!(classify_gossip_datagram(&ping).is_err());
}

#[test]
fn turbine_tree_indexing_model() {
    assert_eq!(turbine_layer_sizes(15, 3), vec![1, 3, 9, 2]);
    assert_eq!(turbine_layer_sizes(1, 200), vec![1]);
    assert_eq!(turbine_layer_sizes(0, 3), Vec::<usize>::new());
    assert_eq!(turbine_children(15, 3, 0), vec![1, 2, 3]);
    assert_eq!(turbine_children(15, 3, 1), vec![4, 5, 6]);
    assert_eq!(turbine_children(15, 3, 4), vec![13, 14]);
    assert!(turbine_children(15, 3, 14).is_empty());
    assert!(turbine_children(15, 3, 99).is_empty());
    // Every non-root peer is the child of exactly one parent, and no
    // parent exceeds fanout: the tree covers the cluster once.
    let mut seen = [0usize; 15];
    for index in 0..15 {
        let children = turbine_children(15, 3, index);
        assert!(children.len() <= 3);
        for child in children {
            seen[child] += 1;
        }
    }
    assert_eq!(seen[0], 0);
    assert!(seen[1..].iter().all(|&n| n == 1));
}

fn snapshot() -> StakeSnapshot {
    StakeSnapshot::new(
        7,
        [40u64, 20, 20, 20]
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

#[test]
fn alpenglow_certificate_thresholds() {
    let snap = snapshot();
    let root: BlockRoot = [3u8; 32];
    // 80% notarize (40+20+20): fast finalization in one round.
    let votes = [
        vote(1, AlpenglowVoteKind::Notarize, Some(root)),
        vote(2, AlpenglowVoteKind::Notarize, Some(root)),
        vote(3, AlpenglowVoteKind::Notarize, Some(root)),
        vote(3, AlpenglowVoteKind::Notarize, Some(root)), // duplicate
    ];
    let report = evaluate_alpenglow_certificates(&snap, SLOT, root, &votes).unwrap();
    assert_eq!(report.notarize_stake, 80);
    assert_eq!(report.duplicate_votes_ignored, 1);
    assert_eq!(report.outcome, AlpenglowFinalityModel::FastThresholdMet);
    assert!(
        report
            .certificates_met
            .contains(&AlpenglowCertificateKind::FastFinalization)
    );
    // 60% notarize + 60% finalize: slow path; 59-ish (40+20=60 exact
    // boundary) counts, 40 alone does not.
    let votes = [
        vote(1, AlpenglowVoteKind::Notarize, Some(root)),
        vote(2, AlpenglowVoteKind::Notarize, Some(root)),
        vote(1, AlpenglowVoteKind::Finalize, Some(root)),
        vote(2, AlpenglowVoteKind::Finalize, Some(root)),
    ];
    let report = evaluate_alpenglow_certificates(&snap, SLOT, root, &votes).unwrap();
    assert_eq!(report.outcome, AlpenglowFinalityModel::SlowThresholdMet);
    let votes = [vote(1, AlpenglowVoteKind::Notarize, Some(root))];
    let report = evaluate_alpenglow_certificates(&snap, SLOT, root, &votes).unwrap();
    assert_eq!(report.outcome, AlpenglowFinalityModel::Undecided);
    assert!(report.certificates_met.is_empty());
    // Skip union: 40 skip + 20 skip-fallback = 60% skip certificate,
    // with no double-count when a validator sends both.
    let votes = [
        vote(1, AlpenglowVoteKind::Skip, None),
        vote(1, AlpenglowVoteKind::SkipFallback, None),
        vote(2, AlpenglowVoteKind::SkipFallback, None),
    ];
    let report = evaluate_alpenglow_certificates(&snap, SLOT, root, &votes).unwrap();
    assert_eq!(report.skip_union_stake, 60);
    assert_eq!(report.outcome, AlpenglowFinalityModel::SkipThresholdMet);
    // Notar-fallback union reaches 60 without a notarization cert:
    // 40 notarize + 20 notarize-fallback.
    let votes = [
        vote(1, AlpenglowVoteKind::Notarize, Some(root)),
        vote(2, AlpenglowVoteKind::NotarizeFallback, Some(root)),
    ];
    let report = evaluate_alpenglow_certificates(&snap, SLOT, root, &votes).unwrap();
    assert_eq!(report.notar_fallback_union_stake, 60);
    assert!(
        report
            .certificates_met
            .contains(&AlpenglowCertificateKind::NotarFallback)
    );
    assert!(
        !report
            .certificates_met
            .contains(&AlpenglowCertificateKind::Notarization)
    );
    // Conflicting root stake is reported, never tallied; the
    // equivocating validator (notarize two roots) is flagged.
    let other: BlockRoot = [4u8; 32];
    let votes = [
        vote(1, AlpenglowVoteKind::Notarize, Some(root)),
        vote(1, AlpenglowVoteKind::Notarize, Some(other)),
        vote(2, AlpenglowVoteKind::Notarize, Some(other)),
    ];
    let report = evaluate_alpenglow_certificates(&snap, SLOT, root, &votes).unwrap();
    // Equivocator v1 excluded from every union.
    assert_eq!(report.notarize_stake, 0);
    assert_eq!(report.conflicting_root_stake, 20);
    assert_eq!(report.conflicting_validators, vec![sim_validator(1)]);
    // Unknown/wrong-slot/malformed votes are quarantined,
    // not batch-failing errors.
    let mut unknown = vote(99, AlpenglowVoteKind::Notarize, Some(root));
    let report = evaluate_alpenglow_certificates(&snap, SLOT, root, &[unknown]).unwrap();
    assert_eq!(report.invalid_votes_excluded, 1);
    unknown.validator = sim_validator(1);
    unknown.slot = SLOT + 1;
    let report = evaluate_alpenglow_certificates(&snap, SLOT, root, &[unknown]).unwrap();
    assert_eq!(report.invalid_votes_excluded, 1);
    let bad = vote(1, AlpenglowVoteKind::Skip, Some(root));
    let report = evaluate_alpenglow_certificates(&snap, SLOT, root, &[bad]).unwrap();
    assert_eq!(report.invalid_votes_excluded, 1);
}

#[test]
fn leader_validation_and_indirect_decision() {
    // Imported schedule: validator 1 leads slots 0..8, validator 2
    // leads 8..16 of a 16-slot epoch starting at 500.
    let mut indices: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
    indices.insert(sim_validator(1), (0..8).collect());
    indices.insert(sim_validator(2), (8..16).collect());
    let schedule = import_leader_schedule(7, 500, 16, &indices).unwrap();
    assert_eq!(
        validate_leader_for_slot(&schedule, 503, &sim_validator(1)),
        LeaderValidation::ScheduledLeader
    );
    assert_eq!(
        validate_leader_for_slot(&schedule, 503, &sim_validator(2)),
        LeaderValidation::WrongLeader {
            expected: sim_validator(1)
        }
    );
    assert_eq!(
        validate_leader_for_slot(&schedule, 516, &sim_validator(1)),
        LeaderValidation::OutsideSchedule
    );
    // Indirect decision: finalizing slot 10's block finalizes its
    // ancestors (slots 5, 8, 10) and skips omitted slots 6, 7, 9.
    let root_at = |slot: u64| -> BlockRoot {
        let mut root = [0u8; 32];
        root[..8].copy_from_slice(&slot.to_le_bytes());
        root
    };
    let tree = ForkTree::new(vec![
        ForkBlock {
            slot: 5,
            root: root_at(5),
            parent_root: None,
        },
        ForkBlock {
            slot: 8,
            root: root_at(8),
            parent_root: Some(root_at(5)),
        },
        ForkBlock {
            slot: 10,
            root: root_at(10),
            parent_root: Some(root_at(8)),
        },
        // Competing fork block: not an ancestor, never decided here.
        ForkBlock {
            slot: 9,
            root: [9u8; 32],
            parent_root: Some(root_at(8)),
        },
    ])
    .unwrap();
    let report = decide_indirectly(&tree, root_at(10)).unwrap();
    assert_eq!(
        report.finalized_ancestors_oldest_first,
        vec![root_at(5), root_at(8), root_at(10)]
    );
    assert_eq!(report.skipped_slots, vec![6, 7, 9]);
    assert!(decide_indirectly(&tree, [1u8; 32]).is_err());
}

#[test]
fn weighted_sampler_rejection_arithmetic() {
    // Total 2: no rejection; draw extremes pick each side.
    let mut draws = [0u64].into_iter();
    assert_eq!(
        sample_weighted_index_rejection(&[1, 1], &mut draws),
        Some((0, 1))
    );
    let mut draws = [u64::MAX].into_iter();
    assert_eq!(
        sample_weighted_index_rejection(&[1, 1], &mut draws),
        Some((1, 1))
    );
    // Zero-weight entries are never selected.
    let mut draws = [0u64, u64::MAX].into_iter();
    assert_eq!(
        sample_weighted_index_rejection(&[0, 5, 0], &mut draws),
        Some((1, 1))
    );
    // Total 3: reject zone excludes lo == u64::MAX, produced by
    // r = 0x5555..55 (3r = 2^64-1); the next draw is consumed.
    let mut draws = [0x5555_5555_5555_5555u64, 0].into_iter();
    assert_eq!(
        sample_weighted_index_rejection(&[1, 1, 1], &mut draws),
        Some((0, 2))
    );
    // Empty / zero-total / exhausted stream.
    let mut draws = [0u64].into_iter();
    assert_eq!(sample_weighted_index_rejection(&[], &mut draws), None);
    let mut draws = [0u64].into_iter();
    assert_eq!(sample_weighted_index_rejection(&[0, 0], &mut draws), None);
    let mut draws = std::iter::empty();
    assert_eq!(sample_weighted_index_rejection(&[1], &mut draws), None);
}

#[test]
fn scheduled_leader_shred_end_to_end_model() {
    // The scheduled leader for SLOT signs the FEC root; a shred
    // claiming another leader fails both schedule and signature
    // checks. Schedule is imported-shape data (synthetic here).
    let (shreds, root, leader) = build_fec_set(0, false, &full_sizes());
    let mut indices: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
    indices.insert(leader, (0..16).collect());
    let schedule = import_leader_schedule(7, SLOT - 8, 16, &indices).unwrap();
    assert_eq!(
        validate_leader_for_slot(&schedule, SLOT, &leader),
        LeaderValidation::ScheduledLeader
    );
    let header = parse_canonical_shred(&shreds[0], Some(SHRED_VERSION)).unwrap();
    let scheduled = schedule.leader_at(SLOT).unwrap();
    assert!(verify_canonical_shred_leader_signature(
        &header, &root, &scheduled
    ));
    let impostor = sim_validator(77);
    assert!(matches!(
        validate_leader_for_slot(&schedule, SLOT, &impostor),
        LeaderValidation::WrongLeader { .. }
    ));
    assert!(!verify_canonical_shred_leader_signature(
        &header, &root, &impostor
    ));
}
