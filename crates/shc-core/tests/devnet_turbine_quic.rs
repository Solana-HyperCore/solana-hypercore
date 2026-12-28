#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Turbine retransmit/fanout + QUIC boundary model tests.
//!
//! Named for the devnet target these models serve, but scope is
//! exactly local: deterministic fanout ordering/planning over
//! synthetic peers, QUIC admission/stream-budget policy, and a
//! loopback UDP send-plan check. No peer is contacted, no datagram
//! is sent, no QUIC/TLS handshake happens, and nothing here proves
//! Agave Turbine shuffle compatibility or devnet reachability.
//! Hand-rolled QUIC/TLS crypto is out of bounds; the transport
//! gate must keep refusing until a pinned audited dependency lands.

use std::net::SocketAddr;

use shc_core::auth::sign_message;
use shc_core::hash::sha256;
use shc_core::net_runtime::turbine_children;
use shc_core::shred_ingest::{
    AuthIngestOutcome, FANOUT_LABEL, FanoutDecision, FanoutRole, FanoutTreeError, HARD_MAX_PEERS,
    IngestOutcome, IngestShred, RetransmitDecision, ShredId, ShredIngest, ShredIngestConfig,
    ShredKind, ShredSource, TURBINE_DATA_PLANE_FANOUT, TurbinePeer, fanout_coverage,
    leader_fanout_plan, turbine_order_peers, turbine_parent, turbine_seed,
};
use shc_core::udp_ingest::{
    MAX_RETRANSMIT_DESTINATIONS, QUIC_BOUNDARY_LABEL, QuicAdmissionRequest, QuicAdmissionVerdict,
    QuicBoundaryConfig, QuicBoundaryConfigError, QuicBoundaryState, QuicEndpointKind,
    QuicOpenError, QuicRejectReason, QuicStakeTier, QuicStreamVerdict, UDP_RETRANSMIT_PLAN_LABEL,
    UdpRetransmitError, evaluate_quic_admission, open_quic_endpoint_for, plan_udp_retransmit,
};

fn peer(tag: u8) -> [u8; 32] {
    [tag; 32]
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn turbine_shred(slot: u64, index: u32, digest_tag: u8) -> IngestShred {
    IngestShred {
        slot,
        kind: ShredKind::Data,
        index,
        fec_set_index: index / 32 * 32,
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: 1_051,
        content_digest: [digest_tag; 32],
        source: ShredSource::Turbine,
    }
}

/// Synthetic signed 32+32 FEC set at slot 100 (layout as in
/// validator_turbine2): plain shreds never forward, so
/// fanout tests must ingest authenticated shreds.
fn signed_fec_set() -> Vec<Vec<u8>> {
    let (slot, fec, version) = (100u64, 0u32, 42u16);
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    for i in 0..32u32 {
        let mut d: Vec<u8> = (0..1203).map(|j| ((j * 7 + 3) % 256) as u8).collect();
        d[64] = 0x96;
        d[65..73].copy_from_slice(&slot.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + i).to_le_bytes());
        d[77..79].copy_from_slice(&version.to_le_bytes());
        d[79..83].copy_from_slice(&fec.to_le_bytes());
        d[83..85].copy_from_slice(&1u16.to_le_bytes());
        d[85] = 0; // no data-complete/last-in-slot flags
        d[86..88].copy_from_slice(&1051u16.to_le_bytes());
        shreds.push(d);
    }
    for pos in 0..32u32 {
        let mut d: Vec<u8> = (0..1228).map(|j| ((j * 5 + 3) % 256) as u8).collect();
        d[64] = 0x66;
        d[65..73].copy_from_slice(&slot.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + pos).to_le_bytes());
        d[77..79].copy_from_slice(&version.to_le_bytes());
        d[79..83].copy_from_slice(&fec.to_le_bytes());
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
    let (signature, _) = sign_message(&[7u8; 32], &root);
    for shred in &mut shreds {
        shred[..64].copy_from_slice(&signature);
    }
    shreds
}

/// Authenticated-ingest data shred `index` of the signed set and
/// return the matching plain shred descriptor + outcome.
fn auth_ingested(
    ingest: &mut ShredIngest,
    index: u32,
    now_ms: u64,
) -> (IngestShred, IngestOutcome) {
    let set = signed_fec_set();
    let datagram = &set[index as usize];
    let leader = sign_message(&[7u8; 32], b"probe").1;
    let outcome = match ingest.ingest_authenticated(
        datagram,
        &leader,
        Some(42),
        ShredSource::Turbine,
        now_ms,
    ) {
        AuthIngestOutcome::Verified { outcome, .. } => outcome,
        other => panic!("authenticated ingest refused: {other:?}"),
    };
    assert!(matches!(outcome, IngestOutcome::Accepted { .. }));
    let shred = IngestShred {
        slot: 100,
        kind: ShredKind::Data,
        index,
        fec_set_index: 0,
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: datagram.len() as u32,
        content_digest: sha256(datagram),
        source: ShredSource::Turbine,
    };
    (shred, outcome)
}

/// Ingest one authenticated shred into a fresh pipeline with a
/// small fanout cap, ready for `plan_fanout`.
fn ingested(max_children: u32) -> (ShredIngest, IngestShred, IngestOutcome) {
    let config = ShredIngestConfig {
        retransmit_max_children: max_children,
        ..ShredIngestConfig::default()
    };
    let mut ingest = ShredIngest::new(config).unwrap();
    let (shred, outcome) = auth_ingested(&mut ingest, 0, 1_000);
    (ingest, shred, outcome)
}

fn tree(tags: &[u8]) -> Vec<[u8; 32]> {
    tags.iter().map(|&tag| peer(tag)).collect()
}

// ------------------------------------------------------------------
// Ordering model
// ------------------------------------------------------------------

#[test]
fn ordering_is_deterministic_leaderless_and_input_order_invariant() {
    let leader = peer(99);
    let peers: Vec<TurbinePeer> = (1..=20u8)
        .map(|tag| TurbinePeer {
            pubkey: peer(tag),
            stake: u64::from(tag) * 1_000,
        })
        .chain([TurbinePeer {
            pubkey: leader,
            stake: u64::MAX,
        }])
        .collect();
    let seed = turbine_seed(&leader, 100, 0, ShredKind::Data);
    let ordered = turbine_order_peers(&peers, &seed, &leader).unwrap();
    assert_eq!(ordered.len(), 20);
    assert!(ordered.iter().all(|p| p.pubkey != leader));

    let mut reversed = peers.clone();
    reversed.reverse();
    assert_eq!(
        turbine_order_peers(&reversed, &seed, &leader).unwrap(),
        ordered,
        "ordering is a pure function of the peer set, not input order"
    );
    assert_eq!(
        turbine_order_peers(&peers, &seed, &leader).unwrap(),
        ordered
    );
}

#[test]
fn ordering_collapses_duplicates_to_max_stake_and_tails_zero_stake() {
    let leader = peer(99);
    let peers = vec![
        TurbinePeer {
            pubkey: peer(1),
            stake: 5,
        },
        TurbinePeer {
            pubkey: peer(1),
            stake: 500,
        },
        TurbinePeer {
            pubkey: peer(2),
            stake: 0,
        },
        TurbinePeer {
            pubkey: peer(3),
            stake: 0,
        },
        TurbinePeer {
            pubkey: peer(4),
            stake: 1,
        },
    ];
    let seed = turbine_seed(&leader, 7, 3, ShredKind::Coding);
    let ordered = turbine_order_peers(&peers, &seed, &leader).unwrap();
    assert_eq!(ordered.len(), 4, "duplicate pubkey buys no extra slot");
    let dup = ordered.iter().find(|p| p.pubkey == peer(1)).unwrap();
    assert_eq!(dup.stake, 500);
    // Every staked peer precedes every zero-stake peer.
    let stakes: Vec<u64> = ordered.iter().map(|p| p.stake).collect();
    assert!(stakes[..2].iter().all(|&s| s > 0));
    assert_eq!(&stakes[2..], &[0, 0]);
}

#[test]
fn ordering_root_is_stake_weighted_and_seed_varies_per_shred() {
    let leader = peer(99);
    let mut peers = vec![TurbinePeer {
        pubkey: peer(1),
        stake: 1_000_000,
    }];
    peers.extend((2..=10u8).map(|tag| TurbinePeer {
        pubkey: peer(tag),
        stake: 1_000,
    }));
    let mut high_stake_roots = 0;
    let mut roots = std::collections::BTreeSet::new();
    for index in 0..200u32 {
        let seed = turbine_seed(&leader, 100, index, ShredKind::Data);
        let ordered = turbine_order_peers(&peers, &seed, &leader).unwrap();
        roots.insert(ordered[0].pubkey);
        if ordered[0].pubkey == peer(1) {
            high_stake_roots += 1;
        }
    }
    assert!(
        high_stake_roots > 180,
        "1000x stake should root almost always, got {high_stake_roots}/200"
    );
    // 64-bit hash prefix means 1000x stake roots ~always on
    // these seeds (old rotation was 32-bit quantization). Rotation
    // is checked at comparable stakes instead.
    let equal: Vec<TurbinePeer> = (1..=10u8)
        .map(|tag| TurbinePeer {
            pubkey: peer(tag),
            stake: 1_000,
        })
        .collect();
    let mut equal_roots = std::collections::BTreeSet::new();
    for index in 0..200u32 {
        let seed = turbine_seed(&leader, 100, index, ShredKind::Data);
        let ordered = turbine_order_peers(&equal, &seed, &leader).unwrap();
        equal_roots.insert(ordered[0].pubkey);
    }
    assert!(
        equal_roots.len() > 1,
        "root rotates across shreds at equal stake"
    );

    // Seed domain separation: slot, index, kind, leader all matter.
    let base = turbine_seed(&leader, 100, 0, ShredKind::Data);
    assert_ne!(base, turbine_seed(&leader, 101, 0, ShredKind::Data));
    assert_ne!(base, turbine_seed(&leader, 100, 1, ShredKind::Data));
    assert_ne!(base, turbine_seed(&leader, 100, 0, ShredKind::Coding));
    assert_ne!(base, turbine_seed(&peer(98), 100, 0, ShredKind::Data));
}

#[test]
fn ordering_refuses_oversized_peer_set() {
    let peers: Vec<TurbinePeer> = (0..=HARD_MAX_PEERS)
        .map(|i| {
            let mut pubkey = [0u8; 32];
            pubkey[..8].copy_from_slice(&(i as u64).to_le_bytes());
            TurbinePeer { pubkey, stake: 1 }
        })
        .collect();
    assert_eq!(
        turbine_order_peers(&peers, &[0u8; 32], &peer(99)),
        Err(FanoutTreeError::TooManyPeers {
            got: HARD_MAX_PEERS + 1,
            cap: HARD_MAX_PEERS,
        })
    );
}

// ------------------------------------------------------------------
// Fanout planning
// ------------------------------------------------------------------

#[test]
fn fanout_plan_root_interior_leaf_exact_children() {
    let leader = peer(99);
    let ordered = tree(&[1, 2, 3, 4, 5, 6, 7]); // layers [1, 2, 4] at fanout 2

    let (mut ingest, shred, outcome) = ingested(2);
    let plan = match ingest.plan_fanout(&shred, &outcome, &ordered, &peer(1), &leader, 1_000) {
        FanoutDecision::Forward(plan) => plan,
        other => panic!("expected forward, got {other:?}"),
    };
    assert_eq!(plan.role, FanoutRole::Root);
    assert_eq!(plan.layer, Some(0));
    assert_eq!(plan.self_index, Some(0));
    assert_eq!(plan.child_indices, vec![1, 2]);
    assert_eq!(plan.children, tree(&[2, 3]));
    assert_eq!(plan.fanout, 2);
    assert!(plan.fanout_capped, "2 < {TURBINE_DATA_PLANE_FANOUT}");
    assert_eq!(plan.label, FANOUT_LABEL);
    assert_eq!(
        plan.shred,
        ShredId {
            slot: 100,
            kind: ShredKind::Data,
            index: 0
        }
    );

    let (mut ingest, shred, outcome) = ingested(2);
    let plan = match ingest.plan_fanout(&shred, &outcome, &ordered, &peer(3), &leader, 1_000) {
        FanoutDecision::Forward(plan) => plan,
        other => panic!("expected forward, got {other:?}"),
    };
    assert_eq!(plan.role, FanoutRole::Interior);
    assert_eq!(plan.layer, Some(1));
    assert_eq!(plan.child_indices, vec![5, 6]);
    assert_eq!(plan.children, tree(&[6, 7]));

    // Leaf: forwarding to zero children is a valid terminal plan.
    let (mut ingest, shred, outcome) = ingested(2);
    let plan = match ingest.plan_fanout(&shred, &outcome, &ordered, &peer(7), &leader, 1_000) {
        FanoutDecision::Forward(plan) => plan,
        other => panic!("expected forward, got {other:?}"),
    };
    assert_eq!(plan.role, FanoutRole::Leaf);
    assert_eq!(plan.layer, Some(2));
    assert!(plan.children.is_empty() && plan.child_indices.is_empty());
    // ...but the gate was consumed: re-planning is duplicate-suppressed.
    assert_eq!(
        ingest.plan_fanout(&shred, &outcome, &ordered, &peer(7), &leader, 1_001),
        FanoutDecision::Suppress(RetransmitDecision::SuppressDuplicate)
    );
}

#[test]
fn fanout_invalid_tree_consumes_no_retransmit_state() {
    let leader = peer(99);
    let (mut ingest, shred, outcome) = ingested(2);
    let valid = tree(&[1, 2, 3]);

    for (bad, expected) in [
        (tree(&[]), FanoutTreeError::EmptyTree),
        (
            tree(&[1, 2, 2]),
            FanoutTreeError::DuplicatePeer { pubkey: peer(2) },
        ),
        (tree(&[1, 99, 3]), FanoutTreeError::LeaderInTree),
        (tree(&[2, 3, 4]), FanoutTreeError::SelfNotInTree),
    ] {
        assert_eq!(
            ingest.plan_fanout(&shred, &outcome, &bad, &peer(1), &leader, 1_000),
            FanoutDecision::InvalidTree(expected)
        );
    }
    // After four invalid attempts the same shred still forwards:
    // no dedup entry or rate token was spent.
    assert!(matches!(
        ingest.plan_fanout(&shred, &outcome, &valid, &peer(1), &leader, 1_000),
        FanoutDecision::Forward(_)
    ));
    assert_eq!(ingest.metrics().retransmitted, 1);
}

#[test]
fn fanout_suppression_paths_and_rate_limit_retry() {
    let leader = peer(99);
    let ordered = tree(&[1, 2, 3]);

    // Duplicate outcome never forwards.
    let (mut ingest, shred, _outcome) = ingested(2);
    assert_eq!(
        ingest.plan_fanout(
            &shred,
            &IngestOutcome::Duplicate,
            &ordered,
            &peer(1),
            &leader,
            1_000
        ),
        FanoutDecision::Suppress(RetransmitDecision::SuppressDuplicate)
    );

    // Repair-source shreds are not re-forwarded.
    let mut ingest = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    let mut repair = turbine_shred(100, 0, 7);
    repair.source = ShredSource::Repair;
    let outcome = ingest.ingest(&repair, 1_000);
    assert_eq!(
        ingest.plan_fanout(&repair, &outcome, &ordered, &peer(1), &leader, 1_000),
        FanoutDecision::Suppress(RetransmitDecision::SuppressSource)
    );

    // Conflicting digest for an already-forwarded identity.
    let (mut ingest, shred, outcome) = ingested(2);
    assert!(matches!(
        ingest.plan_fanout(&shred, &outcome, &ordered, &peer(1), &leader, 1_000),
        FanoutDecision::Forward(_)
    ));
    let conflicting = turbine_shred(100, 0, 8);
    assert_eq!(
        ingest.plan_fanout(&conflicting, &outcome, &ordered, &peer(1), &leader, 1_001),
        FanoutDecision::Suppress(RetransmitDecision::SuppressConflict)
    );

    // Rate limit: burst 1, refill 1/sec; a limited shred is not
    // recorded, so the retry after refill forwards.
    let config = ShredIngestConfig {
        retransmit_per_sec: 1,
        retransmit_burst: 1,
        ..ShredIngestConfig::default()
    };
    let mut ingest = ShredIngest::new(config).unwrap();
    let (first, first_outcome) = auth_ingested(&mut ingest, 0, 1_000);
    assert!(matches!(
        ingest.plan_fanout(&first, &first_outcome, &ordered, &peer(1), &leader, 1_000),
        FanoutDecision::Forward(_)
    ));
    let (second, second_outcome) = auth_ingested(&mut ingest, 1, 1_000);
    assert_eq!(
        ingest.plan_fanout(&second, &second_outcome, &ordered, &peer(1), &leader, 1_000),
        FanoutDecision::Suppress(RetransmitDecision::SuppressRateLimited)
    );
    assert!(matches!(
        ingest.plan_fanout(&second, &second_outcome, &ordered, &peer(1), &leader, 2_000),
        FanoutDecision::Forward(_)
    ));
}

#[test]
fn leader_plan_sends_to_root_only() {
    let leader = peer(99);
    let ordered = tree(&[5, 6, 7, 8]);
    let plan = leader_fanout_plan(
        ShredId {
            slot: 100,
            kind: ShredKind::Data,
            index: 0,
        },
        &ordered,
        &leader,
        TURBINE_DATA_PLANE_FANOUT,
    )
    .unwrap();
    assert_eq!(plan.role, FanoutRole::Leader);
    assert_eq!(plan.layer, None);
    assert_eq!(plan.child_indices, vec![0]);
    assert_eq!(plan.children, tree(&[5]));
    assert!(!plan.fanout_capped);
    assert_eq!(plan.label, FANOUT_LABEL);

    let id = plan.shred;
    assert_eq!(
        leader_fanout_plan(id, &[], &leader, 200),
        Err(FanoutTreeError::EmptyTree)
    );
    assert_eq!(
        leader_fanout_plan(id, &tree(&[5, 99]), &leader, 200),
        Err(FanoutTreeError::LeaderInTree)
    );
}

#[test]
fn coverage_and_parent_are_exact_inverses_of_children() {
    let coverage = fanout_coverage(7, 2);
    assert_eq!(coverage.layers, vec![1, 2, 4]);
    assert_eq!(coverage.hops_from_root, 2);
    assert_eq!(coverage.hops_from_leader, 3);
    assert_eq!(coverage.retransmit_edges, 6);
    assert_eq!(coverage.leaf_count, 4);

    let coverage = fanout_coverage(2_000, 200);
    assert_eq!(coverage.layers, vec![1, 200, 1_799]);
    assert_eq!(coverage.hops_from_leader, 3);
    assert_eq!(coverage.retransmit_edges, 1_999);
    assert_eq!(coverage.leaf_count, 1_990);

    for (peers, fanout) in [(0, 200), (5, 0), (0, 0)] {
        let coverage = fanout_coverage(peers, fanout);
        assert!(coverage.layers.is_empty());
        assert_eq!(coverage.hops_from_leader, 0);
        assert_eq!(coverage.leaf_count, 0);
    }

    for peer_count in 1..40usize {
        for fanout in 1..5usize {
            let coverage = fanout_coverage(peer_count, fanout);
            assert_eq!(coverage.layers.iter().sum::<usize>(), peer_count);
            assert_eq!(coverage.retransmit_edges, peer_count - 1);
            let brute_leaves = (0..peer_count)
                .filter(|&i| turbine_children(peer_count, fanout, i).is_empty())
                .count();
            assert_eq!(coverage.leaf_count, brute_leaves);
            assert_eq!(turbine_parent(peer_count, fanout, 0), None);
            for index in 0..peer_count {
                for child in turbine_children(peer_count, fanout, index) {
                    assert_eq!(turbine_parent(peer_count, fanout, child), Some(index));
                }
            }
        }
    }
    assert_eq!(turbine_parent(10, 2, 10), None);
    assert_eq!(turbine_parent(10, 0, 3), None);
}

// ------------------------------------------------------------------
// QUIC boundary model
// ------------------------------------------------------------------

#[test]
fn quic_endpoint_tags_round_trip_and_udp_tags_are_not_quic() {
    for kind in QuicEndpointKind::ALL {
        assert_eq!(
            QuicEndpointKind::from_contact_info_key(kind.contact_info_key()),
            Some(kind)
        );
        assert!(kind.name().ends_with("_quic"));
    }
    // gossip 0, rpc 2, serve_repair (UDP) 4, tpu 5, tvu 10, unknown.
    for key in [0u8, 2, 4, 5, 6, 9, 10, 13, 255] {
        assert_eq!(QuicEndpointKind::from_contact_info_key(key), None);
    }
}

#[test]
fn quic_config_validation_bounds() {
    let base = QuicBoundaryConfig::new(QuicEndpointKind::Tvu);
    assert!(base.validate().is_ok());
    assert!(base.require_staked_identity, "conservative default");

    let mut config = base;
    config.max_connections = 0;
    assert_eq!(
        config.validate(),
        Err(QuicBoundaryConfigError::Zero("max_connections"))
    );
    let mut config = base;
    config.max_streams_per_connection = usize::MAX;
    assert!(matches!(
        config.validate(),
        Err(QuicBoundaryConfigError::AboveHardCap(_))
    ));
    let mut config = base;
    config.handshake_timeout_ms = config.idle_timeout_ms + 1;
    assert!(matches!(
        config.validate(),
        Err(QuicBoundaryConfigError::Inconsistent(_))
    ));
}

fn admission(peer_id: Option<[u8; 32]>, stake: u64, source: &str) -> QuicAdmissionRequest {
    QuicAdmissionRequest {
        peer: peer_id,
        stake,
        source: addr(source),
    }
}

#[test]
fn quic_admission_policy_identity_stake_source_cap_duplicate() {
    let config = QuicBoundaryConfig {
        max_connections: 2,
        ..QuicBoundaryConfig::new(QuicEndpointKind::ServeRepair)
    };
    assert_eq!(
        evaluate_quic_admission(&config, &admission(None, 0, "127.0.0.1:9001"), 0, false),
        QuicAdmissionVerdict::Reject(QuicRejectReason::MissingIdentity)
    );
    assert_eq!(
        evaluate_quic_admission(
            &config,
            &admission(Some(peer(1)), 0, "127.0.0.1:9001"),
            0,
            false
        ),
        QuicAdmissionVerdict::Reject(QuicRejectReason::UnstakedIdentity)
    );
    for source in ["0.0.0.0:9001", "224.0.0.1:9001", "127.0.0.1:0"] {
        assert_eq!(
            evaluate_quic_admission(&config, &admission(Some(peer(1)), 10, source), 0, false),
            QuicAdmissionVerdict::Reject(QuicRejectReason::InvalidSource),
            "{source}"
        );
    }
    assert_eq!(
        evaluate_quic_admission(
            &config,
            &admission(Some(peer(1)), 10, "127.0.0.1:9001"),
            0,
            true
        ),
        QuicAdmissionVerdict::Reject(QuicRejectReason::DuplicateConnection)
    );
    assert_eq!(
        evaluate_quic_admission(
            &config,
            &admission(Some(peer(1)), 10, "127.0.0.1:9001"),
            2,
            false
        ),
        QuicAdmissionVerdict::Reject(QuicRejectReason::ConnectionCapReached)
    );
    assert_eq!(
        evaluate_quic_admission(
            &config,
            &admission(Some(peer(1)), 10, "127.0.0.1:9001"),
            1,
            false
        ),
        QuicAdmissionVerdict::WouldAdmit {
            endpoint: QuicEndpointKind::ServeRepair,
            stake_tier: QuicStakeTier::Staked,
            label: QUIC_BOUNDARY_LABEL,
        }
    );

    // Relaxed policy: unstaked identified peer admitted as Unstaked.
    let relaxed = QuicBoundaryConfig {
        require_staked_identity: false,
        ..config
    };
    assert!(matches!(
        evaluate_quic_admission(
            &relaxed,
            &admission(Some(peer(2)), 0, "127.0.0.1:9002"),
            0,
            false
        ),
        QuicAdmissionVerdict::WouldAdmit {
            stake_tier: QuicStakeTier::Unstaked,
            ..
        }
    ));
}

#[test]
fn quic_boundary_state_stream_budget_expiry_and_invariants() {
    let config = QuicBoundaryConfig {
        max_connections: 2,
        max_streams_per_connection: 2,
        idle_timeout_ms: 1_000,
        handshake_timeout_ms: 500,
        ..QuicBoundaryConfig::new(QuicEndpointKind::Tpu)
    };
    let mut state = QuicBoundaryState::new(config).unwrap();
    let a = addr("127.0.0.1:9001");
    let b = addr("127.0.0.1:9002");
    let c = addr("127.0.0.1:9003");

    assert!(matches!(
        state.admit(&admission(Some(peer(1)), 10, "127.0.0.1:9001"), 0),
        QuicAdmissionVerdict::WouldAdmit { .. }
    ));
    assert!(matches!(
        state.admit(&admission(Some(peer(2)), 10, "127.0.0.1:9002"), 0),
        QuicAdmissionVerdict::WouldAdmit { .. }
    ));
    // Cap reached, and duplicate source, both rejected + counted.
    assert_eq!(
        state.admit(&admission(Some(peer(3)), 10, "127.0.0.1:9003"), 0),
        QuicAdmissionVerdict::Reject(QuicRejectReason::ConnectionCapReached)
    );
    assert_eq!(
        state.admit(&admission(Some(peer(1)), 10, "127.0.0.1:9001"), 0),
        QuicAdmissionVerdict::Reject(QuicRejectReason::DuplicateConnection)
    );
    assert_eq!(state.connection_count(), 2);
    assert!(state.check_invariants());

    // Stream budget: 2 open, third refused, close frees one.
    assert_eq!(
        state.open_stream(&a, 100),
        QuicStreamVerdict::Opened { streams_open: 1 }
    );
    assert_eq!(
        state.open_stream(&a, 100),
        QuicStreamVerdict::Opened { streams_open: 2 }
    );
    assert_eq!(
        state.open_stream(&a, 100),
        QuicStreamVerdict::StreamCapReached
    );
    assert_eq!(state.close_stream(&a, 200), Some(1));
    assert_eq!(
        state.open_stream(&a, 200),
        QuicStreamVerdict::Opened { streams_open: 2 }
    );
    assert_eq!(
        state.open_stream(&c, 200),
        QuicStreamVerdict::UnknownConnection
    );
    assert_eq!(state.close_stream(&c, 200), None);
    assert_eq!(state.streams_open_total(), 2);

    // Idle expiry frees the cap slot (b idle since 0, a active at 200).
    assert_eq!(state.expire_idle(1_001), 1);
    assert_eq!(state.connection_count(), 1);
    assert!(state.connection(&b).is_none());
    assert!(matches!(
        state.admit(&admission(Some(peer(3)), 10, "127.0.0.1:9003"), 1_001),
        QuicAdmissionVerdict::WouldAdmit { .. }
    ));

    // Opening a stream past idle expiry expires that connection.
    assert_eq!(state.open_stream(&a, 5_000), QuicStreamVerdict::IdleExpired);
    assert!(state.connection(&a).is_none());

    assert!(state.release(&c));
    assert!(!state.release(&c), "double release reported");
    let metrics = state.metrics();
    assert_eq!(metrics.would_admit, 3);
    assert_eq!(metrics.admission_rejected, 2);
    assert_eq!(metrics.connections_expired, 2);
    assert_eq!(metrics.connections_released, 1);
    assert_eq!(metrics.streams_opened, 3);
    assert_eq!(metrics.streams_closed, 1);
    assert!(state.check_invariants());
}

#[test]
fn quic_transport_gate_refuses_every_endpoint() {
    for kind in QuicEndpointKind::ALL {
        let config = QuicBoundaryConfig::new(kind);
        match open_quic_endpoint_for(&config) {
            Err(QuicOpenError::Gated {
                endpoint,
                blocker,
                requirements,
            }) => {
                assert_eq!(endpoint, kind);
                assert!(blocker.contains("no QUIC library in tree"));
                assert!(blocker.contains("hand-rolling QUIC/TLS crypto is out of bounds"));
                assert!(!requirements.is_empty());
            }
            other => panic!("{kind:?} must stay gated, got {other:?}"),
        }
    }
    // Invalid config is reported before the gate, not hidden by it.
    let mut bad = QuicBoundaryConfig::new(QuicEndpointKind::Tpu);
    bad.max_connections = 0;
    assert!(matches!(
        open_quic_endpoint_for(&bad),
        Err(QuicOpenError::InvalidConfig(_))
    ));
    assert!(QUIC_BOUNDARY_LABEL.contains("no handshake"));
    assert!(FANOUT_LABEL.contains("not Agave"));
    assert!(FANOUT_LABEL.contains("no datagram sent"));
}

// ------------------------------------------------------------------
// UDP retransmit send-plan boundary + fanout handoff
// ------------------------------------------------------------------

#[test]
fn udp_retransmit_plan_loopback_only_and_bounded() {
    let self_addr = addr("127.0.0.1:8000");
    let destinations = [addr("127.0.0.1:9001"), addr("[::1]:9002")];
    let plan = plan_udp_retransmit(1_203, &destinations, self_addr).unwrap();
    assert_eq!(plan.destinations, destinations);
    assert_eq!(plan.label, UDP_RETRANSMIT_PLAN_LABEL);

    assert_eq!(
        plan_udp_retransmit(0, &destinations, self_addr),
        Err(UdpRetransmitError::EmptyDatagram)
    );
    assert!(matches!(
        plan_udp_retransmit(1_233, &destinations, self_addr),
        Err(UdpRetransmitError::OversizedDatagram { len: 1_233, .. })
    ));
    assert_eq!(
        plan_udp_retransmit(100, &[], self_addr),
        Err(UdpRetransmitError::NoDestinations)
    );
    let many: Vec<SocketAddr> = (0..=MAX_RETRANSMIT_DESTINATIONS)
        .map(|i| addr(&format!("127.0.0.1:{}", 10_000 + i)))
        .collect();
    assert!(matches!(
        plan_udp_retransmit(100, &many, self_addr),
        Err(UdpRetransmitError::TooManyDestinations { .. })
    ));
    assert_eq!(
        plan_udp_retransmit(100, &[destinations[0], destinations[0]], self_addr),
        Err(UdpRetransmitError::DuplicateDestination {
            destination: destinations[0]
        })
    );
    assert_eq!(
        plan_udp_retransmit(100, &[self_addr], self_addr),
        Err(UdpRetransmitError::SelfDestination)
    );
    // A real devnet peer address is refused in this tree.
    assert!(matches!(
        plan_udp_retransmit(100, &[addr("203.0.113.7:8001")], self_addr),
        Err(UdpRetransmitError::NonLoopbackDestination { .. })
    ));
    assert!(matches!(
        plan_udp_retransmit(100, &[addr("127.0.0.1:0")], self_addr),
        Err(UdpRetransmitError::ZeroPortDestination { .. })
    ));
}

#[test]
fn fanout_plan_hands_off_to_udp_send_plan() {
    // End to end, local model only: order peers, plan root
    // children, map children to (synthetic loopback) addresses,
    // validate the send set. Nothing is sent.
    let leader = peer(99);
    let peers: Vec<TurbinePeer> = (1..=10u8)
        .map(|tag| TurbinePeer {
            pubkey: peer(tag),
            stake: u64::from(tag) * 1_000,
        })
        .collect();
    let seed = turbine_seed(&leader, 100, 0, ShredKind::Data);
    let ordered = turbine_order_peers(&peers, &seed, &leader).unwrap();
    let ordered_keys: Vec<[u8; 32]> = ordered.iter().map(|p| p.pubkey).collect();
    let root = ordered_keys[0];

    let (mut ingest, shred, outcome) = ingested(TURBINE_DATA_PLANE_FANOUT);
    let plan = match ingest.plan_fanout(&shred, &outcome, &ordered_keys, &root, &leader, 1_000) {
        FanoutDecision::Forward(plan) => plan,
        other => panic!("expected forward, got {other:?}"),
    };
    assert_eq!(plan.role, FanoutRole::Root);
    assert_eq!(plan.children.len(), 9, "fanout 200 covers all 9 others");
    assert!(!plan.children.contains(&root));
    assert!(!plan.children.contains(&leader));

    let destinations: Vec<SocketAddr> = plan
        .child_indices
        .iter()
        .map(|&index| addr(&format!("127.0.0.1:{}", 9_000 + index)))
        .collect();
    let send_plan = plan_udp_retransmit(1_203, &destinations, addr("127.0.0.1:8000")).unwrap();
    assert_eq!(send_plan.destinations.len(), 9);
}
