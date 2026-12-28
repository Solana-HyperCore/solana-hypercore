//! Gossip CRDS live-ready track tests: stake-weighted
//! active-set selection, eclipse/poisoning bounds, prune
//! stake threshold, ping-verified gating.
//!
//! Local model proof only. No socket to a peer is opened
//! (ping cache is fed a locally signed pong), no devnet
//! peer is contacted, and nothing here proves compatibility
//! with a running reference client. Live proof needs epoch
//! stake wiring, host CSPRNG seed rotation, non-loopback
//! UDP egress (blocked in this VM) plus a reference client;
//! see `gossip_crds::LIVE_GOSSIP_PEER_SELECTION_SEAM` and
//! `gossip_ping_pong::LIVE_GOSSIP_UDP_BLOCKER`.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use shc_core::auth::sign_message;
use shc_core::gossip_crds::*;
use shc_core::gossip_ping_pong::*;

const NOW: u64 = 1_700_000_000_000;
const SEED: [u8; 32] = [0xA5; 32];

fn pubkey_of(seed: [u8; 32]) -> [u8; 32] {
    sign_message(&seed, b"probe").1
}

fn signed(data: Vec<u8>, seed: [u8; 32]) -> Vec<u8> {
    let (signature, _) = sign_message(&seed, &data);
    let mut out = signature.to_vec();
    out.extend(data);
    out
}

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

/// Modern ContactInfo (11), gossip socket `ip:8000`
/// (same encoding as tests/cr14_gossip.rs).
fn contact_info(seed: [u8; 32], wallclock: u64, shred: u16, ip: [u8; 4]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&pubkey_of(seed));
    d.extend(varint(wallclock));
    d.extend_from_slice(&wallclock.to_le_bytes()); // outset
    d.extend_from_slice(&shred.to_le_bytes());
    d.extend(varint(3));
    d.extend(varint(0));
    d.extend(varint(8));
    d.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    d.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    d.extend(varint(3));
    d.push(1);
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&ip);
    d.push(1);
    d.extend_from_slice(&[0, 0]);
    d.extend(varint(8000));
    d.push(0);
    signed(d, seed)
}

fn version_value(seed: [u8; 32], wallclock: u64, feature_set: u32) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&7u32.to_le_bytes());
    d.extend_from_slice(&pubkey_of(seed));
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&1u16.to_le_bytes());
    d.push(1);
    d.extend_from_slice(&0xabcd_u32.to_le_bytes());
    d.extend_from_slice(&feature_set.to_le_bytes());
    signed(d, seed)
}

fn peer_seed(n: u8) -> [u8; 32] {
    [n; 32]
}

/// Table with `count` fresh contact infos on distinct /24s,
/// seeds 1..=count, shred 7.
fn table_with_peers(count: u8) -> CrdsTableModel {
    let mut t = CrdsTableModel::new(TableConfig::default());
    for n in 1..=count {
        let ip = [45, n, 1, 1];
        t.admit(None, &contact_info(peer_seed(n), NOW, 7, ip), NOW)
            .unwrap();
    }
    t
}

fn stakes(count: u8, lamports: u64) -> Vec<PeerStake> {
    (1..=count)
        .map(|n| PeerStake {
            identity: pubkey_of(peer_seed(n)),
            stake_lamports: lamports,
        })
        .collect()
}

fn verified_all(count: u8) -> BTreeSet<[u8; 32]> {
    (1..=count).map(|n| pubkey_of(peer_seed(n))).collect()
}

// ---------------------------------------------------------------------
// Weighted-shuffle distribution (canonical semantics)
// ---------------------------------------------------------------------

#[test]
fn weighted_order_is_stake_proportional_without_replacement() {
    // 90/10 weights: first pick must be index 0 ~90% of seeds.
    let mut first_zero = 0usize;
    let trials = 2_000usize;
    for i in 0..trials {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        seed[31] = 0x5a;
        let order = stake_weighted_order(&[90, 10], &seed).unwrap();
        assert_eq!(order.len(), 2);
        assert_ne!(order[0], order[1], "sampling is without replacement");
        if order[0] == 0 {
            first_zero += 1;
        }
    }
    let frac = first_zero as f64 / trials as f64;
    assert!((0.85..0.95).contains(&frac), "first-pick fraction {frac}");
}

#[test]
fn weighted_order_zero_weights_last_and_seed_deterministic() {
    let order = stake_weighted_order(&[0, 5, 0, 5], &SEED).unwrap();
    assert_eq!(
        &order[..2].iter().copied().collect::<BTreeSet<_>>(),
        &[1, 3].into_iter().collect()
    );
    assert_eq!(
        &order[2..].iter().copied().collect::<BTreeSet<_>>(),
        &[0, 2].into_iter().collect()
    );
    assert_eq!(order, stake_weighted_order(&[0, 5, 0, 5], &SEED).unwrap());
    // A different seed is a different draw stream (rotation matters).
    let other = stake_weighted_order(&[1, 1, 1, 1, 1, 1, 1, 1], &[0x5a; 32]).unwrap();
    assert_ne!(other, stake_weighted_order(&[1; 8], &SEED).unwrap());
}

#[test]
fn weighted_order_rejects_zero_seed_and_stake_overflow() {
    assert!(stake_weighted_order(&[1], &[0u8; 32]).is_err());
    assert!(stake_weighted_order(&[u64::MAX, 1], &SEED).is_err());
    assert_eq!(stake_weighted_order(&[], &SEED).unwrap().len(), 0);
}

// ---------------------------------------------------------------------
// Active-set selection: eclipse / poisoning bounds
// ---------------------------------------------------------------------

#[test]
fn zero_stake_sybil_flood_cannot_fill_active_set() {
    // 4 staked peers + 40 zero-stake Sybils, all ping-verified.
    let t = table_with_peers(44);
    let report = t
        .select_stake_weighted_peers(
            &[0x99; 32],
            &stakes(4, 1_000_000),
            Some(&verified_all(44)),
            &SEED,
            ActiveSetOptions::default(),
            NOW,
        )
        .unwrap();
    assert_eq!(report.peers.len(), 4);
    assert_eq!(report.excluded_zero_stake, 40);
    assert_eq!(
        report.shortfall(&ActiveSetOptions::default()),
        GOSSIP_PUSH_ACTIVE_SET_SIZE - 4
    );
    assert!(report.peers.iter().all(|p| p.stake_lamports > 0));
    assert_eq!(report.label, STAKE_WEIGHTED_SELECTION_LABEL);
}

#[test]
fn zero_stake_fill_only_after_staked_and_only_when_allowed() {
    let t = table_with_peers(6);
    let options = ActiveSetOptions {
        size: 5,
        allow_zero_stake_fill: true,
        ..ActiveSetOptions::default()
    };
    let report = t
        .select_stake_weighted_peers(
            &[0x99; 32],
            &stakes(2, 10),
            Some(&verified_all(6)),
            &SEED,
            options,
            NOW,
        )
        .unwrap();
    assert_eq!(report.peers.len(), 5);
    assert!(report.peers[..2].iter().all(|p| p.stake_lamports == 10));
    assert!(report.peers[2..].iter().all(|p| p.stake_lamports == 0));
}

#[test]
fn subnet_cap_bounds_one_network_block_and_reports_shortfall() {
    // 10 staked peers all in 45.1.1.0/24.
    let mut t = CrdsTableModel::new(TableConfig::default());
    for n in 1..=10u8 {
        t.admit(
            None,
            &contact_info(peer_seed(n), NOW, 7, [45, 1, 1, n]),
            NOW,
        )
        .unwrap();
    }
    let report = t
        .select_stake_weighted_peers(
            &[0x99; 32],
            &stakes(10, 1_000),
            Some(&verified_all(10)),
            &SEED,
            ActiveSetOptions::default(),
            NOW,
        )
        .unwrap();
    assert_eq!(report.peers.len(), 3, "default per-subnet cap");
    assert_eq!(report.skipped_subnet_cap, 7);
    assert!(report.shortfall(&ActiveSetOptions::default()) > 0);
}

#[test]
fn unverified_self_and_equivocating_peers_are_excluded_and_counted() {
    let mut t = table_with_peers(5);
    // Peer 5 equivocates: two signed Version values, same wallclock.
    t.admit(None, &version_value(peer_seed(5), NOW, 1), NOW)
        .unwrap();
    t.admit(None, &version_value(peer_seed(5), NOW, 2), NOW)
        .unwrap();
    assert!(t.has_equivocation(&pubkey_of(peer_seed(5))));
    // Verified: everyone except peer 4. Own identity = peer 1.
    let mut verified = verified_all(5);
    verified.remove(&pubkey_of(peer_seed(4)));
    let report = t
        .select_stake_weighted_peers(
            &pubkey_of(peer_seed(1)),
            &stakes(5, 1_000),
            Some(&verified),
            &SEED,
            ActiveSetOptions::default(),
            NOW,
        )
        .unwrap();
    let chosen: BTreeSet<_> = report.peers.iter().map(|p| p.view.owner).collect();
    assert_eq!(
        chosen,
        [pubkey_of(peer_seed(2)), pubkey_of(peer_seed(3))]
            .into_iter()
            .collect()
    );
    assert_eq!(report.excluded_self, 1);
    assert_eq!(report.excluded_unverified, 1);
    assert_eq!(report.excluded_equivocating, 1);
    // Requiring verification without a verified set fails closed.
    assert!(
        t.select_stake_weighted_peers(
            &[0x99; 32],
            &stakes(5, 1),
            None,
            &SEED,
            ActiveSetOptions::default(),
            NOW
        )
        .is_err()
    );
}

#[test]
fn shred_gate_and_staleness_apply_before_selection() {
    let config = TableConfig {
        shred_version_gate: ShredVersionGate::Exact(7),
        ..TableConfig::default()
    };
    let mut t = CrdsTableModel::new(config);
    t.admit(
        None,
        &contact_info(peer_seed(1), NOW, 7, [45, 1, 1, 1]),
        NOW,
    )
    .unwrap();
    // Wrong shred version: gated at admission.
    let outcome = t
        .admit(
            None,
            &contact_info(peer_seed(2), NOW, 8, [45, 2, 1, 1]),
            NOW,
        )
        .unwrap();
    assert!(matches!(
        outcome,
        AdmissionOutcome::RejectedShredVersion { .. }
    ));
    let report = t
        .select_stake_weighted_peers(
            &[0x99; 32],
            &stakes(2, 1_000),
            Some(&verified_all(2)),
            &SEED,
            ActiveSetOptions::default(),
            NOW,
        )
        .unwrap();
    assert_eq!(report.peers.len(), 1);
    assert_eq!(report.peers[0].view.owner, pubkey_of(peer_seed(1)));
    // After the freshness window the same peer is not selectable.
    let later = t
        .select_stake_weighted_peers(
            &[0x99; 32],
            &stakes(2, 1_000),
            Some(&verified_all(2)),
            &SEED,
            ActiveSetOptions::default(),
            NOW + TableConfig::default().max_age_ms + 1,
        )
        .unwrap();
    assert_eq!(later.peers.len(), 0);
    assert_eq!(later.considered, 0);
}

#[test]
fn selection_is_invariant_under_admission_order() {
    // Differential: same values, opposite arrival order,
    // same seed/stakes => identical active set and order.
    let build = |reverse: bool| {
        let mut t = CrdsTableModel::new(TableConfig::default());
        let mut ns: Vec<u8> = (1..=20).collect();
        if reverse {
            ns.reverse();
        }
        for n in ns {
            t.admit(
                None,
                &contact_info(peer_seed(n), NOW, 7, [45, n, 1, 1]),
                NOW,
            )
            .unwrap();
        }
        t
    };
    let stake_list: Vec<PeerStake> = (1..=20u8)
        .map(|n| PeerStake {
            identity: pubkey_of(peer_seed(n)),
            stake_lamports: u64::from(n) * 1_000,
        })
        .collect();
    let a = build(false)
        .select_stake_weighted_peers(
            &[0x99; 32],
            &stake_list,
            Some(&verified_all(20)),
            &SEED,
            ActiveSetOptions::default(),
            NOW,
        )
        .unwrap();
    let b = build(true)
        .select_stake_weighted_peers(
            &[0x99; 32],
            &stake_list,
            Some(&verified_all(20)),
            &SEED,
            ActiveSetOptions::default(),
            NOW,
        )
        .unwrap();
    assert_eq!(a.peers.len(), GOSSIP_PUSH_ACTIVE_SET_SIZE);
    assert_eq!(a.push_fanout().len(), GOSSIP_PUSH_FANOUT);
    assert_eq!(
        a.peers.iter().map(|p| p.view.owner).collect::<Vec<_>>(),
        b.peers.iter().map(|p| p.view.owner).collect::<Vec<_>>()
    );
    assert_eq!(a.selected_stake_lamports, b.selected_stake_lamports);
}

#[test]
fn duplicate_stake_entries_keep_max_and_bad_options_fail_closed() {
    let t = table_with_peers(2);
    let mut stake_list = stakes(2, 5);
    stake_list.push(PeerStake {
        identity: pubkey_of(peer_seed(1)),
        stake_lamports: 7,
    });
    stake_list.push(PeerStake {
        identity: pubkey_of(peer_seed(1)),
        stake_lamports: 1,
    });
    let report = t
        .select_stake_weighted_peers(
            &[0x99; 32],
            &stake_list,
            Some(&verified_all(2)),
            &SEED,
            ActiveSetOptions::default(),
            NOW,
        )
        .unwrap();
    assert_eq!(report.eligible_stake_lamports, 12);
    for bad in [
        ActiveSetOptions {
            size: 0,
            ..ActiveSetOptions::default()
        },
        ActiveSetOptions {
            size: HARD_MAX_SELECTED_PEERS + 1,
            ..ActiveSetOptions::default()
        },
        ActiveSetOptions {
            max_per_subnet: 0,
            ..ActiveSetOptions::default()
        },
    ] {
        assert!(
            t.select_stake_weighted_peers(
                &[0x99; 32],
                &stake_list,
                Some(&verified_all(2)),
                &SEED,
                bad,
                NOW
            )
            .is_err()
        );
    }
}

// ---------------------------------------------------------------------
// Ping-verified gating binds (identity, socket)
// ---------------------------------------------------------------------

#[test]
fn ping_verified_set_binds_identity_to_advertised_socket() {
    let t = table_with_peers(2);
    let views = t.contact_infos(NOW);
    let owner = pubkey_of(peer_seed(1));
    let socket: SocketAddr = views
        .iter()
        .find(|v| v.owner == owner)
        .unwrap()
        .gossip_socket
        .unwrap();

    let mut cache = GossipPingCache::new(PingCacheConfig {
        ttl_ms: 60_000,
        rate_limit_ms: 0,
        max_peers: 4,
    })
    .unwrap();
    // Nothing verified before a pong.
    assert!(ping_verified_identities(&cache, &views, NOW).is_empty());

    let token = [0x11u8; 32];
    assert_eq!(
        cache.record_ping_sent(owner, socket, &token, NOW).unwrap(),
        PingRecordOutcome::Recorded
    );
    let hash = hash_ping_token(&token);
    let (signature, _) = sign_message(&peer_seed(1), &hash);
    let pong = encode_pong_datagram(&ParsedPong {
        from: owner,
        hash,
        signature,
    })
    .unwrap();
    assert_eq!(
        cache.add_pong(&pong, socket, NOW).unwrap(),
        PongAddOutcome::Verified
    );
    assert_eq!(
        ping_verified_identities(&cache, &views, NOW),
        [owner].into_iter().collect()
    );

    // Same identity advertising a different socket is unverified:
    // the signed contact info alone does not carry verification.
    let mut moved = views.clone();
    for view in &mut moved {
        if view.owner == owner {
            view.gossip_socket = Some("45.9.9.9:8000".parse().unwrap());
        }
    }
    assert!(ping_verified_identities(&cache, &moved, NOW).is_empty());
    // Expired verification is unverified.
    assert!(ping_verified_identities(&cache, &views, NOW + 60_001).is_empty());
}

// ---------------------------------------------------------------------
// Prune stake threshold (canonical constants, local decision)
// ---------------------------------------------------------------------

#[test]
fn prune_threshold_is_15pct_of_min_path_stake_at_least_one() {
    assert_eq!(prune_stake_threshold_lamports(1_000, 2_000), 150);
    assert_eq!(prune_stake_threshold_lamports(2_000, 1_000), 150);
    assert_eq!(prune_stake_threshold_lamports(10, 10), 2); // 1.5 rounds to 2
    assert_eq!(prune_stake_threshold_lamports(0, 1_000_000), 1);
    assert_eq!(
        prune_stake_threshold_lamports(u64::MAX, u64::MAX),
        2_767_011_611_056_432_742
    );
}

#[test]
fn low_stake_or_single_ingress_cannot_prune_origin_path() {
    let ingress = |n: u8, stake: u64| PeerStake {
        identity: pubkey_of(peer_seed(n)),
        stake_lamports: stake,
    };
    // One huge ingress: still below min ingress nodes.
    assert!(!should_prune_origin(&[ingress(1, 1_000_000)], 1_000, 1_000));
    // Same identity twice counts once.
    assert!(!should_prune_origin(
        &[ingress(1, 1_000_000), ingress(1, 1_000_000)],
        1_000,
        1_000
    ));
    // Two Sybil ingress below 15% of min(self, origin)=1000.
    assert!(!should_prune_origin(
        &[ingress(1, 10), ingress(2, 10)],
        1_000,
        5_000
    ));
    // Two ingress reaching the threshold prune.
    assert!(should_prune_origin(
        &[ingress(1, 100), ingress(2, 50)],
        1_000,
        5_000
    ));
}

// ---------------------------------------------------------------------
// Live seam is explicit
// ---------------------------------------------------------------------

#[test]
fn live_seam_names_udp_and_stake_wiring() {
    assert!(!live_gossip_udp_gate_status().available);
    assert!(open_live_gossip_udp().is_err());
    let seam = LIVE_GOSSIP_PEER_SELECTION_SEAM.join(" ");
    assert!(seam.contains("non-loopback UDP"));
    assert!(seam.contains("epoch stake"));
    assert!(seam.contains("CSPRNG"));
    assert!(seam.contains("reference client"));
}
