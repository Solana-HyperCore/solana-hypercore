#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Push/pull/prune live-compat simulation tests.
//!
//! In-memory only: no socket, no devnet peer contacted, no real
//! keys. Synthetic seeds sign exact datagram bytes locally, the
//! same way a host would hand pre-signed bytes to the simulation;
//! the module under test holds no key material. Passing these
//! tests proves the local parse/verify/admit/select/encode paths
//! agree with each other under the stated bounds — not
//! compatibility with a running reference client.

use shc_core::auth::sign_message;
use shc_core::gossip_crds::*;

const NOW: u64 = 1_700_000_000_000;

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

/// Modern ContactInfo (11) with one gossip socket
/// 1.2.3.4:`port` (port 0 = present but unusable).
fn contact_info_data(pubkey: [u8; 32], wallclock: u64, shred_version: u16, port: u64) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&pubkey);
    d.extend(varint(wallclock));
    d.extend_from_slice(&1u64.to_le_bytes()); // outset
    d.extend_from_slice(&shred_version.to_le_bytes());
    d.extend(varint(3));
    d.extend(varint(0));
    d.extend(varint(8));
    d.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    d.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    d.extend(varint(3));
    d.push(1);
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&[1, 2, 3, 4]);
    d.push(1);
    d.extend_from_slice(&[0, 0]);
    d.extend(varint(port));
    d.push(0);
    d
}

fn version_data(from: [u8; 32], wallclock: u64, feature_set: u32) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&7u32.to_le_bytes());
    d.extend_from_slice(&from);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&1u16.to_le_bytes());
    d.push(1);
    d.extend_from_slice(&0xabcd_u32.to_le_bytes());
    d.extend_from_slice(&feature_set.to_le_bytes());
    d
}

fn node(seed: [u8; 32], shred_version: u16, port: u64) -> HandshakeNode {
    node_with_config(seed, shred_version, port, TableConfig::default())
}

fn node_with_config(
    seed: [u8; 32],
    shred_version: u16,
    port: u64,
    config: TableConfig,
) -> HandshakeNode {
    let identity = pubkey_of(seed);
    let value = signed(contact_info_data(identity, NOW, shred_version, port), seed);
    HandshakeNode::new(identity, value, config, NOW).unwrap()
}

/// Pre-signed prune datagram from `seed`'s identity, built
/// through the module's own encoder (host signs, module encodes).
fn prune_datagram(
    seed: [u8; 32],
    prunes: &[[u8; 32]],
    destination: [u8; 32],
    wallclock: u64,
    with_prefix: bool,
) -> Vec<u8> {
    let pubkey = pubkey_of(seed);
    let mut prune = ParsedPruneMessage {
        from: pubkey,
        pubkey,
        prunes: prunes.to_vec(),
        signature: [0u8; 64],
        destination,
        wallclock,
    };
    prune.signature = sign_message(&seed, &prune_signable_bytes(&prune, with_prefix)).0;
    encode_prune_datagram(&prune).unwrap()
}

fn seed_version(node: &mut HandshakeNode, owner_seed: [u8; 32], feature_set: u32) -> [u8; 32] {
    let owner = pubkey_of(owner_seed);
    let value = signed(version_data(owner, NOW, feature_set), owner_seed);
    assert_eq!(
        node.table_mut().admit(None, &value, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    owner
}

#[test]
fn handshake_converges_via_pull_and_push() {
    let mut a = node([1u8; 32], 42, 8000);
    let mut b = node([2u8; 32], 42, 8001);
    let report =
        simulate_contact_info_handshake(&mut a, &mut b, NOW, HandshakeLimits::default()).unwrap();
    assert_eq!(report.label, HANDSHAKE_SIM_LABEL);
    assert!(report.converged, "{report:?}");
    assert_eq!(report.stopped, HandshakeStopped::Converged);
    assert!(report.a_knows_b && report.b_knows_a);
    assert!(report.pull_requests >= 2);
    assert!(report.datagrams_sent >= report.pull_requests);
    assert!(report.bytes_sent > 0);
    assert_eq!(report.compat_a_view_of_b, ContactInfoCompat::Compatible);
    assert!(a.knows_peer(&b.identity(), NOW));
    assert!(b.knows_peer(&a.identity(), NOW));
}

#[test]
fn prune_encode_roundtrip_and_rejects() {
    let seed = [3u8; 32];
    let destination = [0x99u8; 32];
    let origins = [[1u8; 32], [2u8; 32]];
    for with_prefix in [false, true] {
        let datagram = prune_datagram(seed, &origins, destination, NOW, with_prefix);
        assert_eq!(datagram.len(), 180 + 64);
        let parsed = parse_prune_message(&datagram).unwrap();
        assert!(verify_prune_signature(&parsed));
        // Encode is the exact inverse of parse.
        assert_eq!(encode_prune_datagram(&parsed).unwrap(), datagram);
    }
    let pubkey = pubkey_of(seed);
    let base = ParsedPruneMessage {
        from: pubkey,
        pubkey,
        prunes: origins.to_vec(),
        signature: [0u8; 64],
        destination,
        wallclock: NOW,
    };
    // Unsigned / bad signature never encodes.
    assert_eq!(
        encode_prune_datagram(&base),
        Err(GossipCrdsError::SignatureInvalid)
    );
    // Outer sender differing from prune pubkey rejects.
    let mut wrong_from = base.clone();
    wrong_from.from = [7u8; 32];
    assert!(matches!(
        encode_prune_datagram(&wrong_from),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // Origin count above the wire cap rejects before signing
    // is even checked.
    let mut too_many = base.clone();
    too_many.prunes = (0..33u8).map(|i| [i; 32]).collect();
    assert!(matches!(
        encode_prune_datagram(&too_many),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // Wallclock at the sanitize bound rejects.
    let mut bad_clock = base;
    bad_clock.wallclock = 1_000_000_000_000_000;
    assert!(matches!(
        encode_prune_datagram(&bad_clock),
        Err(GossipCrdsError::Sanitize(_))
    ));
}

#[test]
fn live_exchange_prune_suppresses_push_pull_still_converges() {
    let (seed_a, seed_b) = ([4u8; 32], [5u8; 32]);
    let mut a = node(seed_a, 42, 8000);
    let mut b = node(seed_b, 42, 8001);
    // A relays a third party's value; B prunes that origin
    // from A (prune is push-only: pull is unaffected).
    let origin = seed_version(&mut a, [6u8; 32], 777);
    let prune = prune_datagram(seed_b, &[origin], a.identity(), NOW, false);
    let report = simulate_gossip_live_exchange(
        &mut a,
        &mut b,
        NOW,
        LiveExchangeOptions {
            prune_datagrams_to_a: vec![prune],
            ..LiveExchangeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.prune_datagrams_delivered, 1);
    assert_eq!(report.prune_applied, 1);
    assert_eq!(report.prune_rejected, 0);
    assert_eq!(report.prune_origins_recorded, 1);
    assert!(
        report.push_values_excluded_pruned >= 1,
        "push A->B must honour B's prune: {report:?}"
    );
    assert!(report.handshake.converged, "{report:?}");
    assert!(a.push_suppressed(&b.identity(), &origin, NOW));
    // A's own origin is never suppressed.
    assert!(!a.push_suppressed(&b.identity(), &a.identity(), NOW));
}

#[test]
fn prune_suppression_expires_and_round_step_advances_time() {
    let (seed_a, seed_b) = ([7u8; 32], [8u8; 32]);
    // Direct node application: fresh at wallclock+500, gone at +501.
    let mut a = node(seed_a, 42, 8000);
    let origin = [0x42u8; 32];
    let prune = prune_datagram(seed_b, &[origin], a.identity(), NOW, true);
    assert_eq!(
        a.apply_prune_datagram(&prune, NOW).unwrap(),
        PruneApplyOutcome::Applied {
            origins_recorded: 1
        }
    );
    assert!(a.push_suppressed(&pubkey_of(seed_b), &origin, NOW + PRUNE_TIMEOUT_MS));
    assert!(!a.push_suppressed(&pubkey_of(seed_b), &origin, NOW + PRUNE_TIMEOUT_MS + 1));

    // Live exchange with a step past prune expiry and a peer
    // that can never converge (unusable gossip socket): rounds
    // advance simulated time and stop on no progress.
    let mut a = node(seed_a, 42, 8000);
    let mut b = node(seed_b, 42, 0);
    let origin = seed_version(&mut a, [9u8; 32], 1);
    let prune = prune_datagram(seed_b, &[origin], a.identity(), NOW, false);
    let report = simulate_gossip_live_exchange(
        &mut a,
        &mut b,
        NOW,
        LiveExchangeOptions {
            round_step_ms: PRUNE_TIMEOUT_MS + 100,
            prune_datagrams_to_a: vec![prune],
            ..LiveExchangeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.prune_applied, 1);
    assert!(!report.handshake.converged);
    assert_eq!(
        report.handshake.compat_a_view_of_b,
        ContactInfoCompat::MissingGossipSocket
    );
    assert!(report.handshake.rounds_run >= 2, "{report:?}");
    assert_eq!(
        report.final_now_ms,
        NOW + (PRUNE_TIMEOUT_MS + 100) * (report.handshake.rounds_run as u64 - 1)
    );
    // By the final round the prune has expired.
    assert!(!a.push_suppressed(&b.identity(), &origin, report.final_now_ms));
}

#[test]
fn wrong_direction_and_garbage_prunes_are_counted_rejected() {
    let (seed_a, seed_b) = ([10u8; 32], [11u8; 32]);
    let mut a = node(seed_a, 42, 8000);
    let mut b = node(seed_b, 42, 8001);
    // Signed by A but queued as if from B; plus raw garbage.
    let wrong_signer = prune_datagram(seed_a, &[[1u8; 32]], a.identity(), NOW, false);
    let report = simulate_gossip_live_exchange(
        &mut a,
        &mut b,
        NOW,
        LiveExchangeOptions {
            prune_datagrams_to_a: vec![wrong_signer, vec![3, 0, 0, 0, 9, 9]],
            ..LiveExchangeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.prune_datagrams_delivered, 2);
    assert_eq!(report.prune_applied, 0);
    assert_eq!(report.prune_rejected, 2);
    assert!(a.prune_state().is_empty());
    assert!(report.handshake.converged, "{report:?}");
}

#[test]
fn live_exchange_bounds_are_enforced() {
    let (seed_a, seed_b) = ([12u8; 32], [13u8; 32]);
    // Prune count above the hard cap rejects before delivery.
    let mut a = node(seed_a, 42, 8000);
    let mut b = node(seed_b, 42, 8001);
    let prune = prune_datagram(seed_b, &[[1u8; 32]], a.identity(), NOW, false);
    let too_many = vec![prune.clone(); HARD_MAX_LIVE_PRUNE_DATAGRAMS + 1];
    assert!(matches!(
        simulate_gossip_live_exchange(
            &mut a,
            &mut b,
            NOW,
            LiveExchangeOptions {
                prune_datagrams_to_a: too_many,
                ..LiveExchangeOptions::default()
            },
        ),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
    assert!(a.prune_state().is_empty());

    // Prune datagrams are charged to the byte budget: a budget
    // smaller than one prune stops before any round or apply.
    let mut a = node(seed_a, 42, 8000);
    let mut b = node(seed_b, 42, 8001);
    let report = simulate_gossip_live_exchange(
        &mut a,
        &mut b,
        NOW,
        LiveExchangeOptions {
            limits: HandshakeLimits {
                max_total_bytes: 10,
                ..HandshakeLimits::default()
            },
            prune_datagrams_to_a: vec![prune],
            ..LiveExchangeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.handshake.stopped, HandshakeStopped::TotalByteBudget);
    assert_eq!(report.handshake.rounds_run, 0);
    assert_eq!(report.prune_datagrams_delivered, 0);
    assert!(a.prune_state().is_empty());

    // Pull timeout clamps to its hard cap; jitter is validated
    // against the clamped value.
    let clamped = HandshakeLimits {
        pull_timeout_ms: u64::MAX,
        jitter_ms: HARD_MAX_HANDSHAKE_PULL_TIMEOUT_MS / 4 - 1,
        ..HandshakeLimits::default()
    }
    .clamped()
    .unwrap();
    assert_eq!(clamped.pull_timeout_ms, HARD_MAX_HANDSHAKE_PULL_TIMEOUT_MS);
    assert!(
        HandshakeLimits {
            pull_timeout_ms: u64::MAX,
            jitter_ms: HARD_MAX_HANDSHAKE_PULL_TIMEOUT_MS / 4,
            ..HandshakeLimits::default()
        }
        .clamped()
        .is_err()
    );

    // Round step clamps: final time never jumps past the cap
    // per round even when the caller asks for more.
    let mut a = node(seed_a, 42, 8000);
    let mut b = node(seed_b, 42, 0);
    let report = simulate_gossip_live_exchange(
        &mut a,
        &mut b,
        NOW,
        LiveExchangeOptions {
            round_step_ms: u64::MAX,
            ..LiveExchangeOptions::default()
        },
    )
    .unwrap();
    assert!(
        report.final_now_ms
            <= NOW
                + HARD_MAX_LIVE_ROUND_STEP_MS
                    * (report.handshake.rounds_run.saturating_sub(1) as u64),
        "{report:?}"
    );
}

#[test]
fn withheld_push_values_are_not_marked_sent_and_eventually_arrive() {
    let mut a = node([14u8; 32], 42, 8000);
    let mut b = node([15u8; 32], 42, 8001);
    let owners = [
        seed_version(&mut a, [16u8; 32], 1),
        seed_version(&mut a, [17u8; 32], 2),
        seed_version(&mut a, [18u8; 32], 3),
    ];
    let report = simulate_gossip_live_exchange(
        &mut a,
        &mut b,
        NOW,
        LiveExchangeOptions {
            limits: HandshakeLimits {
                max_rounds: 8,
                max_values_per_message: 1,
                ..HandshakeLimits::default()
            },
            ..LiveExchangeOptions::default()
        },
    )
    .unwrap();
    assert!(report.handshake.values_withheld_by_cap > 0, "{report:?}");
    for owner in owners {
        assert!(
            b.table().get(&CrdsLabel::Version(owner)).is_some(),
            "seeded value for {owner:?} never reached B: {report:?}"
        );
    }
}

#[test]
fn shred_gate_blocks_convergence_and_same_identity_rejects() {
    let config = TableConfig {
        shred_version_gate: ShredVersionGate::Exact(42),
        ..TableConfig::default()
    };
    let mut a = node_with_config([19u8; 32], 42, 8000, config);
    let mut b = node([20u8; 32], 43, 8001);
    let report =
        simulate_contact_info_handshake(&mut a, &mut b, NOW, HandshakeLimits::default()).unwrap();
    assert!(!report.converged, "{report:?}");
    assert_eq!(
        report.compat_a_view_of_b,
        ContactInfoCompat::ShredVersionMismatch {
            local: 42,
            remote: 43
        }
    );
    assert!(!a.knows_peer(&b.identity(), NOW));

    let mut a = node([21u8; 32], 42, 8000);
    let mut same = node([21u8; 32], 42, 8000);
    assert!(matches!(
        simulate_contact_info_handshake(&mut a, &mut same, NOW, HandshakeLimits::default()),
        Err(GossipCrdsError::Sanitize(_))
    ));
}
