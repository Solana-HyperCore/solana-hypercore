//! Gossip/CRDS hardening tests.
//!
//! Local model proof only: exact signed bytes through the
//! in-memory parse/verify/admit/merge/push/pull/prune/select
//! and ping-cache paths. No socket is opened, no peer is
//! contacted, UDP to a real peer remains blocked in this VM,
//! and nothing here proves compatibility with a running
//! reference client or devnet.
//!
//! Attack cases pinned here: product-of-caps quota-window
//! memory growth, batch distinct-owner bypass via
//! duplicate/outdated values, stale/future pull callers and
//! malformed filters selecting on an empty table, short-block
//! Bloom filters, directly constructed filters/views forcing
//! allocation or smuggling private sockets, IPv4-mapped IPv6
//! subnet-cap doubling, zero sender identities, epoch
//! -slots bits beyond `num`, and unsolicited/correct-hash
//! forged pong floods forcing unbounded Ed25519 work.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use shc_core::auth::sign_message;
use shc_core::gossip_crds::*;
use shc_core::gossip_ping_pong::*;

const NOW: u64 = 1_700_000_000_000;
const OWN: [u8; 32] = [0x99; 32];
const SEED: [u8; 32] = [0x5e; 32];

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

/// Modern ContactInfo (11) with one gossip socket on `ip`.
fn contact_info_ip(seed: [u8; 32], wallclock: u64, shred: u16, ip: [u8; 4]) -> Vec<u8> {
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
    d.push(1); // one addr
    d.extend_from_slice(&0u32.to_le_bytes()); // IPv4
    d.extend_from_slice(&ip);
    d.push(1); // one socket
    d.push(0); // gossip key
    d.push(0); // addr index
    d.extend(varint(8000));
    d.push(0); // no extensions
    signed(d, seed)
}

/// Modern ContactInfo whose gossip addr is IPv4-mapped IPv6.
fn contact_info_mapped(seed: [u8; 32], wallclock: u64, shred: u16, ip: [u8; 4]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&pubkey_of(seed));
    d.extend(varint(wallclock));
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&shred.to_le_bytes());
    d.extend(varint(3));
    d.extend(varint(0));
    d.extend(varint(8));
    d.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    d.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    d.extend(varint(3));
    d.push(1);
    d.extend_from_slice(&1u32.to_le_bytes()); // IPv6
    d.extend_from_slice(&[0u8; 10]);
    d.extend_from_slice(&[0xff, 0xff]);
    d.extend_from_slice(&ip);
    d.push(1);
    d.push(0);
    d.push(0);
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

fn prune_message(
    seed: [u8; 32],
    prunes: &[[u8; 32]],
    destination: [u8; 32],
    wallclock: u64,
) -> ParsedPruneMessage {
    let pubkey = pubkey_of(seed);
    let mut prune = ParsedPruneMessage {
        from: pubkey,
        pubkey,
        prunes: prunes.to_vec(),
        signature: [0; 64],
        destination,
        wallclock,
    };
    prune.signature = sign_message(&seed, &prune_signable_bytes(&prune, false)).0;
    prune
}

fn pong_datagram(seed: [u8; 32], token: &[u8; 32]) -> Vec<u8> {
    let hash = hash_ping_token(token);
    let (signature, from) = sign_message(&seed, &hash);
    encode_pong_datagram(&ParsedPong {
        from,
        hash,
        signature,
    })
    .unwrap()
}

// ---------------------------------------------------------------------
// Table growth: product-of-caps quota windows
// ---------------------------------------------------------------------

#[test]
fn peer_window_owner_entries_are_globally_capped_across_peers() {
    let config = TableConfig {
        max_peer_window_owner_entries: 2,
        max_distinct_owners_per_peer_window: 10,
        max_values_per_peer_window: 10,
        peer_window_ms: 1_000,
        ..TableConfig::default()
    };
    let mut t = CrdsTableModel::new(config);
    let (a, b, c) = ([11u8; 32], [12u8; 32], [13u8; 32]);
    // Each transport peer introduces a distinct owner; the
    // per-peer caps alone would allow all three.
    assert_eq!(
        t.admit(Some([1; 32]), &version_value(a, NOW, 1), NOW)
            .unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        t.admit(Some([2; 32]), &version_value(b, NOW, 1), NOW)
            .unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(t.peer_window_owner_entries(), 2);
    assert_eq!(
        t.admit(Some([3; 32]), &version_value(c, NOW, 1), NOW)
            .unwrap(),
        AdmissionOutcome::RejectedQuota("peer-window owner entry cap")
    );
    assert_eq!(t.peer_window_owner_entries(), 2);
    assert!(t.get(&CrdsLabel::Version(pubkey_of(c))).is_none());
    // An owner already tracked in that peer's window is not a
    // new entry and still admits.
    assert_eq!(
        t.admit(Some([1; 32]), &version_value(a, NOW + 1, 2), NOW + 1)
            .unwrap(),
        AdmissionOutcome::Replaced
    );
    assert_eq!(t.peer_window_owner_entries(), 2);
    // Window expiry frees the retained owners; the blocked
    // owner then admits and accounting stays exact.
    let later = NOW + 1_000;
    assert_eq!(
        t.admit(Some([3; 32]), &version_value(c, later, 1), later)
            .unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(t.peer_window_owner_entries(), 1);
    // Config clamp: the hard cap cannot be configured away.
    let t = CrdsTableModel::new(TableConfig {
        max_peer_window_owner_entries: usize::MAX,
        ..TableConfig::default()
    });
    assert_eq!(
        t.config().max_peer_window_owner_entries,
        HARD_MAX_PEER_WINDOW_OWNER_ENTRIES
    );
}

// ---------------------------------------------------------------------
// Push/pull batch merge accounting
// ---------------------------------------------------------------------

#[test]
fn batch_owner_cap_counts_duplicate_and_outdated_owners() {
    let (a, b, c) = ([21u8; 32], [22u8; 32], [23u8; 32]);
    let mut t = CrdsTableModel::new(TableConfig::default());
    // B's newer value is already in the table.
    t.admit(None, &version_value(b, NOW + 500, 2), NOW + 500)
        .unwrap();
    let va = version_value(a, NOW + 500, 1);
    let vb_old = version_value(b, NOW, 1); // outdated loser
    let vc = version_value(c, NOW + 500, 1);
    let datagram = encode_gossip_values_message(
        GossipValuesKind::PushMessage,
        &[0xcc; 32],
        &[&va, &vb_old, &vc],
    )
    .unwrap();
    let report = t
        .admit_gossip_message_from(
            [0xcc; 32],
            &datagram,
            NOW + 500,
            BatchLimits {
                max_distinct_owners: 2,
            },
        )
        .unwrap();
    // A inserted (owner 1), B outdated (owner 2, counted),
    // C would be owner 3: cap-rejected, never admitted.
    assert_eq!(report.inserted, 1);
    assert_eq!(report.outdated, 1);
    assert_eq!(report.rejected, 1);
    assert_eq!(
        report.outcomes[2].outcome,
        BatchOutcome::RejectedBatchOwnerCap
    );
    assert!(t.get(&CrdsLabel::Version(pubkey_of(c))).is_none());

    // Same for a table duplicate: it consumes its owner slot.
    let datagram =
        encode_gossip_values_message(GossipValuesKind::PullResponse, &[0xcc; 32], &[&va, &vc])
            .unwrap();
    let report = t
        .admit_gossip_message_from(
            [0xcc; 32],
            &datagram,
            NOW + 500,
            BatchLimits {
                max_distinct_owners: 1,
            },
        )
        .unwrap();
    assert_eq!(report.duplicate, 1);
    assert_eq!(
        report.outcomes[1].outcome,
        BatchOutcome::RejectedBatchOwnerCap
    );
}

#[test]
fn zero_sender_push_pull_encoding_is_refused() {
    let v = version_value([24u8; 32], NOW, 1);
    assert!(matches!(
        encode_gossip_values_message(GossipValuesKind::PushMessage, &[0; 32], &[&v]),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // Forged value in a batch still fails the whole encode.
    let mut forged = v.clone();
    forged[10] ^= 1;
    assert_eq!(
        encode_gossip_values_message(GossipValuesKind::PushMessage, &[0xcc; 32], &[&forged]),
        Err(GossipCrdsError::SignatureInvalid)
    );
}

// ---------------------------------------------------------------------
// Pull filter / caller freshness / malformed CRDS
// ---------------------------------------------------------------------

#[test]
fn pull_selection_validates_caller_filter_and_timeout_up_front() {
    let t = CrdsTableModel::new(TableConfig::default());
    let filter = build_crds_filter(&[], &[1], 64).unwrap();
    // Fresh caller, empty table: fine.
    let report = t
        .select_pull_response(&filter, NOW, PullSelectionOptions::default(), NOW)
        .unwrap();
    assert_eq!(report.considered, 0);
    // Stale and future callers are errors even with nothing
    // to select; they must not silently select either.
    for caller in [NOW - PULL_CRDS_TIMEOUT_MS - 1, NOW + PULL_CRDS_TIMEOUT_MS] {
        assert!(matches!(
            t.select_pull_response(&filter, caller, PullSelectionOptions::default(), NOW),
            Err(GossipCrdsError::BoundExceeded(_))
        ));
    }
    // Unbounded/zero timeout cannot widen the window.
    for timeout_ms in [0, HARD_MAX_HANDSHAKE_PULL_TIMEOUT_MS + 1, u64::MAX] {
        let options = PullSelectionOptions {
            timeout_ms,
            ..PullSelectionOptions::default()
        };
        assert!(
            t.select_pull_response(&filter, NOW, options, NOW).is_err(),
            "timeout {timeout_ms}"
        );
    }
    // Malformed filter errors on an empty table too.
    let short_blocks = ParsedCrdsFilter {
        keys: vec![1],
        blocks: vec![0],
        bit_len: 128,
        num_bits_set: 0,
        mask: !0,
        mask_bits: 0,
    };
    assert!(
        t.select_pull_response(&short_blocks, NOW, PullSelectionOptions::default(), NOW)
            .is_err()
    );
    assert!(validate_crds_filter(&short_blocks).is_err());
}

#[test]
fn filter_grammar_requires_exact_blocks_and_encoding_is_fail_closed() {
    // Wire filter: 1 key, 1 block, but bit_len 128 needs 2.
    let mut d = Vec::new();
    d.extend_from_slice(&1u64.to_le_bytes());
    d.extend_from_slice(&1u64.to_le_bytes());
    d.push(1);
    d.extend_from_slice(&1u64.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&128u64.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&(!0u64).to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    // Rejected (bitvec capacity sanitize fires first).
    assert!(parse_crds_filter_prefix(&d).is_err());
    // Directly constructed filters outside parse bounds do
    // not encode (no unbounded allocation, no bad bytes).
    for bad in [
        ParsedCrdsFilter {
            keys: vec![1; MAX_FILTER_KEYS + 1],
            blocks: vec![0],
            bit_len: 64,
            num_bits_set: 0,
            mask: !0,
            mask_bits: 0,
        },
        ParsedCrdsFilter {
            keys: vec![1],
            blocks: vec![0b101],
            bit_len: 64,
            num_bits_set: 99, // popcount mismatch
            mask: !0,
            mask_bits: 0,
        },
        ParsedCrdsFilter {
            keys: vec![1],
            blocks: vec![0, 0],
            bit_len: 64, // extra block
            num_bits_set: 0,
            mask: !0,
            mask_bits: 0,
        },
    ] {
        assert!(try_encode_crds_filter(&bad).is_err());
        assert!(encode_crds_filter(&bad).is_empty());
    }
    // A valid filter round-trips exactly.
    let filter = build_crds_filter(&[[7u8; 32]], &[1, 2], 1024).unwrap();
    let encoded = try_encode_crds_filter(&filter).unwrap();
    assert_eq!(encoded, encode_crds_filter(&filter));
    let (parsed, consumed) = parse_crds_filter_prefix(&encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(parsed, filter);
}

#[test]
fn epoch_slots_bits_beyond_num_are_malformed() {
    // EpochSlots index 0, one uncompressed entry: first_slot
    // NOW-ish slot, num 4, bit_len 8 with bit 7 set (beyond
    // num). Signed by its owner; grammar still rejects.
    let seed = [25u8; 32];
    let mut d = Vec::new();
    d.extend_from_slice(&5u32.to_le_bytes());
    d.push(0);
    d.extend_from_slice(&pubkey_of(seed));
    d.extend_from_slice(&1u64.to_le_bytes()); // one entry
    d.extend_from_slice(&1u32.to_le_bytes()); // uncompressed
    d.extend_from_slice(&100u64.to_le_bytes()); // first_slot
    d.extend_from_slice(&4u64.to_le_bytes()); // num
    d.push(1); // bitvec present
    d.extend_from_slice(&1u64.to_le_bytes()); // one block
    d.push(0b1000_0001);
    d.extend_from_slice(&8u64.to_le_bytes()); // bit_len
    d.extend_from_slice(&NOW.to_le_bytes());
    let value = signed(d, seed);
    assert!(matches!(
        parse_any_crds_value(&value),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
    let mut t = CrdsTableModel::new(TableConfig::default());
    assert!(t.admit(None, &value, NOW).is_err());
    assert!(t.is_empty());
}

// ---------------------------------------------------------------------
// Contact-info / shred-version / eclipse selection
// ---------------------------------------------------------------------

#[test]
fn contact_compat_refuses_zero_identity_and_unusable_sockets() {
    let view = |owner: [u8; 32], socket: Option<&str>| ContactInfoView {
        owner,
        wallclock: NOW,
        outset: Some(NOW),
        shred_version: 42,
        gossip_socket: socket.map(|s| s.parse::<SocketAddr>().unwrap()),
        legacy: false,
        socket_count: 1,
    };
    let local = view([1; 32], Some("45.1.1.1:8000"));
    assert_eq!(
        assess_contact_info_compat(
            &local,
            &view([2; 32], Some("45.1.1.2:8000")),
            NOW,
            15_000,
            15_000
        ),
        ContactInfoCompat::Compatible
    );
    assert_eq!(
        assess_contact_info_compat(
            &local,
            &view([0; 32], Some("45.1.1.2:8000")),
            NOW,
            15_000,
            15_000
        ),
        ContactInfoCompat::InvalidIdentity
    );
    // Private, loopback, zero-port, and multicast sockets in
    // a directly constructed view never read compatible.
    for socket in [
        "192.168.1.5:8000",
        "127.0.0.1:8000",
        "45.1.1.2:0",
        "224.0.0.1:8000",
        "0.0.0.0:8000",
    ] {
        assert_eq!(
            assess_contact_info_compat(&local, &view([2; 32], Some(socket)), NOW, 15_000, 15_000),
            ContactInfoCompat::MissingGossipSocket,
            "{socket}"
        );
    }
}

#[test]
fn mapped_ipv6_shares_native_ipv4_subnet_allowance() {
    // 3 native + 3 IPv4-mapped peers, all in 45.1.1.0/24,
    // all staked and ping-verified: one subnet allowance of
    // 3 total, not 3 per address form.
    let mut t = CrdsTableModel::new(TableConfig::default());
    let mut stakes = Vec::new();
    let mut verified = BTreeSet::new();
    for n in 1..=3u8 {
        let seed = [30 + n; 32];
        t.admit(None, &contact_info_ip(seed, NOW, 42, [45, 1, 1, n]), NOW)
            .unwrap();
        stakes.push(PeerStake {
            identity: pubkey_of(seed),
            stake_lamports: 1_000,
        });
        verified.insert(pubkey_of(seed));
    }
    for n in 4..=6u8 {
        let seed = [30 + n; 32];
        t.admit(
            None,
            &contact_info_mapped(seed, NOW, 42, [45, 1, 1, n]),
            NOW,
        )
        .unwrap();
        stakes.push(PeerStake {
            identity: pubkey_of(seed),
            stake_lamports: 1_000,
        });
        verified.insert(pubkey_of(seed));
    }
    // Mapped sockets are dialable views (public embedded v4).
    assert_eq!(t.contact_infos(NOW).len(), 6);
    let report = t
        .select_stake_weighted_peers(
            &OWN,
            &stakes,
            Some(&verified),
            &SEED,
            ActiveSetOptions::default(),
            NOW,
        )
        .unwrap();
    assert_eq!(report.peers.len(), 3);
    assert_eq!(report.skipped_subnet_cap, 3);
}

#[test]
fn cached_contact_view_and_shred_gate_agree_across_paths() {
    let config = TableConfig {
        shred_version_gate: ShredVersionGate::Exact(42),
        ..TableConfig::default()
    };
    let mut t = CrdsTableModel::new(config);
    let good = [41u8; 32];
    let bad = [42u8; 32];
    t.admit(None, &contact_info_ip(good, NOW, 42, [45, 2, 2, 1]), NOW)
        .unwrap();
    // Mismatched shred version: refused at admission, so it
    // can appear in no listing/selection path.
    assert_eq!(
        t.admit(None, &contact_info_ip(bad, NOW, 43, [45, 2, 2, 2]), NOW)
            .unwrap(),
        AdmissionOutcome::RejectedShredVersion {
            expected: 42,
            got: 43
        }
    );
    let entry = t.get(&CrdsLabel::ContactInfo(pubkey_of(good))).unwrap();
    assert_eq!(entry.cached_shred_version, Some(42));
    assert_eq!(
        entry.cached_contact_view.map(|v| v.owner),
        Some(pubkey_of(good))
    );
    assert_eq!(t.contact_infos(NOW).len(), 1);
    assert!(t.peer_eligible(&pubkey_of(good), NOW));
    assert!(!t.peer_eligible(&pubkey_of(bad), NOW));
    // Push selection carries the good contact info only.
    let prune = PruneState::new(OWN);
    let dedup = PushDedup::new(16);
    let push = t.select_push_values(
        &[0xee; 32],
        &prune,
        &dedup,
        PushSelectionOptions::default(),
        NOW,
    );
    assert_eq!(push.values.len(), 1);
    assert_eq!(push.excluded_shred_version, 0);
}

// ---------------------------------------------------------------------
// Prune zero identities
// ---------------------------------------------------------------------

#[test]
fn prune_forged_signer_fails_closed_and_own_origin_never_suppressed() {
    let peer_seed = [51u8; 32];
    let peer = pubkey_of(peer_seed);
    let origin = pubkey_of([52u8; 32]);
    let mut prune = PruneState::new(OWN);
    // Tampered signature: refused, nothing suppressed.
    let mut msg = prune_message(peer_seed, &[origin], OWN, NOW);
    msg.signature[0] ^= 1;
    assert!(!verify_prune_signature(&msg));
    assert_eq!(
        prune.apply_from(peer, &msg, NOW),
        PruneApplyOutcome::SignatureInvalid
    );
    assert!(!prune.is_suppressed(&peer, &origin, NOW));
    assert!(encode_prune_datagram(&msg).is_err());
    // The untampered prune applies.
    let msg = prune_message(peer_seed, &[origin], OWN, NOW);
    assert_eq!(
        prune.apply_from(peer, &msg, NOW),
        PruneApplyOutcome::Applied {
            origins_recorded: 1
        }
    );
    assert!(prune.is_suppressed(&peer, &origin, NOW));
    // Own origin is still never suppressed.
    let msg = prune_message(peer_seed, &[OWN], OWN, NOW);
    assert_eq!(
        prune.apply_from(peer, &msg, NOW),
        PruneApplyOutcome::Applied {
            origins_recorded: 0
        }
    );
    assert!(!prune.is_suppressed(&peer, &OWN, NOW));
}

// ---------------------------------------------------------------------
// Ping cache: forged/unsolicited pong work bounds
// ---------------------------------------------------------------------

fn make_cache() -> GossipPingCache {
    GossipPingCache::new(PingCacheConfig {
        ttl_ms: 60_000,
        rate_limit_ms: 0,
        max_peers: 4,
    })
    .unwrap()
}

#[test]
fn unsolicited_and_wrong_token_pongs_cost_no_verification_and_mutate_nothing() {
    let peer_seed = [61u8; 32];
    let peer = pubkey_of(peer_seed);
    let addr: SocketAddr = "127.0.0.1:9201".parse().unwrap();
    let token = [9u8; 32];
    let mut cache = make_cache();
    // Unsolicited forged pong: unknown pending, not a
    // signature error, and no state is created.
    let mut forged = pong_datagram(peer_seed, &token);
    forged[70] ^= 1;
    assert_eq!(
        cache.add_pong(&forged, addr, NOW).unwrap(),
        PongAddOutcome::UnknownPending
    );
    assert!(cache.is_empty());
    cache.record_ping_sent(peer, addr, &token, NOW).unwrap();
    // Wrong-token forged pong: hash mismatch, pending kept.
    let mut wrong = pong_datagram(peer_seed, &[8u8; 32]);
    wrong[70] ^= 1;
    assert_eq!(
        cache.add_pong(&wrong, addr, NOW).unwrap(),
        PongAddOutcome::HashMismatch
    );
    // Wrong source socket: unknown pending, pending kept.
    let other: SocketAddr = "127.0.0.1:9202".parse().unwrap();
    assert_eq!(
        cache
            .add_pong(&pong_datagram(peer_seed, &token), other, NOW)
            .unwrap(),
        PongAddOutcome::UnknownPending
    );
    // The real answer still verifies, exactly once.
    assert_eq!(
        cache
            .add_pong(&pong_datagram(peer_seed, &token), addr, NOW)
            .unwrap(),
        PongAddOutcome::Verified
    );
    assert_eq!(
        cache
            .add_pong(&pong_datagram(peer_seed, &token), addr, NOW)
            .unwrap(),
        PongAddOutcome::UnknownPending
    );
}

#[test]
fn correct_hash_forgeries_are_capped_per_pending_ping() {
    let peer_seed = [62u8; 32];
    let peer = pubkey_of(peer_seed);
    let addr: SocketAddr = "127.0.0.1:9203".parse().unwrap();
    let token = [10u8; 32];
    let mut cache = make_cache();
    cache.record_ping_sent(peer, addr, &token, NOW).unwrap();
    let mut forged = pong_datagram(peer_seed, &token);
    forged[70] ^= 1;
    // Below the cap the pending entry survives each forgery.
    for _ in 1..MAX_PONG_VERIFY_ATTEMPTS_PER_PENDING {
        assert_eq!(
            cache.add_pong(&forged, addr, NOW),
            Err(GossipPingPongError::SignatureInvalid)
        );
    }
    // At the cap the pending entry is dropped: further
    // forgeries are unknown-pending (no verification), and
    // even the honest pong no longer verifies against the
    // dropped ping. Re-pinging restores verification.
    assert_eq!(
        cache.add_pong(&forged, addr, NOW),
        Err(GossipPingPongError::SignatureInvalid)
    );
    assert_eq!(
        cache.add_pong(&forged, addr, NOW).unwrap(),
        PongAddOutcome::UnknownPending
    );
    assert_eq!(
        cache
            .add_pong(&pong_datagram(peer_seed, &token), addr, NOW)
            .unwrap(),
        PongAddOutcome::UnknownPending
    );
    assert!(!cache.is_verified(&peer, addr, NOW));
    cache.record_ping_sent(peer, addr, &token, NOW).unwrap();
    assert_eq!(
        cache
            .add_pong(&pong_datagram(peer_seed, &token), addr, NOW)
            .unwrap(),
        PongAddOutcome::Verified
    );
    assert!(cache.is_verified(&peer, addr, NOW));
}

#[test]
fn ping_cache_refuses_unusable_sockets_and_purges_by_expiry() {
    let peer = pubkey_of([63u8; 32]);
    let token = [11u8; 32];
    let mut cache = GossipPingCache::new(PingCacheConfig {
        ttl_ms: 1_000,
        rate_limit_ms: 0,
        max_peers: 2,
    })
    .unwrap();
    for bad in ["127.0.0.1:0", "0.0.0.0:8000", "224.0.0.1:8000"] {
        let addr: SocketAddr = bad.parse().unwrap();
        assert!(matches!(
            cache.record_ping_sent(peer, addr, &token, NOW),
            Err(GossipPingPongError::BoundExceeded(_))
        ));
    }
    assert!(cache.is_empty());
    // Fill, expire, refill: purge frees capacity exactly.
    let a1: SocketAddr = "127.0.0.1:9301".parse().unwrap();
    let a2: SocketAddr = "127.0.0.1:9302".parse().unwrap();
    cache.record_ping_sent(peer, a1, &token, NOW).unwrap();
    cache
        .record_ping_sent(pubkey_of([64u8; 32]), a2, &token, NOW)
        .unwrap();
    assert_eq!(
        cache
            .record_ping_sent(pubkey_of([65u8; 32]), a1, &token, NOW)
            .unwrap(),
        PingRecordOutcome::AtCapacity
    );
    // Clock rollback never expires entries early.
    cache.purge_expired(NOW - 5_000);
    assert_eq!(cache.len(), 2);
    cache.purge_expired(NOW + 1_001);
    assert!(cache.is_empty());
    assert_eq!(
        cache
            .record_ping_sent(pubkey_of([65u8; 32]), a1, &token, NOW + 1_001)
            .unwrap(),
        PingRecordOutcome::Recorded
    );
}

#[test]
fn ping_verified_identities_refuse_zero_and_unusable_views() {
    let peer_seed = [66u8; 32];
    let peer = pubkey_of(peer_seed);
    let addr: SocketAddr = "45.3.3.3:8000".parse().unwrap();
    let token = [12u8; 32];
    let mut cache = make_cache();
    cache.record_ping_sent(peer, addr, &token, NOW).unwrap();
    assert_eq!(
        cache
            .add_pong(&pong_datagram(peer_seed, &token), addr, NOW)
            .unwrap(),
        PongAddOutcome::Verified
    );
    let view = |owner: [u8; 32], socket: SocketAddr| ContactInfoView {
        owner,
        wallclock: NOW,
        outset: Some(NOW),
        shred_version: 42,
        gossip_socket: Some(socket),
        legacy: false,
        socket_count: 1,
    };
    let zero_port: SocketAddr = "45.3.3.3:0".parse().unwrap();
    let views = vec![view(peer, addr), view([0; 32], addr), view(peer, zero_port)];
    let verified = ping_verified_identities(&cache, &views, NOW);
    assert_eq!(verified, BTreeSet::from([peer]));
}
