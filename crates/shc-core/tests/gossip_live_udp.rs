//! Gossip live-UDP feasible proof + exact blocker tests.
//!
//! Ping/pong authentication (discriminants 4/5, 132-byte
//! datagrams, token/hash signable bytes), the bounded
//! pending/verified cache, one real loopback UDP ping->pong
//! exchange, and the executable live-gossip gate. The only
//! sockets opened are 127.0.0.1 ephemeral loopback ports inside
//! the harness; no devnet or reference peer is contacted and
//! nothing here proves live-cluster compatibility. Host signs
//! with synthetic seeds; the module holds no keys.

use std::net::SocketAddr;

use shc_core::auth::sign_message;
use shc_core::gossip_ping_pong::*;
use shc_core::hash::from_hex;
use shc_core::net_runtime::{GOSSIP_PING_PONG_BYTES, GossipMessageKind, classify_gossip_datagram};

const NOW: u64 = 1_700_000_000_000;

fn pubkey_of(seed: [u8; 32]) -> [u8; 32] {
    sign_message(&seed, b"probe").1
}

fn ping_datagram(seed: [u8; 32], token: [u8; 32]) -> Vec<u8> {
    let (signature, from) = sign_message(&seed, &token);
    encode_ping_datagram(&ParsedPing {
        from,
        token,
        signature,
    })
    .unwrap()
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

fn addr(port: u16) -> SocketAddr {
    format!("127.0.0.1:{port}").parse().unwrap()
}

fn make_cache(ttl_ms: u64, rate_limit_ms: u64, max_peers: usize) -> GossipPingCache {
    GossipPingCache::new(PingCacheConfig {
        ttl_ms,
        rate_limit_ms,
        max_peers,
    })
    .unwrap()
}

#[test]
fn token_hash_matches_python_known_answer() {
    // SHA256("SOLANA_PING_PONG" || 0x00..0x1f), computed with
    // Python hashlib independently of this tree.
    let mut token = [0u8; 32];
    for (i, byte) in token.iter_mut().enumerate() {
        *byte = i as u8;
    }
    assert_eq!(
        hash_ping_token(&token).to_vec(),
        from_hex("bf9a8737383a7cc25508e2ebfebdcbf88049c44976e73af137bc73e7cdf99a71").unwrap()
    );
    // The domain prefix is load-bearing: a bare token hash (the
    // pre-domain form) must not be accepted as the pong hash.
    assert_ne!(hash_ping_token(&token), shc_core::hash::sha256(&token));
}

#[test]
fn ping_pong_wire_shape_and_authentication() {
    let (seed_a, seed_b) = ([81u8; 32], [82u8; 32]);
    // Canonical-shaped token: 8 token bytes, 24 zero bytes.
    let mut token = [0u8; 32];
    token[..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());

    let ping = ping_datagram(seed_a, token);
    assert_eq!(ping.len(), GOSSIP_PING_PONG_BYTES);
    assert_eq!(ping.len(), 132);
    assert_eq!(&ping[..4], &4u32.to_le_bytes());
    assert_eq!(
        classify_gossip_datagram(&ping).unwrap(),
        GossipMessageKind::PingMessage
    );
    let parsed = verify_ping_datagram(&ping).unwrap();
    assert_eq!(parsed.from, pubkey_of(seed_a));
    assert_eq!(parsed.token, token);
    assert_eq!(encode_ping_datagram(&parsed).unwrap(), ping);

    let pong = pong_datagram(seed_b, &token);
    assert_eq!(pong.len(), 132);
    assert_eq!(&pong[..4], &5u32.to_le_bytes());
    assert_eq!(
        classify_gossip_datagram(&pong).unwrap(),
        GossipMessageKind::PongMessage
    );
    let parsed_pong = verify_pong_for_token(&pong, &pubkey_of(seed_b), &token).unwrap();
    assert_eq!(parsed_pong.hash, hash_ping_token(&token));
    assert_eq!(encode_pong_datagram(&parsed_pong).unwrap(), pong);
    assert_eq!(verify_pong_datagram(&pong).unwrap(), parsed_pong);
}

#[test]
fn ping_pong_rejections_are_exact() {
    let (seed_a, seed_b) = ([83u8; 32], [84u8; 32]);
    let token = [7u8; 32];
    let ping = ping_datagram(seed_a, token);
    let pong = pong_datagram(seed_b, &token);

    // Wrong discriminant each way, truncated, oversized.
    assert_eq!(
        verify_ping_datagram(&pong),
        Err(GossipPingPongError::WrongMessageKind {
            expected: 4,
            got: 5
        })
    );
    assert_eq!(
        verify_pong_datagram(&ping),
        Err(GossipPingPongError::WrongMessageKind {
            expected: 5,
            got: 4
        })
    );
    assert_eq!(
        verify_ping_datagram(&ping[..131]),
        Err(GossipPingPongError::WrongLength {
            expected: 132,
            got: 131
        })
    );
    let mut long = ping.clone();
    long.push(0);
    assert_eq!(
        verify_ping_datagram(&long),
        Err(GossipPingPongError::WrongLength {
            expected: 132,
            got: 133
        })
    );

    // Tampered token, tampered signature, zero sender: the
    // signature no longer covers the presented bytes.
    let mut bad = ping.clone();
    bad[40] ^= 1;
    assert_eq!(
        verify_ping_datagram(&bad),
        Err(GossipPingPongError::SignatureInvalid)
    );
    let mut bad = pong.clone();
    bad[100] ^= 1;
    assert_eq!(
        verify_pong_datagram(&bad),
        Err(GossipPingPongError::SignatureInvalid)
    );
    let mut bad = ping.clone();
    bad[4..36].copy_from_slice(&[0u8; 32]);
    assert_eq!(
        verify_ping_datagram(&bad),
        Err(GossipPingPongError::SignatureInvalid)
    );

    // Pong bound to a different token or responder is a
    // mismatch, not a signature failure; unsigned values never
    // encode.
    assert_eq!(
        verify_pong_for_token(&pong, &pubkey_of(seed_b), &[8u8; 32]),
        Err(GossipPingPongError::PongMismatch("token hash"))
    );
    assert_eq!(
        verify_pong_for_token(&pong, &pubkey_of(seed_a), &token),
        Err(GossipPingPongError::PongMismatch("responder identity"))
    );
    assert_eq!(
        encode_ping_datagram(&ParsedPing {
            from: pubkey_of(seed_a),
            token,
            signature: [0u8; 64],
        }),
        Err(GossipPingPongError::SignatureInvalid)
    );
    assert_eq!(
        encode_pong_datagram(&ParsedPong {
            from: pubkey_of(seed_b),
            hash: hash_ping_token(&token),
            signature: [0u8; 64],
        }),
        Err(GossipPingPongError::SignatureInvalid)
    );
}

#[test]
fn cache_verifies_once_and_replay_does_not_refresh() {
    let seed_b = [85u8; 32];
    let peer = pubkey_of(seed_b);
    let token = [9u8; 32];
    let pong = pong_datagram(seed_b, &token);
    let mut cache = make_cache(60_000, 1_000, 4);

    // Pong before any ping: unknown, creates no state.
    assert_eq!(
        cache.add_pong(&pong, addr(9001), NOW).unwrap(),
        PongAddOutcome::UnknownPending
    );
    assert!(cache.is_empty());
    assert!(!cache.is_verified(&peer, addr(9001), NOW));
    assert!(cache.should_ping(&peer, addr(9001), NOW));

    assert_eq!(
        cache
            .record_ping_sent(peer, addr(9001), &token, NOW)
            .unwrap(),
        PingRecordOutcome::Recorded
    );
    // Wrong source socket cannot consume the pending ping.
    assert_eq!(
        cache.add_pong(&pong, addr(9002), NOW).unwrap(),
        PongAddOutcome::UnknownPending
    );
    assert_eq!(
        cache.add_pong(&pong, addr(9001), NOW + 10).unwrap(),
        PongAddOutcome::Verified
    );
    assert!(cache.is_verified(&peer, addr(9001), NOW + 10));
    // Replay is single-use (local policy, stricter than
    // canonical): it neither re-verifies nor extends freshness.
    assert_eq!(
        cache.add_pong(&pong, addr(9001), NOW + 59_000).unwrap(),
        PongAddOutcome::UnknownPending
    );
    assert!(cache.is_verified(&peer, addr(9001), NOW + 60_010));
    assert!(!cache.is_verified(&peer, addr(9001), NOW + 60_011));
}

#[test]
fn cache_rate_limit_refresh_and_expiry() {
    let seed_b = [86u8; 32];
    let peer = pubkey_of(seed_b);
    let token = [11u8; 32];
    let mut cache = make_cache(8_000, 1_000, 4);
    assert_eq!(
        cache
            .record_ping_sent(peer, addr(9101), &token, NOW)
            .unwrap(),
        PingRecordOutcome::Recorded
    );
    // Inside the rate limit: refused with exact retry delay,
    // and the original pending token stays answerable.
    assert_eq!(
        cache
            .record_ping_sent(peer, addr(9101), &[12u8; 32], NOW + 400)
            .unwrap(),
        PingRecordOutcome::RateLimited {
            retry_after_ms: 600
        }
    );
    assert!(!cache.should_ping(&peer, addr(9101), NOW + 400));
    assert_eq!(
        cache
            .add_pong(&pong_datagram(seed_b, &token), addr(9101), NOW + 500)
            .unwrap(),
        PongAddOutcome::Verified
    );
    // Fresh verification (age <= ttl/8 = 1000): no re-ping even
    // after the rate limit; older than ttl/8: refresh ping due.
    assert!(!cache.should_ping(&peer, addr(9101), NOW + 1_500));
    assert!(cache.should_ping(&peer, addr(9101), NOW + 1_501));

    // A pong arriving after the pending TTL expires the entry
    // instead of verifying.
    let token2 = [13u8; 32];
    assert_eq!(
        cache
            .record_ping_sent(peer, addr(9102), &token2, NOW)
            .unwrap(),
        PingRecordOutcome::Recorded
    );
    assert_eq!(
        cache
            .add_pong(&pong_datagram(seed_b, &token2), addr(9102), NOW + 8_001)
            .unwrap(),
        PongAddOutcome::ExpiredPending
    );
    assert!(!cache.is_verified(&peer, addr(9102), NOW + 8_001));
}

#[test]
fn cache_forgery_and_mismatch_cannot_consume_pending() {
    let (seed_b, seed_c) = ([87u8; 32], [88u8; 32]);
    let peer = pubkey_of(seed_b);
    let token = [15u8; 32];
    let mut cache = make_cache(60_000, 0, 4);
    cache
        .record_ping_sent(peer, addr(9201), &token, NOW)
        .unwrap();

    // Forged pong (valid framing, bad signature): Err, and the
    // pending ping survives.
    let mut forged = pong_datagram(seed_b, &token);
    forged[70] ^= 1;
    assert_eq!(
        cache.add_pong(&forged, addr(9201), NOW),
        Err(GossipPingPongError::SignatureInvalid)
    );
    // Honestly signed pong for a different token from the same
    // peer: mismatch, pending survives.
    assert_eq!(
        cache
            .add_pong(&pong_datagram(seed_b, &[16u8; 32]), addr(9201), NOW)
            .unwrap(),
        PongAddOutcome::HashMismatch
    );
    // A third party's pong for the right token verifies as
    // itself but matches no pending (from, source) pair.
    assert_eq!(
        cache
            .add_pong(&pong_datagram(seed_c, &token), addr(9201), NOW)
            .unwrap(),
        PongAddOutcome::UnknownPending
    );
    // The real answer still verifies afterwards.
    assert_eq!(
        cache
            .add_pong(&pong_datagram(seed_b, &token), addr(9201), NOW)
            .unwrap(),
        PongAddOutcome::Verified
    );
}

#[test]
fn cache_bounds_fail_closed_and_purge_recovers() {
    // Config validation: ttl bounds, canonical rate <= ttl/2,
    // peer cap bounds.
    for bad in [
        PingCacheConfig {
            ttl_ms: 0,
            rate_limit_ms: 0,
            max_peers: 1,
        },
        PingCacheConfig {
            ttl_ms: HARD_MAX_PING_CACHE_TTL_MS + 1,
            rate_limit_ms: 0,
            max_peers: 1,
        },
        PingCacheConfig {
            ttl_ms: 1_000,
            rate_limit_ms: 501,
            max_peers: 1,
        },
        PingCacheConfig {
            ttl_ms: 1_000,
            rate_limit_ms: 0,
            max_peers: 0,
        },
        PingCacheConfig {
            ttl_ms: 1_000,
            rate_limit_ms: 0,
            max_peers: HARD_MAX_PING_CACHE_PEERS + 1,
        },
    ] {
        assert!(matches!(
            GossipPingCache::new(bad),
            Err(GossipPingPongError::BoundExceeded(_))
        ));
    }

    let mut cache = make_cache(1_000, 0, 2);
    let token = [17u8; 32];
    for port in [9301, 9302] {
        assert_eq!(
            cache
                .record_ping_sent(pubkey_of([port as u8; 32]), addr(port), &token, NOW)
                .unwrap(),
            PingRecordOutcome::Recorded
        );
    }
    // At cap a third peer fails closed; nobody is evicted.
    assert_eq!(
        cache
            .record_ping_sent(pubkey_of([99u8; 32]), addr(9303), &token, NOW)
            .unwrap(),
        PingRecordOutcome::AtCapacity
    );
    assert_eq!(cache.len(), 2);
    // After expiry the cap recovers.
    assert_eq!(
        cache
            .record_ping_sent(pubkey_of([99u8; 32]), addr(9303), &token, NOW + 1_001)
            .unwrap(),
        PingRecordOutcome::Recorded
    );
    // Zero identity never enters the cache.
    assert!(matches!(
        cache.record_ping_sent([0u8; 32], addr(9304), &token, NOW),
        Err(GossipPingPongError::BoundExceeded(_))
    ));
    // Clock rollback reads as age zero: still rate-limited /
    // fresh, never expired by the rollback itself.
    let mut cache = make_cache(60_000, 1_000, 2);
    let peer = pubkey_of([89u8; 32]);
    cache
        .record_ping_sent(peer, addr(9305), &token, NOW)
        .unwrap();
    assert_eq!(
        cache
            .record_ping_sent(peer, addr(9305), &token, NOW - 5_000)
            .unwrap(),
        PingRecordOutcome::RateLimited {
            retry_after_ms: 1_000
        }
    );
}

#[test]
fn localhost_udp_ping_pong_proof_over_real_loopback() {
    let (seed_a, seed_b) = ([90u8; 32], [91u8; 32]);
    let mut token = [0u8; 32];
    token[..8].copy_from_slice(&42u64.to_le_bytes());
    let ping = ping_datagram(seed_a, token);
    let pong = pong_datagram(seed_b, &token);

    let report = run_localhost_ping_pong_proof(&ping, &pong, NOW).unwrap();
    assert!(report.verified);
    assert_eq!(report.ping_bytes, 132);
    assert_eq!(report.pong_bytes, 132);
    assert!(report.initiator_addr.ip().is_loopback());
    assert!(report.responder_addr.ip().is_loopback());
    assert_ne!(report.initiator_addr, report.responder_addr);
    assert!(report.label.contains("loopback UDP proof only"));
    assert!(report.label.contains("no devnet peer contacted"));
    assert!(report.label.contains("not live-cluster proof"));
}

#[test]
fn localhost_proof_fails_closed_before_sockets_on_bad_input() {
    let (seed_a, seed_b) = ([92u8; 32], [93u8; 32]);
    let token = [19u8; 32];
    let ping = ping_datagram(seed_a, token);

    // Pong answering a different token.
    assert_eq!(
        run_localhost_ping_pong_proof(&ping, &pong_datagram(seed_b, &[20u8; 32]), NOW),
        Err(GossipPingPongError::PongMismatch("token hash"))
    );
    // Self-pong: responder is the ping sender.
    assert_eq!(
        run_localhost_ping_pong_proof(&ping, &pong_datagram(seed_a, &token), NOW),
        Err(GossipPingPongError::PongMismatch(
            "responder is the ping sender"
        ))
    );
    // Forged ping signature.
    let mut forged = ping.clone();
    forged[80] ^= 1;
    assert_eq!(
        run_localhost_ping_pong_proof(&forged, &pong_datagram(seed_b, &token), NOW),
        Err(GossipPingPongError::SignatureInvalid)
    );
}

#[test]
fn live_gossip_udp_gate_names_exact_blocker() {
    let status = live_gossip_udp_gate_status();
    assert!(!status.available);
    assert_eq!(status.blocker, LIVE_GOSSIP_UDP_BLOCKER);
    // Each named blocker is present in the exact text: token
    // derivation dependency, entrypoint/dial policy, stake
    // active set, live-peer CRDS remainder, reference proof.
    for needle in [
        "SipHasher24",
        "60s",
        "ed25519-dalek",
        "host-supplied",
        "entrypoint discovery",
        "stake-weighted active-set",
        "Vote CRDS",
        "Flate2",
        "reference client",
        "UDP egress is also blocked (PermissionError",
        "loopback ping/pong proof is not a substitute",
    ] {
        assert!(
            status.blocker.contains(needle),
            "blocker missing {needle:?}: {}",
            status.blocker
        );
    }
    assert_eq!(status.requirements.len(), 6);
    let err = open_live_gossip_udp().unwrap_err();
    assert_eq!(err.blocker, LIVE_GOSSIP_UDP_BLOCKER);
    assert_eq!(err.requirements, LIVE_GOSSIP_UDP_UNBLOCK_REQUIREMENTS);
    assert!(format!("{err}").contains("live gossip UDP gated"));
}
