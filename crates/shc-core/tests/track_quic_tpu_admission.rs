#![allow(dead_code)]
//! Track QUIC-TPU admission: connection/stream/raw-packet gate in
//! front of `TpuQueue` — half-open quota and handshake deadline,
//! per-IP/per-peer caps, churn bucket, staked-reserve slots with
//! unauthenticated preemption, stream-id/concurrency rules, and raw
//! buckets charged before wire validation/dedup. Included by path
//! so the module is tested standalone; no socket, QUIC handshake,
//! peer, keys, or funds.

#[path = "../src/tpu_service.rs"]
mod tpu_service;

use std::net::{IpAddr, Ipv4Addr};

use tpu_service::{
    IngestOutcome, QUIC_TPU_MAX_STREAM_ID, QuicAdmissionReject, QuicPacketOutcome, QuicRawScope,
    QuicStakeUpdate, QuicTpuAdmission, QuicTpuAdmissionConfig, StakeQosConfig, TpuConfig, TpuQueue,
};

/// Structurally valid legacy tx, distinct per seed.
fn wire_tx(seed: u32) -> Vec<u8> {
    let mut wire = vec![1u8];
    let mut sig = [0u8; 64];
    sig[..4].copy_from_slice(&seed.to_le_bytes());
    sig[4] = 0xA5;
    wire.extend_from_slice(&sig);
    wire.extend_from_slice(&[1, 0, 1]); // header
    wire.push(2); // account keys
    let mut k1 = [0u8; 32];
    k1[..4].copy_from_slice(&seed.to_le_bytes());
    k1[4] = 1;
    let mut k2 = k1;
    k2[4] = 2;
    wire.extend_from_slice(&k1);
    wire.extend_from_slice(&k2);
    wire.extend_from_slice(&[7u8; 32]); // blockhash
    wire.extend_from_slice(&[1, 1, 1, 0, 0]); // 1 ix: program 1, acct 0, no data
    wire
}

fn ip(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, n))
}

fn peer(n: u8) -> [u8; 32] {
    [n; 32]
}

/// Deterministic gate: raw buckets never refill unless a test
/// overrides the rate, so token accounting is exact.
fn config() -> QuicTpuAdmissionConfig {
    QuicTpuAdmissionConfig {
        max_connections: 8,
        max_unauthenticated: 4,
        staked_reserve_connections: 2,
        max_connections_per_ip: 4,
        max_connections_per_peer: 2,
        max_streams_per_connection: 4,
        max_tracked_ips: 16,
        churn_burst: 100,
        churn_rate_per_sec: 100,
        global_raw_burst: 1_000,
        global_raw_rate_per_sec: 0,
        raw_qos: StakeQosConfig {
            unstaked_burst: 100,
            unstaked_rate_per_sec: 0,
            staked_pool_burst: 10_000,
            staked_pool_rate_per_sec: 0,
            max_share_bps: 2_500,
        },
        handshake_timeout_ms: 1_000,
        idle_timeout_ms: 10_000,
    }
}

fn make_queue() -> TpuQueue {
    TpuQueue::new(TpuConfig {
        queue_capacity: 512,
        dedup_capacity: 1_024,
        max_sources: 64,
        global_burst: 100_000,
        global_rate_per_sec: 0,
        source_burst: 10_000,
        source_rate_per_sec: 0,
        max_forward_slots_ahead: 2,
        max_drain_batch: 512,
        max_priority: 1_000_000,
        max_queued_per_source: 512,
    })
    .unwrap()
}

fn make_gate() -> QuicTpuAdmission {
    QuicTpuAdmission::new(config()).unwrap()
}

/// Begin + authenticate in one step at time `now_ms`.
fn connect(
    gate: &mut QuicTpuAdmission,
    remote: IpAddr,
    peer_id: [u8; 32],
    stake_bps: u32,
    now_ms: u64,
) -> u64 {
    let id = gate.begin_connection(remote, now_ms).unwrap();
    gate.authenticate(id, peer_id, stake_bps, now_ms).unwrap();
    id
}

fn send(
    gate: &mut QuicTpuAdmission,
    queue: &mut TpuQueue,
    id: u64,
    stream_id: u64,
    seed: u32,
    now_ms: u64,
) -> QuicPacketOutcome {
    gate.open_stream(id, stream_id, now_ms).unwrap();
    gate.admit_packet(queue, id, stream_id, &wire_tx(seed), 1, None, now_ms)
}

fn accepted(outcome: QuicPacketOutcome) -> bool {
    matches!(
        outcome,
        QuicPacketOutcome::Queued(IngestOutcome::Accepted { .. })
    )
}

// ---------------------------------------------------------------------------
// Config: unbounded or silently-blackholing policies fail fast.
// ---------------------------------------------------------------------------

#[test]
fn config_validation_rejects_unbounded_or_blackhole_policies() {
    assert!(QuicTpuAdmissionConfig::default().validate().is_ok());
    assert!(config().validate().is_ok());
    let bad = [
        QuicTpuAdmissionConfig {
            max_connections: 0,
            ..config()
        },
        QuicTpuAdmissionConfig {
            max_unauthenticated: 0,
            ..config()
        },
        // Reserve covering the whole table: no half-open could
        // ever begin to prove stake.
        QuicTpuAdmissionConfig {
            staked_reserve_connections: 8,
            ..config()
        },
        QuicTpuAdmissionConfig {
            max_connections_per_ip: 0,
            ..config()
        },
        QuicTpuAdmissionConfig {
            max_connections_per_peer: 9,
            ..config()
        },
        QuicTpuAdmissionConfig {
            max_streams_per_connection: 1_025,
            ..config()
        },
        QuicTpuAdmissionConfig {
            churn_burst: 0,
            ..config()
        },
        QuicTpuAdmissionConfig {
            global_raw_burst: 0,
            ..config()
        },
        QuicTpuAdmissionConfig {
            handshake_timeout_ms: 60_001,
            ..config()
        },
        QuicTpuAdmissionConfig {
            idle_timeout_ms: 0,
            ..config()
        },
        // Zero raw floor beside a positive rate can never admit.
        QuicTpuAdmissionConfig {
            raw_qos: StakeQosConfig {
                unstaked_burst: 0,
                unstaked_rate_per_sec: 1,
                ..config().raw_qos
            },
            ..config()
        },
    ];
    for cfg in bad {
        assert!(cfg.validate().is_err(), "accepted bad config {cfg:?}");
        assert!(QuicTpuAdmission::new(cfg).is_err());
    }
}

// ---------------------------------------------------------------------------
// Happy path + identity binding into the queue.
// ---------------------------------------------------------------------------

#[test]
fn staked_packet_queued_under_peer_source_label() {
    let mut gate = make_gate();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(0xab), 500, 0);
    assert!(gate.is_authenticated(id));
    assert_eq!(gate.staked_count(), 1);
    assert!(accepted(send(&mut gate, &mut queue, id, 2, 1, 0)));
    assert_eq!(queue.len(), 1);
    let drained = queue.drain_batch(1);
    assert_eq!(drained[0].source, "ab".repeat(32));
    let m = gate.metrics();
    assert_eq!(m.packet_attempts, m.packets_queued + m.packets_rejected);
    assert_eq!(m.connections_begun, 1);
    assert_eq!(m.connections_authenticated, 1);
    assert_eq!(m.streams_opened, 1);
}

#[test]
fn zero_peer_bad_stake_and_double_auth_refused() {
    let mut gate = make_gate();
    let id = gate.begin_connection(ip(1), 0).unwrap();
    assert_eq!(
        gate.authenticate(id, [0u8; 32], 0, 0),
        Err(QuicAdmissionReject::ZeroPeerId)
    );
    assert_eq!(
        gate.authenticate(id, peer(1), 10_001, 0),
        Err(QuicAdmissionReject::BadStakeShare)
    );
    // Refusals above did not consume the half-open slot.
    assert_eq!(gate.unauthenticated_count(), 1);
    gate.authenticate(id, peer(1), 0, 0).unwrap();
    assert_eq!(
        gate.authenticate(id, peer(2), 0, 0),
        Err(QuicAdmissionReject::AlreadyAuthenticated)
    );
    assert_eq!(
        gate.update_stake(999, 0, 0),
        Err(QuicAdmissionReject::UnknownConnection)
    );
    let half_open = gate.begin_connection(ip(2), 0).unwrap();
    assert_eq!(
        gate.update_stake(half_open, 100, 0),
        Err(QuicAdmissionReject::NotAuthenticated)
    );
}

// ---------------------------------------------------------------------------
// Raw charge before validation: invalid/duplicate/bogus packets pay.
// ---------------------------------------------------------------------------

#[test]
fn invalid_packets_charge_raw_and_never_reach_queue_unmetered() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        raw_qos: StakeQosConfig {
            unstaked_burst: 4,
            unstaked_rate_per_sec: 0,
            staked_pool_burst: 0,
            staked_pool_rate_per_sec: 0,
            max_share_bps: 2_500,
        },
        ..config()
    })
    .unwrap();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(1), 0, 0);
    // Two invalid packets: open+packet charges 2 raw tokens each,
    // exhausting the burst-4 allowance. Both reached the queue and
    // were refused there as invalid wire.
    for stream_id in [2, 6] {
        gate.open_stream(id, stream_id, 0).unwrap();
        let outcome = gate.admit_packet(&mut queue, id, stream_id, &[1, 2, 3], 1, None, 0);
        assert!(matches!(
            outcome,
            QuicPacketOutcome::Queued(IngestOutcome::Invalid(_))
        ));
    }
    assert_eq!(queue.metrics().attempts, 2);
    // The next attempt is stopped at the gate: no queue attempt,
    // no validation/dedup CPU spent.
    assert!(matches!(
        gate.open_stream(id, 10, 0),
        Err(QuicAdmissionReject::RawRateLimited { .. })
    ));
    assert_eq!(queue.metrics().attempts, 2);
    assert_eq!(gate.metrics().raw_rate_limited, 1);
}

#[test]
fn duplicate_packet_charged_and_consumes_stream() {
    let mut gate = make_gate();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(1), 0, 0);
    assert!(accepted(send(&mut gate, &mut queue, id, 2, 7, 0)));
    gate.open_stream(id, 6, 0).unwrap();
    let outcome = gate.admit_packet(&mut queue, id, 6, &wire_tx(7), 1, None, 0);
    assert_eq!(outcome, QuicPacketOutcome::Queued(IngestOutcome::Duplicate));
    assert_eq!(gate.open_stream_count(id), Some(0));
    assert_eq!(gate.metrics().packets_queued, 2);
}

#[test]
fn oversized_empty_and_unknown_stream_rejected_before_queue() {
    let mut gate = make_gate();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(1), 0, 0);
    gate.open_stream(id, 2, 0).unwrap();
    let oversized = vec![1u8; 1_233];
    assert_eq!(
        gate.admit_packet(&mut queue, id, 2, &oversized, 1, None, 0),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::OversizedPacket {
            len: 1_233,
            max: 1_232
        })
    );
    // The charged oversized packet consumed its stream.
    assert_eq!(
        gate.admit_packet(&mut queue, id, 2, &wire_tx(1), 1, None, 0),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::UnknownStream)
    );
    gate.open_stream(id, 6, 0).unwrap();
    assert_eq!(
        gate.admit_packet(&mut queue, id, 6, &[], 1, None, 0),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::EmptyPacket)
    );
    assert_eq!(queue.metrics().attempts, 0);
    assert_eq!(gate.metrics().packets_rejected, 3);
}

#[test]
fn unauthenticated_cannot_open_or_send() {
    let mut gate = make_gate();
    let mut queue = make_queue();
    let id = gate.begin_connection(ip(1), 0).unwrap();
    assert_eq!(
        gate.open_stream(id, 2, 0),
        Err(QuicAdmissionReject::NotAuthenticated)
    );
    assert_eq!(
        gate.admit_packet(&mut queue, id, 2, &wire_tx(1), 1, None, 0),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::NotAuthenticated)
    );
    assert_eq!(queue.metrics().attempts, 0);
}

// ---------------------------------------------------------------------------
// Deadlines: handshake activity never extends; idle refreshes only
// on charged activity.
// ---------------------------------------------------------------------------

#[test]
fn handshake_deadline_not_extended_by_activity() {
    let mut gate = make_gate();
    let mut queue = make_queue();
    let id = gate.begin_connection(ip(1), 0).unwrap();
    // Charged half-open activity just before the deadline...
    let _ = gate.admit_packet(&mut queue, id, 2, &wire_tx(1), 1, None, 999);
    // ...does not move the handshake deadline.
    assert_eq!(
        gate.authenticate(id, peer(1), 0, 1_000),
        Err(QuicAdmissionReject::HandshakeExpired)
    );
    assert_eq!(gate.connection_count(), 0);
    assert_eq!(gate.metrics().connections_expired, 1);
}

#[test]
fn idle_expiry_refreshes_on_charged_activity_only() {
    let mut gate = make_gate();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(1), 0, 0);
    assert_eq!(gate.expire(9_999), 0);
    // Charged activity at 9_999 (clock already committed there by
    // the sweep) moves the idle deadline to 19_999.
    assert!(accepted(send(&mut gate, &mut queue, id, 2, 1, 9_999)));
    assert_eq!(gate.expire(19_998), 0);
    assert_eq!(gate.expire(19_999), 1);
    assert_eq!(gate.connection_count(), 0);
    assert!(!gate.close_connection(id, 19_999));
}

// ---------------------------------------------------------------------------
// Quotas: half-open, per-IP, per-peer, staked reserve, preemption.
// ---------------------------------------------------------------------------

#[test]
fn unauthenticated_quota_and_per_ip_cap() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        max_unauthenticated: 2,
        max_connections_per_ip: 2,
        ..config()
    })
    .unwrap();
    let a = gate.begin_connection(ip(1), 0).unwrap();
    gate.begin_connection(ip(1), 0).unwrap();
    // Per-IP cap binds before the half-open quota for this IP...
    assert_eq!(
        gate.begin_connection(ip(1), 0),
        Err(QuicAdmissionReject::PerIpLimit)
    );
    // ...and the half-open quota binds for a fresh IP.
    assert_eq!(
        gate.begin_connection(ip(2), 0),
        Err(QuicAdmissionReject::UnauthenticatedQuota)
    );
    // Authenticating frees a half-open slot.
    gate.authenticate(a, peer(1), 0, 0).unwrap();
    assert!(gate.begin_connection(ip(2), 0).is_ok());
}

#[test]
fn staked_reserve_unstaked_cannot_take_staked_can() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        max_connections: 4,
        staked_reserve_connections: 2,
        max_connections_per_ip: 4,
        max_connections_per_peer: 4,
        ..config()
    })
    .unwrap();
    // Fill the two non-reserve slots with unstaked peers.
    connect(&mut gate, ip(1), peer(1), 0, 0);
    connect(&mut gate, ip(2), peer(2), 0, 0);
    // A half-open connection may borrow a reserve slot to prove
    // stake, but unstaked promotion into it is refused and freed.
    let borrower = gate.begin_connection(ip(3), 0).unwrap();
    assert_eq!(
        gate.authenticate(borrower, peer(3), 0, 0),
        Err(QuicAdmissionReject::ConnectionTableFull)
    );
    assert_eq!(gate.connection_count(), 2);
    // The same slot held by a staked peer is legitimate.
    connect(&mut gate, ip(3), peer(3), 100, 0);
    assert_eq!(gate.staked_count(), 1);
    // Fill the table with a half-open borrower, then a new attempt
    // preempts it (never an authenticated connection).
    let squatter = gate.begin_connection(ip(4), 0).unwrap();
    assert_eq!(gate.connection_count(), 4);
    // Inside the grace period (half the handshake timeout) the
    // squatter's handshake is protected; once idle past it, a new
    // attempt preempts it and takes the reserve slot.
    assert_eq!(
        gate.begin_connection(ip(5), 0),
        Err(QuicAdmissionReject::ConnectionTableFull)
    );
    let staked = gate.begin_connection(ip(5), 500).unwrap();
    assert!(!gate.is_authenticated(squatter));
    assert_eq!(gate.open_stream_count(squatter), None);
    gate.authenticate(staked, peer(5), 100, 500).unwrap();
    assert_eq!(gate.connection_count(), 4);
    assert_eq!(gate.staked_count(), 2);
    assert_eq!(gate.unstaked_count(), 2);
    assert_eq!(gate.metrics().connections_preempted, 1);
    // Table full of authenticated connections: nothing to preempt.
    assert_eq!(
        gate.begin_connection(ip(6), 500),
        Err(QuicAdmissionReject::ConnectionTableFull)
    );
}

#[test]
fn per_peer_cap_and_shared_peer_raw_bucket() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        raw_qos: StakeQosConfig {
            unstaked_burst: 3,
            unstaked_rate_per_sec: 0,
            staked_pool_burst: 0,
            staked_pool_rate_per_sec: 0,
            max_share_bps: 2_500,
        },
        ..config()
    })
    .unwrap();
    let mut queue = make_queue();
    let first = connect(&mut gate, ip(1), peer(1), 0, 0);
    let second = connect(&mut gate, ip(2), peer(1), 0, 0);
    // Third connection for the same peer hits the per-peer cap.
    let third = gate.begin_connection(ip(3), 0).unwrap();
    assert_eq!(
        gate.authenticate(third, peer(1), 0, 0),
        Err(QuicAdmissionReject::PerPeerLimit)
    );
    // Peer raw burst is 3 shared across both connections:
    // open+packet on the first (2), open on the second (1), then
    // the second's packet is peer-limited even though its own
    // connection bucket still holds tokens.
    assert!(accepted(send(&mut gate, &mut queue, first, 2, 1, 0)));
    gate.open_stream(second, 2, 0).unwrap();
    assert_eq!(
        gate.admit_packet(&mut queue, second, 2, &wire_tx(2), 1, None, 0),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::RawRateLimited {
            scope: QuicRawScope::Peer,
            retry_after_ms: None,
        })
    );
    // A raw-limited packet does not consume its stream.
    assert_eq!(gate.open_stream_count(second), Some(1));
}

// ---------------------------------------------------------------------------
// Churn bucket and churn-table bound.
// ---------------------------------------------------------------------------

#[test]
fn churn_bucket_bounds_connect_cycling_and_refills() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        churn_burst: 2,
        churn_rate_per_sec: 1,
        ..config()
    })
    .unwrap();
    for _ in 0..2 {
        let id = gate.begin_connection(ip(1), 0).unwrap();
        assert!(gate.close_connection(id, 0));
    }
    assert_eq!(
        gate.begin_connection(ip(1), 0),
        Err(QuicAdmissionReject::ChurnRateLimited {
            retry_after_ms: Some(1_000)
        })
    );
    // One second of refill earns exactly one more attempt. A
    // different IP was never churn-limited.
    assert!(gate.begin_connection(ip(2), 0).is_ok());
    assert!(gate.begin_connection(ip(1), 1_000).is_ok());
    assert_eq!(gate.metrics().churn_rate_limited, 1);
}

#[test]
fn churn_table_full_fails_closed_until_idle_eviction() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        max_tracked_ips: 2,
        ..config()
    })
    .unwrap();
    for n in [1, 2] {
        let id = gate.begin_connection(ip(n), 0).unwrap();
        assert!(gate.close_connection(id, 0));
    }
    // A third IP cannot be tracked, so it is refused rather than
    // admitted with an unbounded churn allowance.
    assert_eq!(
        gate.begin_connection(ip(3), 0),
        Err(QuicAdmissionReject::ChurnTableFull)
    );
    assert_eq!(gate.tracked_ips(), 2);
    // After the idle-eviction window the idlest entry is recycled.
    assert!(gate.begin_connection(ip(3), 60_000).is_ok());
    assert_eq!(gate.tracked_ips(), 2);
}

// ---------------------------------------------------------------------------
// Stream rules.
// ---------------------------------------------------------------------------

#[test]
fn stream_id_kind_reuse_limit_and_one_tx_per_stream() {
    let mut gate = make_gate();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(1), 0, 0);
    // Client bidirectional (0), server unidirectional (3), and an
    // id above the varint ceiling are all refused.
    assert_eq!(
        gate.open_stream(id, 0, 0),
        Err(QuicAdmissionReject::BadStreamId)
    );
    assert_eq!(
        gate.open_stream(id, 3, 0),
        Err(QuicAdmissionReject::BadStreamId)
    );
    assert_eq!(
        gate.open_stream(id, QUIC_TPU_MAX_STREAM_ID + 2, 0),
        Err(QuicAdmissionReject::BadStreamId)
    );
    gate.open_stream(id, 2, 0).unwrap();
    assert_eq!(
        gate.open_stream(id, 2, 0),
        Err(QuicAdmissionReject::StreamIdReuse)
    );
    for stream_id in [6, 10, 14] {
        gate.open_stream(id, stream_id, 0).unwrap();
    }
    // Concurrency cap (4) binds; the refused id is not consumed.
    assert_eq!(
        gate.open_stream(id, 18, 0),
        Err(QuicAdmissionReject::StreamLimit)
    );
    assert!(accepted(gate.admit_packet(
        &mut queue,
        id,
        2,
        &wire_tx(1),
        1,
        None,
        0
    )));
    // One transaction per stream, and the freed slot admits 18.
    assert_eq!(
        gate.admit_packet(&mut queue, id, 2, &wire_tx(2), 1, None, 0),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::UnknownStream)
    );
    gate.open_stream(id, 18, 0).unwrap();
    assert_eq!(gate.open_stream_count(id), Some(4));
}

// ---------------------------------------------------------------------------
// Global raw reserve, stake resize, stake loss.
// ---------------------------------------------------------------------------

#[test]
fn global_raw_reserve_unstaked_cannot_starve_staked() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        global_raw_burst: 8,
        global_raw_rate_per_sec: 0,
        ..config()
    })
    .unwrap();
    let mut queue = make_queue();
    let unstaked = connect(&mut gate, ip(1), peer(1), 0, 0);
    // Unstaked ingress spends 6 of 8 global raw tokens; the last
    // quarter is the staked reserve.
    for (stream_id, seed) in [(2, 1), (6, 2), (10, 3)] {
        assert!(accepted(send(
            &mut gate, &mut queue, unstaked, stream_id, seed, 0
        )));
    }
    assert_eq!(
        gate.open_stream(unstaked, 14, 0),
        Err(QuicAdmissionReject::RawRateLimited {
            scope: QuicRawScope::Global,
            retry_after_ms: None,
        })
    );
    // A staked peer can still open and send through the reserve.
    let staked = connect(&mut gate, ip(2), peer(2), 500, 0);
    assert!(accepted(send(&mut gate, &mut queue, staked, 2, 4, 0)));
    assert_eq!(queue.len(), 4);
}

#[test]
fn stake_downgrade_bites_and_upgrade_mints_no_burst() {
    let raw_qos = StakeQosConfig {
        unstaked_burst: 2,
        unstaked_rate_per_sec: 0,
        staked_pool_burst: 4_000,
        staked_pool_rate_per_sec: 0,
        max_share_bps: 2_500,
    };
    // Downgrade: a whale's allowance collapses to the floor at once.
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        raw_qos,
        ..config()
    })
    .unwrap();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(1), 10_000, 0);
    assert!(accepted(send(&mut gate, &mut queue, id, 2, 1, 0)));
    assert_eq!(gate.update_stake(id, 0, 0), Ok(QuicStakeUpdate::Updated));
    assert_eq!(gate.unstaked_count(), 1);
    assert_eq!(gate.staked_count(), 0);
    // Balance was capped to the floor burst (2): one open+packet,
    // then raw-limited.
    assert!(accepted(send(&mut gate, &mut queue, id, 6, 2, 0)));
    assert!(matches!(
        gate.open_stream(id, 10, 0),
        Err(QuicAdmissionReject::RawRateLimited { .. })
    ));

    // Upgrade: spent floor tokens are not reminted by new stake.
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        raw_qos,
        ..config()
    })
    .unwrap();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(1), 0, 0);
    assert!(accepted(send(&mut gate, &mut queue, id, 2, 1, 0)));
    assert_eq!(
        gate.update_stake(id, 10_000, 0),
        Ok(QuicStakeUpdate::Updated)
    );
    assert!(matches!(
        gate.open_stream(id, 6, 0),
        Err(QuicAdmissionReject::RawRateLimited { .. })
    ));
}

#[test]
fn losing_stake_with_full_non_reserve_space_closes_connection() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        max_connections: 2,
        max_unauthenticated: 2,
        staked_reserve_connections: 1,
        max_connections_per_ip: 2,
        ..config()
    })
    .unwrap();
    connect(&mut gate, ip(1), peer(1), 0, 0);
    let staked = connect(&mut gate, ip(2), peer(2), 100, 0);
    assert_eq!(
        gate.update_stake(staked, 0, 0),
        Ok(QuicStakeUpdate::ClosedUnstakedQuota)
    );
    assert_eq!(gate.connection_count(), 1);
    assert_eq!(gate.staked_count(), 0);
    assert_eq!(gate.open_stream_count(staked), None);
}

#[test]
fn staked_only_floor_zero_blocks_unauthenticated_raw() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        raw_qos: StakeQosConfig {
            unstaked_burst: 0,
            unstaked_rate_per_sec: 0,
            staked_pool_burst: 10_000,
            staked_pool_rate_per_sec: 10_000,
            max_share_bps: 2_500,
        },
        ..config()
    })
    .unwrap();
    let mut queue = make_queue();
    let id = gate.begin_connection(ip(1), 0).unwrap();
    assert!(matches!(
        gate.admit_packet(&mut queue, id, 2, &wire_tx(1), 1, None, 0),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::RawRateLimited {
            scope: QuicRawScope::Connection,
            ..
        })
    ));
    gate.authenticate(id, peer(1), 10_000, 0).unwrap();
    // Authentication establishes the stake-sized allowance.
    assert!(accepted(send(&mut gate, &mut queue, id, 2, 1, 0)));
}

// ---------------------------------------------------------------------------
// Clock discipline and accounting invariants under churn.
// ---------------------------------------------------------------------------

#[test]
fn future_dated_rejected_packet_mints_no_refill_or_expiry() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        raw_qos: StakeQosConfig {
            unstaked_burst: 1,
            unstaked_rate_per_sec: 1,
            staked_pool_burst: 0,
            staked_pool_rate_per_sec: 0,
            max_share_bps: 2_500,
        },
        ..config()
    })
    .unwrap();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(1), 0, 0);
    let half_open = gate.begin_connection(ip(2), 0).unwrap();
    gate.open_stream(id, 2, 0).unwrap(); // spends the only raw token
    // A far-future packet on an unknown connection is rejected and
    // commits nothing: no refill minted, nobody expired.
    assert_eq!(
        gate.admit_packet(&mut queue, 999, 2, &wire_tx(1), 1, None, u64::MAX),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::UnknownConnection)
    );
    assert!(gate.metrics().clock_clamped >= 1);
    assert_eq!(
        gate.admit_packet(&mut queue, id, 2, &wire_tx(1), 1, None, 0),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::RawRateLimited {
            scope: QuicRawScope::Peer,
            retry_after_ms: Some(1_000),
        })
    );
    // The half-open connection survived the future-dated attempt.
    gate.authenticate(half_open, peer(2), 0, 500).unwrap();
}

#[test]
fn accounting_invariants_hold_under_mixed_churn() {
    let mut gate = make_gate();
    let mut queue = make_queue();
    let mut next_stream = 2u64;
    for round in 0..40u8 {
        let now_ms = u64::from(round) * 100;
        let remote = ip(round % 8 + 1);
        if let Ok(id) = gate.begin_connection(remote, now_ms) {
            let stake = if round % 3 == 0 { 250 } else { 0 };
            if gate
                .authenticate(id, peer(round % 8 + 1), stake, now_ms)
                .is_ok()
            {
                let _ = send(
                    &mut gate,
                    &mut queue,
                    id,
                    next_stream,
                    u32::from(round),
                    now_ms,
                );
                next_stream += 4;
            }
            if round % 2 == 0 {
                gate.close_connection(id, now_ms);
            }
        }
        let m = gate.metrics();
        assert_eq!(m.packet_attempts, m.packets_queued + m.packets_rejected);
        assert_eq!(m.stream_attempts, m.streams_opened + m.streams_rejected);
        assert_eq!(
            m.connection_attempts,
            m.connections_begun + m.connections_rejected
        );
        assert_eq!(
            gate.connection_count(),
            gate.unauthenticated_count() + gate.unstaked_count() + gate.staked_count()
        );
        assert!(gate.connection_count() <= config().max_connections);
        assert!(gate.unauthenticated_count() <= config().max_unauthenticated);
    }
}

#[test]
fn expired_connection_cannot_be_resurrected_by_activity() {
    // Idle deadline: a packet at/past it expires the connection
    // instead of refreshing it back to life.
    let mut gate = make_gate();
    let mut queue = make_queue();
    let id = connect(&mut gate, ip(1), peer(1), 0, 0);
    gate.open_stream(id, 2, 0).unwrap();
    assert_eq!(
        gate.admit_packet(&mut queue, id, 2, &wire_tx(1), 1, None, 10_000),
        QuicPacketOutcome::Rejected(QuicAdmissionReject::UnknownConnection)
    );
    assert_eq!(gate.connection_count(), 0);
    assert_eq!(queue.metrics().attempts, 0);
    assert_eq!(gate.metrics().connections_expired, 1);

    // Same for stream-open and stake update past the deadline.
    let mut gate = make_gate();
    let id = connect(&mut gate, ip(1), peer(1), 100, 0);
    assert_eq!(
        gate.open_stream(id, 2, 10_000),
        Err(QuicAdmissionReject::UnknownConnection)
    );
    let id = connect(&mut gate, ip(1), peer(1), 100, 10_000);
    assert_eq!(
        gate.update_stake(id, 0, 20_000),
        Err(QuicAdmissionReject::UnknownConnection)
    );
    assert_eq!(gate.connection_count(), 0);
}

#[test]
fn half_open_quota_squatters_preempted_after_grace() {
    let mut gate = QuicTpuAdmission::new(QuicTpuAdmissionConfig {
        max_unauthenticated: 2,
        ..config()
    })
    .unwrap();
    let squatter = gate.begin_connection(ip(1), 0).unwrap();
    gate.begin_connection(ip(2), 0).unwrap();
    // Quota full and both handshakes inside the grace period: a
    // new attempt is refused, protecting active handshakes.
    assert_eq!(
        gate.begin_connection(ip(3), 0),
        Err(QuicAdmissionReject::UnauthenticatedQuota)
    );
    // Once the idlest squatter has been idle half the handshake
    // timeout, the next attempt preempts it instead of being
    // locked out — this is what lets a staked peer begin behind a
    // half-open flood.
    let staked = gate.begin_connection(ip(3), 500).unwrap();
    assert_eq!(gate.open_stream_count(squatter), None);
    gate.authenticate(staked, peer(3), 100, 500).unwrap();
    assert_eq!(gate.staked_count(), 1);
    assert_eq!(gate.metrics().connections_preempted, 1);
}
