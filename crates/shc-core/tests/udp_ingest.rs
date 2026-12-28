#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Integration tests for `src/udp_ingest.rs` (localhost UDP
//! Turbine/gossip-shaped ingestion). The module is included by path
//! because `lib.rs` does not declare it yet; the `crate::net_runtime`
//! and `crate::hash` paths inside it resolve through the re-exports
//! below, exactly as they will once `pub mod udp_ingest;` is added.
//! All traffic is loopback sender -> loopback receiver; no external
//! peer is contacted and no keys exist in this test.

pub use shc_core::{hash, net_runtime};

#[path = "../src/udp_ingest.rs"]
mod udp_ingest;

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use net_runtime::{CanonicalShredKind, GossipMessageKind};
use udp_ingest::{
    DatagramClass, IngestOutcome, InvalidReason, RunLimits, StopReason, UdpIngestConfig,
    UdpIngestError, UdpIngestReceiver, classify_datagram,
};

const SRC: &str = "127.0.0.1:41001";
const SRC2: &str = "127.0.0.2:41002";

fn src() -> SocketAddr {
    SRC.parse().unwrap()
}

/// Structurally valid chained-Merkle data shred (1,203 bytes) per
/// `net_runtime::parse_canonical_shred` layout. Signature bytes are
/// zero except `sig0`, so the gossip discriminant is `sig0` itself:
/// `sig0 = 99` makes it unambiguously shred-shaped, `sig0 = 2`
/// makes it also frame as a gossip PushMessage.
fn data_shred(slot: u64, index: u32, sig0: u8) -> Vec<u8> {
    let mut d = vec![0u8; 1_203];
    d[0] = sig0;
    d[64] = 0x96; // chained data variant
    d[65..73].copy_from_slice(&slot.to_le_bytes());
    d[73..77].copy_from_slice(&index.to_le_bytes());
    d[77..79].copy_from_slice(&7u16.to_le_bytes()); // shred version
    let fec = index / 32 * 32;
    d[79..83].copy_from_slice(&fec.to_le_bytes());
    d[83..85].copy_from_slice(&1u16.to_le_bytes()); // parent offset
    d[85] = 0; // flags
    d[86..88].copy_from_slice(&88u16.to_le_bytes()); // size = header only
    d
}

/// Structurally valid chained-Merkle coding shred (1,228 bytes).
fn coding_shred(slot: u64, index: u32) -> Vec<u8> {
    let mut d = vec![0u8; 1_228];
    d[0] = 99;
    d[64] = 0x66; // chained coding variant
    d[65..73].copy_from_slice(&slot.to_le_bytes());
    d[73..77].copy_from_slice(&index.to_le_bytes());
    d[77..79].copy_from_slice(&7u16.to_le_bytes());
    let fec = index / 32 * 32;
    d[79..83].copy_from_slice(&fec.to_le_bytes());
    d[83..85].copy_from_slice(&32u16.to_le_bytes()); // num data
    d[85..87].copy_from_slice(&32u16.to_le_bytes()); // num coding
    d[87..89].copy_from_slice(&((index - fec) as u16).to_le_bytes()); // position
    d
}

/// Gossip Ping/Pong: discriminant + from[32] + token[32] + sig[64].
fn gossip_ping_pong(discriminant: u32, token: u8) -> Vec<u8> {
    let mut d = vec![0u8; 132];
    d[0..4].copy_from_slice(&discriminant.to_le_bytes());
    d[36] = token;
    d
}

/// Gossip Push/PullResponse with zero CRDS values (44 bytes).
fn gossip_push_pull(discriminant: u32) -> Vec<u8> {
    let mut d = vec![0u8; 44];
    d[0..4].copy_from_slice(&discriminant.to_le_bytes());
    d
}

/// Gossip PruneMessage with zero pruned keys (180 bytes).
fn gossip_prune() -> Vec<u8> {
    let mut d = vec![0u8; 180];
    d[0..4].copy_from_slice(&3u32.to_le_bytes());
    d
}

/// Gossip PullRequest at the 109-byte framing floor.
fn gossip_pull_request() -> Vec<u8> {
    let mut d = vec![0u8; 109];
    d[0..4].copy_from_slice(&0u32.to_le_bytes());
    d
}

/// Loopback sender connected to the receiver. Connected `send` is
/// used instead of `send_to` because this sandbox returns EPERM for
/// `sendto` even on loopback (verified 2026-12-16); the datagrams on
/// the wire are identical either way.
fn connected_sender(addr: SocketAddr) -> UdpSocket {
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(addr).unwrap();
    sender
}

fn receiver(config: UdpIngestConfig) -> UdpIngestReceiver {
    UdpIngestReceiver::new(config).expect("loopback bind")
}

#[test]
fn bind_refuses_non_loopback_fixed_port_and_bad_config() {
    for addr in ["0.0.0.0:0", "[::]:0", "8.8.8.8:0", "192.168.1.10:0"] {
        let config = UdpIngestConfig {
            bind_addr: addr.parse().unwrap(),
            ..Default::default()
        };
        assert!(
            matches!(
                UdpIngestReceiver::new(config),
                Err(UdpIngestError::NonLoopbackBind(_))
            ),
            "must refuse {addr}"
        );
    }
    let config = UdpIngestConfig {
        bind_addr: "127.0.0.1:8001".parse().unwrap(),
        ..Default::default()
    };
    assert!(matches!(
        UdpIngestReceiver::new(config),
        Err(UdpIngestError::NonEphemeralPort(_))
    ));
    for config in [
        UdpIngestConfig {
            dedup_capacity: 0,
            ..Default::default()
        },
        UdpIngestConfig {
            max_datagram_bytes: 1_233,
            ..Default::default()
        },
        UdpIngestConfig {
            global_rate_per_sec: 0,
            ..Default::default()
        },
        UdpIngestConfig {
            max_sources: usize::MAX,
            ..Default::default()
        },
    ] {
        assert!(matches!(
            UdpIngestReceiver::new(config),
            Err(UdpIngestError::InvalidConfig(_))
        ));
    }
    // Default: 127.0.0.1 ephemeral.
    let rx = receiver(UdpIngestConfig::default());
    let addr = rx.local_addr().unwrap();
    assert_eq!(addr.ip().to_string(), "127.0.0.1");
    assert_ne!(addr.port(), 0);
}

#[test]
fn loopback_sender_receiver_exact_counts() {
    let mut shred_parse_failed = data_shred(100, 2, 99);
    shred_parse_failed[86..88].copy_from_slice(&10u16.to_le_bytes()); // size < header
    let mut gossip_parse_failed = gossip_ping_pong(4, 9);
    gossip_parse_failed.truncate(100); // ping must be exactly 132
    let mut unrecognized = vec![0u8; 100];
    unrecognized[0] = 99;

    let datagrams: Vec<Vec<u8>> = vec![
        data_shred(100, 0, 99),
        data_shred(100, 1, 99),
        coding_shred(100, 5),
        gossip_ping_pong(4, 1),
        gossip_ping_pong(4, 2),
        gossip_ping_pong(5, 3),
        gossip_push_pull(2),
        gossip_push_pull(1),
        gossip_prune(),
        gossip_pull_request(),
        gossip_ping_pong(4, 1), // exact duplicate of #4
        unrecognized,
        vec![4, 0],       // truncated: too short
        Vec::new(),       // empty datagram
        vec![0u8; 2_000], // oversized (> 1,232)
        gossip_parse_failed,
        shred_parse_failed,
        data_shred(101, 0, 2), // valid shred AND gossip push framing
        vec![0u8; 4_096],      // oversized, kernel-truncated to 2,048
    ];
    let total = datagrams.len();
    let expected_bytes: u64 = datagrams
        .iter()
        .map(|d| d.len().min(udp_ingest::RECV_BUFFER_BYTES) as u64)
        .sum();

    let rx = receiver(UdpIngestConfig {
        retain_payloads: true,
        ..Default::default()
    });
    let rx_addr = rx.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut rx = rx;
        rx.run(RunLimits {
            max_datagrams: total,
            max_duration: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(5),
        })
        .expect("run")
    });
    let sender = connected_sender(rx_addr);
    for d in &datagrams {
        sender.send(d).unwrap();
    }
    let report = handle.join().unwrap();

    assert_eq!(report.stop_reason, StopReason::MaxDatagrams);
    assert_eq!(report.datagrams_processed, total);
    let m = report.metrics;
    assert_eq!(m.datagrams_received, total as u64);
    assert_eq!(m.bytes_received, expected_bytes);
    assert_eq!(m.accepted_shred_data, 3);
    assert_eq!(m.accepted_shred_coding, 1);
    assert_eq!(m.accepted_gossip_ping, 2);
    assert_eq!(m.accepted_gossip_pong, 1);
    assert_eq!(m.accepted_gossip_push, 1);
    assert_eq!(m.accepted_gossip_pull_response, 1);
    assert_eq!(m.accepted_gossip_prune, 1);
    assert_eq!(m.accepted_gossip_pull_request, 1);
    assert_eq!(m.accepted_total(), 11);
    assert_eq!(m.ambiguous_both, 1);
    assert_eq!(m.duplicates, 1);
    assert_eq!(m.oversized, 2);
    assert_eq!(m.empty, 1);
    assert_eq!(m.invalid_too_short, 1);
    assert_eq!(m.invalid_gossip_parse_failed, 1);
    assert_eq!(m.invalid_shred_parse_failed, 1);
    assert_eq!(m.invalid_unrecognized, 1);
    assert_eq!(m.non_loopback_source, 0);
    assert_eq!(m.rate_limited_global, 0);
    assert_eq!(m.rate_limited_source, 0);
    assert!(m.check_invariants());

    assert_eq!(report.accepted.len(), 11);
    let first = &report.accepted[0];
    assert_eq!(
        first.class,
        DatagramClass::Shred {
            kind: CanonicalShredKind::Data,
            slot: 100,
            index: 0,
            fec_set_index: 0,
            resigned: false,
        }
    );
    assert_eq!(first.payload.as_ref().map(Vec::len), Some(1_203));
    assert!(first.source.ip().is_loopback());
}

#[test]
fn run_stops_on_idle_timeout_deadline_and_max_datagrams() {
    // Idle timeout: 3 queued, then silence.
    let mut rx = receiver(UdpIngestConfig::default());
    let addr = rx.local_addr().unwrap();
    let sender = connected_sender(addr);
    for token in 1..=3u8 {
        sender.send(&gossip_ping_pong(4, token)).unwrap();
    }
    let report = rx
        .run(RunLimits {
            max_datagrams: 100,
            max_duration: Duration::from_secs(5),
            idle_timeout: Duration::from_millis(200),
        })
        .unwrap();
    assert_eq!(report.stop_reason, StopReason::IdleTimeout);
    assert_eq!(report.datagrams_processed, 3);
    assert_eq!(report.metrics.accepted_gossip_ping, 3);
    assert!(report.metrics.recv_timeouts >= 1);
    assert!(report.metrics.check_invariants());

    // Deadline: idle budget longer than the run budget.
    let mut rx = receiver(UdpIngestConfig::default());
    let addr = rx.local_addr().unwrap();
    connected_sender(addr)
        .send(&gossip_ping_pong(4, 7))
        .unwrap();
    let report = rx
        .run(RunLimits {
            max_datagrams: 100,
            max_duration: Duration::from_millis(250),
            idle_timeout: Duration::from_secs(5),
        })
        .unwrap();
    assert_eq!(report.stop_reason, StopReason::Deadline);
    assert_eq!(report.datagrams_processed, 1);

    // Max datagrams: remainder stays queued for the next run.
    let mut rx = receiver(UdpIngestConfig::default());
    let addr = rx.local_addr().unwrap();
    let sender = connected_sender(addr);
    for token in 1..=5u8 {
        sender.send(&gossip_ping_pong(4, token)).unwrap();
    }
    let limits = RunLimits {
        max_datagrams: 3,
        max_duration: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(2),
    };
    let report = rx.run(limits).unwrap();
    assert_eq!(report.stop_reason, StopReason::MaxDatagrams);
    assert_eq!(report.datagrams_processed, 3);
    let report = rx
        .run(RunLimits {
            max_datagrams: 2,
            ..limits
        })
        .unwrap();
    assert_eq!(report.datagrams_processed, 2);
    assert_eq!(report.metrics.accepted_gossip_ping, 5);
    assert!(report.metrics.check_invariants());

    // Invalid limits are refused, not clamped.
    assert!(
        rx.run(RunLimits {
            max_datagrams: 0,
            ..limits
        })
        .is_err()
    );
}

#[test]
fn per_source_rate_limit_exact_with_refill() {
    let mut rx = receiver(UdpIngestConfig {
        per_source_rate_per_sec: 10,
        per_source_burst: 3,
        ..Default::default()
    });
    let mut outcomes = Vec::new();
    for token in 1..=5u8 {
        outcomes.push(rx.process_datagram(&gossip_ping_pong(4, token), src(), 0).0);
    }
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| matches!(o, IngestOutcome::Accepted(_)))
            .count(),
        3
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == IngestOutcome::RateLimitedSource)
            .count(),
        2
    );
    // 100 ms at 10/s refills exactly one token.
    assert!(matches!(
        rx.process_datagram(&gossip_ping_pong(4, 6), src(), 100).0,
        IngestOutcome::Accepted(_)
    ));
    assert_eq!(
        rx.process_datagram(&gossip_ping_pong(4, 7), src(), 100).0,
        IngestOutcome::RateLimitedSource
    );
    // A different source has its own bucket.
    assert!(matches!(
        rx.process_datagram(&gossip_ping_pong(4, 8), SRC2.parse().unwrap(), 100)
            .0,
        IngestOutcome::Accepted(_)
    ));
    let m = rx.metrics();
    assert_eq!(m.accepted_gossip_ping, 5);
    assert_eq!(m.rate_limited_source, 3);
    assert!(m.check_invariants());
}

#[test]
fn global_rate_limit_and_duplicates_count_against_rate() {
    let mut rx = receiver(UdpIngestConfig {
        global_rate_per_sec: 1,
        global_burst: 2,
        ..Default::default()
    });
    assert!(matches!(
        rx.process_datagram(&gossip_ping_pong(4, 1), src(), 0).0,
        IngestOutcome::Accepted(_)
    ));
    assert!(matches!(
        rx.process_datagram(&gossip_ping_pong(4, 2), SRC2.parse().unwrap(), 0)
            .0,
        IngestOutcome::Accepted(_)
    ));
    assert_eq!(
        rx.process_datagram(&gossip_ping_pong(4, 3), src(), 0).0,
        IngestOutcome::RateLimitedGlobal
    );
    assert_eq!(rx.metrics().rate_limited_global, 1);
    assert!(rx.metrics().check_invariants());

    // Duplicate flood is throttled: burst 2 = accept + duplicate,
    // third copy is rate-limited before dedup is consulted.
    let mut rx = receiver(UdpIngestConfig {
        per_source_rate_per_sec: 1,
        per_source_burst: 2,
        ..Default::default()
    });
    let ping = gossip_ping_pong(4, 1);
    assert!(matches!(
        rx.process_datagram(&ping, src(), 0).0,
        IngestOutcome::Accepted(_)
    ));
    assert_eq!(
        rx.process_datagram(&ping, src(), 0).0,
        IngestOutcome::Duplicate
    );
    assert_eq!(
        rx.process_datagram(&ping, src(), 0).0,
        IngestOutcome::RateLimitedSource
    );
    let m = rx.metrics();
    assert_eq!(
        (m.accepted_total(), m.duplicates, m.rate_limited_source),
        (1, 1, 1)
    );
    assert!(m.check_invariants());
}

#[test]
fn dedup_window_eviction_exact() {
    let mut rx = receiver(UdpIngestConfig {
        dedup_capacity: 2,
        ..Default::default()
    });
    // A B C A: C evicts A, second A evicts B and is accepted fresh.
    for token in [1u8, 2, 3, 1] {
        assert!(matches!(
            rx.process_datagram(&gossip_ping_pong(4, token), src(), 0).0,
            IngestOutcome::Accepted(_)
        ));
    }
    // A is back in the window: verbatim repeat is a duplicate.
    assert_eq!(
        rx.process_datagram(&gossip_ping_pong(4, 1), src(), 0).0,
        IngestOutcome::Duplicate
    );
    let m = rx.metrics();
    assert_eq!(m.accepted_gossip_ping, 4);
    assert_eq!(m.duplicates, 1);
    assert_eq!(m.dedup_evictions, 2);
    assert!(m.check_invariants());
}

#[test]
fn source_table_full_and_non_loopback_source_and_clock_regression() {
    let mut rx = receiver(UdpIngestConfig {
        max_sources: 1,
        ..Default::default()
    });
    assert!(matches!(
        rx.process_datagram(&gossip_ping_pong(4, 1), src(), 1_000).0,
        IngestOutcome::Accepted(_)
    ));
    assert_eq!(
        rx.process_datagram(&gossip_ping_pong(4, 2), SRC2.parse().unwrap(), 1_000)
            .0,
        IngestOutcome::SourceTableFull
    );
    // Existing source is never evicted by the newcomer.
    assert!(matches!(
        rx.process_datagram(&gossip_ping_pong(4, 3), src(), 1_000).0,
        IngestOutcome::Accepted(_)
    ));
    // Non-loopback source dropped even though the socket is
    // loopback-bound (defense in depth).
    assert_eq!(
        rx.process_datagram(
            &gossip_ping_pong(4, 4),
            "10.0.0.9:9000".parse().unwrap(),
            1_000
        )
        .0,
        IngestOutcome::NonLoopbackSource
    );
    // Clock regression is clamped and counted, not trusted.
    assert!(matches!(
        rx.process_datagram(&gossip_ping_pong(4, 5), src(), 500).0,
        IngestOutcome::Accepted(_)
    ));
    let m = rx.metrics();
    assert_eq!(m.source_table_full, 1);
    assert_eq!(m.non_loopback_source, 1);
    assert_eq!(m.clock_regressions, 1);
    assert_eq!(m.accepted_gossip_ping, 3);
    assert!(m.check_invariants());
}

#[test]
fn classification_and_shred_version_gate() {
    let coding = classify_datagram(&coding_shred(9, 37), 1_232, None);
    assert_eq!(
        coding.class,
        DatagramClass::Shred {
            kind: CanonicalShredKind::Coding,
            slot: 9,
            index: 37,
            fec_set_index: 32,
            resigned: false,
        }
    );
    assert!(!coding.ambiguous_both);
    assert_eq!(
        classify_datagram(&gossip_prune(), 1_232, None).class,
        DatagramClass::Gossip {
            kind: GossipMessageKind::PruneMessage
        }
    );
    // Truncated shred: variant byte present, exact length missing.
    let mut truncated = data_shred(9, 0, 99);
    truncated.truncate(600);
    assert_eq!(
        classify_datagram(&truncated, 1_232, None).class,
        DatagramClass::Invalid(InvalidReason::ShredParseFailed { len: 600 })
    );
    // Oversized gossip-shaped datagram is oversized, not gossip.
    let mut big_push = gossip_push_pull(2);
    big_push.resize(1_233, 0);
    assert_eq!(
        classify_datagram(&big_push, 1_232, None).class,
        DatagramClass::Invalid(InvalidReason::Oversized { len: 1_233 })
    );

    // Expected shred version gate: fixture version is 7.
    let mut rx = receiver(UdpIngestConfig {
        expected_shred_version: Some(8),
        ..Default::default()
    });
    assert_eq!(
        rx.process_datagram(&data_shred(9, 0, 99), src(), 0).0,
        IngestOutcome::Invalid(InvalidReason::ShredParseFailed { len: 1_203 })
    );
    let mut rx = receiver(UdpIngestConfig {
        expected_shred_version: Some(7),
        ..Default::default()
    });
    assert!(matches!(
        rx.process_datagram(&data_shred(9, 0, 99), src(), 0).0,
        IngestOutcome::Accepted(DatagramClass::Shred { .. })
    ));
}

#[test]
fn labels_state_scope_and_quic_blocker_exactly() {
    assert!(udp_ingest::UDP_INGEST_LABEL.contains("no peer contacted"));
    assert!(udp_ingest::UDP_INGEST_LABEL.contains("no QUIC"));
    assert!(udp_ingest::QUIC_BLOCKER.starts_with("no QUIC library in tree"));
    assert!(udp_ingest::QUIC_BLOCKER.contains("ed25519-dalek"));
    let rx = receiver(UdpIngestConfig::default());
    assert_eq!(rx.config().bind_addr.to_string(), "127.0.0.1:0");
    assert_eq!(rx.config().max_datagram_bytes, 1_232);
}
