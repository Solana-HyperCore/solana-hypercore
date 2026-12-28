//! Canonical networking: service/port registry differential
//! vs repo docs, TPU QUIC ingress framing gate, connection limits,
//! and malformed-flood bounds (gate + loopback runtime).
//!
//! Honest scope: plaintext framing over caller-supplied bytes and
//! loopback sockets only. No QUIC handshake/TLS, no UDP egress, no
//! gossip/Turbine/TPU peer, no Devnet join/vote is exercised or
//! claimed; `CANONICAL_NET_LIVE_BLOCKER` names what remains blocked.

use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use shc_core::canonical_net::*;
use shc_core::net_runtime::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn gate(config: TpuQuicIngressConfig) -> TpuQuicIngressGate {
    TpuQuicIngressGate::new(config).unwrap()
}

#[test]
fn registry_and_constants_differential_vs_repo_docs() {
    // Registry is exactly tags 0..=13, names agree with the pinned
    // contact-info registry, and no fixed port is invented: repo
    // docs pin none, endpoints are contact-info-advertised.
    assert_eq!(CANONICAL_SERVICES.len(), 14);
    for (i, svc) in CANONICAL_SERVICES.iter().enumerate() {
        assert_eq!(svc.tag as usize, i);
        assert_eq!(contact_info_socket_tag_name(svc.tag), Some(svc.name));
        assert_eq!(canonical_service(svc.tag), Some(svc));
        assert_eq!(
            svc.fixed_port, None,
            "{} must not invent a fixed port",
            svc.name
        );
    }
    assert_eq!(canonical_service(14), None);
    assert_eq!(
        canonical_service(SOCKET_TAG_TPU_QUIC).unwrap().transport,
        CanonicalServiceTransport::Quic
    );
    assert_eq!(
        canonical_service(SOCKET_TAG_ALPENGLOW).unwrap().transport,
        CanonicalServiceTransport::Unpinned
    );

    // Constants are the defining constants, not re-typed literals,
    // and the three 1,232 ceilings cannot drift apart.
    let c = CANONICAL_PROTOCOL_CONSTANTS;
    assert_eq!(c.max_udp_datagram_bytes, MAX_UDP_DATAGRAM_BYTES);
    assert_eq!(c.data_shred_bytes, DATA_SHRED_BYTES);
    assert_eq!(c.coding_shred_bytes, CODING_SHRED_BYTES);
    assert_eq!((c.fec_data_shreds, c.fec_coding_shreds), (32, 32));
    assert_eq!(c.max_shreds_per_slot, 32_768);
    assert_eq!(c.gossip_discriminants, (0, 5));
    assert_eq!(c.contact_info_socket_tags, (0, 13));
    assert_eq!(MAX_TPU_TX_BYTES, MAX_UDP_DATAGRAM_BYTES);
    assert_eq!(MAX_TPU_TX_BYTES, shc_core::tpu_service::MAX_WIRE_TX_BYTES);
    assert_eq!(TURBINE_DATA_PLANE_FANOUT, 200);

    // Differential check against the doc text itself: every pinned
    // value the registry/constants claim must appear in
    // docs/ARCHITECTURE.md, and the doc must still carry the
    // gated QUIC/live blockers this code labels blocked-live.
    let doc_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/ARCHITECTURE.md");
    let doc = std::fs::read_to_string(doc_path).expect("repo networking doc");
    for needle in [
        "socket tags 0-13",
        "DATA_PLANE_FANOUT = 200",
        "1,232",
        "MAX_SHREDS_PER_SLOT = 32,768",
        "0=PullRequest",
        "No canonical networking",
        "no peer contacted",
        "QUIC TPU stake-weighted QoS",
    ] {
        assert!(doc.contains(needle), "doc missing pinned fact: {needle}");
    }
    assert!(CANONICAL_NET_LIVE_BLOCKER.contains("BLOCKED-LIVE"));
    assert!(CANONICAL_NET_LIVE_BLOCKER.contains("UDP egress blocked"));
    assert!(TPU_QUIC_INGRESS_LABEL.contains("no peer contacted"));
}

#[test]
fn advertised_endpoint_policy_never_substitutes_a_port() {
    let public: SocketAddr = "8.8.8.8:40001".parse().unwrap();
    assert_eq!(
        validate_advertised_endpoint(SOCKET_TAG_TPU_QUIC, public, false),
        Some(public)
    );
    // Port 0, private (without opt-in), multicast, unspecified and
    // unpinned tags are all unusable; private passes only opted-in.
    assert_eq!(
        validate_advertised_endpoint(SOCKET_TAG_TPU_QUIC, "8.8.8.8:0".parse().unwrap(), false),
        None
    );
    let private: SocketAddr = "192.168.1.9:40001".parse().unwrap();
    assert_eq!(
        validate_advertised_endpoint(SOCKET_TAG_TPU_QUIC, private, false),
        None
    );
    assert_eq!(
        validate_advertised_endpoint(SOCKET_TAG_TPU_QUIC, private, true),
        Some(private)
    );
    assert_eq!(
        validate_advertised_endpoint(SOCKET_TAG_GOSSIP, "224.0.0.1:8001".parse().unwrap(), true),
        None
    );
    assert_eq!(validate_advertised_endpoint(99, public, true), None);
}

#[test]
fn tpu_framing_roundtrip_and_gate_completion() {
    let tx: Vec<u8> = (0..1232).map(|i| (i % 251) as u8).collect();
    let frames = encode_tpu_quic_stream_frames(2, &tx, 300).unwrap();
    assert_eq!(frames.len(), 5);
    // Decode side agrees frame by frame, exact consumption.
    let mut reassembled = Vec::new();
    for (i, raw) in frames.iter().enumerate() {
        let (frame, used) = decode_tpu_quic_frame(raw).unwrap();
        assert_eq!(used, raw.len());
        assert_eq!(frame.stream_id, 2);
        assert_eq!(frame.fin, i == frames.len() - 1);
        reassembled.extend_from_slice(frame.payload);
    }
    assert_eq!(reassembled, tx);

    let mut g = gate(TpuQuicIngressConfig::default());
    let conn = g.open_connection(ip("8.8.8.8"), 0).unwrap();
    for raw in &frames[..frames.len() - 1] {
        assert_eq!(g.push_frame_bytes(conn, raw, 1).unwrap(), None);
    }
    assert!(g.buffered_bytes() > 0);
    assert_eq!(
        g.push_frame_bytes(conn, frames.last().unwrap(), 2).unwrap(),
        Some(tx)
    );
    assert_eq!(g.buffered_bytes(), 0);
    assert_eq!(g.metrics().transactions_completed, 1);

    // Encoder refuses what the decoder would refuse.
    assert!(encode_tpu_quic_stream_frames(2, &[], 10).is_err());
    assert!(encode_tpu_quic_stream_frames(2, &vec![0u8; 1233], 10).is_err());
    assert!(encode_tpu_quic_stream_frames(0, &[1], 10).is_err()); // bidi
    assert!(encode_tpu_quic_stream_frames(3, &[1], 10).is_err()); // server uni
    assert!(encode_tpu_quic_stream_frames(2, &[1], 0).is_err());
}

#[test]
fn tpu_malformed_frames_charge_budget_and_drop_connection() {
    let mut g = gate(TpuQuicIngressConfig {
        max_malformed_per_connection: 3,
        ..Default::default()
    });
    let conn = g.open_connection(ip("8.8.8.8"), 0).unwrap();
    let bystander = g.open_connection(ip("8.8.4.4"), 0).unwrap();

    // DATAGRAM frame, garbage, trailing bytes, wrong stream kind:
    // four violations against a budget of three.
    assert!(matches!(
        g.push_frame_bytes(conn, &[0x31, 0x01, 0xaa], 1),
        Err(TpuIngressError::MalformedFrame(_))
    ));
    assert!(g.push_frame_bytes(conn, &[0xff, 0xff], 2).is_err());
    let mut trailing = encode_tpu_quic_stream_frames(2, &[7u8; 10], 10).unwrap()[0].clone();
    trailing.push(0x00);
    assert!(g.push_frame_bytes(conn, &trailing, 3).is_err());
    // Budget exhausted on the 4th: dropped, then unknown.
    assert_eq!(
        g.push_frame_bytes(conn, &[0x0a, 0x00, 0x01, 0xaa], 4),
        Err(TpuIngressError::MalformedFloodConnectionDropped { malformed: 4 })
    );
    assert_eq!(
        g.push_frame_bytes(conn, &[0x0a, 0x02, 0x01, 0xaa], 5),
        Err(TpuIngressError::UnknownConnection(conn))
    );
    assert_eq!(g.metrics().malformed_flood_drops, 1);
    assert_eq!(g.buffered_bytes(), 0);

    // The bystander connection is unaffected and still completes.
    let frame = encode_tpu_quic_stream_frames(2, &[9u8; 5], 5).unwrap()[0].clone();
    assert_eq!(
        g.push_frame_bytes(bystander, &frame, 6).unwrap(),
        Some(vec![9u8; 5])
    );
}

#[test]
fn tpu_malformed_flood_is_bounded_state() {
    // 10,000 garbage frames: connection drops at budget+1, the rest
    // are unknown-connection refusals, nothing is buffered.
    let mut g = gate(TpuQuicIngressConfig {
        max_malformed_per_connection: 16,
        ..Default::default()
    });
    let conn = g.open_connection(ip("8.8.8.8"), 0).unwrap();
    for i in 0..10_000u64 {
        let _ = g.push_frame_bytes(conn, &[0xde, 0xad, 0xbe, 0xef], i);
    }
    assert_eq!(g.metrics().malformed_frames, 17);
    assert_eq!(g.connection_count(), 0);
    assert_eq!(g.buffered_bytes(), 0);

    // Connection flood from one IP: per-IP cap holds exactly.
    let mut g = gate(TpuQuicIngressConfig {
        max_connections: 100,
        max_connections_per_ip: 4,
        ..Default::default()
    });
    let mut opened = 0;
    for _ in 0..5_000 {
        if g.open_connection(ip("8.8.8.8"), 0).is_ok() {
            opened += 1;
        }
    }
    assert_eq!(opened, 4);
    assert_eq!(g.connection_count(), 4);
    assert_eq!(g.metrics().connections_rejected, 4_996);
}

#[test]
fn tpu_connection_and_stream_limits() {
    // Invalid config and invalid peer IPs fail closed.
    assert!(
        TpuQuicIngressGate::new(TpuQuicIngressConfig {
            max_connections: 0,
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        TpuQuicIngressGate::new(TpuQuicIngressConfig {
            max_buffered_bytes: HARD_MAX_TPU_BUFFERED_BYTES + 1,
            ..Default::default()
        })
        .is_err()
    );
    let mut g = gate(TpuQuicIngressConfig {
        max_connections: 2,
        max_connections_per_ip: 2,
        max_streams_per_connection: 2,
        ..Default::default()
    });
    assert_eq!(
        g.open_connection(ip("0.0.0.0"), 0),
        Err(TpuIngressError::InvalidPeerIp)
    );
    assert_eq!(
        g.open_connection(ip("224.0.0.1"), 0),
        Err(TpuIngressError::InvalidPeerIp)
    );
    let a = g.open_connection(ip("8.8.8.8"), 0).unwrap();
    let b = g.open_connection(ip("8.8.8.8"), 0).unwrap();
    assert!(b > a, "connection ids are monotonic, never reused");
    assert!(matches!(
        g.open_connection(ip("8.8.4.4"), 0),
        Err(TpuIngressError::ConnectionTableFull(2))
    ));
    assert!(g.close_connection(a));
    assert!(!g.close_connection(a));
    let c = g.open_connection(ip("8.8.4.4"), 0).unwrap();
    assert!(c > b);

    // Stream cap: two incomplete streams held, third non-FIN is
    // backpressured (not a malformed charge), FIN still completes.
    let chunk = |sid: u64| encode_tpu_quic_stream_frames(sid, &[1u8; 100], 50).unwrap()[0].clone();
    assert_eq!(g.push_frame_bytes(c, &chunk(2), 1).unwrap(), None);
    assert_eq!(g.push_frame_bytes(c, &chunk(6), 1).unwrap(), None);
    assert_eq!(
        g.push_frame_bytes(c, &chunk(10), 1),
        Err(TpuIngressError::TooManyStreams(2))
    );
    assert_eq!(g.metrics().malformed_frames, 0);
    let fin = encode_tpu_quic_stream_frames(14, &[2u8; 3], 3).unwrap()[0].clone();
    assert_eq!(g.push_frame_bytes(c, &fin, 2).unwrap(), Some(vec![2u8; 3]));

    // Stream-id reuse / non-increasing new ids are replay refusals.
    assert!(matches!(
        g.push_frame_bytes(c, &chunk(14), 3),
        Err(TpuIngressError::StreamIdReuse { stream_id: 14 })
    ));
    // Out-of-order chunk aborts that stream and frees its buffer.
    let before = g.buffered_bytes();
    let ooo = encode_tpu_quic_stream_frames(2, &[1u8; 100], 50).unwrap()[1].clone();
    // offset 50 == buffered 50 is in order; craft offset 100 instead:
    let mut bad = vec![0x0e]; // STREAM | OFF | LEN, no FIN
    bad.extend(encode_quic_varint(2).unwrap());
    bad.extend(encode_quic_varint(100).unwrap());
    bad.extend(encode_quic_varint(1).unwrap());
    bad.push(0xaa);
    let _ = ooo;
    assert!(matches!(
        g.push_frame_bytes(c, &bad, 4),
        Err(TpuIngressError::OutOfOrderChunk {
            expected: 50,
            got: 100
        })
    ));
    assert_eq!(g.buffered_bytes(), before - 50);
}

#[test]
fn tpu_buffered_bytes_cap_backpressures_without_punishing() {
    let mut g = gate(TpuQuicIngressConfig {
        max_buffered_bytes: MAX_TPU_TX_BYTES,
        ..Default::default()
    });
    let conn = g.open_connection(ip("8.8.8.8"), 0).unwrap();
    let big = encode_tpu_quic_stream_frames(2, &vec![1u8; 1232], 1000).unwrap();
    assert_eq!(g.push_frame_bytes(conn, &big[0], 1).unwrap(), None); // 1000 buffered
    let other = encode_tpu_quic_stream_frames(6, &vec![2u8; 600], 300).unwrap();
    assert_eq!(
        g.push_frame_bytes(conn, &other[0], 2),
        Err(TpuIngressError::BufferedBytesFull(1000))
    );
    assert_eq!(
        g.metrics().malformed_frames,
        0,
        "backpressure is not malformed"
    );
    // A complete FIN transaction is not blocked behind the buffer.
    let fin = encode_tpu_quic_stream_frames(10, &[3u8; 4], 4).unwrap()[0].clone();
    assert_eq!(
        g.push_frame_bytes(conn, &fin, 3).unwrap(),
        Some(vec![3u8; 4])
    );
    // Finishing the big stream frees the buffer; a retry on a
    // fresh (monotonic) stream id then works.
    assert!(g.push_frame_bytes(conn, &big[1], 4).unwrap().is_some());
    assert_eq!(g.buffered_bytes(), 0);
    let retry = encode_tpu_quic_stream_frames(14, &vec![2u8; 600], 300).unwrap();
    assert_eq!(g.push_frame_bytes(conn, &retry[0], 5).unwrap(), None);
}

#[test]
fn tpu_sweep_expires_stalled_streams_and_idle_connections() {
    let mut g = gate(TpuQuicIngressConfig::default());
    let conn = g.open_connection(ip("8.8.8.8"), 0).unwrap();
    let chunk = encode_tpu_quic_stream_frames(2, &[1u8; 100], 50).unwrap()[0].clone();
    assert_eq!(g.push_frame_bytes(conn, &chunk, 100).unwrap(), None);
    assert_eq!(g.sweep_expired(150, 100, 0), (0, 0)); // not yet stale
    assert_eq!(g.sweep_expired(200, 100, 0), (1, 0)); // stream expired
    assert_eq!(g.buffered_bytes(), 0);
    // Expired stream id stays terminal.
    assert!(matches!(
        g.push_frame_bytes(conn, &chunk, 201),
        Err(TpuIngressError::StreamIdReuse { stream_id: 2 })
    ));
    // Idle connection expires; clock never runs backwards.
    assert_eq!(g.sweep_expired(50, 0, 10_000), (0, 0));
    assert_eq!(g.sweep_expired(100_000, 0, 10_000), (0, 1));
    assert_eq!(g.connection_count(), 0);
    assert_eq!(g.metrics().expired_streams, 1);
    assert_eq!(g.metrics().expired_connections, 1);
}

#[test]
fn accept_flood_gate_bounds_accepts_and_malformed_cooldown() {
    // Accept cap per window, then window roll reopens.
    let mut f = AcceptFloodGate::new(Duration::from_secs(1), 3, 2);
    assert!(f.try_accept(0) && f.try_accept(0) && f.try_accept(0));
    assert!(!f.try_accept(0));
    assert!(!f.try_accept(999));
    assert!(f.try_accept(1_000));
    assert_eq!(f.rejected_accepts(), 2);

    // Malformed budget triggers a one-window cooldown.
    let mut f = AcceptFloodGate::new(Duration::from_secs(1), 100, 2);
    assert!(f.try_accept(0));
    f.record_malformed(100);
    assert!(f.try_accept(100));
    f.record_malformed(200);
    assert!(f.in_cooldown(200));
    assert!(!f.try_accept(500));
    assert!(!f.try_accept(1_199));
    assert!(f.try_accept(1_200));

    // Disabled malformed cooldown; backwards clock is clamped.
    let mut f = AcceptFloodGate::new(Duration::from_secs(1), 1, 0);
    for _ in 0..100 {
        f.record_malformed(0);
    }
    assert!(f.try_accept(0));
    assert!(!f.try_accept(0), "clamped clock must not reopen the window");
    assert!(f.try_accept(1_000));
}

#[test]
fn loopback_runtime_survives_malformed_connection_flood() {
    // Tight flood config: 4 accepts per 10s window. A 24-connection
    // garbage flood must be mostly refused at accept (counted, no
    // reader thread), malformed frames counted, node stays up.
    let mut config = NodeConfig::new(1, vec![]);
    config.accept_window = Duration::from_secs(10);
    config.max_accepts_per_window = 4;
    config.max_malformed_per_window = 2;
    config.io_timeout = Duration::from_millis(500);
    let node = NodeRuntime::start(config).unwrap();
    let addr = node.local_addr();

    for _ in 0..24 {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.write_all(&[0xff, 0xff, 0xff, 0xff, 0x00]);
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
    let status = node.wait_until(Duration::from_secs(5), |s| {
        s.connections_rejected >= 20 && s.malformed_frames + s.oversized_frames >= 1
    });
    assert!(
        status.connections_rejected >= 20,
        "flood accepts must be refused: {status:?}"
    );
    assert!(status.connections_accepted <= 4, "{status:?}");
    assert!(
        status.malformed_frames + status.oversized_frames >= 1,
        "{status:?}"
    );
    node.shutdown();
}

#[test]
fn node_config_flood_bounds_validated() {
    let mut config = NodeConfig::new(1, vec![]);
    config.max_accepts_per_window = 0;
    assert!(NodeRuntime::start(config).is_err());
    let mut config = NodeConfig::new(1, vec![]);
    config.accept_window = Duration::from_millis(1);
    assert!(NodeRuntime::start(config).is_err());
    let mut config = NodeConfig::new(1, vec![]);
    config.max_malformed_per_window = MAX_MALFORMED_PER_WINDOW_CAP + 1;
    assert!(NodeRuntime::start(config).is_err());
    assert_eq!(MAX_FRAME_DECODER_BUFFER_BYTES, MAX_FRAME_BYTES + 4 + 8_192);
}
