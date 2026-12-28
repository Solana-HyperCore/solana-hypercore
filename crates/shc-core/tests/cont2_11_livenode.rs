//! Localhost live-node feasible subset: peer handshake,
//! verified gossip, authenticated Turbine shred, and QUIC
//! framing over real ephemeral loopback sockets, plus the
//! hardening that binds each phase to a pinned identity.
//!
//! Scope, exactly: everything here is `127.0.0.1` ephemeral
//! ports on this machine. No external peer, devnet, or mainnet
//! is contacted, no vote or block is produced, QUIC is framing
//! bytes over plain UDP (no handshake/TLS/transport), and
//! nothing here is live-validator evidence.

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::time::Duration;

use shc_core::auth::sign_message;
use shc_core::canonical_net::*;
use shc_core::hash::sha256;
use shc_core::net_runtime::{
    FrameDecoder, MAX_FRAME_BYTES, NetError, NetMessage, NodeConfig, NodeRuntime, NodeStatus,
    PeerConnection, encode_frame,
};

const NOW: u64 = 1_700_000_000_000;
const VERSION: u16 = 42;

fn gossip_pubkey() -> [u8; 32] {
    sign_message(&[5u8; 32], b"probe").1
}

fn leader_pubkey() -> [u8; 32] {
    sign_message(&[7u8; 32], b"probe").1
}

fn config() -> LoopbackPeerConfig {
    LoopbackPeerConfig {
        expected_gossip_sender: gossip_pubkey(),
        scheduled_leader: leader_pubkey(),
        shred_version: VERSION,
        timeout: Duration::from_secs(2),
    }
}

fn signed_value(data: Vec<u8>, seed: [u8; 32]) -> Vec<u8> {
    let (signature, _) = sign_message(&seed, &data);
    let mut out = signature.to_vec();
    out.extend(data);
    out
}

/// NodeInstance CRDS value (discriminant 8) signed by seed 5.
fn node_instance_value(wallclock: u64, timestamp: u64, token: u64) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&8u32.to_le_bytes());
    data.extend_from_slice(&gossip_pubkey());
    data.extend_from_slice(&wallclock.to_le_bytes());
    data.extend_from_slice(&timestamp.to_le_bytes());
    data.extend_from_slice(&token.to_le_bytes());
    signed_value(data, [5u8; 32])
}

fn gossip_datagram(values: &[Vec<u8>]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&2u32.to_le_bytes()); // PushMessage
    d.extend_from_slice(&gossip_pubkey());
    d.extend_from_slice(&(values.len() as u64).to_le_bytes());
    for value in values {
        d.extend_from_slice(value);
    }
    d
}

fn valid_gossip() -> Vec<u8> {
    gossip_datagram(&[node_instance_value(NOW, 90, 7)])
}

/// One leader-signed data shred from a synthetic signed 32+32
/// FEC set at slot 100, version 42, leader seed 7 (layout as in
/// devnet_turbine_quic). Only the first data shred is returned;
/// the whole set must be built for its Merkle proof to verify.
fn signed_data_shred() -> Vec<u8> {
    let (slot, fec) = (100u64, 0u32);
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    for i in 0..32u32 {
        let mut d: Vec<u8> = (0..1203).map(|j| ((j * 7 + 3) % 256) as u8).collect();
        d[64] = 0x96;
        d[65..73].copy_from_slice(&slot.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + i).to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&fec.to_le_bytes());
        d[83..85].copy_from_slice(&1u16.to_le_bytes());
        d[85] = 0;
        d[86..88].copy_from_slice(&1051u16.to_le_bytes());
        shreds.push(d);
    }
    for pos in 0..32u32 {
        let mut d: Vec<u8> = (0..1228).map(|j| ((j * 5 + 3) % 256) as u8).collect();
        d[64] = 0x66;
        d[65..73].copy_from_slice(&slot.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + pos).to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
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
    shreds.into_iter().next().unwrap()
}

#[test]
fn loopback_peer_proof_end_to_end_exact_counts() {
    let report = run_loopback_peer_proof(&valid_gossip(), &signed_data_shred(), config())
        .expect("localhost proof");
    assert_eq!(report.handshake_peer_id, 11);
    assert_eq!(report.gossip_sender, gossip_pubkey());
    assert_eq!(report.gossip_values, 1);
    assert_eq!((report.shred_slot, report.shred_index), (100, 0));
    assert_eq!(report.quic_frames, 3); // 1203 bytes at 512/frame
    assert_eq!(
        (report.quic_completed_slot, report.quic_completed_index),
        (100, 0)
    );
    assert!(report.gossip_replay_rejected);
    assert!(report.quic_duplicate_rejected);
    let rx = report.receiver_metrics;
    assert_eq!(rx.received, 7);
    assert_eq!(rx.accepted_gossip, 1);
    assert_eq!(rx.accepted_shreds, 1);
    assert_eq!(rx.accepted_quic_frames, 3);
    assert_eq!(rx.completed_quic_shreds, 1);
    assert_eq!(rx.rejected_replay, 1);
    assert_eq!(rx.rejected_invalid, 1); // duplicate QUIC shred
    assert_eq!(rx.timeouts, 0);
    assert!(rx.check_invariants());
    assert_eq!(report.sender_metrics.sent, 7);
    assert_eq!(report.sender_metrics.send_rejected, 0);
    assert!(report.label.contains("not a live validator"));
    assert!(report.label.contains("no devnet/mainnet"));
}

#[test]
fn loopback_peer_proof_fails_closed_on_bad_inputs() {
    let shred = signed_data_shred();
    // Tampered gossip signature: rejected over the wire.
    let mut tampered = valid_gossip();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        run_loopback_peer_proof(&tampered, &shred, config()),
        Err(LoopbackPeerError::Gossip(_))
    ));
    // Gossip from a sender other than the pinned one.
    let mut wrong_sender = config();
    wrong_sender.expected_gossip_sender = leader_pubkey();
    assert!(matches!(
        run_loopback_peer_proof(&valid_gossip(), &shred, wrong_sender),
        Err(LoopbackPeerError::Gossip(_))
    ));
    // Shred signed by a leader other than the pinned one.
    let mut wrong_leader = config();
    wrong_leader.scheduled_leader = gossip_pubkey();
    assert_eq!(
        run_loopback_peer_proof(&valid_gossip(), &shred, wrong_leader),
        Err(LoopbackPeerError::ShredNotAuthenticated)
    );
    // Wrong pinned shred version.
    let mut wrong_version = config();
    wrong_version.shred_version = VERSION + 1;
    assert_eq!(
        run_loopback_peer_proof(&valid_gossip(), &shred, wrong_version),
        Err(LoopbackPeerError::ShredNotAuthenticated)
    );
    // Oversized gossip is refused before it can be sent.
    let oversized = vec![0u8; 1_233];
    assert!(matches!(
        run_loopback_peer_proof(&oversized, &shred, config()),
        Err(LoopbackPeerError::OversizedDatagram { len: 1_233 })
    ));
    // Degenerate configs never bind a socket.
    for bad in [
        LoopbackPeerConfig {
            expected_gossip_sender: [0; 32],
            ..config()
        },
        LoopbackPeerConfig {
            scheduled_leader: [0; 32],
            ..config()
        },
        LoopbackPeerConfig {
            shred_version: 0,
            ..config()
        },
        LoopbackPeerConfig {
            timeout: Duration::ZERO,
            ..config()
        },
        LoopbackPeerConfig {
            timeout: Duration::from_secs(11),
            ..config()
        },
    ] {
        assert!(matches!(
            LoopbackPeerEndpoint::bind(bad),
            Err(LoopbackPeerError::InvalidConfig(_))
        ));
    }
}

#[test]
fn endpoint_pins_peer_source_and_survives_rejections() {
    let mut fast = config();
    fast.timeout = Duration::from_millis(200);
    let mut receiver = LoopbackPeerEndpoint::bind(fast).unwrap();
    let mut sender = LoopbackPeerEndpoint::bind(fast).unwrap();

    // Send before pinning, non-loopback pin, self pin.
    assert_eq!(
        sender.send_datagram(&valid_gossip()),
        Err(LoopbackPeerError::NotConnected)
    );
    assert!(matches!(
        receiver.connect_peer("8.8.8.8:8001".parse().unwrap()),
        Err(LoopbackPeerError::NonLoopbackPeer(_))
    ));
    let own = receiver.local_addr().unwrap();
    assert!(matches!(
        receiver.connect_peer(own),
        Err(LoopbackPeerError::SelfOrZeroPortPeer(_))
    ));
    receiver.connect_peer(sender.local_addr().unwrap()).unwrap();
    sender.connect_peer(receiver.local_addr().unwrap()).unwrap();
    // Re-pinning to a different peer is refused; same peer is ok.
    receiver.connect_peer(sender.local_addr().unwrap()).unwrap();
    assert_eq!(
        receiver.connect_peer("127.0.0.1:9".parse().unwrap()),
        Err(LoopbackPeerError::PeerAlreadyPinned)
    );
    // Oversized/empty sends are refused and counted.
    assert!(sender.send_datagram(&vec![0u8; 1_233]).is_err());
    assert!(sender.send_datagram(&[]).is_err());
    assert_eq!(sender.metrics().send_rejected, 3); // + not-connected

    // A third local socket is not the pinned peer: its datagram
    // never reaches the receiver (connected-socket filtering),
    // so the receive times out with nothing counted as received.
    let intruder = UdpSocket::bind("127.0.0.1:0").unwrap();
    intruder.connect(receiver.local_addr().unwrap()).unwrap();
    intruder.send(&valid_gossip()).unwrap();
    assert_eq!(receiver.recv_gossip(), Err(LoopbackPeerError::Timeout));
    assert_eq!(receiver.metrics().received, 0);
    assert_eq!(receiver.metrics().timeouts, 1);

    // Tampered gossip from the pinned peer is counted and the
    // endpoint stays usable for the honest datagram after it.
    let mut tampered = valid_gossip();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    sender.send_datagram(&tampered).unwrap();
    assert!(matches!(
        receiver.recv_gossip(),
        Err(LoopbackPeerError::Gossip(_))
    ));
    sender.send_datagram(&valid_gossip()).unwrap();
    let parsed = receiver.recv_gossip().unwrap();
    assert_eq!(parsed.values.len(), 1);
    // Exact replay of the accepted datagram is rejected.
    sender.send_datagram(&valid_gossip()).unwrap();
    assert_eq!(receiver.recv_gossip(), Err(LoopbackPeerError::Replay));
    let rx = receiver.metrics();
    assert_eq!(rx.received, 3);
    assert_eq!(rx.accepted_gossip, 1);
    assert_eq!(rx.rejected_invalid, 1);
    assert_eq!(rx.rejected_replay, 1);
    assert!(rx.check_invariants());
}

#[test]
fn endpoint_quic_framing_wrong_initiator_then_completes() {
    let mut receiver = LoopbackPeerEndpoint::bind(config()).unwrap();
    let mut sender = LoopbackPeerEndpoint::bind(config()).unwrap();
    receiver.connect_peer(sender.local_addr().unwrap()).unwrap();
    sender.connect_peer(receiver.local_addr().unwrap()).unwrap();
    let shred = signed_data_shred();

    // Server-initiated unidirectional stream (id 3) on a
    // client-initiator session: counted rejection, no completion.
    let wrong = encode_turbine_quic_stream_frames(
        3,
        TurbineQuicInitiator::Server,
        &shred,
        512,
        Some(VERSION),
    )
    .unwrap();
    sender.send_datagram(&wrong[0]).unwrap();
    assert!(matches!(
        receiver.recv_quic_frame(),
        Err(LoopbackPeerError::Quic(TurbineQuicError::WrongStreamKind {
            stream_id: 3
        }))
    ));

    // Correct client stream completes byte-identically.
    let frames = encode_turbine_quic_stream_frames(
        2,
        TurbineQuicInitiator::Client,
        &shred,
        512,
        Some(VERSION),
    )
    .unwrap();
    let mut completed = None;
    for frame in &frames {
        sender.send_datagram(frame).unwrap();
        if let Some(done) = receiver.recv_quic_frame().unwrap() {
            completed = Some(done);
        }
    }
    let completed = completed.expect("completed shred");
    assert_eq!(completed.shred, shred);
    assert_eq!(completed.stream_id, Some(2));
    // Replaying the final frame hits the terminal stream id.
    sender.send_datagram(frames.last().unwrap()).unwrap();
    assert!(matches!(
        receiver.recv_quic_frame(),
        Err(LoopbackPeerError::Quic(TurbineQuicError::StreamReplay(2)))
    ));
    let rx = receiver.metrics();
    assert_eq!(rx.accepted_quic_frames, 3);
    assert_eq!(rx.completed_quic_shreds, 1);
    assert_eq!(rx.rejected_invalid, 2);
    assert!(rx.check_invariants());
}

#[test]
fn gossip_verified_from_sender_empty_duplicate_equivocation() {
    let sender = gossip_pubkey();
    // Empty push: framing-valid, verified-from rejects.
    let empty = gossip_datagram(&[]);
    assert!(parse_gossip_push_pull_verified(&empty).is_ok());
    assert!(parse_gossip_push_pull_verified_from(&empty, &sender).is_err());
    // Zero expected sender is a misconfiguration, never a match.
    assert!(parse_gossip_push_pull_verified_from(&valid_gossip(), &[0; 32]).is_err());
    // Exact duplicate value in one datagram.
    let value = node_instance_value(NOW, 90, 7);
    let duplicate = gossip_datagram(&[value.clone(), value]);
    assert!(parse_gossip_push_pull(&duplicate).is_ok());
    assert!(parse_gossip_push_pull_verified(&duplicate).is_err());
    // Equivocation: same owner/variant/wallclock, different
    // signed payload in one datagram.
    let equivocating = gossip_datagram(&[
        node_instance_value(NOW, 90, 7),
        node_instance_value(NOW, 91, 8),
    ]);
    assert!(parse_gossip_push_pull_verified(&equivocating).is_err());
    // A later wallclock for the same variant is a normal update
    // pair and stays accepted; a different variant at the same
    // wallclock (LowestSlot, discriminant 2) also stays accepted.
    let mut lowest = Vec::new();
    lowest.extend_from_slice(&2u32.to_le_bytes());
    lowest.push(0); // deprecated index
    lowest.extend_from_slice(&sender);
    lowest.extend_from_slice(&0u64.to_le_bytes()); // deprecated root
    lowest.extend_from_slice(&55u64.to_le_bytes()); // lowest slot
    lowest.extend_from_slice(&0u64.to_le_bytes()); // deprecated slots set (empty)
    lowest.extend_from_slice(&0u64.to_le_bytes()); // deprecated stash vec (empty)
    lowest.extend_from_slice(&NOW.to_le_bytes());
    let mixed = gossip_datagram(&[
        node_instance_value(NOW, 90, 7),
        signed_value(lowest, [5u8; 32]),
        node_instance_value(NOW + 1, 92, 9),
    ]);
    let parsed = parse_gossip_push_pull_verified_from(&mixed, &sender).unwrap();
    assert_eq!(parsed.values.len(), 3);
}

fn status(node_id: u32) -> NodeStatus {
    NodeStatus {
        label: "test",
        node_id,
        next_batch: 0,
        applied_batches: 0,
        buffered_batches: 0,
        missing_batch: None,
        root: [0; 32],
        committed_txs: 0,
        failed_txs: 0,
        duplicate_txs: 0,
        duplicate_batches: 0,
        root_mismatches: 0,
        protocol_errors: 0,
        malformed_frames: 0,
        oversized_frames: 0,
        handshake_rejected: 0,
        queue_dropped: 0,
        connections_accepted: 0,
        connections_rejected: 0,
        idle_timeouts: 0,
        connected_peers: 0,
        retained_diffs: 0,
    }
}

/// Fake loopback TCP peer: answers each received frame with the
/// next scripted reply (no reply for Goodbye). Returns its addr.
fn fake_peer(replies: Vec<NetMessage>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut decoder = FrameDecoder::new();
        let mut replies = replies.into_iter();
        let mut chunk = [0u8; 8192];
        loop {
            match decoder.try_next(MAX_FRAME_BYTES) {
                Ok(Some(NetMessage::Goodbye)) => break,
                Ok(Some(_)) => {
                    if let Some(reply) = replies.next() {
                        let frame = encode_frame(&reply).unwrap();
                        if stream.write_all(&frame).is_err() {
                            break;
                        }
                    }
                }
                Ok(None) => match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => decoder.push(&chunk[..n]),
                },
                Err(_) => break,
            }
        }
    });
    addr
}

#[test]
fn handshake_pinning_self_echo_and_reply_binding() {
    let timeout = Duration::from_secs(2);
    // Zero/oversized timeouts are refused before any connect.
    assert!(matches!(
        PeerConnection::connect("127.0.0.1:9", 22, Duration::ZERO),
        Err(NetError::InvalidConfig(_))
    ));
    assert!(matches!(
        PeerConnection::connect_expected("127.0.0.1:9", 22, 22, timeout),
        Err(NetError::InvalidConfig(_))
    ));

    // Real node, wrong expected id: handshake refused.
    let node = NodeRuntime::start(NodeConfig::new(11, Vec::new())).unwrap();
    assert!(matches!(
        PeerConnection::connect_expected(node.local_addr(), 22, 99, timeout),
        Err(NetError::Protocol(_))
    ));
    let mut peer = PeerConnection::connect_expected(node.local_addr(), 22, 11, timeout).unwrap();
    assert_eq!(peer.query_root().unwrap().node_id, 11);
    assert!(matches!(
        peer.set_timeout(Duration::ZERO),
        Err(NetError::InvalidConfig(_))
    ));
    peer.close();
    node.shutdown();

    // HelloAck echoing our own id: refused as self/spoof.
    let addr = fake_peer(vec![NetMessage::HelloAck {
        node_id: 22,
        next_batch: 0,
        root: [0; 32],
    }]);
    assert!(matches!(
        PeerConnection::connect(addr, 22, timeout),
        Err(NetError::Protocol(_))
    ));

    // RootReport for a different node than the handshake pinned.
    let addr = fake_peer(vec![
        NetMessage::HelloAck {
            node_id: 11,
            next_batch: 0,
            root: [0; 32],
        },
        NetMessage::RootReport(Box::new(status(99))),
    ]);
    let mut peer = PeerConnection::connect_expected(addr, 22, 11, timeout).unwrap();
    assert!(matches!(peer.query_root(), Err(NetError::Protocol(_))));
    // Broken after the mismatch: no reuse.
    assert!(matches!(peer.query_root(), Err(NetError::BrokenConnection)));

    // DiffReport (not-retained) for the wrong batch id.
    let addr = fake_peer(vec![
        NetMessage::HelloAck {
            node_id: 11,
            next_batch: 0,
            root: [0; 32],
        },
        NetMessage::DiffReport {
            batch_id: 999,
            diff: None,
        },
    ]);
    let mut peer = PeerConnection::connect_expected(addr, 22, 11, timeout).unwrap();
    assert!(matches!(peer.query_diff(3), Err(NetError::Protocol(_))));
}

#[test]
fn frame_decoder_overflow_poisons_instead_of_truncating() {
    let mut decoder = FrameDecoder::new();
    let frame = encode_frame(&NetMessage::Hello { node_id: 7 }).unwrap();
    decoder.push(&frame);
    assert!(!decoder.overflowed());
    assert_eq!(
        decoder.try_next(MAX_FRAME_BYTES).unwrap(),
        Some(NetMessage::Hello { node_id: 7 })
    );
    // A push beyond cap + header + one chunk poisons the
    // decoder: try_next fails closed instead of silently
    // dropping the excess and resynchronising on later bytes.
    let flood = vec![0u8; MAX_FRAME_BYTES + 4 + 8_192 + 1];
    decoder.push(&flood);
    assert!(decoder.overflowed());
    assert!(matches!(
        decoder.try_next(MAX_FRAME_BYTES),
        Err(NetError::Malformed(_))
    ));
    // Even a later well-formed frame is never yielded.
    decoder.push(&frame);
    assert!(decoder.try_next(MAX_FRAME_BYTES).is_err());
}

#[test]
fn node_config_hard_caps_reject_before_bind() {
    for mutate in [
        |c: &mut NodeConfig| c.max_connections = 1_025,
        |c: &mut NodeConfig| c.inbound_queue_cap = 65_537,
        |c: &mut NodeConfig| c.max_buffered_batches = 65_537,
        |c: &mut NodeConfig| c.io_timeout = Duration::from_secs(61),
        |c: &mut NodeConfig| c.idle_timeout = Duration::from_secs(61),
        |c: &mut NodeConfig| c.allowed_peer_ids = vec![11],
        |c: &mut NodeConfig| c.trusted_producer_ids = vec![11],
    ] {
        let mut config = NodeConfig::new(11, Vec::new());
        mutate(&mut config);
        assert!(
            matches!(NodeRuntime::start(config), Err(NetError::InvalidConfig(_))),
            "config above hard cap must be refused"
        );
    }
    // Boundary values still start and shut down cleanly.
    let mut config = NodeConfig::new(11, Vec::new());
    config.max_connections = 1_024;
    config.io_timeout = Duration::from_secs(60);
    config.idle_timeout = Duration::from_secs(60);
    let node = NodeRuntime::start(config).unwrap();
    node.shutdown();
}
