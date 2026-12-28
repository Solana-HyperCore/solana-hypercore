//! Turbine/QUIC framing bugfix tests.
//!
//! Local framing proof only: RFC 9000/9369/9221 grammar and
//! bounded one-shred reassembly over plaintext frames. No
//! handshake, TLS, decryption, socket, peer, Turbine tree, or
//! live cluster is exercised or claimed; shreds are synthetic
//! canonical-shaped bytes, not captured Agave traffic, and
//! nothing here claims devnet/mainnet join.

use shc_core::canonical_net::*;

const SLOT: u64 = 2_000;
const VERSION: u16 = 42;

fn data_shred(index: u32) -> Vec<u8> {
    let mut d: Vec<u8> = (0..1203).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    d[64] = 0x96;
    d[65..73].copy_from_slice(&SLOT.to_le_bytes());
    d[73..77].copy_from_slice(&index.to_le_bytes());
    d[77..79].copy_from_slice(&VERSION.to_le_bytes());
    d[79..83].copy_from_slice(&0u32.to_le_bytes());
    d[83..85].copy_from_slice(&1u16.to_le_bytes());
    d[85] = if index == 31 { 0xc0 } else { 0 };
    d[86..88].copy_from_slice(&1051u16.to_le_bytes());
    d
}

fn long_packet(
    first: u8,
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    middle: &[u8],
    payload_len: usize,
) -> Vec<u8> {
    let mut packet = vec![first];
    packet.extend(version.to_be_bytes());
    packet.push(dcid.len() as u8);
    packet.extend(dcid);
    packet.push(scid.len() as u8);
    packet.extend(scid);
    packet.extend(middle);
    packet.extend(vec![0xabu8; payload_len]);
    packet
}

fn push_stream(
    r: &mut TurbineQuicReassembler,
    stream_id: u64,
    offset: u64,
    fin: bool,
    payload: &[u8],
) -> Result<Option<CompletedTurbineShred>, TurbineQuicError> {
    r.push_frame(&TurbineQuicFrame::Stream {
        stream_id,
        offset,
        fin,
        payload,
    })
}

#[test]
fn non_v1_long_headers_refuse_instead_of_mislabelling() {
    let protected = 1 + QUIC_AEAD_TAG_BYTES;
    let middle = encode_quic_varint(protected as u64).unwrap();
    // Baseline: the same bytes at QUIC v1 parse as Handshake.
    let v1 = long_packet(0xe0, QUIC_VERSION_1, &[1], &[], &middle, protected);
    assert!(matches!(
        parse_quic_packet_header(&v1, None).unwrap(),
        QuicPacketHeader::Long {
            packet_type: QuicLongPacketType::Handshake,
            version: 1,
            ..
        }
    ));
    // QUIC v2 (RFC 9369 s3.2) remaps every long-header type:
    // Initial 0b01 (first byte 0xd0), Retry 0b00 (0xc0). Under
    // the v1 mapping those read as 0-RTT and Initial -- exactly
    // the mislabelling that must not happen.
    for first in [0xc0u8, 0xd0, 0xe0, 0xf0] {
        let v2 = long_packet(first, 0x6b33_43cf, &[1], &[], &middle, protected);
        assert!(
            matches!(
                parse_quic_packet_header(&v2, None),
                Err(TurbineQuicError::UnsupportedPacket(_))
            ),
            "v2 first byte {first:#04x} must refuse, not decode as v1"
        );
    }
    // Reserved/grease and draft versions are not v1 grammar.
    for version in [0x0a0a_0a0au32, 0xff00_001d, 2, u32::MAX] {
        let packet = long_packet(0xe0, version, &[1], &[], &middle, protected);
        assert!(
            matches!(
                parse_quic_packet_header(&packet, None),
                Err(TurbineQuicError::UnsupportedPacket(_))
            ),
            "version {version:#010x} must refuse"
        );
    }
    // Version negotiation (0) keeps its distinct refusal.
    let vn = long_packet(0xe0, 0, &[1], &[], &middle, protected);
    assert!(matches!(
        parse_quic_packet_header(&vn, None),
        Err(TurbineQuicError::UnsupportedPacket(_))
    ));
}

#[test]
fn retry_with_empty_token_refuses() {
    // RFC 9000 s17.2.5.2: a Retry with a zero-length Retry
    // Token field must be discarded. Remainder of exactly the
    // 16-byte integrity tag is an empty token.
    let empty = long_packet(
        0xf0,
        QUIC_VERSION_1,
        &[1, 2],
        &[3],
        &[],
        QUIC_AEAD_TAG_BYTES,
    );
    assert!(matches!(
        parse_quic_packet_header(&empty, None),
        Err(TurbineQuicError::InvalidPacketHeader(_))
    ));
    // One token byte plus the tag is well-formed grammar
    // (tag itself is not verified here).
    let one = long_packet(
        0xf0,
        QUIC_VERSION_1,
        &[1, 2],
        &[3],
        b"t",
        QUIC_AEAD_TAG_BYTES,
    );
    assert!(matches!(
        parse_quic_packet_header(&one, None).unwrap(),
        QuicPacketHeader::Long {
            packet_type: QuicLongPacketType::Retry,
            length: None,
            ..
        }
    ));
    // Shorter than the tag still refuses.
    let short = long_packet(
        0xf0,
        QUIC_VERSION_1,
        &[1],
        &[3],
        b"t",
        QUIC_AEAD_TAG_BYTES - 2,
    );
    assert!(parse_quic_packet_header(&short, None).is_err());
}

#[test]
fn aborted_stream_id_is_terminal_and_never_restarts() {
    let shred = data_shred(4);
    let mut r = TurbineQuicReassembler::new(TurbineQuicInitiator::Client, Some(VERSION));
    assert!(
        push_stream(&mut r, 2, 0, false, &shred[..600])
            .unwrap()
            .is_none()
    );
    assert!(r.abort_stream(2));
    assert!(!r.abort_stream(2));
    assert_eq!(r.incomplete_streams(), 0);
    assert_eq!(r.buffered_bytes(), 0);
    // Restarting the aborted ID from offset 0 -- even with the
    // complete shred -- is a replay, not a fresh stream.
    assert_eq!(
        push_stream(&mut r, 2, 0, true, &shred).unwrap_err(),
        TurbineQuicError::StreamReplay(2)
    );
    assert_eq!(r.completed_count(), 0);
    // The shred identity is not poisoned: it completes on a
    // different stream.
    let done = push_stream(&mut r, 6, 0, true, &shred).unwrap().unwrap();
    assert_eq!(done.shred, shred);
    assert_eq!(r.completed_count(), 1);
}

#[test]
fn abort_refuses_when_terminal_id_memory_full() {
    let mut r = TurbineQuicReassembler::new(TurbineQuicInitiator::Client, Some(VERSION));
    // Fill terminal-ID memory with failed FINs (empty shred).
    for i in 0..MAX_TURBINE_QUIC_COMPLETED as u64 {
        assert!(push_stream(&mut r, 2 + 4 * i, 0, true, b"").is_err());
    }
    let stream_id = 2 + 4 * MAX_TURBINE_QUIC_COMPLETED as u64;
    assert!(
        push_stream(&mut r, stream_id, 0, false, b"x")
            .unwrap()
            .is_none()
    );
    // Abort cannot record the ID as terminal, so it refuses
    // and retains the stream instead of reopening the ID.
    assert!(!r.abort_stream(stream_id));
    assert_eq!(r.incomplete_streams(), 1);
    assert_eq!(r.buffered_bytes(), 1);
}

#[test]
fn single_frame_fin_not_blocked_by_incomplete_stream_cap() {
    let first = data_shred(0);
    let mut r = TurbineQuicReassembler::new(TurbineQuicInitiator::Client, Some(VERSION));
    // Fill every incomplete slot with a stalled stream; stream
    // 2 holds the first byte of a real shred.
    assert!(
        push_stream(&mut r, 2, 0, false, &first[..1])
            .unwrap()
            .is_none()
    );
    for i in 1..MAX_TURBINE_QUIC_STREAMS as u64 {
        assert!(
            push_stream(&mut r, 2 + 4 * i, 0, false, b"x")
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(r.incomplete_streams(), MAX_TURBINE_QUIC_STREAMS);
    // A new non-FIN stream still refuses: it would retain a
    // buffer beyond the cap.
    let extra_id = 2 + 4 * MAX_TURBINE_QUIC_STREAMS as u64;
    assert!(matches!(
        push_stream(&mut r, extra_id, 0, false, b"x"),
        Err(TurbineQuicError::TooManyStreams(_))
    ));
    // But a complete shred on a new stream (single-frame FIN)
    // retains nothing and completes despite the full cap.
    let whole = data_shred(1);
    let done = push_stream(&mut r, extra_id, 0, true, &whole)
        .unwrap()
        .unwrap();
    assert_eq!(done.shred, whole);
    assert_eq!(r.incomplete_streams(), MAX_TURBINE_QUIC_STREAMS);
    // Existing incomplete streams still finish normally.
    let done = push_stream(&mut r, 2, 1, true, &first[1..])
        .unwrap()
        .unwrap();
    assert_eq!(done.shred, first);
    assert_eq!(r.completed_count(), 2);
}
