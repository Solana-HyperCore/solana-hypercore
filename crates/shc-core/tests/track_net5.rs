//! Turbine/QUIC framing tests.
//!
//! Local framing proof only: RFC 9000/9221 grammar and bounded
//! one-shred reassembly over plaintext frames. No handshake, TLS,
//! decryption, socket, peer, Turbine tree, or live cluster is
//! exercised or claimed; shreds are synthetic canonical-shaped
//! bytes, not captured Agave traffic.

use shc_core::canonical_net::*;
use shc_core::net_runtime::CanonicalShredKind;

const SLOT: u64 = 1_000;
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

fn coding_shred(position: u16) -> Vec<u8> {
    let mut d: Vec<u8> = (0..1228).map(|i| ((i * 5 + 1) % 256) as u8).collect();
    d[64] = 0x66;
    d[65..73].copy_from_slice(&SLOT.to_le_bytes());
    d[73..77].copy_from_slice(&u32::from(position).to_le_bytes());
    d[77..79].copy_from_slice(&VERSION.to_le_bytes());
    d[79..83].copy_from_slice(&0u32.to_le_bytes());
    d[83..85].copy_from_slice(&32u16.to_le_bytes());
    d[85..87].copy_from_slice(&32u16.to_le_bytes());
    d[87..89].copy_from_slice(&position.to_le_bytes());
    d
}

#[test]
fn label_states_no_live_cluster() {
    assert!(TURBINE_QUIC_FRAMING_LABEL.contains("no handshake"));
    assert!(TURBINE_QUIC_FRAMING_LABEL.contains("live"));
    assert!(TURBINE_QUIC_FRAMING_LABEL.contains("not proven byte-identical"));
}

#[test]
fn quic_varint_rfc9000_appendix_a_vectors() {
    // RFC 9000 Appendix A examples, independently published.
    let vectors: [(&[u8], u64); 4] = [
        (&[0x25], 37),
        (&[0x7b, 0xbd], 15_293),
        (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
        (
            &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            151_288_809_941_952_652,
        ),
    ];
    for (bytes, value) in vectors {
        assert_eq!(decode_quic_varint(bytes).unwrap(), (value, bytes.len()));
        assert_eq!(encode_quic_varint(value).unwrap(), bytes);
    }
}

#[test]
fn quic_varint_boundaries_and_strictness() {
    for (value, len) in [
        (0, 1),
        (63, 1),
        (64, 2),
        (16_383, 2),
        (16_384, 4),
        ((1 << 30) - 1, 4),
        (1 << 30, 8),
        (QUIC_VARINT_MAX, 8),
    ] {
        let encoded = encode_quic_varint(value).unwrap();
        assert_eq!(encoded.len(), len, "value {value}");
        assert_eq!(decode_quic_varint(&encoded).unwrap(), (value, len));
    }
    assert_eq!(
        encode_quic_varint(QUIC_VARINT_MAX + 1),
        Err(TurbineQuicError::VarintTooLarge(QUIC_VARINT_MAX + 1))
    );
    assert!(matches!(
        encode_quic_varint(u64::MAX),
        Err(TurbineQuicError::VarintTooLarge(_))
    ));
    // Non-shortest spellings refuse (local anti-malleability rule).
    for bytes in [
        &[0x40, 0x25][..],
        &[0x80, 0, 0, 0x25][..],
        &[0xc0, 0, 0, 0, 0, 0, 0, 0x25][..],
    ] {
        assert_eq!(
            decode_quic_varint(bytes),
            Err(TurbineQuicError::NonCanonicalVarint)
        );
    }
    // Truncation at every prefix length.
    assert!(matches!(
        decode_quic_varint(&[]),
        Err(TurbineQuicError::Truncated { .. })
    ));
    assert!(matches!(
        decode_quic_varint(&[0x7b]),
        Err(TurbineQuicError::Truncated { needed: 2, .. })
    ));
    assert!(matches!(
        decode_quic_varint(&[0xc2, 0x19, 0x7c]),
        Err(TurbineQuicError::Truncated { needed: 8, .. })
    ));
}

#[test]
fn stream_kind_classification() {
    assert_eq!(quic_stream_kind(0), QuicStreamKind::ClientBidirectional);
    assert_eq!(quic_stream_kind(1), QuicStreamKind::ServerBidirectional);
    assert_eq!(quic_stream_kind(2), QuicStreamKind::ClientUnidirectional);
    assert_eq!(quic_stream_kind(3), QuicStreamKind::ServerUnidirectional);
    assert_eq!(
        quic_stream_kind(QUIC_VARINT_MAX),
        QuicStreamKind::ServerUnidirectional
    );
}

#[test]
fn stream_frame_round_trip_and_canonical_offset() {
    let frame = encode_turbine_quic_stream_frame(2, 0, false, b"abc").unwrap();
    assert_eq!(frame[0], 0x0a); // STREAM | LEN, no OFF at offset 0
    let (decoded, used) = decode_turbine_quic_frame(&frame, None).unwrap();
    assert_eq!(used, frame.len());
    match decoded {
        TurbineQuicFrame::Stream {
            stream_id,
            offset,
            fin,
            payload,
        } => {
            assert_eq!(
                (stream_id, offset, fin, payload),
                (2, 0, false, b"abc".as_slice())
            );
        }
        other => panic!("expected stream frame, got {other:?}"),
    }
    let frame = encode_turbine_quic_stream_frame(6, 300, true, b"z").unwrap();
    assert_eq!(frame[0], 0x0f); // STREAM | OFF | LEN | FIN
    // Hand-spelled offset field with value zero refuses.
    let mut malleable = vec![0x0e, 2, 0, 1];
    malleable.push(b'x');
    assert!(matches!(
        decode_turbine_quic_frame(&malleable, None),
        Err(TurbineQuicError::FrameOutOfBounds(_))
    ));
}

#[test]
fn frame_decode_strict_bounds() {
    // STREAM without LEN bit.
    assert_eq!(
        decode_turbine_quic_frame(&[0x08, 2, b'x'], None).unwrap_err(),
        TurbineQuicError::MissingFrameLength
    );
    // DATAGRAM 0x30 (no length) refuses; only 0x31 is accepted.
    assert_eq!(
        decode_turbine_quic_frame(&[0x30, 1, 2, 3], None).unwrap_err(),
        TurbineQuicError::MissingFrameLength
    );
    // Unknown frame types (PADDING 0x00, ACK 0x02, CRYPTO 0x06).
    for ty in [0x00u8, 0x02, 0x06, 0x1c] {
        assert_eq!(
            decode_turbine_quic_frame(&[ty, 0], None).unwrap_err(),
            TurbineQuicError::UnknownFrameType(u64::from(ty))
        );
    }
    // Chunk ending beyond the one-shred ceiling, both by offset
    // alone and by offset+length, and empty non-FIN.
    assert!(encode_turbine_quic_stream_frame(2, 1228, true, b"x").is_err());
    assert!(encode_turbine_quic_stream_frame(2, 1227, true, b"xy").is_err());
    assert!(encode_turbine_quic_stream_frame(2, 0, false, b"").is_err());
    assert!(encode_turbine_quic_stream_frame(2, u64::MAX, true, b"x").is_err());
    // Declared length beyond bytes present truncates, never pads.
    let mut frame = encode_turbine_quic_stream_frame(2, 0, true, b"abcd").unwrap();
    frame.truncate(frame.len() - 1);
    assert!(matches!(
        decode_turbine_quic_frame(&frame, None),
        Err(TurbineQuicError::Truncated { .. })
    ));
    // Empty and oversized inputs.
    assert!(matches!(
        decode_turbine_quic_frame(&[], None),
        Err(TurbineQuicError::OversizedPacket(0))
    ));
    let big = vec![0x0a; MAX_TURBINE_QUIC_FRAME_BYTES + 1];
    assert!(matches!(
        decode_turbine_quic_frame(&big, None),
        Err(TurbineQuicError::OversizedPacket(_))
    ));
}

#[test]
fn datagram_frame_carries_exactly_one_shred() {
    for shred in [data_shred(3), coding_shred(5)] {
        let frame = encode_turbine_quic_datagram_frame(&shred, Some(VERSION)).unwrap();
        assert_eq!(frame[0], 0x31);
        assert!(frame.len() <= MAX_TURBINE_QUIC_PACKET_BYTES);
        let (decoded, used) = decode_turbine_quic_frame(&frame, Some(VERSION)).unwrap();
        assert_eq!(used, frame.len());
        match decoded {
            TurbineQuicFrame::Datagram { header, payload } => {
                assert_eq!(payload, shred.as_slice());
                assert_eq!(header.slot, SLOT);
            }
            other => panic!("expected datagram frame, got {other:?}"),
        }
    }
    // Non-shred payloads refuse at encode and at decode.
    assert!(encode_turbine_quic_datagram_frame(&[1u8; 1203], None).is_err());
    assert!(encode_turbine_quic_datagram_frame(&data_shred(0)[..100], None).is_err());
    let mut frame = vec![0x31];
    frame.extend(encode_quic_varint(100).unwrap());
    frame.extend([0u8; 100]);
    assert!(matches!(
        decode_turbine_quic_frame(&frame, None),
        Err(TurbineQuicError::FrameOutOfBounds(_))
    ));
    // Wrong shred version refuses.
    let frame = encode_turbine_quic_datagram_frame(&data_shred(1), Some(VERSION)).unwrap();
    assert!(matches!(
        decode_turbine_quic_frame(&frame, Some(VERSION + 1)),
        Err(TurbineQuicError::InvalidShred(_))
    ));
}

#[test]
fn packet_frames_exact_consumption_and_caps() {
    let shred = data_shred(7);
    let mut packet = encode_turbine_quic_stream_frame(2, 0, false, &shred[..500]).unwrap();
    packet.extend(encode_turbine_quic_stream_frame(2, 500, true, &shred[500..]).unwrap());
    // Two chunks of one data shred fit one modelled packet only
    // if headers are small; assert the arithmetic either way.
    if packet.len() <= MAX_TURBINE_QUIC_PACKET_BYTES {
        let frames =
            decode_turbine_quic_packet_frames(&packet, TurbineQuicInitiator::Client, Some(VERSION))
                .unwrap();
        assert_eq!(frames.len(), 2);
    }
    // Trailing garbage is a frame error, never ignored.
    let mut bad = encode_turbine_quic_stream_frame(2, 0, true, b"ab").unwrap();
    bad.push(0x00);
    assert!(decode_turbine_quic_packet_frames(&bad, TurbineQuicInitiator::Client, None).is_err());
    // Wrong initiator / bidirectional stream refuses in a packet.
    for stream_id in [0u64, 1, 3] {
        let packet = encode_turbine_quic_stream_frame(stream_id, 0, true, b"ab").unwrap();
        assert!(matches!(
            decode_turbine_quic_packet_frames(&packet, TurbineQuicInitiator::Client, None),
            Err(TurbineQuicError::WrongStreamKind { .. })
        ));
    }
    // Frame-count cap: 17 tiny FIN frames refuse, 16 pass.
    let tiny = |count: u64| {
        let mut packet = Vec::new();
        for i in 0..count {
            packet.extend(encode_turbine_quic_stream_frame(2 + 4 * i, 0, true, b"").unwrap());
        }
        packet
    };
    assert_eq!(
        decode_turbine_quic_packet_frames(&tiny(16), TurbineQuicInitiator::Client, None)
            .unwrap()
            .len(),
        16
    );
    assert!(matches!(
        decode_turbine_quic_packet_frames(&tiny(17), TurbineQuicInitiator::Client, None),
        Err(TurbineQuicError::TooManyFrames(17))
    ));
    // Packet-size cap and empty packet.
    assert!(matches!(
        decode_turbine_quic_packet_frames(
            &vec![0x0a; MAX_TURBINE_QUIC_PACKET_BYTES + 1],
            TurbineQuicInitiator::Client,
            None
        ),
        Err(TurbineQuicError::OversizedPacket(_))
    ));
    assert!(decode_turbine_quic_packet_frames(&[], TurbineQuicInitiator::Client, None).is_err());
}

fn long_packet(first: u8, dcid: &[u8], scid: &[u8], middle: &[u8], payload_len: usize) -> Vec<u8> {
    let mut packet = vec![first];
    packet.extend(1u32.to_be_bytes()); // QUIC v1
    packet.push(dcid.len() as u8);
    packet.extend(dcid);
    packet.push(scid.len() as u8);
    packet.extend(scid);
    packet.extend(middle);
    packet.extend(vec![0xabu8; payload_len]);
    packet
}

#[test]
fn quic_packet_header_grammar() {
    // Initial: type 0, pn_len 1, token "tok", length = pn+payload.
    let protected = 1 + QUIC_AEAD_TAG_BYTES + 10;
    let mut middle = encode_quic_varint(3).unwrap();
    middle.extend(b"tok");
    middle.extend(encode_quic_varint(protected as u64).unwrap());
    let packet = long_packet(0xc0, &[1, 2, 3, 4], &[5, 6], &middle, protected);
    match parse_quic_packet_header(&packet, None).unwrap() {
        QuicPacketHeader::Long {
            packet_type,
            version,
            token_len,
            length,
            ..
        } => {
            assert_eq!(packet_type, QuicLongPacketType::Initial);
            assert_eq!(version, 1);
            assert_eq!(token_len, Some(3));
            assert_eq!(length, Some(protected as u64));
        }
        other => panic!("expected long header, got {other:?}"),
    }
    // Handshake (type 2) has no token field.
    let middle = encode_quic_varint(protected as u64).unwrap();
    let packet = long_packet(0xe0, &[1], &[], &middle, protected);
    assert!(matches!(
        parse_quic_packet_header(&packet, None).unwrap(),
        QuicPacketHeader::Long {
            packet_type: QuicLongPacketType::Handshake,
            token_len: None,
            ..
        }
    ));
    // Retry: no length, token + integrity tag fill the rest.
    let packet = long_packet(0xf0, &[1, 2], &[3], b"retry-token", QUIC_AEAD_TAG_BYTES);
    assert!(matches!(
        parse_quic_packet_header(&packet, None).unwrap(),
        QuicPacketHeader::Long {
            packet_type: QuicLongPacketType::Retry,
            length: None,
            ..
        }
    ));
    // Short header with known dcid length.
    let mut packet = vec![0x40 | 0x20 | 0x01]; // fixed, spin, pn_len 2
    packet.extend([9, 9, 9, 9]);
    packet.extend(vec![0u8; 2 + QUIC_AEAD_TAG_BYTES]);
    match parse_quic_packet_header(&packet, Some(4)).unwrap() {
        QuicPacketHeader::Short {
            spin_bit,
            packet_number_len,
            header_len,
            ..
        } => {
            assert!(spin_bit);
            assert_eq!(packet_number_len, 2);
            assert_eq!(header_len, 5);
        }
        other => panic!("expected short header, got {other:?}"),
    }
}

#[test]
fn quic_packet_header_rejections() {
    let protected = 1 + QUIC_AEAD_TAG_BYTES;
    let middle = encode_quic_varint(protected as u64).unwrap();
    let good = long_packet(0xe0, &[1], &[], &middle, protected);
    // Fixed bit clear.
    let mut bad = good.clone();
    bad[0] &= !0x40;
    assert!(parse_quic_packet_header(&bad, None).is_err());
    // Reserved bits set (long and short).
    let mut bad = good.clone();
    bad[0] |= 0x08;
    assert!(parse_quic_packet_header(&bad, None).is_err());
    let mut short = vec![0x40 | 0x10];
    short.extend(vec![0u8; 1 + QUIC_AEAD_TAG_BYTES]);
    assert!(parse_quic_packet_header(&short, Some(0)).is_err());
    // Version negotiation (version 0) recognised and refused.
    let mut bad = good.clone();
    bad[1..5].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        parse_quic_packet_header(&bad, None),
        Err(TurbineQuicError::UnsupportedPacket(_))
    ));
    // Connection ID above 20 bytes.
    let bad = long_packet(0xe0, &[1u8; 21], &[], &middle, protected);
    assert!(parse_quic_packet_header(&bad, None).is_err());
    // Length field not consuming the packet exactly (both ways).
    let short_middle = encode_quic_varint((protected - 1) as u64).unwrap();
    let bad = long_packet(0xe0, &[1], &[], &short_middle, protected);
    assert!(parse_quic_packet_header(&bad, None).is_err());
    let long_middle = encode_quic_varint((protected + 1) as u64).unwrap();
    let bad = long_packet(0xe0, &[1], &[], &long_middle, protected);
    assert!(parse_quic_packet_header(&bad, None).is_err());
    // Protected payload shorter than packet number + tag.
    let tiny_middle = encode_quic_varint(4).unwrap();
    let bad = long_packet(0xe0, &[1], &[], &tiny_middle, 4);
    assert!(parse_quic_packet_header(&bad, None).is_err());
    // Initial token length beyond the packet.
    let mut middle = encode_quic_varint(999).unwrap();
    middle.extend(encode_quic_varint(protected as u64).unwrap());
    let bad = long_packet(0xc0, &[1], &[], &middle, protected);
    assert!(parse_quic_packet_header(&bad, None).is_err());
    // Short header without / with oversized known dcid length,
    // and truncated short packet.
    let mut short = vec![0x40];
    short.extend(vec![0u8; 1 + QUIC_AEAD_TAG_BYTES]);
    assert!(parse_quic_packet_header(&short, None).is_err());
    assert!(parse_quic_packet_header(&short, Some(21)).is_err());
    assert!(parse_quic_packet_header(&short[..5], Some(0)).is_err());
    // Empty / oversized packet.
    assert!(parse_quic_packet_header(&[], None).is_err());
    assert!(
        parse_quic_packet_header(&vec![0x40; MAX_TURBINE_QUIC_PACKET_BYTES + 1], Some(0)).is_err()
    );
}

#[test]
fn reassembler_completes_fragmented_coding_shred() {
    // A coding shred cannot fit one modelled packet with its
    // frame header; fragmentation is the feasible path.
    let shred = coding_shred(9);
    let frames = encode_turbine_quic_stream_frames(
        2,
        TurbineQuicInitiator::Client,
        &shred,
        512,
        Some(VERSION),
    )
    .unwrap();
    assert_eq!(frames.len(), 3);
    let mut reassembler = TurbineQuicReassembler::new(TurbineQuicInitiator::Client, Some(VERSION));
    let mut completed = None;
    for frame in &frames {
        assert!(frame.len() <= MAX_TURBINE_QUIC_PACKET_BYTES);
        let (decoded, used) = decode_turbine_quic_frame(frame, Some(VERSION)).unwrap();
        assert_eq!(used, frame.len());
        completed = reassembler.push_frame(&decoded).unwrap().or(completed);
    }
    let completed = completed.expect("shred completes on FIN");
    assert_eq!(completed.stream_id, Some(2));
    assert_eq!(completed.shred, shred);
    assert_eq!(completed.header.kind, CanonicalShredKind::Coding);
    assert_eq!(completed.header.index, 9);
    assert_eq!(reassembler.incomplete_streams(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);
    assert_eq!(reassembler.completed_count(), 1);
    // Chunk-size bounds and wrong stream kind at encode time.
    assert!(
        encode_turbine_quic_stream_frames(2, TurbineQuicInitiator::Client, &shred, 0, None)
            .is_err()
    );
    assert!(
        encode_turbine_quic_stream_frames(2, TurbineQuicInitiator::Client, &shred, 1229, None)
            .is_err()
    );
    assert!(
        encode_turbine_quic_stream_frames(0, TurbineQuicInitiator::Client, &shred, 512, None)
            .is_err()
    );
    assert!(
        encode_turbine_quic_stream_frames(3, TurbineQuicInitiator::Client, &shred, 512, None)
            .is_err()
    );
}

#[test]
fn reassembler_order_replay_duplicate_and_terminal_fin() {
    let shred = data_shred(4);
    let mut r = TurbineQuicReassembler::new(TurbineQuicInitiator::Client, Some(VERSION));
    let push =
        |r: &mut TurbineQuicReassembler, stream_id: u64, offset: u64, fin: bool, payload: &[u8]| {
            r.push_frame(&TurbineQuicFrame::Stream {
                stream_id,
                offset,
                fin,
                payload,
            })
        };
    // Gap first: refused, nothing buffered.
    assert!(matches!(
        push(&mut r, 2, 100, false, &shred[100..200]),
        Err(TurbineQuicError::OutOfOrderChunk {
            expected: 0,
            got: 100
        })
    ));
    assert_eq!(r.buffered_bytes(), 0);
    // In-order, then an overlapping retransmit refuses.
    assert!(push(&mut r, 2, 0, false, &shred[..600]).unwrap().is_none());
    assert!(matches!(
        push(&mut r, 2, 0, false, &shred[..600]),
        Err(TurbineQuicError::OutOfOrderChunk {
            expected: 600,
            got: 0
        })
    ));
    let done = push(&mut r, 2, 600, true, &shred[600..]).unwrap().unwrap();
    assert_eq!(done.shred, shred);
    // Same stream again: replay, even with a different shred.
    assert_eq!(
        push(&mut r, 2, 0, true, &data_shred(5)).unwrap_err(),
        TurbineQuicError::StreamReplay(2)
    );
    // Same shred identity on a fresh stream: duplicate.
    assert!(matches!(
        push(&mut r, 6, 0, true, &shred),
        Err(TurbineQuicError::DuplicateShred {
            slot: SLOT,
            index: 4
        })
    ));
    // That FIN was terminal: stream 6 cannot be retried either.
    assert_eq!(
        push(&mut r, 6, 0, true, &data_shred(6)).unwrap_err(),
        TurbineQuicError::StreamReplay(6)
    );
    // Incomplete FIN is terminal and completes nothing.
    assert!(matches!(
        push(&mut r, 10, 0, true, &shred[..100]),
        Err(TurbineQuicError::InvalidShred(_))
    ));
    assert_eq!(
        push(&mut r, 10, 0, true, &data_shred(7)).unwrap_err(),
        TurbineQuicError::StreamReplay(10)
    );
    // Wrong directionality/initiator refuses before buffering.
    for stream_id in [0u64, 1, 3] {
        assert!(matches!(
            push(&mut r, stream_id, 0, false, b"x"),
            Err(TurbineQuicError::WrongStreamKind { .. })
        ));
    }
    assert_eq!(r.completed_count(), 1);
}

#[test]
fn reassembler_datagram_path_and_version_binding() {
    let shred = data_shred(11);
    let frame = encode_turbine_quic_datagram_frame(&shred, Some(VERSION)).unwrap();
    let (decoded, _) = decode_turbine_quic_frame(&frame, Some(VERSION)).unwrap();
    let mut r = TurbineQuicReassembler::new(TurbineQuicInitiator::Server, Some(VERSION));
    let done = r.push_frame(&decoded).unwrap().unwrap();
    assert_eq!(done.stream_id, None);
    assert_eq!(done.shred, shred);
    // Duplicate datagram refuses.
    assert!(matches!(
        r.push_frame(&decoded),
        Err(TurbineQuicError::DuplicateShred { .. })
    ));
    // A reassembler expecting another shred version refuses the
    // same frame even though the frame decoder accepted it.
    let mut r2 = TurbineQuicReassembler::new(TurbineQuicInitiator::Server, Some(VERSION + 1));
    assert!(matches!(
        r2.push_frame(&decoded),
        Err(TurbineQuicError::InvalidShred(_))
    ));
    assert_eq!(r2.completed_count(), 0);
}

#[test]
fn reassembler_stream_cap_and_abort() {
    let mut r = TurbineQuicReassembler::new(TurbineQuicInitiator::Client, None);
    for i in 0..MAX_TURBINE_QUIC_STREAMS as u64 {
        let frame = TurbineQuicFrame::Stream {
            stream_id: 2 + 4 * i,
            offset: 0,
            fin: false,
            payload: b"x",
        };
        assert!(r.push_frame(&frame).unwrap().is_none());
    }
    assert_eq!(r.incomplete_streams(), MAX_TURBINE_QUIC_STREAMS);
    assert_eq!(r.buffered_bytes(), MAX_TURBINE_QUIC_STREAMS);
    // One more distinct stream refuses; existing streams still work.
    let extra = TurbineQuicFrame::Stream {
        stream_id: 2 + 4 * MAX_TURBINE_QUIC_STREAMS as u64,
        offset: 0,
        fin: false,
        payload: b"x",
    };
    assert!(matches!(
        r.push_frame(&extra),
        Err(TurbineQuicError::TooManyStreams(_))
    ));
    // Abort reclaims a slot; aborting a non-stream is a no-op.
    assert!(r.abort_stream(2));
    assert!(!r.abort_stream(2));
    assert!(r.push_frame(&extra).unwrap().is_none());
    // A chunk that would pass the shred ceiling refuses whole.
    let big = vec![0u8; MAX_TURBINE_SHRED_BYTES];
    let frame = TurbineQuicFrame::Stream {
        stream_id: 6,
        offset: 1,
        fin: false,
        payload: &big,
    };
    assert!(matches!(
        r.push_frame(&frame),
        Err(TurbineQuicError::FrameOutOfBounds(_))
    ));
}
