//! Canonical framing + anti-amplification tests
//! (Turbine / QUIC / repair / deshred).
//!
//! Local proof only: exact modelled response maxima, byte token
//! buckets, QUIC 3x pre-validation ledger, Turbine retransmit
//! byte charging, deshred component byte ranges. No socket,
//! handshake, peer, or live cluster is exercised or claimed;
//! shreds/requests are synthetic canonical-shaped bytes.

use shc_core::canonical_framing::*;
use shc_core::canonical_net::{
    CanonicalRepairRequest, RepairRequestHeader, encode_quic_varint,
    encode_turbine_quic_stream_frame,
};
use shc_core::net_runtime::parse_canonical_shred;

const SLOT: u64 = 2_000;
const VERSION: u16 = 42;

fn header() -> RepairRequestHeader {
    RepairRequestHeader {
        signature: [7u8; 64],
        sender: [1u8; 32],
        recipient: [2u8; 32],
        timestamp_ms: 1_000,
        nonce: 9,
    }
}

fn small_config() -> ByteBudgetConfig {
    ByteBudgetConfig {
        global_bytes_per_sec: 100_000,
        global_burst_bytes: 100_000,
        per_peer_bytes_per_sec: 10_000,
        per_peer_burst_bytes: 20_000,
        unauth_bytes_per_sec: 100,
        unauth_burst_bytes: 132,
        max_peers: 4,
    }
}

fn data_shred(index: u32, flags: u8, ledger_len: usize) -> Vec<u8> {
    let mut d: Vec<u8> = (0..1203)
        .map(|i| ((i * 7 + index as usize) % 256) as u8)
        .collect();
    d[64] = 0x96;
    d[65..73].copy_from_slice(&SLOT.to_le_bytes());
    d[73..77].copy_from_slice(&index.to_le_bytes());
    d[77..79].copy_from_slice(&VERSION.to_le_bytes());
    d[79..83].copy_from_slice(&(index / 32 * 32).to_le_bytes());
    d[83..85].copy_from_slice(&1u16.to_le_bytes());
    d[85] = flags;
    d[86..88].copy_from_slice(&((88 + ledger_len) as u16).to_le_bytes());
    d
}

#[test]
fn label_states_caller_asserted_and_no_live_cluster() {
    assert!(CANONICAL_FRAMING_LABEL.contains("caller-asserted"));
    assert!(CANONICAL_FRAMING_LABEL.contains("no socket"));
    assert!(CANONICAL_FRAMING_LABEL.contains("not proven byte-identical"));
}

#[test]
fn framing_bounds_exact() {
    let b = framing_bounds();
    assert_eq!(b.data_shred_bytes, 1_203);
    assert_eq!(b.coding_shred_bytes, 1_228);
    assert_eq!(b.max_udp_datagram_bytes, 1_232);
    // DATAGRAM frame: type 1 + length varint 2 + shred.
    assert_eq!(b.quic_datagram_frame_data_bytes, 1_206);
    assert_eq!(b.quic_datagram_frame_coding_bytes, 1_231);
    assert!(b.quic_datagram_frame_coding_bytes < b.max_udp_datagram_bytes);
    assert_eq!(b.turbine_fanout, 200);
    assert_eq!(b.turbine_retransmit_max_bytes, 245_600);
    assert_eq!(b.repair_shred_response_bytes, 1_207);
    assert_eq!(b.repair_ancestor_response_max_bytes, 1_216);
    assert_eq!(b.repair_orphan_response_max_bytes, 13_277);
    assert_eq!(b.quic_min_initial_datagram_bytes, 1_200);
    assert_eq!(b.quic_pre_validation_factor, 3);
}

#[test]
fn quic_varint_len_and_stream_overhead_match_encoder() {
    for (value, len) in [
        (0, 1),
        (63, 1),
        (64, 2),
        (16_383, 2),
        (16_384, 4),
        ((1 << 30) - 1, 4),
        (1 << 30, 8),
        ((1u64 << 62) - 1, 8),
        (1u64 << 62, 0),
        (u64::MAX, 0),
    ] {
        assert_eq!(quic_varint_len(value), len, "value {value}");
    }
    // Overhead cross-checked against the real frame encoder.
    for (stream_id, offset, payload_len) in [
        (2u64, 0u64, 1usize),
        (2, 300, 10),
        (66, 1_200, 28),
        (16_386, 0, 1_203),
    ] {
        let frame =
            encode_turbine_quic_stream_frame(stream_id, offset, false, &vec![0u8; payload_len])
                .unwrap();
        assert_eq!(
            quic_stream_frame_overhead_bytes(stream_id, offset, payload_len),
            Some(frame.len() - payload_len)
        );
        let _ = encode_quic_varint(stream_id).unwrap();
    }
    assert_eq!(quic_stream_frame_overhead_bytes(2, 1_228, 1), None);
    assert_eq!(quic_stream_frame_overhead_bytes(u64::MAX, 0, 1), None);
}

#[test]
fn repair_response_budgets_exact_per_variant() {
    let h = header();
    let cases = [
        (
            CanonicalRepairRequest::Pong {
                from: [1u8; 32],
                hash: [3u8; 32],
                signature: [7u8; 64],
            },
            (7, 132, 0, 0, 0),
        ),
        (
            CanonicalRepairRequest::WindowIndex {
                header: h,
                slot: SLOT,
                shred_index: 0,
            },
            (8, 160, 1_207, 1, 7_543),
        ),
        (
            CanonicalRepairRequest::HighestWindowIndex {
                header: h,
                slot: SLOT,
                shred_index: 0,
            },
            (9, 160, 1_207, 1, 7_543),
        ),
        (
            CanonicalRepairRequest::Orphan {
                header: h,
                slot: SLOT,
            },
            // Cap + 1 = 11 shreds of 1,207: the worst case an
            // anti-amplification bound must charge for.
            (10, 152, 13_277, 11, 87_348),
        ),
        (
            CanonicalRepairRequest::AncestorHashes {
                header: h,
                slot: SLOT,
            },
            (11, 152, 1_216, 1, 8_000),
        ),
    ];
    for (request, expected) in cases {
        let b = repair_response_budget(&request);
        assert_eq!(
            (
                b.discriminant,
                b.request_bytes,
                b.max_response_bytes,
                b.max_response_datagrams,
                b.amplification_milli
            ),
            expected
        );
        // Every modelled response datagram fits the UDP ceiling.
        if b.max_response_datagrams > 0 {
            assert!(b.max_response_bytes <= 1_232 * b.max_response_datagrams);
        }
    }
    // Unauthenticated ceiling is below every request: < 1x.
    const { assert!(REPAIR_PING_BYTES < 152) };
}

#[test]
fn byte_gate_unauthenticated_shared_bucket_no_allocation() {
    let mut gate = ByteBudgetGate::new(small_config()).unwrap();
    // Rotating claimed identities share one 132-byte burst.
    gate.charge(&[1u8; 32], PeerAuth::Unauthenticated, 132, 0)
        .unwrap();
    assert_eq!(
        gate.charge(&[2u8; 32], PeerAuth::Unauthenticated, 1, 0),
        Err(CanonicalFramingError::ByteBudgetExhausted { needed: 1 })
    );
    assert_eq!(gate.tracked_peers(), 0);
    // 100 bytes/s: after 1,320 ms exactly 132 more bytes exist.
    assert!(
        gate.charge(&[3u8; 32], PeerAuth::Unauthenticated, 132, 1_319)
            .is_err()
    );
    gate.charge(&[3u8; 32], PeerAuth::Unauthenticated, 132, 1_320)
        .unwrap();
    assert_eq!(gate.authorised_bytes, 264);
}

#[test]
fn byte_gate_all_or_nothing_and_peer_isolation() {
    let mut gate = ByteBudgetGate::new(small_config()).unwrap();
    // Above per-peer burst: denied, charges nothing anywhere.
    assert!(
        gate.charge(&[1u8; 32], PeerAuth::Authenticated, 20_001, 0)
            .is_err()
    );
    assert_eq!(
        gate.tracked_peers(),
        0,
        "unservable charge allocates nothing"
    );
    // Full burst still available afterwards (global untouched).
    gate.charge(&[1u8; 32], PeerAuth::Authenticated, 20_000, 0)
        .unwrap();
    assert!(
        gate.charge(&[1u8; 32], PeerAuth::Authenticated, 1, 0)
            .is_err()
    );
    // A different authenticated peer has its own bucket.
    gate.charge(&[2u8; 32], PeerAuth::Authenticated, 20_000, 0)
        .unwrap();
    // Zero bytes always authorised, even exhausted.
    gate.charge(&[1u8; 32], PeerAuth::Authenticated, 0, 0)
        .unwrap();
    assert_eq!(gate.denied_charges, 2);
}

#[test]
fn byte_gate_refill_carry_exact_and_clock_clamped() {
    let config = ByteBudgetConfig {
        global_bytes_per_sec: 1_000_000,
        global_burst_bytes: 1_000_000,
        per_peer_bytes_per_sec: 3,
        per_peer_burst_bytes: 10,
        unauth_bytes_per_sec: 1,
        unauth_burst_bytes: 1,
        max_peers: 2,
    };
    let mut gate = ByteBudgetGate::new(config).unwrap();
    gate.charge(&[1u8; 32], PeerAuth::Authenticated, 10, 1_000)
        .unwrap();
    // 333 ms at 3 B/s = 0.999 byte: not yet a whole byte.
    assert!(
        gate.charge(&[1u8; 32], PeerAuth::Authenticated, 1, 1_333)
            .is_err()
    );
    // One more millisecond crosses exactly 1 byte (carry kept).
    gate.charge(&[1u8; 32], PeerAuth::Authenticated, 1, 1_334)
        .unwrap();
    // Clock regression is clamped, never trusted for refill.
    assert!(
        gate.charge(&[1u8; 32], PeerAuth::Authenticated, 1, 0)
            .is_err()
    );
}

#[test]
fn byte_gate_capacity_and_prune_only_idle_full() {
    let mut config = small_config();
    config.max_peers = 1;
    let mut gate = ByteBudgetGate::new(config).unwrap();
    gate.charge(&[1u8; 32], PeerAuth::Authenticated, 20_000, 0)
        .unwrap();
    // Table full: second peer refused, first peer unaffected,
    // unauthenticated path still works without allocation.
    assert_eq!(
        gate.charge(&[2u8; 32], PeerAuth::Authenticated, 1, 0),
        Err(CanonicalFramingError::BudgetPeerCapacity(1))
    );
    gate.charge(&[9u8; 32], PeerAuth::Unauthenticated, 132, 0)
        .unwrap();
    // Idle but bucket not full (10,000 B/s refills 20,000 in 2 s):
    // at 1 s it holds 10,000, pruning would mint a fresh burst.
    assert_eq!(gate.prune_idle_full_peers(1_000, 500), 0);
    assert_eq!(gate.tracked_peers(), 1);
    // At 2 s the bucket is full again: prune succeeds.
    assert_eq!(gate.prune_idle_full_peers(2_000, 500), 1);
    gate.charge(&[2u8; 32], PeerAuth::Authenticated, 20_000, 2_000)
        .unwrap();
}

#[test]
fn byte_gate_config_validation() {
    assert!(ByteBudgetGate::new(ByteBudgetConfig::default()).is_ok());
    for mutate in [
        |c: &mut ByteBudgetConfig| c.global_burst_bytes = 0,
        |c: &mut ByteBudgetConfig| c.per_peer_bytes_per_sec = HARD_MAX_BYTE_RATE + 1,
        |c: &mut ByteBudgetConfig| c.max_peers = 0,
        |c: &mut ByteBudgetConfig| c.max_peers = HARD_MAX_BUDGET_PEERS + 1,
        |c: &mut ByteBudgetConfig| c.per_peer_burst_bytes = c.global_burst_bytes + 1,
        |c: &mut ByteBudgetConfig| c.unauth_burst_bytes = c.global_burst_bytes + 1,
    ] {
        let mut config = small_config();
        mutate(&mut config);
        assert!(matches!(
            ByteBudgetGate::new(config),
            Err(CanonicalFramingError::InvalidConfig(_))
        ));
    }
}

#[test]
fn repair_authorisation_unauthenticated_ping_only() {
    let mut gate = ByteBudgetGate::new(small_config()).unwrap();
    let orphan = CanonicalRepairRequest::Orphan {
        header: header(),
        slot: SLOT,
    };
    // Unauthenticated: shred data refused before any charging.
    assert_eq!(
        authorise_repair_response(
            &mut gate,
            &[1u8; 32],
            PeerAuth::Unauthenticated,
            &orphan,
            1_207,
            0
        ),
        Err(CanonicalFramingError::UnauthenticatedResponseTooLarge {
            planned: 1_207,
            max: 132
        })
    );
    assert_eq!(gate.authorised_bytes, 0);
    // Ping-sized response authorised once from the shared bucket.
    authorise_repair_response(
        &mut gate,
        &[1u8; 32],
        PeerAuth::Unauthenticated,
        &orphan,
        132,
        0,
    )
    .unwrap();
    assert!(
        authorise_repair_response(
            &mut gate,
            &[2u8; 32],
            PeerAuth::Unauthenticated,
            &orphan,
            132,
            0
        )
        .is_err()
    );
    // Authenticated: exact orphan maximum fits, one byte more
    // is refused as over the modelled maximum, not just budget.
    let budget = authorise_repair_response(
        &mut gate,
        &[1u8; 32],
        PeerAuth::Authenticated,
        &orphan,
        13_277,
        0,
    )
    .unwrap();
    assert_eq!(budget.amplification_milli, 87_348);
    assert_eq!(
        authorise_repair_response(
            &mut gate,
            &[1u8; 32],
            PeerAuth::Authenticated,
            &orphan,
            13_278,
            0
        ),
        Err(CanonicalFramingError::ResponseTooLarge {
            planned: 13_278,
            max: 13_277
        })
    );
    // A Pong is never answered.
    let pong = CanonicalRepairRequest::Pong {
        from: [1u8; 32],
        hash: [3u8; 32],
        signature: [7u8; 64],
    };
    assert!(
        authorise_repair_response(&mut gate, &[1u8; 32], PeerAuth::Authenticated, &pong, 1, 0)
            .is_err()
    );
    authorise_repair_response(&mut gate, &[1u8; 32], PeerAuth::Authenticated, &pong, 0, 0).unwrap();
}

#[test]
fn turbine_retransmit_gate_exact_charging() {
    let mut config = small_config();
    config.per_peer_burst_bytes = 245_600;
    config.global_burst_bytes = 245_600;
    let mut gate = ByteBudgetGate::new(config).unwrap();
    let leader = [5u8; 32];
    // Every refusal charges nothing.
    for (verified, seen, len, children) in [
        (false, false, 1_228, 200),
        (true, true, 1_228, 200),
        (true, false, 1_228, 201),
        (true, false, 1_000, 200),
    ] {
        assert!(matches!(
            authorise_turbine_retransmit(&mut gate, &leader, verified, seen, len, children, 0),
            Err(CanonicalFramingError::RetransmitRefused(_))
        ));
    }
    assert_eq!(gate.authorised_bytes, 0);
    // Worst case exactly: 200 children * 1,228-byte coding shred.
    assert_eq!(
        authorise_turbine_retransmit(&mut gate, &leader, true, false, 1_228, 200, 0).unwrap(),
        245_600
    );
    // Budget now empty: even one child is refused until refill.
    assert!(authorise_turbine_retransmit(&mut gate, &leader, true, false, 1_203, 1, 0).is_err());
    // Zero children is a no-op authorisation.
    assert_eq!(
        authorise_turbine_retransmit(&mut gate, &leader, true, false, 1_203, 0, 0).unwrap(),
        0
    );
}

#[test]
fn quic_anti_amplification_3x_ledger_exact() {
    let mut ledger = QuicAntiAmplification::new();
    assert_eq!(ledger.send_allowance(), 0);
    assert!(!ledger.can_send(1));
    ledger.record_received(1_200).unwrap();
    assert_eq!(ledger.send_allowance(), 3_600);
    ledger.record_sent(3_600).unwrap();
    assert_eq!(ledger.send_allowance(), 0);
    assert_eq!(
        ledger.record_sent(1),
        Err(CanonicalFramingError::QuicAmplificationLimit {
            received: 1_200,
            sent: 3_600,
            planned: 1
        })
    );
    assert_eq!(ledger.sent_bytes(), 3_600, "denied send recorded nothing");
    // Receiving more raises the ceiling by exactly 3x.
    ledger.record_received(100).unwrap();
    assert_eq!(ledger.send_allowance(), 300);
    ledger.record_sent(300).unwrap();
    // Validation lifts the ceiling; first proof is kept.
    ledger.mark_address_validated(QuicAddressProof::RetryToken);
    ledger.mark_address_validated(QuicAddressProof::HandshakeComplete);
    assert!(ledger.address_validated());
    assert_eq!(ledger.proof(), Some(QuicAddressProof::RetryToken));
    assert_eq!(ledger.send_allowance(), u64::MAX);
    ledger.record_sent(1_000_000).unwrap();
    // Overflow fails closed, never wraps.
    let mut big = QuicAntiAmplification::new();
    big.record_received(u64::MAX).unwrap();
    assert!(matches!(
        big.record_received(1),
        Err(CanonicalFramingError::Overflow(_))
    ));
}

fn initial_datagram(dcid_len: usize, total_len: usize) -> Vec<u8> {
    // Long header: 0xc0, version 1, dcid, scid empty, token
    // length 0, length varint, protected payload to total_len.
    let header_len = 1 + 4 + 1 + dcid_len + 1 + 1 + 2;
    let protected = total_len - header_len;
    let mut packet = vec![0xc0];
    packet.extend(1u32.to_be_bytes());
    packet.push(dcid_len as u8);
    packet.extend(vec![0xabu8; dcid_len]);
    packet.push(0); // scid length
    packet.push(0); // token length varint
    packet.extend(encode_quic_varint(protected as u64).unwrap());
    packet.extend(vec![0x5au8; protected]);
    assert_eq!(packet.len(), total_len);
    packet
}

#[test]
fn quic_client_initial_datagram_floor_and_dcid() {
    let good = initial_datagram(8, 1_200);
    assert!(validate_quic_client_initial_datagram(&good).is_ok());
    assert!(validate_quic_client_initial_datagram(&initial_datagram(20, 1_232)).is_ok());
    // 1,199 bytes: the spoofed-source shape, refused.
    assert!(matches!(
        validate_quic_client_initial_datagram(&initial_datagram(8, 1_199)),
        Err(CanonicalFramingError::InvalidInitialDatagram(_))
    ));
    // DCID below 8 bytes refused even at full size.
    assert!(matches!(
        validate_quic_client_initial_datagram(&initial_datagram(4, 1_200)),
        Err(CanonicalFramingError::InvalidInitialDatagram(_))
    ));
    // Handshake packet at full size is not an Initial.
    let mut handshake = initial_datagram(8, 1_200);
    handshake[0] = 0xe0;
    assert!(matches!(
        validate_quic_client_initial_datagram(&handshake),
        Err(CanonicalFramingError::InvalidInitialDatagram(_))
    ));
    assert!(validate_quic_client_initial_datagram(&[]).is_err());
}

#[test]
fn quic_send_authorisation_atomic_across_both_gates() {
    let mut config = small_config();
    config.unauth_burst_bytes = 1_000;
    config.unauth_bytes_per_sec = 1_000;
    let mut gate = ByteBudgetGate::new(config).unwrap();
    let mut ledger = QuicAntiAmplification::new();
    ledger.record_received(1_200).unwrap();
    // Past 3x: refused, byte gate untouched.
    assert!(authorise_quic_send(&mut gate, &mut ledger, &[1u8; 32], 3_601, 0).is_err());
    assert_eq!(gate.authorised_bytes, 0);
    assert_eq!(ledger.sent_bytes(), 0);
    // Within 3x but past the shared unauthenticated burst:
    // refused, ledger untouched.
    assert!(authorise_quic_send(&mut gate, &mut ledger, &[1u8; 32], 1_001, 0).is_err());
    assert_eq!(ledger.sent_bytes(), 0);
    // Both allow exactly 1,000: both charged.
    authorise_quic_send(&mut gate, &mut ledger, &[1u8; 32], 1_000, 0).unwrap();
    assert_eq!(gate.authorised_bytes, 1_000);
    assert_eq!(ledger.sent_bytes(), 1_000);
    assert_eq!(gate.tracked_peers(), 0, "pre-validation allocates no peer");
    // After validation the peer bucket applies instead.
    ledger.mark_address_validated(QuicAddressProof::HandshakeComplete);
    authorise_quic_send(&mut gate, &mut ledger, &[1u8; 32], 20_000, 0).unwrap();
    assert_eq!(gate.tracked_peers(), 1);
}

#[test]
fn deshred_component_byte_ranges_tile_exactly() {
    // SIMD-0504: data-complete only at a FEC-set end
    // (index % 32 == 31), so one component is one FEC set here.
    // Component 1: shreds 0..=31 full 963 ledger bytes each.
    // Component 2: shreds 32..=62 full, 63 short last-in-slot.
    let shreds: Vec<Vec<u8>> = (0..64u32)
        .map(|i| {
            let flags = match i {
                31 => 0x40,
                63 => 0xc0,
                _ => 0x00,
            };
            data_shred(i, flags, if i == 63 { 10 } else { 963 })
        })
        .collect();
    let headers: Vec<_> = shreds
        .iter()
        .map(|s| parse_canonical_shred(s, Some(VERSION)).unwrap())
        .collect();
    // Reversed input plus an exact duplicate.
    let mut input: Vec<_> = headers
        .iter()
        .zip(shreds.iter())
        .rev()
        .map(|(h, s)| (h, s.as_slice()))
        .collect();
    input.push((&headers[7], shreds[7].as_slice()));
    let (run, ranges) = deshred_with_component_ranges(&input).unwrap();
    assert_eq!(run.bytes.len(), 32 * 963 + 31 * 963 + 10);
    assert!(run.last_in_slot);
    assert_eq!(
        ranges,
        vec![
            DeshredComponentRange {
                first_index: 0,
                last_index: 31,
                byte_start: 0,
                byte_end: 30_816,
                complete: true,
            },
            DeshredComponentRange {
                first_index: 32,
                last_index: 63,
                byte_start: 30_816,
                byte_end: 60_679,
                complete: true,
            },
        ]
    );
    // Ranges slice exactly the ledger regions, padding excluded.
    assert_eq!(&run.bytes[0..963], &shreds[0][88..88 + 963]);
    assert_eq!(&run.bytes[30_816..31_779], &shreds[32][88..88 + 963]);
    assert_eq!(&run.bytes[60_669..60_679], &shreds[63][88..98]);
}

#[test]
fn deshred_trailing_incomplete_component_and_rejections() {
    // Full FEC component, then one shred with no data-complete:
    // present but incomplete, never a finished component.
    let mut shreds: Vec<Vec<u8>> = (0..32u32)
        .map(|i| data_shred(i, if i == 31 { 0x40 } else { 0x00 }, 963))
        .collect();
    shreds.push(data_shred(32, 0x00, 963));
    let headers: Vec<_> = shreds
        .iter()
        .map(|s| parse_canonical_shred(s, Some(VERSION)).unwrap())
        .collect();
    let input: Vec<_> = headers
        .iter()
        .zip(shreds.iter())
        .map(|(h, s)| (h, s.as_slice()))
        .collect();
    let (run, ranges) = deshred_with_component_ranges(&input).unwrap();
    assert!(!run.last_in_slot);
    assert_eq!(ranges.len(), 2);
    assert!(ranges[0].complete);
    assert_eq!(
        ranges[1],
        DeshredComponentRange {
            first_index: 32,
            last_index: 32,
            byte_start: 30_816,
            byte_end: 31_779,
            complete: false,
        }
    );
    // Gap (drop shred 5), empty, and conflicting duplicate all
    // fail closed.
    let gap: Vec<_> = input
        .iter()
        .filter(|(h, _)| h.index != 5)
        .copied()
        .collect();
    assert!(deshred_with_component_ranges(&gap).is_err());
    assert!(deshred_with_component_ranges(&[]).is_err());
    let mut conflict = shreds[0].clone();
    conflict[100] ^= 0xff;
    let conflict_header = parse_canonical_shred(&conflict, Some(VERSION)).unwrap();
    let conflicting: Vec<_> = vec![
        (&headers[0], shreds[0].as_slice()),
        (&conflict_header, conflict.as_slice()),
    ];
    assert!(deshred_with_component_ranges(&conflicting).is_err());
}
