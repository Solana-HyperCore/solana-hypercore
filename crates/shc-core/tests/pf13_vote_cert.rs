//! Track 13/20: vote/certificate hardening — wire edge
//! cases, signer bitmap / rank-map validation, threshold
//! arithmetic at adversarial magnitudes, timeout handling, and
//! the fail-closed BLS gate (see docs/SECURITY-MODEL.md).
//! Fixture signatures are opaque bytes, never real BLS points.

use shc_core::certificate_race::{
    FallbackContext, FallbackDecision, WaitReason, assess_certificate_agreement, decide_fallback,
};
use shc_core::consensus_model::{StakeEntry, StakeSnapshot, sim_validator};
use shc_core::vote_observe::{
    BLS_SIGNATURE_WIRE_BYTES, BlsCertificateShape, MAX_SIGNER_BITMAP_WIRE_BYTES,
    ObservedCertificateKind, RankedStakeEntry, SignerBitmapEncoding, VoteObserveError,
    VotorWireKind, assess_votor_certificate_threshold, decode_signer_bitmap,
    decode_votor_wire_message, require_bls_certificate_verification,
    require_votor_certificate_bls_verification,
};
use shc_core::votor_safety_twin::{
    TwinEvent, VotorSafetyTwin, VotorTwinConfig, VotorTwinError, quorum_intersection_lower_bound,
    safe_to_notar_threshold, safe_to_skip_threshold,
};

const SLOT: u64 = 777;
const SHRED: u16 = 4242;

fn block(n: u8) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[0] = n;
    id[31] = 0xD1;
    id
}

fn signature() -> [u8; BLS_SIGNATURE_WIRE_BYTES] {
    let mut sig = [0u8; BLS_SIGNATURE_WIRE_BYTES];
    for (i, b) in sig.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(29).wrapping_add(3);
    }
    sig
}

fn base2(rank_count: u16, signers: &[u16]) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend_from_slice(&rank_count.to_le_bytes());
    let mut payload = vec![0u8; (rank_count as usize).div_ceil(8)];
    for &r in signers {
        payload[r as usize / 8] |= 1 << (r % 8);
    }
    out.extend_from_slice(&payload);
    out
}

fn base3(rank_count: u16, primary: &[u16], fallback: &[u16]) -> Vec<u8> {
    let mut digits = vec![0u8; rank_count as usize];
    for &r in primary {
        digits[r as usize] = 1;
    }
    for &r in fallback {
        digits[r as usize] = 2;
    }
    let mut out = vec![1u8];
    out.extend_from_slice(&rank_count.to_le_bytes());
    for chunk in digits.chunks(5) {
        let mut byte = 0u8;
        for (i, d) in chunk.iter().enumerate() {
            byte += d * 3u8.pow(i as u32);
        }
        out.push(byte);
    }
    out
}

fn wire(kind: VotorWireKind, bitmap: Option<Vec<u8>>) -> Vec<u8> {
    let mut out = vec![1u8, kind.tag()];
    out.extend_from_slice(&SLOT.to_le_bytes());
    if kind.is_block_target() {
        out.extend_from_slice(&block(1));
    }
    out.extend_from_slice(&signature());
    if kind.is_certificate() {
        let bitmap = bitmap.expect("cert bitmap");
        out.extend_from_slice(&(bitmap.len() as u64).to_le_bytes());
        out.extend_from_slice(&bitmap);
    }
    out.extend_from_slice(&SHRED.to_le_bytes());
    out
}

fn rank_map(stakes: &[u64]) -> Vec<RankedStakeEntry> {
    stakes
        .iter()
        .enumerate()
        .map(|(i, &stake)| {
            let mut validator = [0u8; 32];
            validator[0] = (i + 1) as u8;
            validator[31] = 0xAA;
            let mut bls_pubkey = [0u8; 48];
            bls_pubkey[0] = (i + 1) as u8;
            bls_pubkey[47] = 0xBB;
            RankedStakeEntry {
                validator,
                bls_pubkey,
                stake,
            }
        })
        .collect()
}

// ---- wire / bitmap edges ----

#[test]
fn canonical_max_base3_bitmap_decodes() {
    // 65,535 ranks base3 = 13,107 payload bytes: grammar-valid
    // and previously rejected by a base2-sized bound.
    let bitmap = base3(u16::MAX, &[0, 65_534], &[1]);
    assert_eq!(bitmap.len(), MAX_SIGNER_BITMAP_WIRE_BYTES);
    let decoded = decode_signer_bitmap(&bitmap).unwrap();
    assert_eq!(decoded.encoding, SignerBitmapEncoding::Base3);
    assert_eq!(decoded.primary_ranks, vec![0, 65_534]);
    assert_eq!(decoded.fallback_ranks, vec![1]);
    let msg = decode_votor_wire_message(&wire(VotorWireKind::SkipCert, Some(bitmap)), Some(SHRED))
        .unwrap();
    assert_eq!(msg.bitmap.as_ref().unwrap().signer_count(), 3);
    // Assessment still refuses: rank map is capped far below
    // 65,535 entries, so width mismatch fails closed.
    assert!(assess_votor_certificate_threshold(&msg, &rank_map(&[10, 10])).is_err());
}

#[test]
fn bitmap_digit_and_padding_edges() {
    // 242 = five ternary 2s: all fallback, valid. 243: invalid.
    let decoded = decode_signer_bitmap(&[1, 5, 0, 242]).unwrap();
    assert_eq!(decoded.fallback_ranks, vec![0, 1, 2, 3, 4]);
    assert!(decode_signer_bitmap(&[1, 5, 0, 243]).is_err());
    // Base2 rank 9: second byte may only use bit 0.
    assert_eq!(
        decode_signer_bitmap(&[0, 9, 0, 0, 1])
            .unwrap()
            .primary_ranks,
        vec![8]
    );
    assert!(decode_signer_bitmap(&[0, 9, 0, 0, 0xFE]).is_err());
    // Unknown version / zero ranks / truncated header.
    assert!(decode_signer_bitmap(&[2, 1, 0, 1]).is_err());
    assert!(decode_signer_bitmap(&[0, 0, 0]).is_err());
    assert!(decode_signer_bitmap(&[0, 1]).is_err());
    assert!(decode_signer_bitmap(&[]).is_err());
}

#[test]
fn wire_length_prefix_and_infinity_signature_rejected() {
    // Bitmap length prefix claiming u64::MAX: bound, not alloc.
    let mut bytes = wire(VotorWireKind::SkipCert, Some(base2(2, &[0])));
    let len_at = 2 + 8 + BLS_SIGNATURE_WIRE_BYTES;
    bytes[len_at..len_at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        decode_votor_wire_message(&bytes, Some(SHRED)),
        Err(VoteObserveError::LengthExceedsBound { .. })
    ));
    // Infinity flag set with nonzero rest is malformed, any kind.
    for first in [0x40u8, 0xC0, 0x7F, 0xFF] {
        let mut bytes = wire(VotorWireKind::SkipVote, None);
        bytes[2 + 8] = first;
        assert!(
            decode_votor_wire_message(&bytes, Some(SHRED)).is_err(),
            "first byte {first:#x}"
        );
    }
}

// ---- rank map / forged struct ----

#[test]
fn rank_map_zero_validator_infinity_key_and_tie_order_rejected() {
    let msg = decode_votor_wire_message(
        &wire(VotorWireKind::NotarCert, Some(base2(2, &[0, 1]))),
        Some(SHRED),
    )
    .unwrap();
    let mut map = rank_map(&[60, 40]);
    map[0].validator = [0u8; 32];
    assert!(assess_votor_certificate_threshold(&msg, &map).is_err());

    let mut map = rank_map(&[60, 40]);
    map[1].bls_pubkey[0] = 0xC0; // infinity flag, nonzero rest
    assert!(assess_votor_certificate_threshold(&msg, &map).is_err());

    // Equal stakes must be BLS-pubkey ascending; reversed ties
    // would attribute ranks to the wrong validators.
    let mut map = rank_map(&[50, 50]);
    map.swap(0, 1);
    assert!(assess_votor_certificate_threshold(&msg, &map).is_err());
}

#[test]
fn forged_bitmap_bounds_and_label_rejected() {
    let msg = decode_votor_wire_message(
        &wire(VotorWireKind::NotarCert, Some(base2(2, &[0, 1]))),
        Some(SHRED),
    )
    .unwrap();
    let map = rank_map(&[60, 40]);

    let mut forged = msg.clone();
    forged.bitmap.as_mut().unwrap().rank_count = usize::from(u16::MAX) + 1;
    forged.raw_bitmap = None;
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());

    let mut forged = msg.clone();
    forged.bitmap.as_mut().unwrap().primary_ranks = vec![0, 1, 1];
    forged.raw_bitmap = None;
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());

    let mut forged = msg;
    forged.label = "verified finality";
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());
}

// ---- threshold arithmetic at adversarial magnitudes ----

#[test]
fn threshold_exact_with_maximal_stakes() {
    // Total 2*u64::MAX; one signer is 50%, never 60/80/82%.
    let map = rank_map(&[u64::MAX, u64::MAX]);
    for kind in [
        VotorWireKind::NotarCert,
        VotorWireKind::FastFinalizeCert,
        VotorWireKind::GenesisCert,
    ] {
        let one =
            decode_votor_wire_message(&wire(kind, Some(base2(2, &[0]))), Some(SHRED)).unwrap();
        let a = assess_votor_certificate_threshold(&one, &map).unwrap();
        assert!(!a.threshold_met_arithmetic_only, "{kind:?}");
        assert_eq!(a.signing_stake, u128::from(u64::MAX));
        assert!(a.required_stake > a.signing_stake);
        // Both signers meet arithmetic — and still cannot verify.
        let both =
            decode_votor_wire_message(&wire(kind, Some(base2(2, &[0, 1]))), Some(SHRED)).unwrap();
        let a = assess_votor_certificate_threshold(&both, &map).unwrap();
        assert!(a.threshold_met_arithmetic_only, "{kind:?}");
        assert_eq!(a.stake_needed, 0);
        assert!(matches!(
            require_votor_certificate_bls_verification(&both, &map),
            Err(VoteObserveError::BlsVerificationBlocked(_))
        ));
    }
}

#[test]
fn twin_thresholds_exact_at_u128_extremes() {
    let total = u128::MAX;
    // Weak branch: 25% notar + 25% skip = 50% < 60% combined.
    // Saturating products used to call this true.
    assert!(!safe_to_notar_threshold(total / 4, total / 4, total));
    // 25% notar + 40% skip = 65% >= 60%, floor met.
    assert!(safe_to_notar_threshold(total / 4, total / 5 * 2, total));
    // Strong branch boundary at huge scale, and zero total.
    assert!(safe_to_notar_threshold(total / 5 * 2, 0, total));
    assert!(!safe_to_notar_threshold(total, total, 0));
    // SafeToSkip: skip 25% + non-max notar 10% = 35% < 40%.
    assert!(!safe_to_skip_threshold(
        total / 4,
        &[total, total / 10],
        total
    ));
    // skip 25% + non-max 20% = 45% >= 40%.
    assert!(safe_to_skip_threshold(
        total / 4,
        &[total, total / 5],
        total
    ));
    assert!(!safe_to_skip_threshold(0, &[], total));
    assert!(!safe_to_skip_threshold(total, &[total], 0));
}

#[test]
fn quorum_intersection_exact_at_extremes() {
    assert_eq!(
        quorum_intersection_lower_bound(u128::MAX, u128::MAX, u128::MAX),
        u128::MAX
    );
    assert_eq!(quorum_intersection_lower_bound(60, 60, 100), 20);
    assert_eq!(quorum_intersection_lower_bound(80, 60, 100), 40);
    assert_eq!(quorum_intersection_lower_bound(10, 10, 100), 0);
    assert_eq!(
        quorum_intersection_lower_bound(u128::MAX - 1, u128::MAX - 1, u128::MAX),
        u128::MAX - 2
    );
}

#[test]
fn agreement_forged_count_overflow_rejected_not_wrapped() {
    let msg = decode_votor_wire_message(
        &wire(VotorWireKind::NotarCert, Some(base2(2, &[0, 1]))),
        Some(SHRED),
    )
    .unwrap();
    let mut a = assess_votor_certificate_threshold(&msg, &rank_map(&[60, 40])).unwrap();
    // primary + fallback wraps to signer_count in release /
    // panics in debug if unchecked.
    a.primary_signer_count = usize::MAX;
    a.fallback_signer_count = a.signer_count + 1;
    assert!(assess_certificate_agreement(SLOT, &[a]).is_err());
}

// ---- timeout handling ----

fn twin(anchor: u64) -> VotorSafetyTwin {
    let snapshot = StakeSnapshot::new(
        1,
        (1..=10u64)
            .map(|n| StakeEntry {
                validator: sim_validator(n),
                stake_lamports: 10,
            })
            .collect(),
    )
    .unwrap();
    VotorSafetyTwin::new(
        snapshot,
        sim_validator(1),
        VotorTwinConfig {
            window_slots: 4,
            window_anchor_slot: anchor,
            enforce_self_vote_shadow: true,
        },
    )
    .unwrap()
}

#[test]
fn timeout_before_anchor_refused_and_repeated_timeout_idempotent() {
    let mut t = twin(100);
    assert_eq!(
        t.apply(TwinEvent::Timeout { slot: 99 }),
        Err(VotorTwinError::InvalidEvent(
            "timeout slot is before the leader-window anchor"
        ))
    );
    assert!(t.own_votes().is_empty());
    t.apply(TwinEvent::Timeout { slot: 100 }).unwrap();
    assert_eq!(t.own_votes().len(), 4);
    // Stale repeat: no second initial votes, no error.
    t.apply(TwinEvent::Timeout { slot: 100 }).unwrap();
    t.apply(TwinEvent::Timeout { slot: 101 }).unwrap();
    assert_eq!(t.own_votes().len(), 4);
}

#[test]
fn stale_timeout_never_skips_finalized_slot() {
    let mut t = twin(0);
    t.apply(TwinEvent::SeedFinalized {
        slot: 0,
        root: block(9),
    })
    .unwrap();
    t.apply(TwinEvent::Timeout { slot: 0 }).unwrap();
    let skipped: Vec<u64> = t.own_votes().iter().map(|v| v.slot).collect();
    assert_eq!(skipped, vec![1, 2, 3], "finalized slot 0 gets no skip vote");
}

#[test]
fn fallback_deadline_equality_boundaries() {
    let snapshot = StakeSnapshot::new(
        1,
        [50u64, 50]
            .iter()
            .enumerate()
            .map(|(i, &stake_lamports)| StakeEntry {
                validator: sim_validator(i as u64 + 1),
                stake_lamports,
            })
            .collect(),
    )
    .unwrap();
    let ctx = |now_ms| FallbackContext {
        own_validator: sim_validator(1),
        slot: SLOT,
        known_valid_root: Some(block(1)),
        now_ms,
        round1_deadline_ms: 100,
        round2_deadline_ms: 200,
    };
    // One ms before round-2 deadline: fallback still waits.
    assert_eq!(
        decide_fallback(&snapshot, &ctx(199), &[]).unwrap().decision,
        FallbackDecision::Wait {
            reason: WaitReason::Round2Open
        }
    );
    // At the deadline the round-2 wait ends; both unions are
    // still viable in the worst case (unobserved stake includes
    // our own), so neither fallback is safe yet.
    assert_eq!(
        decide_fallback(&snapshot, &ctx(200), &[]).unwrap().decision,
        FallbackDecision::Wait {
            reason: WaitReason::UnsafeFallback
        }
    );
    // Deadlines out of order are refused, never guessed.
    let mut bad = ctx(0);
    bad.round1_deadline_ms = 201;
    assert!(decide_fallback(&snapshot, &bad, &[]).is_err());
}

// ---- BLS gate stays fail-closed ----

#[test]
fn bls_shape_infinity_aggregate_invalid_valid_shape_still_blocked() {
    let shape = |agg: Vec<u8>| BlsCertificateShape {
        slot: SLOT,
        root: Some(block(1)),
        kind: ObservedCertificateKind::Notarization,
        signer_count: 2,
        signer_bitmap: vec![0b11],
        aggregate_signature: agg,
    };
    let mut infinity = vec![0x40u8];
    infinity.extend_from_slice(&[7u8; 95]);
    assert!(matches!(
        require_bls_certificate_verification(&shape(infinity)),
        Err(VoteObserveError::InvalidDecisionInput(_))
    ));
    assert!(matches!(
        require_bls_certificate_verification(&shape(vec![7u8; 96])),
        Err(VoteObserveError::BlsVerificationBlocked(_))
    ));
}
