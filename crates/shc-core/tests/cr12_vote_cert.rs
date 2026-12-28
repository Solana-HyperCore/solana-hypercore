//! Track 12/20 vote/certificate observation: real Votor wire
//! decoding, signer-bitmap strictness, threshold/finality
//! agreement, and the fail-closed BLS gate.
//!
//! Adversarial focus: forged bitmaps (padding bits/digits,
//! wrong width, base3 on a single-kind certificate), duplicate
//! signers (rank-map duplication, duplicated ranks, replayed
//! certificates), and below-threshold certificates. No BLS
//! library is pinned in Cargo.lock, so even a threshold-met
//! certificate must never verify here; signatures in these
//! fixtures are opaque non-zero bytes, never real signatures,
//! and nothing is signed or sent.

use shc_core::certificate_race::{
    CertificateAgreementOutcome, CertificateDecisionError, assess_certificate_agreement,
};
use shc_core::vote_observe::{
    BLS_DEPENDENCY_DECISION, BLS_SIGNATURE_WIRE_BYTES, BlsGateStatus, RankedStakeEntry,
    SignerBitmapEncoding, VOTOR_WIRE_SOURCE_PIN, VoteObserveError, VotorWireKind,
    assess_votor_certificate_threshold, bls_gate_status, decode_signer_bitmap,
    decode_votor_wire_message, require_votor_certificate_bls_verification,
};

const SLOT: u64 = 459_652_999;
const SHRED: u16 = 50_093;

fn block(n: u8) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[0] = n;
    id[31] = 0xB1;
    id
}

/// Opaque non-degenerate signature field (not a real BLS point;
/// the decoder must carry it unverified and the BLS gate must
/// still refuse).
fn signature() -> [u8; BLS_SIGNATURE_WIRE_BYTES] {
    let mut sig = [0u8; BLS_SIGNATURE_WIRE_BYTES];
    for (i, byte) in sig.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    sig
}

/// Base2 bitmap for `rank_count` ranks with `signers` set.
fn base2_bitmap(rank_count: u16, signers: &[u16]) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend_from_slice(&rank_count.to_le_bytes());
    let mut payload = vec![0u8; (rank_count as usize).div_ceil(8)];
    for &rank in signers {
        payload[rank as usize / 8] |= 1 << (rank % 8);
    }
    out.extend_from_slice(&payload);
    out
}

/// Base3 bitmap: digit 1 = primary rank, 2 = fallback rank.
fn base3_bitmap(rank_count: u16, primary: &[u16], fallback: &[u16]) -> Vec<u8> {
    let mut digits = vec![0u8; rank_count as usize];
    for &rank in primary {
        digits[rank as usize] = 1;
    }
    for &rank in fallback {
        digits[rank as usize] = 2;
    }
    let mut out = vec![1u8];
    out.extend_from_slice(&rank_count.to_le_bytes());
    for chunk in digits.chunks(5) {
        let mut byte = 0u8;
        for (i, digit) in chunk.iter().enumerate() {
            byte += digit * 3u8.pow(i as u32);
        }
        out.push(byte);
    }
    out
}

fn wire(kind: VotorWireKind, block_id: Option<[u8; 32]>, bitmap: Option<Vec<u8>>) -> Vec<u8> {
    let mut out = vec![1u8, kind.tag()];
    out.extend_from_slice(&SLOT.to_le_bytes());
    if kind.is_block_target() {
        out.extend_from_slice(&block_id.expect("block target"));
    }
    out.extend_from_slice(&signature());
    if kind.is_certificate() {
        let bitmap = bitmap.expect("certificate bitmap");
        out.extend_from_slice(&(bitmap.len() as u64).to_le_bytes());
        out.extend_from_slice(&bitmap);
    }
    out.extend_from_slice(&SHRED.to_le_bytes());
    out
}

/// Rank map in canonical order: stakes descending as given
/// (fixtures pass descending stakes), distinct validators and
/// BLS pubkeys. Total is the sum of `stakes`.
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

fn cert_assessment(
    kind: VotorWireKind,
    block_id: Option<[u8; 32]>,
    bitmap: Vec<u8>,
    stakes: &[u64],
) -> shc_core::vote_observe::CertificateThresholdAssessment {
    let message = decode_votor_wire_message(&wire(kind, block_id, Some(bitmap)), Some(SHRED))
        .expect("wire decodes");
    assess_votor_certificate_threshold(&message, &rank_map(stakes)).expect("assessment")
}

// -----------------------------------------------------------------
// Real wire decoding
// -----------------------------------------------------------------

#[test]
fn decodes_vote_and_certificate_wire_kinds() {
    // Block-target vote: version, tag, slot, block id, 192B
    // signature, shred-version trailer. No bitmap.
    let msg = decode_votor_wire_message(
        &wire(VotorWireKind::NotarVote, Some(block(1)), None),
        Some(SHRED),
    )
    .unwrap();
    assert_eq!(msg.kind, VotorWireKind::NotarVote);
    assert_eq!(msg.slot, SLOT);
    assert_eq!(msg.block_id, Some(block(1)));
    assert_eq!(msg.signature, signature());
    assert!(msg.bitmap.is_none());
    assert_eq!(msg.shred_version, SHRED);
    assert!(msg.label.contains("NOT verified"));

    // Slot-target vote carries no block id.
    let msg = decode_votor_wire_message(
        &wire(VotorWireKind::SkipFallbackVote, None, None),
        Some(SHRED),
    )
    .unwrap();
    assert_eq!(msg.block_id, None);

    // Every certificate tag decodes with its threshold percent.
    for (kind, block_id, percent) in [
        (VotorWireKind::FinalizeCert, None, 60),
        (VotorWireKind::FastFinalizeCert, Some(block(2)), 80),
        (VotorWireKind::NotarCert, Some(block(2)), 60),
        (VotorWireKind::NotarFallbackCert, Some(block(2)), 60),
        (VotorWireKind::SkipCert, None, 60),
        (VotorWireKind::GenesisCert, Some(block(2)), 82),
    ] {
        let bitmap = if kind.allows_base3_bitmap() {
            base3_bitmap(4, &[0], &[1])
        } else {
            base2_bitmap(4, &[0, 1])
        };
        let msg =
            decode_votor_wire_message(&wire(kind, block_id, Some(bitmap)), Some(SHRED)).unwrap();
        assert_eq!(msg.kind, kind);
        assert_eq!(kind.threshold_percent(), Some(percent));
        assert_eq!(msg.bitmap.as_ref().unwrap().signer_count(), 2);
        assert!(msg.raw_bitmap.is_some());
    }
    assert!(VOTOR_WIRE_SOURCE_PIN.contains("4.3.0-beta.2"));
    assert!(BLS_DEPENDENCY_DECISION.contains("no BLS12-381 library pinned"));
    assert_eq!(
        bls_gate_status(),
        BlsGateStatus::BlockedNoEstablishedLibrary
    );
}

#[test]
fn base3_bitmap_distinguishes_primary_and_fallback_once_each() {
    let decoded = decode_signer_bitmap(&base3_bitmap(10, &[0, 3], &[1, 9])).unwrap();
    assert_eq!(decoded.encoding, SignerBitmapEncoding::Base3);
    assert_eq!(decoded.rank_count, 10);
    assert_eq!(decoded.primary_ranks, vec![0, 3]);
    assert_eq!(decoded.fallback_ranks, vec![1, 9]);
    // A rank is one digit: it can never appear in both lists
    // or twice in the union (duplicate-signer defence).
    assert_eq!(decoded.signer_ranks(), vec![0, 1, 3, 9]);
    assert_eq!(decoded.signer_count(), 4);
}

#[test]
fn wire_rejects_version_tag_shred_trailing_and_truncation() {
    let good = wire(
        VotorWireKind::NotarCert,
        Some(block(1)),
        Some(base2_bitmap(4, &[0])),
    );
    let mut bad_version = good.clone();
    bad_version[0] = 2;
    assert!(decode_votor_wire_message(&bad_version, Some(SHRED)).is_err());
    let mut bad_tag = good.clone();
    bad_tag[1] = 13;
    assert!(decode_votor_wire_message(&bad_tag, Some(SHRED)).is_err());
    // Wrong shred version: filtered before any verification.
    assert!(decode_votor_wire_message(&good, Some(SHRED + 1)).is_err());
    // Trailing byte and every truncation fail closed.
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(decode_votor_wire_message(&trailing, Some(SHRED)).is_err());
    for cut in [0, 1, 2, 10, 41, 100, good.len() - 3, good.len() - 1] {
        assert!(
            decode_votor_wire_message(&good[..cut], Some(SHRED)).is_err(),
            "truncation at {cut} must fail"
        );
    }
    // Bitmap length prefix lying about the payload size.
    let mut lying_len = good.clone();
    let len_at = 2 + 8 + 32 + BLS_SIGNATURE_WIRE_BYTES;
    lying_len[len_at] = 200;
    assert!(decode_votor_wire_message(&lying_len, Some(SHRED)).is_err());
}

#[test]
fn wire_rejects_degenerate_block_and_signature() {
    let zero_block = wire(VotorWireKind::NotarVote, Some([0u8; 32]), None);
    assert!(decode_votor_wire_message(&zero_block, Some(SHRED)).is_err());

    for first in [0x00u8, 0x40, 0xC0] {
        let mut bytes = wire(VotorWireKind::SkipVote, None, None);
        let sig_at = 2 + 8;
        for byte in &mut bytes[sig_at..sig_at + BLS_SIGNATURE_WIRE_BYTES] {
            *byte = 0;
        }
        bytes[sig_at] = first;
        assert!(
            decode_votor_wire_message(&bytes, Some(SHRED)).is_err(),
            "degenerate signature first byte {first:#x} must fail"
        );
    }
}

// -----------------------------------------------------------------
// Forged bitmaps
// -----------------------------------------------------------------

#[test]
fn forged_bitmap_padding_and_shape_rejected() {
    // Base2: rank_count 4, padding bit 7 set = a forged signer
    // beyond the rank map.
    let mut bitmap = base2_bitmap(4, &[0]);
    *bitmap.last_mut().unwrap() |= 0x80;
    assert!(decode_signer_bitmap(&bitmap).is_err());
    // Base2 payload longer than the declared rank count.
    let mut bitmap = base2_bitmap(4, &[0]);
    bitmap.push(0);
    assert!(decode_signer_bitmap(&bitmap).is_err());
    // Base2 payload shorter than declared.
    let bitmap = base2_bitmap(16, &[0]);
    assert!(decode_signer_bitmap(&bitmap[..bitmap.len() - 1]).is_err());
    // Unknown version, zero ranks, short header.
    assert!(decode_signer_bitmap(&[2, 4, 0, 0]).is_err());
    assert!(decode_signer_bitmap(&[0, 0, 0]).is_err());
    assert!(decode_signer_bitmap(&[0, 4]).is_err());
    // Base3 byte 243 is not five ternary digits.
    assert!(decode_signer_bitmap(&[1, 5, 0, 243]).is_err());
    // Base3 padding digit: 3 ranks, digit 3 (value 27) set.
    assert!(decode_signer_bitmap(&[1, 3, 0, 27]).is_err());
    assert!(decode_signer_bitmap(&[1, 3, 0, 26]).is_ok());
}

#[test]
fn base3_on_single_kind_certificate_and_zero_signers_rejected() {
    // Fast-finalize aggregates notarize votes only: a base3
    // bitmap (claiming fallback signers) is forged shape.
    let bytes = wire(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        Some(base3_bitmap(4, &[0], &[1])),
    );
    assert!(decode_votor_wire_message(&bytes, Some(SHRED)).is_err());
    // Zero-signer certificate, either encoding.
    for bitmap in [base2_bitmap(4, &[]), base3_bitmap(4, &[], &[])] {
        let kind = if bitmap[0] == 1 {
            VotorWireKind::SkipCert
        } else {
            VotorWireKind::NotarCert
        };
        let block_id = if kind.is_block_target() {
            Some(block(1))
        } else {
            None
        };
        let bytes = wire(kind, block_id, Some(bitmap));
        assert!(decode_votor_wire_message(&bytes, Some(SHRED)).is_err());
    }
}

#[test]
fn bitmap_width_must_match_rank_map_exactly() {
    // Bitmap declares 5 ranks, rank map has 4: cross-epoch /
    // forged-width bitmap, even though its signers are in range.
    let message = decode_votor_wire_message(
        &wire(
            VotorWireKind::NotarCert,
            Some(block(1)),
            Some(base2_bitmap(5, &[0, 1, 2])),
        ),
        Some(SHRED),
    )
    .unwrap();
    let err =
        assess_votor_certificate_threshold(&message, &rank_map(&[40, 30, 20, 10])).unwrap_err();
    assert!(matches!(err, VoteObserveError::InvalidDecisionInput(_)));
}

// -----------------------------------------------------------------
// Duplicate signers
// -----------------------------------------------------------------

#[test]
fn duplicate_signer_rank_map_rejected() {
    let message = decode_votor_wire_message(
        &wire(
            VotorWireKind::NotarCert,
            Some(block(1)),
            Some(base2_bitmap(4, &[0, 1])),
        ),
        Some(SHRED),
    )
    .unwrap();
    // Same validator at two ranks: one signer, double stake.
    let mut map = rank_map(&[40, 30, 20, 10]);
    map[1].validator = map[0].validator;
    assert!(assess_votor_certificate_threshold(&message, &map).is_err());
    // Same BLS pubkey at two ranks (rogue duplicate signer).
    let mut map = rank_map(&[40, 30, 20, 10]);
    map[1].bls_pubkey = map[0].bls_pubkey;
    assert!(assess_votor_certificate_threshold(&message, &map).is_err());
    // Unsorted rank map attributes ranks to wrong validators.
    let map = rank_map(&[10, 40, 30, 20]);
    assert!(assess_votor_certificate_threshold(&message, &map).is_err());
    // Zero-stake / zero-key padding entries.
    let mut map = rank_map(&[40, 30, 20, 10]);
    map[3].stake = 0;
    assert!(assess_votor_certificate_threshold(&message, &map).is_err());
    let mut map = rank_map(&[40, 30, 20, 10]);
    map[3].bls_pubkey = [0u8; 48];
    assert!(assess_votor_certificate_threshold(&message, &map).is_err());
}

#[test]
fn signer_stake_counted_exactly_once() {
    // Ranks 0+1 = 40+30 = 70 of 100, counted once each even
    // though the same certificate is assessed repeatedly.
    let assessment = cert_assessment(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2_bitmap(4, &[0, 1]),
        &[40, 30, 20, 10],
    );
    assert_eq!(assessment.signing_stake, 70);
    assert_eq!(assessment.signer_ranks, vec![0, 1]);
    assert_eq!(assessment.signer_count, 2);
    // Base3 primary+fallback union also counts each rank once.
    let assessment = cert_assessment(
        VotorWireKind::SkipCert,
        None,
        base3_bitmap(4, &[0], &[1]),
        &[40, 30, 20, 10],
    );
    assert_eq!(assessment.signing_stake, 70);
    assert_eq!(assessment.primary_signer_count, 1);
    assert_eq!(assessment.fallback_signer_count, 1);
}

// -----------------------------------------------------------------
// Thresholds: below, exact, ceil; BLS gate always closed
// -----------------------------------------------------------------

#[test]
fn below_threshold_never_met_and_never_verifies() {
    // 59/100 notarize: below 60.
    let assessment = cert_assessment(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2_bitmap(3, &[0]),
        &[59, 21, 20],
    );
    assert!(!assessment.threshold_met_arithmetic_only);
    assert_eq!(assessment.required_stake, 60);
    assert_eq!(assessment.stake_needed, 1);

    // 79/100 fast-finalize: below 80. 81/100 genesis: below 82.
    let fast = cert_assessment(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        base2_bitmap(3, &[0]),
        &[79, 11, 10],
    );
    assert!(!fast.threshold_met_arithmetic_only);
    let genesis = cert_assessment(
        VotorWireKind::GenesisCert,
        Some(block(1)),
        base2_bitmap(3, &[0]),
        &[81, 10, 9],
    );
    assert!(!genesis.threshold_met_arithmetic_only);
    assert_eq!(genesis.required_stake, 82);

    // The BLS gate rejects below-threshold on its own terms.
    let message = decode_votor_wire_message(
        &wire(
            VotorWireKind::NotarCert,
            Some(block(1)),
            Some(base2_bitmap(3, &[0])),
        ),
        Some(SHRED),
    )
    .unwrap();
    let err =
        require_votor_certificate_bls_verification(&message, &rank_map(&[59, 21, 20])).unwrap_err();
    assert!(matches!(err, VoteObserveError::InvalidDecisionInput(_)));
}

#[test]
fn exact_threshold_and_ceil_boundary() {
    // Exactly 60/100 and 80/100 meet their thresholds.
    let notar = cert_assessment(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2_bitmap(3, &[0]),
        &[60, 20, 20],
    );
    assert!(notar.threshold_met_arithmetic_only);
    assert_eq!(notar.stake_needed, 0);
    let fast = cert_assessment(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        base2_bitmap(3, &[0, 1]),
        &[60, 20, 20],
    );
    assert!(fast.threshold_met_arithmetic_only);
    // Ceil: total 101 needs 61 for 60%; 60 is below, 61 meets.
    let below = cert_assessment(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2_bitmap(3, &[0]),
        &[60, 21, 20],
    );
    assert_eq!(below.required_stake, 61);
    assert!(!below.threshold_met_arithmetic_only);
    let met = cert_assessment(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2_bitmap(3, &[0, 2]),
        &[41, 40, 20],
    );
    assert_eq!(met.signing_stake, 61);
    assert!(met.threshold_met_arithmetic_only);
}

#[test]
fn threshold_met_forged_certificate_still_blocked_on_bls() {
    // A forged bitmap claiming 100% stake with an opaque
    // signature: arithmetic says met, verification must still
    // fail closed (no BLS library pinned in Cargo.lock).
    let message = decode_votor_wire_message(
        &wire(
            VotorWireKind::FastFinalizeCert,
            Some(block(1)),
            Some(base2_bitmap(4, &[0, 1, 2, 3])),
        ),
        Some(SHRED),
    )
    .unwrap();
    let map = rank_map(&[40, 30, 20, 10]);
    let assessment = assess_votor_certificate_threshold(&message, &map).unwrap();
    assert!(assessment.threshold_met_arithmetic_only);
    assert_eq!(
        assessment.bls_gate,
        BlsGateStatus::BlockedNoEstablishedLibrary
    );
    let err = require_votor_certificate_bls_verification(&message, &map).unwrap_err();
    assert!(matches!(err, VoteObserveError::BlsVerificationBlocked(_)));
    // A vote message is not assessable as a certificate.
    let vote = decode_votor_wire_message(
        &wire(VotorWireKind::NotarVote, Some(block(1)), None),
        Some(SHRED),
    )
    .unwrap();
    assert!(assess_votor_certificate_threshold(&vote, &map).is_err());
}

// -----------------------------------------------------------------
// Finality agreement
// -----------------------------------------------------------------

#[test]
fn agreement_fast_slow_skip_genesis_and_undecided() {
    let stakes = [40u64, 30, 20, 10];
    let fast = cert_assessment(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        base2_bitmap(4, &[0, 1, 2]),
        &stakes,
    );
    let report = assess_certificate_agreement(SLOT, &[fast]).unwrap();
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::FastThresholdObserved { block_id: block(1) }
    );

    // Slow: notar 70% for block 1 + finalize 70% (slot-only).
    let notar = cert_assessment(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2_bitmap(4, &[0, 1]),
        &stakes,
    );
    let finalize = cert_assessment(
        VotorWireKind::FinalizeCert,
        None,
        base2_bitmap(4, &[0, 1]),
        &stakes,
    );
    let report = assess_certificate_agreement(SLOT, &[notar.clone(), finalize]).unwrap();
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::SlowThresholdObserved { block_id: block(1) }
    );
    // Notar alone is not finality.
    let report = assess_certificate_agreement(SLOT, &[notar]).unwrap();
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::NotarizedOnly { block_id: block(1) }
    );

    let skip = cert_assessment(
        VotorWireKind::SkipCert,
        None,
        base3_bitmap(4, &[0], &[1]),
        &stakes,
    );
    let report = assess_certificate_agreement(SLOT, &[skip]).unwrap();
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::SkipThresholdObserved
    );

    let genesis = cert_assessment(
        VotorWireKind::GenesisCert,
        Some(block(9)),
        base2_bitmap(4, &[0, 1, 2]),
        &stakes,
    );
    let report = assess_certificate_agreement(SLOT, &[genesis]).unwrap();
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::GenesisThresholdObserved { block_id: block(9) }
    );

    // Below-threshold only: undecided, counted, never deciding
    // even when presented many times with different signers.
    let weak_a = cert_assessment(
        VotorWireKind::SkipCert,
        None,
        base2_bitmap(4, &[2, 3]),
        &stakes,
    );
    let weak_b = cert_assessment(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        base2_bitmap(4, &[0, 3]),
        &stakes,
    );
    let report = assess_certificate_agreement(SLOT, &[weak_a, weak_b]).unwrap();
    assert_eq!(report.outcome, CertificateAgreementOutcome::Undecided);
    assert_eq!(report.below_threshold_certificates, 2);
    assert!(report.met_certificates.is_empty());
}

#[test]
fn agreement_conflicts_pick_no_winner() {
    let stakes = [40u64, 30, 20, 10];
    let fast = cert_assessment(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        base2_bitmap(4, &[0, 1, 2]),
        &stakes,
    );
    let skip = cert_assessment(
        VotorWireKind::SkipCert,
        None,
        base2_bitmap(4, &[0, 1]),
        &stakes,
    );
    let report = assess_certificate_agreement(SLOT, &[fast.clone(), skip]).unwrap();
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::ConflictingCertificates
    );

    // Two notarized blocks, each over 60% claimed stake.
    let notar_a = cert_assessment(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2_bitmap(4, &[0, 1]),
        &stakes,
    );
    let notar_b = cert_assessment(
        VotorWireKind::NotarCert,
        Some(block(2)),
        base2_bitmap(4, &[0, 2, 3]),
        &stakes,
    );
    let report = assess_certificate_agreement(SLOT, &[notar_a, notar_b]).unwrap();
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::ConflictingCertificates
    );
    assert_eq!(report.notarized_blocks.len(), 2);

    // Finalize met with no notarized block cannot be
    // attributed: reported, not slow finality.
    let finalize = cert_assessment(
        VotorWireKind::FinalizeCert,
        None,
        base2_bitmap(4, &[0, 1]),
        &stakes,
    );
    let report = assess_certificate_agreement(SLOT, &[finalize]).unwrap();
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::FinalizeWithoutNotarization
    );
    let _ = fast;
}

#[test]
fn agreement_duplicates_ignored_and_forged_assessments_rejected() {
    let stakes = [40u64, 30, 20, 10];
    let fast = cert_assessment(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        base2_bitmap(4, &[0, 1, 2]),
        &stakes,
    );
    // Exact replay: ignored, decision unchanged.
    let report =
        assess_certificate_agreement(SLOT, &[fast.clone(), fast.clone(), fast.clone()]).unwrap();
    assert_eq!(report.duplicate_certificates_ignored, 2);
    assert_eq!(report.met_certificates.len(), 1);
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::FastThresholdObserved { block_id: block(1) }
    );

    // Forged assessment struct: boolean claims met, stake
    // fields say below. Rejected outright: the flag must agree
    // with the stake fields.
    let mut forged = cert_assessment(
        VotorWireKind::SkipCert,
        None,
        base2_bitmap(4, &[3]),
        &stakes,
    );
    forged.threshold_met_arithmetic_only = true;
    assert!(matches!(
        assess_certificate_agreement(SLOT, &[forged]),
        Err(CertificateDecisionError::InvalidCertificateAgreement(_))
    ));

    // Duplicate signer rank inside a hand-built assessment.
    let mut dup = fast.clone();
    dup.signer_ranks = vec![0, 0, 1];
    dup.signer_count = 3;
    assert!(matches!(
        assess_certificate_agreement(SLOT, &[dup]),
        Err(CertificateDecisionError::InvalidCertificateAgreement(_))
    ));
    // Signing stake beyond total, wrong required stake,
    // mixed slot / total stake / shred version.
    let mut over = fast.clone();
    over.signing_stake = over.total_stake + 1;
    assert!(assess_certificate_agreement(SLOT, &[over]).is_err());
    let mut wrong_required = fast.clone();
    wrong_required.required_stake -= 1;
    assert!(assess_certificate_agreement(SLOT, &[wrong_required]).is_err());
    assert!(assess_certificate_agreement(SLOT + 1, std::slice::from_ref(&fast)).is_err());
    let other_total = cert_assessment(
        VotorWireKind::SkipCert,
        None,
        base2_bitmap(3, &[0, 1]),
        &[50, 30, 21],
    );
    assert!(assess_certificate_agreement(SLOT, &[fast.clone(), other_total]).is_err());
    let mut other_shred = fast.clone();
    other_shred.shred_version = SHRED + 1;
    assert!(assess_certificate_agreement(SLOT, &[fast, other_shred]).is_err());
}
