//! Vote/cert + BLS seam: reference-model differential for
//! wire decode -> signer bitmap/rank -> threshold -> finality
//! agreement, forged hand-built structs, and duplicate votes.
//!
//! BLS status (honest): no BLS12-381 library is in the workspace
//! dependencies (only ed25519-dalek, which cannot verify BLS
//! aggregates), so no hand-rolled crypto and no new dependency
//! here; every BLS verification entry point must fail closed
//! with `BlsVerificationBlocked`, and threshold-met arithmetic
//! must never be upgraded to a verified certificate/finality.
//! Fixture signatures are opaque non-zero bytes, never real.

use std::collections::BTreeSet;

use shc_core::certificate_race::{
    CertificateAgreementOutcome, CertificateRaceOutcome, TimedVoteEvent,
    assess_certificate_agreement, run_certificate_race,
};
use shc_core::consensus_model::{
    AlpenglowVote, AlpenglowVoteKind, StakeEntry, StakeSnapshot, sim_validator,
};
use shc_core::vote_observe::{
    BLS_DEPENDENCY_DECISION, BLS_GATE_CRITERIA, BLS_SIGNATURE_WIRE_BYTES, BlsCertificateShape,
    BlsGateStatus, ObservedCertificateKind, RankedStakeEntry, SignerBitmapEncoding,
    VoteObserveError, VotorWireKind, assess_votor_certificate_threshold, bls_gate_status,
    decode_votor_wire_message, require_bls_certificate_verification,
    require_votor_certificate_bls_verification,
};

const SLOT: u64 = 77_001;
const SHRED: u16 = 4242;

fn block(n: u8) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[0] = n;
    id[31] = 0xC1;
    id
}

fn signature() -> [u8; BLS_SIGNATURE_WIRE_BYTES] {
    let mut sig = [0u8; BLS_SIGNATURE_WIRE_BYTES];
    for (i, b) in sig.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(53).wrapping_add(7);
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

fn wire(kind: VotorWireKind, block_id: Option<[u8; 32]>, bitmap: Option<Vec<u8>>) -> Vec<u8> {
    let mut out = vec![1u8, kind.tag()];
    out.extend_from_slice(&SLOT.to_le_bytes());
    if kind.is_block_target() {
        out.extend_from_slice(&block_id.expect("block target"));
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

/// Rank map in canonical order; callers pass descending stakes
/// (pubkeys ascend with index, so equal stakes stay ordered).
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

fn assess(
    kind: VotorWireKind,
    block_id: Option<[u8; 32]>,
    bitmap: Vec<u8>,
    stakes: &[u64],
) -> shc_core::vote_observe::CertificateThresholdAssessment {
    let msg = decode_votor_wire_message(&wire(kind, block_id, Some(bitmap)), Some(SHRED))
        .expect("wire decodes");
    assess_votor_certificate_threshold(&msg, &rank_map(stakes)).expect("assesses")
}

// -----------------------------------------------------------------
// Reference-model differential: threshold arithmetic
// -----------------------------------------------------------------

/// Independent reference: distinct signer ranks, plain ceil.
fn reference(stakes: &[u64], signers: &[u16], percent: u128) -> (u128, u128, bool) {
    let total: u128 = stakes.iter().map(|&s| u128::from(s)).sum();
    let distinct: BTreeSet<u16> = signers.iter().copied().collect();
    let signing: u128 = distinct
        .iter()
        .map(|&r| u128::from(stakes[r as usize]))
        .sum();
    let required = (total * percent).div_ceil(100);
    (signing, required, signing >= required)
}

#[test]
fn threshold_matches_reference_model_over_generated_cases() {
    // Deterministic LCG; no external randomness, reproducible.
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u32
    };
    let certs = [
        (VotorWireKind::FinalizeCert, None, 60u128),
        (VotorWireKind::FastFinalizeCert, Some(block(1)), 80),
        (VotorWireKind::NotarCert, Some(block(1)), 60),
        (VotorWireKind::GenesisCert, Some(block(1)), 82),
        (VotorWireKind::SkipCert, None, 60),
        (VotorWireKind::NotarFallbackCert, Some(block(1)), 60),
    ];
    for case in 0..240 {
        let n = 1 + (next() % 12) as usize;
        let mut stakes: Vec<u64> = (0..n).map(|_| u64::from(next() % 500) + 1).collect();
        stakes.sort_unstable_by(|a, b| b.cmp(a)); // rank order
        let signers: Vec<u16> = (0..n as u16).filter(|_| next() % 2 == 0).collect();
        if signers.is_empty() {
            continue; // zero-signer certs are rejected at decode
        }
        let (kind, block_id, percent) = certs[case % certs.len()];
        let bitmap = if kind.allows_base3_bitmap() {
            // Split signers primary/fallback; union is the model set.
            let (primary, fallback): (Vec<u16>, Vec<u16>) =
                signers.iter().partition(|&&r| r % 2 == 0);
            base3(n as u16, &primary, &fallback)
        } else {
            base2(n as u16, &signers)
        };
        let got = assess(kind, block_id, bitmap, &stakes);
        let (signing, required, met) = reference(&stakes, &signers, percent);
        assert_eq!(got.signing_stake, signing, "case {case} signing");
        assert_eq!(got.required_stake, required, "case {case} required");
        assert_eq!(got.threshold_met_arithmetic_only, met, "case {case} met");
        assert_eq!(got.signer_count, signers.len(), "case {case} count");
        assert_eq!(got.signer_ranks, signers, "case {case} ranks");
        assert_eq!(got.stake_needed, required.saturating_sub(signing));
        assert_eq!(got.bls_gate, BlsGateStatus::BlockedNoEstablishedLibrary);
    }
}

// -----------------------------------------------------------------
// Forged hand-built structs (pub fields bypass the decoder)
// -----------------------------------------------------------------

#[test]
fn forged_handbuilt_message_cannot_double_count_or_bypass_shape() {
    let stakes = [40u64, 30, 20, 10];
    let map = rank_map(&stakes);
    let good = decode_votor_wire_message(
        &wire(
            VotorWireKind::NotarCert,
            Some(block(1)),
            Some(base2(4, &[0, 1])),
        ),
        Some(SHRED),
    )
    .unwrap();
    assert_eq!(
        assess_votor_certificate_threshold(&good, &map)
            .unwrap()
            .signing_stake,
        70
    );

    // Duplicate rank: 40 counted twice would claim 110/100.
    let mut forged = good.clone();
    forged.bitmap.as_mut().unwrap().primary_ranks = vec![0, 0, 1];
    forged.raw_bitmap = None;
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());

    // Overlapping primary/fallback (base3 kind): same rank twice.
    let mut forged = decode_votor_wire_message(
        &wire(VotorWireKind::SkipCert, None, Some(base3(4, &[0], &[1]))),
        Some(SHRED),
    )
    .unwrap();
    forged.bitmap.as_mut().unwrap().fallback_ranks = vec![0, 1];
    forged.raw_bitmap = None;
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());

    // Unsorted ranks, rank outside declared count, zero signers.
    for ranks in [vec![1, 0], vec![0, 4], vec![]] {
        let mut forged = good.clone();
        forged.bitmap.as_mut().unwrap().primary_ranks = ranks;
        forged.raw_bitmap = None;
        assert!(assess_votor_certificate_threshold(&forged, &map).is_err());
    }

    // Base2 carrying fallback ranks; base3 on a single-kind cert.
    let mut forged = good.clone();
    forged.bitmap.as_mut().unwrap().fallback_ranks = vec![2];
    forged.raw_bitmap = None;
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());
    let mut forged = good.clone();
    forged.bitmap.as_mut().unwrap().encoding = SignerBitmapEncoding::Base3;
    forged.raw_bitmap = None;
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());

    // Degenerate signature / block-id mismatch / raw-bitmap lie.
    let mut forged = good.clone();
    forged.signature = [0u8; BLS_SIGNATURE_WIRE_BYTES];
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());
    let mut forged = good.clone();
    forged.block_id = None;
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());
    let mut forged = good.clone();
    forged.block_id = Some([0u8; 32]);
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());
    let mut forged = good.clone();
    forged.raw_bitmap = Some(base2(4, &[0, 1, 2, 3])); // claims more
    assert!(assess_votor_certificate_threshold(&forged, &map).is_err());
}

#[test]
fn forged_assessment_fields_rejected_by_agreement() {
    let stakes = [40u64, 30, 20, 10];
    let fast = assess(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        base2(4, &[0, 1, 2]),
        &stakes,
    );
    // Primary/fallback counts that do not sum to signer_count.
    let mut forged = fast.clone();
    forged.fallback_signer_count = 1;
    assert!(assess_certificate_agreement(SLOT, &[forged]).is_err());
    // stake_needed lying about the shortfall.
    let mut forged = fast.clone();
    forged.stake_needed = 5;
    assert!(assess_certificate_agreement(SLOT, &[forged]).is_err());
    // Same signer set, inconsistent signing stake: order must
    // not decide the outcome; both orders are rejected.
    let mut inconsistent = fast.clone();
    inconsistent.signing_stake = 10;
    inconsistent.stake_needed = inconsistent.required_stake - 10;
    assert!(assess_certificate_agreement(SLOT, &[fast.clone(), inconsistent.clone()]).is_err());
    assert!(assess_certificate_agreement(SLOT, &[inconsistent, fast.clone()]).is_err());
    // Exact duplicate still ignored, decision unchanged.
    let report = assess_certificate_agreement(SLOT, &[fast.clone(), fast]).unwrap();
    assert_eq!(report.duplicate_certificates_ignored, 1);
    assert_eq!(
        report.outcome,
        CertificateAgreementOutcome::FastThresholdObserved { block_id: block(1) }
    );
}

// -----------------------------------------------------------------
// Duplicate / forged votes in the race model
// -----------------------------------------------------------------

fn snapshot(stakes: &[u64]) -> StakeSnapshot {
    StakeSnapshot::new(
        7,
        stakes
            .iter()
            .enumerate()
            .map(|(i, &stake)| StakeEntry {
                validator: sim_validator(i as u64 + 1),
                stake_lamports: stake,
            })
            .collect(),
    )
    .unwrap()
}

fn event(seq: u64, at_ms: u64, validator: u64, kind: AlpenglowVoteKind) -> TimedVoteEvent {
    TimedVoteEvent {
        seq,
        observed_at_ms: at_ms,
        vote: AlpenglowVote {
            validator: sim_validator(validator),
            slot: SLOT,
            kind,
            root: match kind {
                AlpenglowVoteKind::Skip | AlpenglowVoteKind::SkipFallback => None,
                _ => Some(block(1)),
            },
        },
    }
}

#[test]
fn duplicate_votes_never_double_count_toward_threshold() {
    // Validator 1 holds 40/100; replaying its notarize vote
    // many times must stay 40, never cross 60/80.
    let snap = snapshot(&[40, 30, 20, 10]);
    let events: Vec<TimedVoteEvent> = (0..10)
        .map(|i| event(i + 1, 10 + i, 1, AlpenglowVoteKind::Notarize))
        .collect();
    let report = run_certificate_race(&snap, SLOT, None, &events).unwrap();
    assert_eq!(report.outcome, CertificateRaceOutcome::Undecided);
    assert_eq!(report.duplicate_votes_ignored, 9);
    assert_eq!(report.root_tallies[0].notarize_stake, 40);

    // Duplicate seq is ambiguous trace order: refuse.
    let dup_seq = vec![
        event(1, 10, 1, AlpenglowVoteKind::Notarize),
        event(1, 20, 2, AlpenglowVoteKind::Notarize),
    ];
    assert!(run_certificate_race(&snap, SLOT, None, &dup_seq).is_err());

    // Forged vote from an unknown validator is quarantined.
    let forged = vec![
        event(1, 10, 99, AlpenglowVoteKind::Notarize),
        event(2, 20, 1, AlpenglowVoteKind::Notarize),
    ];
    let report = run_certificate_race(&snap, SLOT, None, &forged).unwrap();
    assert_eq!(report.invalid_votes_excluded, 1);
    assert_eq!(report.root_tallies[0].notarize_stake, 40);
}

// -----------------------------------------------------------------
// Finality agreement vs reference rules + BLS seam fail-closed
// -----------------------------------------------------------------

#[test]
fn agreement_outcomes_match_reference_rules() {
    let stakes = [40u64, 30, 20, 10];
    let met = |kind, block_id| assess(kind, block_id, base2(4, &[0, 1, 2]), &stakes); // 90%
    let notar = met(VotorWireKind::NotarCert, Some(block(1)));
    let finalize = met(VotorWireKind::FinalizeCert, None);
    let fast = met(VotorWireKind::FastFinalizeCert, Some(block(1)));
    let skip = met(VotorWireKind::SkipCert, None);
    let genesis = met(VotorWireKind::GenesisCert, Some(block(1)));
    let cases: Vec<(Vec<_>, CertificateAgreementOutcome)> = vec![
        (vec![], CertificateAgreementOutcome::Undecided),
        (
            vec![notar.clone()],
            CertificateAgreementOutcome::NotarizedOnly { block_id: block(1) },
        ),
        (
            vec![notar.clone(), finalize.clone()],
            CertificateAgreementOutcome::SlowThresholdObserved { block_id: block(1) },
        ),
        (
            vec![finalize.clone()],
            CertificateAgreementOutcome::FinalizeWithoutNotarization,
        ),
        (
            vec![fast.clone()],
            CertificateAgreementOutcome::FastThresholdObserved { block_id: block(1) },
        ),
        (
            vec![skip.clone()],
            CertificateAgreementOutcome::SkipThresholdObserved,
        ),
        (
            vec![genesis.clone()],
            CertificateAgreementOutcome::GenesisThresholdObserved { block_id: block(1) },
        ),
        (
            vec![fast.clone(), skip.clone()],
            CertificateAgreementOutcome::ConflictingCertificates,
        ),
        (
            vec![skip, finalize],
            CertificateAgreementOutcome::ConflictingCertificates,
        ),
    ];
    for (input, expected) in cases {
        let report = assess_certificate_agreement(SLOT, &input).unwrap();
        assert_eq!(report.outcome, expected);
        assert!(report.label.contains("no BLS certificate verified"));
    }
}

#[test]
fn bls_seam_fails_closed_for_every_certificate_kind() {
    assert_eq!(
        bls_gate_status(),
        BlsGateStatus::BlockedNoEstablishedLibrary
    );
    assert!(BLS_DEPENDENCY_DECISION.contains("never hand-roll"));
    assert!(
        BLS_GATE_CRITERIA
            .iter()
            .any(|c| c.contains("no hand-rolled"))
    );
    let stakes = [40u64, 30, 20, 10];
    let map = rank_map(&stakes);
    // Even a 100%-signer, threshold-met certificate of every
    // kind is blocked: arithmetic is not verification.
    for (kind, block_id) in [
        (VotorWireKind::FinalizeCert, None),
        (VotorWireKind::FastFinalizeCert, Some(block(1))),
        (VotorWireKind::NotarCert, Some(block(1))),
        (VotorWireKind::NotarFallbackCert, Some(block(1))),
        (VotorWireKind::SkipCert, None),
        (VotorWireKind::GenesisCert, Some(block(1))),
    ] {
        let bitmap = if kind.allows_base3_bitmap() {
            base3(4, &[0, 1], &[2, 3])
        } else {
            base2(4, &[0, 1, 2, 3])
        };
        let msg =
            decode_votor_wire_message(&wire(kind, block_id, Some(bitmap)), Some(SHRED)).unwrap();
        assert!(
            assess_votor_certificate_threshold(&msg, &map)
                .unwrap()
                .threshold_met_arithmetic_only
        );
        let err = require_votor_certificate_bls_verification(&msg, &map).unwrap_err();
        assert!(
            matches!(err, VoteObserveError::BlsVerificationBlocked(_)),
            "{kind:?} must fail closed on BLS, got {err:?}"
        );
    }
    // The shape-only gate likewise never verifies.
    let shape = BlsCertificateShape {
        slot: SLOT,
        root: Some(block(1)),
        kind: ObservedCertificateKind::FastFinalization,
        signer_count: 3,
        signer_bitmap: vec![0b0000_0111],
        aggregate_signature: signature().to_vec(),
    };
    assert!(matches!(
        require_bls_certificate_verification(&shape),
        Err(VoteObserveError::BlsVerificationBlocked(_))
    ));
}

// -----------------------------------------------------------------
// Wire decode: malformed/forged datagrams fail closed
// -----------------------------------------------------------------

#[test]
fn wire_decode_rejects_malformed_and_forged_datagrams() {
    let good = wire(
        VotorWireKind::NotarCert,
        Some(block(1)),
        Some(base2(4, &[0, 1])),
    );
    assert!(decode_votor_wire_message(&good, Some(SHRED)).is_ok());
    assert!(decode_votor_wire_message(&good, None).is_ok());

    let mut cases: Vec<Vec<u8>> = Vec::new();
    let mut v = good.clone();
    v[0] = 2; // unknown version
    cases.push(v);
    for tag in [0u8, 13, 255] {
        let mut v = good.clone();
        v[1] = tag; // kind tag outside 1..=12
        cases.push(v);
    }
    cases.push(good[..good.len() - 1].to_vec()); // truncated trailer
    cases.push(good[..20].to_vec()); // truncated mid-signature
    cases.push(Vec::new());
    let mut v = good.clone();
    v.push(0); // trailing byte
    cases.push(v);
    // Shred-version mismatch (trailer is last 2 bytes).
    let mut v = good.clone();
    let n = v.len();
    v[n - 2] ^= 0xFF;
    cases.push(v);
    // All-zero block id sentinel (bytes 10..42).
    let mut v = good.clone();
    v[10..42].fill(0);
    cases.push(v);
    // All-zero and infinity-shaped signature (bytes 42..234).
    let mut v = good.clone();
    v[42..234].fill(0);
    cases.push(v);
    let mut v = good.clone();
    v[42..234].fill(0);
    v[42] = 0xC0;
    cases.push(v);
    // Bitmap length lie: claims one byte more than present.
    let mut v = good.clone();
    v[234] += 1;
    cases.push(v);
    // Oversized datagram.
    cases.push(vec![1u8; 16_385]);
    for (i, case) in cases.iter().enumerate() {
        assert!(
            decode_votor_wire_message(case, Some(SHRED)).is_err(),
            "malformed case {i} must be rejected"
        );
    }

    // Bitmap-level forgeries inside an otherwise valid frame.
    let forged_bitmaps: Vec<Vec<u8>> = vec![
        vec![2, 4, 0, 0b0011],         // unknown bitmap version
        vec![0, 0, 0],                 // zero rank count
        vec![0, 4, 0],                 // payload too short
        vec![0, 4, 0, 0b0011, 0],      // payload too long
        vec![0, 4, 0, 0b0000],         // zero signers
        vec![0, 4, 0, 0b1000_0011],    // padding bit beyond rank 4
        vec![1, 4, 0, 243],            // base3 byte not ternary digits
        vec![1, 4, 0, 1 + 3u8.pow(4)], // base3 padding digit (also wrong kind)
    ];
    for (i, bitmap) in forged_bitmaps.into_iter().enumerate() {
        let msg = wire(VotorWireKind::NotarCert, Some(block(1)), Some(bitmap));
        assert!(
            decode_votor_wire_message(&msg, Some(SHRED)).is_err(),
            "forged bitmap {i} must be rejected"
        );
    }
    // Base3 padding digit on a kind that allows base3.
    let msg = wire(
        VotorWireKind::SkipCert,
        None,
        Some(vec![1, 4, 0, 1 + 3u8.pow(4)]),
    );
    assert!(decode_votor_wire_message(&msg, Some(SHRED)).is_err());
}

#[test]
fn vote_kinds_decode_but_never_assess_as_certificates() {
    let map = rank_map(&[40, 30, 20, 10]);
    for (kind, block_id) in [
        (VotorWireKind::NotarVote, Some(block(1))),
        (VotorWireKind::FinalizeVote, None),
        (VotorWireKind::SkipVote, None),
        (VotorWireKind::NotarFallbackVote, Some(block(1))),
        (VotorWireKind::SkipFallbackVote, None),
        (VotorWireKind::GenesisVote, Some(block(1))),
    ] {
        let msg = decode_votor_wire_message(&wire(kind, block_id, None), Some(SHRED)).unwrap();
        assert_eq!(msg.kind, kind);
        assert_eq!(msg.slot, SLOT);
        assert_eq!(msg.block_id, block_id);
        assert!(msg.bitmap.is_none() && msg.raw_bitmap.is_none());
        assert!(assess_votor_certificate_threshold(&msg, &map).is_err());
        assert!(require_votor_certificate_bls_verification(&msg, &map).is_err());
    }
    // Tag round-trip for every kind.
    for tag in 1..=12u8 {
        assert_eq!(VotorWireKind::from_tag(tag).unwrap().tag(), tag);
    }
    assert!(VotorWireKind::from_tag(0).is_none());
    assert!(VotorWireKind::from_tag(13).is_none());
}

// -----------------------------------------------------------------
// Rank map: duplicate/unsorted/forged maps fail closed
// -----------------------------------------------------------------

#[test]
fn forged_rank_maps_are_rejected() {
    let msg = decode_votor_wire_message(
        &wire(
            VotorWireKind::NotarCert,
            Some(block(1)),
            Some(base2(4, &[0, 1])),
        ),
        Some(SHRED),
    )
    .unwrap();
    let good = rank_map(&[40, 30, 20, 10]);
    assert!(assess_votor_certificate_threshold(&msg, &good).is_ok());
    // Cross-epoch bitmap: rank count != map length.
    assert!(assess_votor_certificate_threshold(&msg, &good[..3]).is_err());
    assert!(assess_votor_certificate_threshold(&msg, &[]).is_err());

    let mut dup_validator = good.clone();
    dup_validator[1].validator = dup_validator[0].validator;
    let mut dup_bls = good.clone();
    dup_bls[1].bls_pubkey = dup_bls[0].bls_pubkey;
    // Same BLS key at a non-adjacent rank, stakes still ordered.
    let mut dup_bls_far = good.clone();
    dup_bls_far[3].bls_pubkey = dup_bls_far[0].bls_pubkey;
    let mut unsorted = good.clone();
    unsorted.swap(0, 1); // stake ascending
    let mut zero_stake = good.clone();
    zero_stake[3].stake = 0;
    let mut zero_bls = good.clone();
    zero_bls[2].bls_pubkey = [0u8; 48];
    for (i, map) in [
        dup_validator,
        dup_bls,
        dup_bls_far,
        unsorted,
        zero_stake,
        zero_bls,
    ]
    .iter()
    .enumerate()
    {
        assert!(
            assess_votor_certificate_threshold(&msg, map).is_err(),
            "forged rank map {i} must be rejected"
        );
    }
    // Equal stakes: BLS pubkey must ascend with rank.
    let equal_ok = rank_map(&[25, 25, 25, 25]);
    assert!(assess_votor_certificate_threshold(&msg, &equal_ok).is_ok());
    let mut equal_bad = equal_ok.clone();
    equal_bad.swap(0, 1);
    assert!(assess_votor_certificate_threshold(&msg, &equal_bad).is_err());
}

#[test]
fn threshold_boundary_is_exact_ceil() {
    // Total 101: 60% requires ceil(60.6) = 61, not 60.
    let stakes = [60u64, 41];
    let below = assess(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2(2, &[0]),
        &stakes,
    );
    assert_eq!(below.required_stake, 61);
    assert_eq!(below.signing_stake, 60);
    assert!(!below.threshold_met_arithmetic_only);
    assert_eq!(below.stake_needed, 1);
    // Exactly at the required stake meets; one lamport of
    // total-stake rounding must not shift the boundary.
    let stakes = [61u64, 40];
    let at = assess(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2(2, &[0]),
        &stakes,
    );
    assert!(at.threshold_met_arithmetic_only);
    assert_eq!(at.stake_needed, 0);
}

// -----------------------------------------------------------------
// Forged assessment fields (agreement layer)
// -----------------------------------------------------------------

#[test]
fn forged_assessment_label_bool_and_fallback_rejected() {
    let stakes = [40u64, 30, 20, 10];
    let fast = assess(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        base2(4, &[0, 1, 2]),
        &stakes,
    );
    // Fallback signers claimed on a base2-only kind (counts
    // still sum, so only the kind check can catch it).
    let mut forged = fast.clone();
    forged.primary_signer_count = 2;
    forged.fallback_signer_count = 1;
    assert!(assess_certificate_agreement(SLOT, &[forged]).is_err());
    // Lying threshold-met boolean, both directions.
    let mut forged = fast.clone();
    forged.threshold_met_arithmetic_only = false;
    assert!(assess_certificate_agreement(SLOT, &[forged]).is_err());
    let below = assess(
        VotorWireKind::FastFinalizeCert,
        Some(block(1)),
        base2(4, &[3]),
        &stakes,
    );
    let mut forged = below;
    forged.threshold_met_arithmetic_only = true;
    assert!(assess_certificate_agreement(SLOT, &[forged]).is_err());
    // Forged verified-sounding label.
    let mut forged = fast.clone();
    forged.label = "BLS verified finality";
    assert!(assess_certificate_agreement(SLOT, &[forged]).is_err());
    // Wrong slot / mixed total stake / mixed shred version.
    assert!(assess_certificate_agreement(SLOT + 1, std::slice::from_ref(&fast)).is_err());
    let other_total = assess(
        VotorWireKind::NotarCert,
        Some(block(1)),
        base2(2, &[0, 1]),
        &[70, 40],
    );
    assert!(assess_certificate_agreement(SLOT, &[fast.clone(), other_total]).is_err());
    let mut other_shred = fast.clone();
    other_shred.shred_version = SHRED + 1;
    other_shred.signer_ranks = vec![0, 1, 3];
    assert!(assess_certificate_agreement(SLOT, &[fast, other_shred]).is_err());
}
