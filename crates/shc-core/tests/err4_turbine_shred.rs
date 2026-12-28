//! (Verified Turbine part A): verified-first
//! shred admission hardening regressions for `shred_ingest`.
//!
//! Gaps closed:
//! 1. Authenticated ingest credited leader-signed FEC sets that
//!    break the size/padding rule `validate_canonical_fec_set`
//!    enforces over a whole set (non-minimum data shred after
//!    padding started; padded final data shred not data-complete).
//!    Such a slot could read complete / deshred-Ready /
//!    fully-authenticated. Now checked incrementally, in any
//!    arrival order, before credit, and the slot is conflicted.
//! 2. `decide_retransmit` forwarded on a dedup entry alone; dedup
//!    outlives its slot (eviction/purge), so a stale entry could
//!    forward a shred for a slot no longer held. Now the tracked
//!    slot's authenticated mask must also hold the position.
//!
//! Synthetic signed FEC sets only; no peer contacted, no keys
//! beyond a fixed test seed, no Agave-compatibility or
//! Devnet-join claim.

use shc_core::auth::sign_message;
use shc_core::hash::sha256;
use shc_core::shred_ingest::*;

const VERSION: u16 = 42;
const LEADER_SEED: [u8; 32] = [7u8; 32];
const MAX_SIZE: u16 = 1051; // chained data shred: 88 + 963 payload
const MIN_SIZE: u16 = 88;

fn leader_key() -> [u8; 32] {
    sign_message(&LEADER_SEED, b"probe").1
}

/// One synthetic signed 32 data + 32 coding FEC set (leaf order
/// data then coding) with caller-chosen data `sizes`/`flags`.
fn signed_fec_set(
    slot: u64,
    fec: u32,
    chained_root: [u8; 32],
    sizes: [u16; 32],
    flags: [u8; 32],
    payload_tag: u8,
) -> Vec<Vec<u8>> {
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    for i in 0..32u32 {
        let mut d: Vec<u8> = (0..1203)
            .map(|j| ((j * 7 + usize::from(payload_tag)) % 256) as u8)
            .collect();
        d[64] = 0x96;
        d[65..73].copy_from_slice(&slot.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + i).to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&fec.to_le_bytes());
        d[83..85].copy_from_slice(&1u16.to_le_bytes()); // parent_offset
        d[85] = flags[i as usize];
        d[86..88].copy_from_slice(&sizes[i as usize].to_le_bytes());
        shreds.push(d);
    }
    for pos in 0..32u32 {
        let mut d: Vec<u8> = (0..1228)
            .map(|j| ((j * 5 + usize::from(payload_tag)) % 256) as u8)
            .collect();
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
        shred[proof_start - 32..proof_start].copy_from_slice(&chained_root);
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
    let (signature, _) = sign_message(&LEADER_SEED, &root);
    for shred in &mut shreds {
        shred[..64].copy_from_slice(&signature);
    }
    shreds
}

fn auth(ing: &mut ShredIngest, datagram: &[u8], now: u64) -> AuthIngestOutcome {
    ing.ingest_authenticated(
        datagram,
        &leader_key(),
        Some(VERSION),
        ShredSource::Turbine,
        now,
    )
}

fn new_ing() -> ShredIngest {
    ShredIngest::new(ShredIngestConfig::default()).unwrap()
}

/// Sizes with padding starting at position 5 (500 < max), then a
/// non-minimum shred at position 6: padding-inconsistent set.
fn inconsistent_sizes() -> [u16; 32] {
    let mut sizes = [MAX_SIZE; 32];
    sizes[5] = 500;
    sizes
}

#[test]
fn padding_then_non_minimum_data_shred_rejected_and_slot_conflicted() {
    let mut ing = new_ing();
    let set = signed_fec_set(100, 0, [9u8; 32], inconsistent_sizes(), [0; 32], 3);
    for shred in &set[..=5] {
        assert!(matches!(
            auth(&mut ing, shred, 1_000),
            AuthIngestOutcome::Verified { .. }
        ));
    }
    // Position 6 is maximum-size after padding started at 5.
    assert_eq!(
        auth(&mut ing, &set[6], 1_001),
        AuthIngestOutcome::Rejected(AuthReject::FecPaddingInconsistent { fec_set_index: 0 })
    );
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted);
    assert!(!status.complete);
    assert_eq!(status.data_present, 6, "rejected shred credited nothing");
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Conflicted
    );
    assert_eq!(ing.metrics().auth_rejected_chain, 1);
    // Authenticated equivocation is permanent for the tracked slot.
    assert_eq!(
        auth(&mut ing, &set[7], 1_002),
        AuthIngestOutcome::Rejected(AuthReject::FecPaddingInconsistent { fec_set_index: 0 }),
        "set[7] is itself non-minimum after padding, so the specific reason wins"
    );
}

#[test]
fn padding_inconsistency_detected_out_of_order() {
    // Non-minimum position 6 arrives first (consistent alone);
    // the earlier padded position 5 arriving second must still
    // be refused: the rule is over index order, not arrival order.
    let mut ing = new_ing();
    let set = signed_fec_set(100, 0, [9u8; 32], inconsistent_sizes(), [0; 32], 3);
    assert!(matches!(
        auth(&mut ing, &set[6], 1_000),
        AuthIngestOutcome::Verified { .. }
    ));
    assert_eq!(
        auth(&mut ing, &set[5], 1_001),
        AuthIngestOutcome::Rejected(AuthReject::FecPaddingInconsistent { fec_set_index: 0 })
    );
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted);
    assert_eq!(status.data_present, 1);
}

#[test]
fn padded_final_data_shred_without_data_complete_rejected() {
    // Final data shred is minimum-size (padding) but carries no
    // data-complete flag: inconsistent on its own, refused before
    // it can create slot state.
    let mut ing = new_ing();
    let mut sizes = [MAX_SIZE; 32];
    sizes[31] = MIN_SIZE;
    let set = signed_fec_set(100, 0, [9u8; 32], sizes, [0; 32], 3);
    assert_eq!(
        auth(&mut ing, &set[31], 1_000),
        AuthIngestOutcome::Rejected(AuthReject::FecPaddingInconsistent { fec_set_index: 0 })
    );
    assert!(ing.slot_status(100).is_none(), "no slot state credited");

    // Same verdict when earlier maximum-size shreds are tracked.
    let mut ing = new_ing();
    assert!(matches!(
        auth(&mut ing, &set[0], 1_000),
        AuthIngestOutcome::Verified { .. }
    ));
    assert_eq!(
        auth(&mut ing, &set[31], 1_001),
        AuthIngestOutcome::Rejected(AuthReject::FecPaddingInconsistent { fec_set_index: 0 })
    );
    assert!(ing.slot_status(100).unwrap().conflicted);
}

#[test]
fn correctly_padded_set_admitted_complete_and_fully_authenticated() {
    // Padding starts at 30, final shred minimum-size and
    // last-in-slot (0xc0 includes data-complete): valid set.
    let mut ing = new_ing();
    let mut sizes = [MAX_SIZE; 32];
    sizes[30] = 500;
    sizes[31] = MIN_SIZE;
    let mut flags = [0u8; 32];
    flags[31] = 0xc0;
    let set = signed_fec_set(100, 0, [9u8; 32], sizes, flags, 3);
    for shred in &set[..32] {
        assert!(matches!(
            auth(&mut ing, shred, 1_000),
            AuthIngestOutcome::Verified { .. }
        ));
    }
    // Exact re-presentation of the padded shred stays Duplicate.
    match auth(&mut ing, &set[30], 1_001) {
        AuthIngestOutcome::Verified { outcome, .. } => {
            assert_eq!(outcome, IngestOutcome::Duplicate)
        }
        other => panic!("expected verified duplicate, got {other:?}"),
    }
    let readiness = ing.deshred_readiness(100).unwrap();
    assert_eq!(readiness.state, DeshredState::Ready);
    assert!(readiness.fully_authenticated);
    assert!(ing.slot_status(100).unwrap().complete);
}

#[test]
fn unverified_padding_claim_records_nothing() {
    // A padded shred with a broken leader signature is refused
    // for signature reasons and must not constrain later
    // admission: the genuine non-minimum next shred still passes.
    let mut ing = new_ing();
    let set = signed_fec_set(100, 0, [9u8; 32], inconsistent_sizes(), [0; 32], 3);
    let mut forged = set[5].clone();
    forged[0] ^= 0xff; // break the leader signature only
    assert_eq!(
        auth(&mut ing, &forged, 1_000),
        AuthIngestOutcome::Rejected(AuthReject::BadLeaderSignature)
    );
    assert!(ing.slot_status(100).is_none());
    assert!(matches!(
        auth(&mut ing, &set[6], 1_001),
        AuthIngestOutcome::Verified { .. }
    ));
    assert!(!ing.slot_status(100).unwrap().conflicted);
}

#[test]
fn signed_duplicate_disputing_plain_records_padding() {
    // Plain junk at position 5, then the signed padded copy
    // disputes it (Duplicate outcome, plain taint). Its signed
    // size is recorded, so the signed non-minimum position 6 is
    // then padding-inconsistent and conflicts the slot.
    let mut ing = new_ing();
    let set = signed_fec_set(100, 0, [9u8; 32], inconsistent_sizes(), [0; 32], 3);
    let plain = IngestShred {
        slot: 100,
        kind: ShredKind::Data,
        index: 5,
        fec_set_index: 0,
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: 100,
        content_digest: [0xee; 32],
        source: ShredSource::Turbine,
    };
    assert!(matches!(
        ing.ingest(&plain, 1_000),
        IngestOutcome::Accepted { .. }
    ));
    match auth(&mut ing, &set[5], 1_001) {
        AuthIngestOutcome::Verified { outcome, .. } => {
            assert_eq!(outcome, IngestOutcome::Duplicate)
        }
        other => panic!("expected verified duplicate, got {other:?}"),
    }
    assert_eq!(
        auth(&mut ing, &set[6], 1_002),
        AuthIngestOutcome::Rejected(AuthReject::FecPaddingInconsistent { fec_set_index: 0 })
    );
    assert!(ing.slot_status(100).unwrap().conflicted);
}

#[test]
fn retransmit_requires_tracked_authenticated_position_not_stale_dedup() {
    let mut ing = new_ing();
    let mut flags = [0u8; 32];
    flags[31] = 0xc0;
    let set = signed_fec_set(100, 0, [9u8; 32], [MAX_SIZE; 32], flags, 3);
    let shred_meta = |index: u32| IngestShred {
        slot: 100,
        kind: ShredKind::Data,
        index,
        fec_set_index: 0,
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: 1203,
        // Chained variant: signed region is the whole datagram.
        content_digest: sha256(&set[index as usize]),
        source: ShredSource::Turbine,
    };
    let accepted = IngestOutcome::Accepted {
        recovered_now: 0,
        slot_complete: false,
        repair_fulfilled: false,
    };
    for index in [0u32, 1] {
        assert!(matches!(
            auth(&mut ing, &set[index as usize], 1_000),
            AuthIngestOutcome::Verified { .. }
        ));
    }
    // Tracked + authenticated: forwards.
    assert!(matches!(
        ing.decide_retransmit(&shred_meta(0), &accepted, 1_001),
        RetransmitDecision::Forward { .. }
    ));
    // Invalid FEC placement for the same identity suppresses
    // (and must not panic on position arithmetic).
    let mut misplaced = shred_meta(1);
    misplaced.fec_set_index = 32;
    assert_eq!(
        ing.decide_retransmit(&misplaced, &accepted, 1_002),
        RetransmitDecision::SuppressSource
    );
    // Slot purged: dedup entry for index 1 outlives it, but the
    // shred must no longer forward on stale memory.
    assert_eq!(ing.purge_stale_slots(10_000, 1_000), 1);
    assert!(ing.slot_status(100).is_none());
    assert_eq!(
        ing.decide_retransmit(&shred_meta(1), &accepted, 10_001),
        RetransmitDecision::SuppressSource
    );
    assert_eq!(ing.metrics().retransmitted, 1);
}

#[test]
fn plain_index_and_fec_bounds_fail_closed_without_slot_state() {
    let mut ing = new_ing();
    let base = IngestShred {
        slot: 100,
        kind: ShredKind::Data,
        index: 0,
        fec_set_index: 0,
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: 100,
        content_digest: [1u8; 32],
        source: ShredSource::Turbine,
    };
    let cases = [
        (
            IngestShred {
                index: MAX_SHREDS_PER_SLOT,
                fec_set_index: MAX_SHREDS_PER_SLOT - 32,
                ..base
            },
            InvalidShred::IndexOutOfRange,
        ),
        (
            IngestShred {
                index: 33,
                fec_set_index: 16,
                ..base
            },
            InvalidShred::FecSetIndexNotMultipleOf32,
        ),
        (
            IngestShred {
                index: 32,
                fec_set_index: 0,
                ..base
            },
            InvalidShred::IndexOutsideFecSet,
        ),
        (
            IngestShred {
                kind: ShredKind::Coding,
                parent_offset: Some(1),
                ..base
            },
            InvalidShred::ParentOffsetOnCodingShred,
        ),
        (
            IngestShred {
                kind: ShredKind::Coding,
                parent_offset: None,
                last_in_slot: true,
                ..base
            },
            InvalidShred::LastInSlotOnCodingShred,
        ),
        (
            IngestShred {
                parent_offset: Some(0),
                ..base
            },
            InvalidShred::ParentOffsetZero,
        ),
        (
            IngestShred {
                slot: 3,
                parent_offset: Some(4),
                ..base
            },
            InvalidShred::ParentOffsetBeyondSlot,
        ),
    ];
    for (shred, reason) in cases {
        assert_eq!(ing.ingest(&shred, 1_000), IngestOutcome::Invalid(reason));
    }
    assert!(ing.slot_status(100).is_none());
    assert_eq!(ing.metrics().invalid, 7);
    assert_eq!(ing.metrics().accepted, 0);
}
