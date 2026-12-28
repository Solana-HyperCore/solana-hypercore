//! Deshred/FEC/equivocation hardening.
//!
//! Focus: unauthenticated ("plain") conflict taint must neither
//! permanently block a leader-signed slot nor be cleared by
//! anything short of leader-signed evidence adjudicating the full
//! deshred; authenticated equivocation must never clear. Synthetic
//! signed FEC sets only; no peer contacted, no Agave-compatibility
//! claim, no mainnet.

use shc_core::auth::sign_message;
use shc_core::hash::sha256;
use shc_core::shred_ingest::*;

const VERSION: u16 = 42;
const LEADER_SEED: [u8; 32] = [7u8; 32];

fn leader_key() -> [u8; 32] {
    sign_message(&LEADER_SEED, b"probe").1
}

/// One synthetic signed 32 data + 32 coding FEC set, leaf order
/// data then coding. `last_in_slot` marks data index `fec + 31`;
/// parent offset is 1.
fn signed_fec_set(
    slot: u64,
    fec: u32,
    chained_root: [u8; 32],
    last_in_slot: bool,
    payload_tag: u8,
) -> (Vec<Vec<u8>>, [u8; 32]) {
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
        d[83..85].copy_from_slice(&1u16.to_le_bytes());
        d[85] = if i == 31 && last_in_slot { 0xc0 } else { 0 };
        d[86..88].copy_from_slice(&1051u16.to_le_bytes());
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
    (shreds, root)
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

fn auth_ok(ing: &mut ShredIngest, datagram: &[u8], now: u64) -> IngestOutcome {
    match auth(ing, datagram, now) {
        AuthIngestOutcome::Verified { outcome, .. } => outcome,
        other => panic!("expected verified, got {other:?}"),
    }
}

fn plain(slot: u64, kind: ShredKind, index: u32, last: bool) -> IngestShred {
    IngestShred {
        slot,
        kind,
        index,
        fec_set_index: index / 32 * 32,
        parent_offset: (kind == ShredKind::Data).then_some(1),
        last_in_slot: last,
        payload_len: 100,
        content_digest: [index as u8; 32],
        source: ShredSource::Turbine,
    }
}

fn new_ing() -> ShredIngest {
    ShredIngest::new(ShredIngestConfig::default()).unwrap()
}

/// Plain-complete slot 100 (data 0..=3), then a plain conflicting
/// copy of index 0: slot is plain-tainted and no longer complete.
fn plain_tainted_ing() -> ShredIngest {
    let mut ing = new_ing();
    for i in 0..4u32 {
        ing.ingest(&plain(100, ShredKind::Data, i, i == 3), 1_000);
    }
    assert!(ing.slot_status(100).unwrap().complete);
    let mut conflicting = plain(100, ShredKind::Data, 0, false);
    conflicting.content_digest = [99u8; 32];
    assert_eq!(ing.ingest(&conflicting, 1_001), IngestOutcome::Conflict);
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted && !status.complete);
    ing
}

#[test]
fn plain_taint_clears_only_on_authenticated_fec_adjudication() {
    let mut ing = plain_tainted_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 3);
    // Leader-signed extent/parent first, then every data shred
    // except index 5. Authenticated present = 31 < threshold 32.
    auth_ok(&mut ing, &set[31], 1_002);
    for (leaf, shred) in set.iter().enumerate().take(31) {
        if leaf != 5 {
            auth_ok(&mut ing, shred, 1_003);
        }
    }
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(
        r.state,
        DeshredState::Conflicted,
        "31 auth shreds do not adjudicate"
    );
    assert_eq!(r.data_recovered, 0);
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        0
    );

    // A plain coding shred crosses the raw 32-present threshold,
    // but plain evidence cannot adjudicate plain taint: still
    // conflicted, no FEC credit.
    ing.ingest(&plain(100, ShredKind::Coding, 0, false), 1_004);
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Conflicted);
    assert_eq!(r.data_recovered, 0, "taint revokes threshold credit");
    assert!(!ing.slot_status(100).unwrap().complete);

    // The leader-signed copy of that coding shred overrides the
    // plain one: authenticated threshold reached (31 data + 1
    // coding), taint clears, index 5 is threshold-accounted.
    assert_eq!(auth_ok(&mut ing, &set[32], 1_005), IngestOutcome::Duplicate);
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::ReadyViaFecThreshold);
    assert_eq!(
        (r.data_present, r.data_recovered, r.missing_count),
        (31, 1, 0)
    );
    assert!(!r.fully_authenticated, "plain credits keep provenance");
    let status = ing.slot_status(100).unwrap();
    assert!(status.complete && !status.conflicted);
    assert_eq!(ing.snapshot().complete_slots, 1);
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        1
    );
    assert_eq!(ing.metrics().recovered_fec, 1);
}

#[test]
fn plain_only_present_data_blocks_taint_clearing_despite_auth_threshold() {
    // Index 5 is credited plain-only and is the disputed shred.
    let mut ing = new_ing();
    ing.ingest(&plain(100, ShredKind::Data, 5, false), 1_000);
    let mut conflicting = plain(100, ShredKind::Data, 5, false);
    conflicting.content_digest = [99u8; 32];
    assert_eq!(ing.ingest(&conflicting, 1_001), IngestOutcome::Conflict);

    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 3);
    for (leaf, shred) in set.iter().enumerate().take(32) {
        if leaf != 5 {
            auth_ok(&mut ing, shred, 1_002);
        }
    }
    // Authenticated threshold is met (31 data + 2 coding), extent
    // and parent are leader-signed, anchor pinned — but deshred
    // would join the plain-only bytes at index 5, so no clearing.
    auth_ok(&mut ing, &set[32], 1_003);
    auth_ok(&mut ing, &set[33], 1_004);
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Conflicted);
    assert_eq!(r.data_present, 32);
    assert!(!ing.slot_status(100).unwrap().complete);
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        0
    );

    // Leader-signed copy of index 5 adjudicates the dispute.
    assert_eq!(auth_ok(&mut ing, &set[5], 1_005), IngestOutcome::Duplicate);
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Ready);
    assert_eq!((r.data_present, r.data_recovered), (32, 0));
    assert!(ing.slot_status(100).unwrap().complete);
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        1
    );
}

#[test]
fn expect_slot_parent_taint_clears_and_can_be_fully_authenticated() {
    let mut ing = new_ing();
    assert!(ing.expect_slot(100, Some(98), 1_000));
    assert!(ing.expect_slot(100, Some(99), 1_000));
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Conflicted,
        "disagreeing plain parent claims taint the wanted slot"
    );
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 3);
    for shred in set.iter().take(31) {
        auth_ok(&mut ing, shred, 1_001);
    }
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Conflicted,
        "extent not yet leader-signed: no clearing"
    );
    // Final leader-signed shred completes the adjudication; the
    // reported outcome must reflect the completion it caused.
    let outcome = auth_ok(&mut ing, &set[31], 1_002);
    assert!(
        matches!(
            outcome,
            IngestOutcome::Accepted {
                slot_complete: true,
                ..
            }
        ),
        "outcome understates adjudicated completion: {outcome:?}"
    );
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Ready);
    assert_eq!(r.parent_slot, Some(99));
    assert!(r.fully_authenticated, "no plain credit ever existed");
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        1
    );
    assert_eq!(ing.metrics().slots_completed, 1);
}

#[test]
fn multi_fec_taint_clears_only_when_every_set_adjudicated() {
    let mut ing = plain_tainted_ing();
    let (set0, root0) = signed_fec_set(100, 0, [9u8; 32], false, 3);
    let (set1, _root1) = signed_fec_set(100, 32, root0, true, 4);
    for shred in set0.iter().take(32) {
        auth_ok(&mut ing, shred, 1_002);
    }
    // Second set: every data shred except index 40, last = 63.
    for (leaf, shred) in set1.iter().enumerate().take(32) {
        if leaf != 8 {
            auth_ok(&mut ing, shred, 1_003);
        }
    }
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(
        r.state,
        DeshredState::Conflicted,
        "set 32 not yet adjudicated"
    );
    assert_eq!(r.data_recovered, 0);
    // One authenticated coding shred of set 32 reaches its
    // authenticated threshold; both sets now adjudicate.
    let outcome = auth_ok(&mut ing, &set1[32], 1_004);
    assert!(
        matches!(
            outcome,
            IngestOutcome::Accepted {
                recovered_now: 1,
                slot_complete: true,
                ..
            }
        ),
        "clearing must fold FEC credit into the outcome: {outcome:?}"
    );
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::ReadyViaFecThreshold);
    assert_eq!(
        (r.data_present, r.data_recovered, r.missing_count),
        (63, 1, 0)
    );
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        1
    );
}

#[test]
fn authenticated_equivocation_is_never_cleared() {
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 3);
    auth_ok(&mut ing, &set[0], 1_000);
    // Same leader signs a different root for the same FEC set.
    let (fork, _fork_root) = signed_fec_set(100, 0, [9u8; 32], true, 99);
    assert_eq!(
        auth(&mut ing, &fork[1], 1_001),
        AuthIngestOutcome::Rejected(AuthReject::FecMerkleRootMismatch { fec_set_index: 0 })
    );
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Conflicted
    );
    // The genuine remainder cannot rehabilitate the slot.
    for shred in set.iter().skip(1).take(31) {
        assert_eq!(
            auth(&mut ing, shred, 1_002),
            AuthIngestOutcome::Rejected(AuthReject::SlotConflicted)
        );
    }
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted && !status.complete);
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        0
    );
    assert_eq!(ing.snapshot().complete_slots, 0);
}

#[test]
fn plain_junk_after_authenticated_completion_cannot_revoke_it() {
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 3);
    for shred in set.iter().take(32) {
        auth_ok(&mut ing, shred, 1_000);
    }
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Ready
    );
    assert!(ing.deshred_readiness(100).unwrap().fully_authenticated);

    // Plain-only extra coding shred, then a plain conflicting copy
    // of it: a dispute entirely outside the authenticated deshred
    // must not revoke completeness.
    ing.ingest(&plain(100, ShredKind::Coding, 0, false), 1_001);
    let mut conflicting = plain(100, ShredKind::Coding, 0, false);
    conflicting.content_digest = [99u8; 32];
    assert_eq!(ing.ingest(&conflicting, 1_002), IngestOutcome::Conflict);
    let status = ing.slot_status(100).unwrap();
    assert!(status.complete && !status.conflicted);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Ready
    );
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        0
    );
}

#[test]
fn plain_taint_blocks_neither_repair_credit_nor_retransmit_of_signed_shred() {
    let mut ing = new_ing();
    assert!(ing.register_peer([1u8; 32], 1_000));
    ing.set_root(99);
    // Plain extent 1 with index 0 missing, then plain taint.
    ing.ingest(&plain(100, ShredKind::Data, 1, true), 1_000);
    let mut conflicting = plain(100, ShredKind::Data, 1, true);
    conflicting.content_digest = [99u8; 32];
    assert_eq!(ing.ingest(&conflicting, 1_001), IngestOutcome::Conflict);
    let planned = ing.plan_repairs(1_002, 10);
    assert_eq!(planned.len(), 1);
    assert_eq!(
        planned[0].key,
        RepairKey::WindowIndex {
            slot: 100,
            index: 0
        }
    );

    // Leader-signed index 0 fulfils the repair and forwards,
    // even though the slot is still plain-tainted (extent is not
    // yet leader-signed, so the taint itself remains).
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 3);
    let outcome = auth_ok(&mut ing, &set[0], 1_003);
    assert!(
        matches!(
            outcome,
            IngestOutcome::Accepted {
                repair_fulfilled: true,
                ..
            }
        ),
        "plain taint denied repair credit: {outcome:?}"
    );
    assert!(ing.outstanding().is_empty());
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Conflicted
    );
    let shred = IngestShred {
        slot: 100,
        kind: ShredKind::Data,
        index: 0,
        fec_set_index: 0,
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: set[0].len() as u32,
        content_digest: sha256(&set[0]),
        source: ShredSource::Turbine,
    };
    assert_eq!(
        ing.decide_retransmit(&shred, &outcome, 1_004),
        RetransmitDecision::Forward {
            max_children: TURBINE_DATA_PLANE_FANOUT
        },
        "plain taint suppressed Turbine forwarding of a signed shred"
    );
}
