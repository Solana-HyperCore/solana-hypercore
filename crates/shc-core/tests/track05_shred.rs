//! Deshred/FEC/Merkle/leader-signature hardening,
//! duplicate/conflict adjudication. Synthetic signed FEC sets
//! only; no peer contacted, no Agave-compatibility claim.

use shc_core::auth::sign_message;
use shc_core::hash::sha256;
use shc_core::shred_ingest::*;

const VERSION: u16 = 42;
const LEADER_SEED: [u8; 32] = [7u8; 32];
const OTHER_SEED: [u8; 32] = [8u8; 32];

fn leader_key(seed: &[u8; 32]) -> [u8; 32] {
    sign_message(seed, b"probe").1
}

/// One synthetic signed 32 data + 32 coding FEC set, leaf order
/// data then coding. `last_in_slot` marks data index `fec + 31`.
#[allow(clippy::too_many_arguments)]
fn signed_fec_set(
    slot: u64,
    fec: u32,
    chained_root: [u8; 32],
    last_in_slot: bool,
    seed: &[u8; 32],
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
    let (signature, _) = sign_message(seed, &root);
    for shred in &mut shreds {
        shred[..64].copy_from_slice(&signature);
    }
    (shreds, root)
}

fn auth(ing: &mut ShredIngest, datagram: &[u8], now: u64) -> AuthIngestOutcome {
    ing.ingest_authenticated(
        datagram,
        &leader_key(&LEADER_SEED),
        Some(VERSION),
        ShredSource::Turbine,
        now,
    )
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

#[test]
fn recovered_position_arrival_converts_to_present_and_is_conflict_checked() {
    let mut ing = new_ing();
    for i in 0..32u32 {
        if i == 5 || i == 9 {
            continue;
        }
        ing.ingest(&plain(100, ShredKind::Data, i, i == 31), 1_000);
    }
    ing.ingest(&plain(100, ShredKind::Coding, 0, false), 1_001);
    // 32 present: indices 5 and 9 threshold-accounted.
    let out = ing.ingest(&plain(100, ShredKind::Coding, 1, false), 1_002);
    assert!(matches!(
        out,
        IngestOutcome::Accepted {
            recovered_now: 2,
            slot_complete: true,
            ..
        }
    ));
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::ReadyViaFecThreshold
    );
    // Real arrival of recovered index 5: outcome stays Duplicate
    // (already accounted) but accounting converts to present.
    assert_eq!(
        ing.ingest(&plain(100, ShredKind::Data, 5, false), 1_003),
        IngestOutcome::Duplicate
    );
    let status = ing.slot_status(100).unwrap();
    assert_eq!((status.data_present, status.data_recovered), (31, 1));
    assert!(status.complete);
    // Its digest is now recorded: a conflicting copy is caught.
    let mut conflicting = plain(100, ShredKind::Data, 5, false);
    conflicting.content_digest = [99u8; 32];
    assert_eq!(ing.ingest(&conflicting, 1_004), IngestOutcome::Conflict);
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted);
    assert!(!status.complete);
    assert_eq!(status.data_recovered, 0, "taint revokes threshold credit");
}

#[test]
fn authenticated_recovered_arrival_pins_and_reaches_ready() {
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, &LEADER_SEED, 3);
    for (leaf, shred) in set.iter().enumerate().take(32) {
        if leaf == 5 {
            continue;
        }
        assert!(matches!(
            auth(&mut ing, shred, 1_000),
            AuthIngestOutcome::Verified { .. }
        ));
    }
    assert!(matches!(
        auth(&mut ing, &set[32], 1_001),
        AuthIngestOutcome::Verified { .. }
    ));
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::ReadyViaFecThreshold);
    assert_eq!(r.data_recovered, 1);
    // The recovered shred itself arrives, leader-signed: verified
    // as Duplicate, converted to present, slot fully authenticated.
    match auth(&mut ing, &set[5], 1_002) {
        AuthIngestOutcome::Verified { outcome, .. } => {
            assert_eq!(outcome, IngestOutcome::Duplicate)
        }
        other => panic!("expected verified duplicate, got {other:?}"),
    }
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Ready);
    assert_eq!(
        (r.data_present, r.data_recovered, r.missing_count),
        (32, 0, 0)
    );
    assert!(r.fully_authenticated);
}

#[test]
fn authenticated_duplicate_metadata_unlocks_fec_recovery() {
    // Threshold reached while extent is unknown (plain copy of the
    // last shred lied about the flag); the authenticated duplicate
    // teaches the extent and must re-run FEC recovery, not leave
    // the slot stuck incomplete with everything present.
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, &LEADER_SEED, 3);
    let mut plain_last = plain(100, ShredKind::Data, 31, false);
    plain_last.content_digest = sha256(&set[31]);
    ing.ingest(&plain_last, 1_000);
    for pos in 0..31u32 {
        ing.ingest(&plain(100, ShredKind::Coding, pos, false), 1_001);
    }
    let status = ing.slot_status(100).unwrap();
    assert_eq!(status.data_recovered, 0, "extent unknown: nothing invented");
    assert!(!status.complete);
    match auth(&mut ing, &set[31], 1_002) {
        AuthIngestOutcome::Verified { outcome, .. } => {
            assert_eq!(outcome, IngestOutcome::Duplicate)
        }
        other => panic!("expected verified duplicate, got {other:?}"),
    }
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::ReadyViaFecThreshold);
    assert_eq!(r.data_recovered, 31);
    assert_eq!(r.missing_count, 0);
    assert!(!r.fully_authenticated, "plain credits keep provenance");
    assert_eq!(ing.metrics().slots_completed, 1);
}

#[test]
fn plain_shred_beyond_authenticated_extent_conflicts_without_taint() {
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, &LEADER_SEED, 3);
    assert!(matches!(
        auth(&mut ing, &set[31], 1_000),
        AuthIngestOutcome::Verified { .. }
    ));
    // Plain data and coding beyond the leader-signed extent.
    assert_eq!(
        ing.ingest(&plain(100, ShredKind::Data, 32, false), 1_001),
        IngestOutcome::Conflict
    );
    assert_eq!(
        ing.ingest(&plain(100, ShredKind::Coding, 32, false), 1_002),
        IngestOutcome::Conflict
    );
    let status = ing.slot_status(100).unwrap();
    assert!(!status.conflicted, "plain junk must not poison auth extent");
    assert_eq!(status.data_present, 1, "conflicting shreds credit nothing");
    assert_eq!(status.last_in_slot_index, Some(31));
}

#[test]
fn authenticated_shred_beyond_plain_extent_reopens_it() {
    let mut ing = new_ing();
    for i in 0..4u32 {
        ing.ingest(&plain(100, ShredKind::Data, i, i == 3), 1_000);
    }
    assert!(ing.slot_status(100).unwrap().complete);
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, &LEADER_SEED, 3);
    // Leader-signed data at index 10 disproves the plain extent.
    assert!(matches!(
        auth(&mut ing, &set[10], 1_001),
        AuthIngestOutcome::Verified { .. }
    ));
    let status = ing.slot_status(100).unwrap();
    assert_eq!(status.last_in_slot_index, None);
    assert!(!status.complete);
    assert!(!status.conflicted);
    assert!(matches!(
        auth(&mut ing, &set[31], 1_002),
        AuthIngestOutcome::Verified { .. }
    ));
    assert_eq!(ing.slot_status(100).unwrap().last_in_slot_index, Some(31));
}

#[test]
fn plain_truncation_claim_against_authenticated_data_ignored() {
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, &LEADER_SEED, 3);
    assert!(matches!(
        auth(&mut ing, &set[10], 1_000),
        AuthIngestOutcome::Verified { .. }
    ));
    // Plain last claim at 5, below leader-signed data at 10.
    ing.ingest(&plain(100, ShredKind::Data, 5, true), 1_001);
    let status = ing.slot_status(100).unwrap();
    assert_eq!(
        status.last_in_slot_index, None,
        "extent not truncated by plain claim"
    );
    assert!(!status.conflicted);
    assert!(matches!(
        auth(&mut ing, &set[31], 1_002),
        AuthIngestOutcome::Verified { .. }
    ));
    assert_eq!(ing.slot_status(100).unwrap().last_in_slot_index, Some(31));
}

#[test]
fn authenticated_beyond_authenticated_extent_is_equivocation() {
    let mut ing = new_ing();
    let (set0, root0) = signed_fec_set(100, 0, [9u8; 32], true, &LEADER_SEED, 3);
    assert!(matches!(
        auth(&mut ing, &set0[31], 1_000),
        AuthIngestOutcome::Verified { .. }
    ));
    // Same leader signs a second FEC set past its own last index.
    let (set1, _root1) = signed_fec_set(100, 32, root0, true, &LEADER_SEED, 4);
    assert_eq!(
        auth(&mut ing, &set1[0], 1_001),
        AuthIngestOutcome::Rejected(AuthReject::Accounting(IngestOutcome::Conflict))
    );
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted);
    assert!(!status.complete);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Conflicted
    );
}

#[test]
fn leader_equivocation_root_mismatch_conflicts_slot() {
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, &LEADER_SEED, 3);
    assert!(matches!(
        auth(&mut ing, &set[0], 1_000),
        AuthIngestOutcome::Verified { .. }
    ));
    // Same leader, same FEC set, different signed root.
    let (fork, _fork_root) = signed_fec_set(100, 0, [9u8; 32], true, &LEADER_SEED, 99);
    assert_eq!(
        auth(&mut ing, &fork[1], 1_001),
        AuthIngestOutcome::Rejected(AuthReject::FecMerkleRootMismatch { fec_set_index: 0 })
    );
    let status = ing.slot_status(100).unwrap();
    assert!(
        status.conflicted,
        "equivocation evidence must flag the slot"
    );
    assert!(!status.complete);
    // Further authenticated shreds are refused into a conflicted slot.
    assert_eq!(
        auth(&mut ing, &set[2], 1_002),
        AuthIngestOutcome::Rejected(AuthReject::SlotConflicted)
    );
}

#[test]
fn chain_link_mismatch_conflicts_slot() {
    let mut ing = new_ing();
    let (set0, _root0) = signed_fec_set(100, 0, [9u8; 32], false, &LEADER_SEED, 3);
    assert!(matches!(
        auth(&mut ing, &set0[0], 1_000),
        AuthIngestOutcome::Verified { .. }
    ));
    let (set1, _root1) = signed_fec_set(100, 32, [7u8; 32], true, &LEADER_SEED, 4);
    assert_eq!(
        auth(&mut ing, &set1[0], 1_001),
        AuthIngestOutcome::Rejected(AuthReject::ChainLinkMismatch { fec_set_index: 32 })
    );
    assert!(ing.slot_status(100).unwrap().conflicted);
}

#[test]
fn merkle_proof_signature_and_leader_tampering_rejected() {
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, &LEADER_SEED, 3);
    // Tampered Merkle proof byte: reconstructed root changes.
    let mut bad_proof = set[0].clone();
    bad_proof[1083] ^= 0xff;
    assert_eq!(
        auth(&mut ing, &bad_proof, 1_000),
        AuthIngestOutcome::Rejected(AuthReject::BadLeaderSignature)
    );
    // Tampered chained root: also part of the leaf.
    let mut bad_chain = set[0].clone();
    bad_chain[1083 - 32] ^= 0xff;
    assert_eq!(
        auth(&mut ing, &bad_chain, 1_001),
        AuthIngestOutcome::Rejected(AuthReject::BadLeaderSignature)
    );
    // Tampered leader signature.
    let mut bad_sig = set[0].clone();
    bad_sig[0] ^= 0xff;
    assert_eq!(
        auth(&mut ing, &bad_sig, 1_002),
        AuthIngestOutcome::Rejected(AuthReject::BadLeaderSignature)
    );
    // Genuine shred, wrong scheduled leader.
    assert_eq!(
        ing.ingest_authenticated(
            &set[0],
            &leader_key(&OTHER_SEED),
            Some(VERSION),
            ShredSource::Turbine,
            1_003,
        ),
        AuthIngestOutcome::Rejected(AuthReject::BadLeaderSignature)
    );
    assert!(ing.slot_status(100).is_none(), "rejections credit nothing");
    assert_eq!(ing.metrics().auth_rejected_signature, 4);
    // Exact duplicate of a verified shred stays verified-duplicate.
    assert!(matches!(
        auth(&mut ing, &set[0], 1_004),
        AuthIngestOutcome::Verified { .. }
    ));
    match auth(&mut ing, &set[0], 1_005) {
        AuthIngestOutcome::Verified { outcome, .. } => {
            assert_eq!(outcome, IngestOutcome::Duplicate)
        }
        other => panic!("expected verified duplicate, got {other:?}"),
    }
    assert_eq!(ing.slot_status(100).unwrap().data_present, 1);
}
