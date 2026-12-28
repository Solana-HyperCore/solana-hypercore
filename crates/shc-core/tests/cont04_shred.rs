//! Deshred security regressions for
//! `shred_ingest`.
//!
//! Core bug: a leader-signed shred whose digest differed from the
//! plain first copy at the same position used to "override" it
//! silently — a plain-complete slot stayed complete /
//! deshred-Ready in the window between the disputing signed copy
//! (which proves the credited plain bytes are not the leader's)
//! and full signed adjudication. Related: extent/parent disproof
//! on dedup hits, dedup entries outliving their slot, and
//! `fully_authenticated` staying true on a conflicted slot.
//!
//! Synthetic signed FEC sets only; no peer contacted, no
//! Agave-compatibility or Devnet-join claim.

use shc_core::auth::sign_message;
use shc_core::hash::sha256;
use shc_core::shred_ingest::*;

const VERSION: u16 = 42;
const LEADER_SEED: [u8; 32] = [7u8; 32];

fn leader_key() -> [u8; 32] {
    sign_message(&LEADER_SEED, b"probe").1
}

/// One synthetic signed 32 data + 32 coding FEC set, leaf order
/// data then coding. `last_in_slot` marks data index `fec + 31`.
fn signed_fec_set(
    slot: u64,
    fec: u32,
    chained_root: [u8; 32],
    last_in_slot: bool,
    parent_offset: u16,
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
        d[83..85].copy_from_slice(&parent_offset.to_le_bytes());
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

fn plain(slot: u64, kind: ShredKind, index: u32, last: bool, digest: [u8; 32]) -> IngestShred {
    IngestShred {
        slot,
        kind,
        index,
        fec_set_index: index / 32 * 32,
        parent_offset: (kind == ShredKind::Data).then_some(1),
        last_in_slot: last,
        payload_len: 100,
        content_digest: digest,
        source: ShredSource::Turbine,
    }
}

fn new_ing() -> ShredIngest {
    ShredIngest::new(ShredIngestConfig::default()).unwrap()
}

#[test]
fn signed_copy_disputing_plain_data_revokes_ready_until_adjudicated() {
    // Plain-complete slot whose bytes match the signed set at
    // every index except 5, where the plain first copy is junk.
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 1, 3);
    for i in 0..32u32 {
        let digest = if i == 5 {
            [0xee; 32]
        } else {
            sha256(&set[i as usize])
        };
        ing.ingest(&plain(100, ShredKind::Data, i, i == 31, digest), 1_000);
    }
    assert!(ing.slot_status(100).unwrap().complete);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Ready
    );

    // The genuine signed copy of index 5 disputes the plain bytes.
    match auth(&mut ing, &set[5], 1_001) {
        AuthIngestOutcome::Verified { outcome, .. } => {
            assert_eq!(outcome, IngestOutcome::Duplicate)
        }
        other => panic!("expected verified duplicate, got {other:?}"),
    }
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted, "disputed plain bytes must taint");
    assert!(!status.complete);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Conflicted
    );

    // Every other position is now leader-signed (same digest):
    // signed evidence adjudicates the whole slot, the taint
    // clears, and the slot reads ready again (the caller replaces
    // the plain copy at index 5 with the signed datagram).
    for (i, shred) in set.iter().enumerate().take(32) {
        if i != 5 {
            assert!(matches!(
                auth(&mut ing, shred, 1_002),
                AuthIngestOutcome::Verified { .. }
            ));
        }
    }
    assert!(matches!(
        auth(&mut ing, &set[32], 1_003),
        AuthIngestOutcome::Verified { .. }
    ));
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Ready);
    assert_eq!(r.missing_count, 0);
    assert!(!r.fully_authenticated, "plain credits keep provenance");
    assert!(ing.slot_status(100).unwrap().complete);
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        1
    );
}

#[test]
fn disputed_coding_taints_until_extent_and_threshold_adjudicate() {
    // Plain-vs-plain dispute over coding 0 taints the slot. Data
    // index 5 is missing and the signed extent has not arrived:
    // a disputing signed coding copy alone cannot clear the
    // taint or credit FEC recovery.
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 1, 3);
    ing.ingest(&plain(100, ShredKind::Coding, 0, false, [0xee; 32]), 1_000);
    assert_eq!(
        ing.ingest(&plain(100, ShredKind::Coding, 0, false, [0xdd; 32]), 1_001),
        IngestOutcome::Conflict
    );
    for (i, shred) in set.iter().enumerate().take(31) {
        if i != 5 {
            assert!(matches!(
                auth(&mut ing, shred, 1_002),
                AuthIngestOutcome::Verified { .. }
            ));
        }
    }
    assert!(matches!(
        auth(&mut ing, &set[32], 1_003),
        AuthIngestOutcome::Verified { .. }
    ));
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Conflicted);
    assert_eq!(r.data_recovered, 0);
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        0
    );

    // Signed extent arrives: 31 signed data + 1 signed coding
    // adjudicate, taint clears, index 5 is threshold-accounted.
    assert!(matches!(
        auth(&mut ing, &set[31], 1_004),
        AuthIngestOutcome::Verified { .. }
    ));
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::ReadyViaFecThreshold);
    assert_eq!(r.data_recovered, 1);
    assert!(!r.fully_authenticated, "plain credits keep provenance");
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        1
    );
}

#[test]
fn disputed_extra_coding_taints_until_all_data_is_signed() {
    // A disputing signed coding copy taints at once; once every
    // data shred is leader-signed the taint adjudicates away.
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 1, 3);
    ing.ingest(&plain(100, ShredKind::Coding, 0, false, [0xee; 32]), 1_000);
    assert!(matches!(
        auth(&mut ing, &set[32], 1_001),
        AuthIngestOutcome::Verified { .. }
    ));
    assert!(ing.slot_status(100).unwrap().conflicted);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Conflicted
    );
    for shred in set.iter().take(32) {
        assert!(matches!(
            auth(&mut ing, shred, 1_002),
            AuthIngestOutcome::Verified { .. }
        ));
    }
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Ready);
    assert!(!r.fully_authenticated);
    assert!(ing.slot_status(100).unwrap().complete);
    assert_eq!(
        ing.metrics().plain_taints_cleared_by_authenticated_deshred,
        1
    );
}

#[test]
fn signed_not_last_copy_disproves_plain_truncated_extent() {
    // Plain metadata claims index 5 is last (bytes match the
    // signed set, whose index 5 is not last): slot reads complete
    // until the signed copy of index 5 arrives.
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 1, 3);
    for i in 0..6u32 {
        ing.ingest(
            &plain(100, ShredKind::Data, i, i == 5, sha256(&set[i as usize])),
            1_000,
        );
    }
    assert!(ing.slot_status(100).unwrap().complete);

    assert!(matches!(
        auth(&mut ing, &set[5], 1_001),
        AuthIngestOutcome::Verified { .. }
    ));
    let status = ing.slot_status(100).unwrap();
    assert_eq!(status.last_in_slot_index, None, "extent must reopen");
    assert!(!status.complete);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::ExtentUnknown
    );

    assert!(matches!(
        auth(&mut ing, &set[31], 1_002),
        AuthIngestOutcome::Verified { .. }
    ));
    assert_eq!(ing.slot_status(100).unwrap().last_in_slot_index, Some(31));
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::MissingData
    );
}

#[test]
fn signed_shred_beyond_signed_extent_via_dedup_is_equivocation() {
    // Plain copy of index 40 arrives first, is pruned when the
    // signed extent (31) lands, then the signed index 40 itself
    // arrives through the dedup window.
    let mut ing = new_ing();
    let (set0, root0) = signed_fec_set(100, 0, [9u8; 32], true, 1, 3);
    let (set1, _root1) = signed_fec_set(100, 32, root0, true, 1, 4);
    ing.ingest(
        &plain(100, ShredKind::Data, 40, false, sha256(&set1[8])),
        1_000,
    );
    for shred in set0.iter().take(32) {
        assert!(matches!(
            auth(&mut ing, shred, 1_001),
            AuthIngestOutcome::Verified { .. }
        ));
    }
    assert!(ing.slot_status(100).unwrap().complete);

    assert_eq!(
        auth(&mut ing, &set1[8], 1_002),
        AuthIngestOutcome::Rejected(AuthReject::Accounting(IngestOutcome::Conflict))
    );
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted, "leader equivocation must flag slot");
    assert!(!status.complete);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        DeshredState::Conflicted
    );
}

#[test]
fn signed_shred_beyond_plain_extent_via_dedup_reopens_extent() {
    let mut ing = new_ing();
    let (set1, _root1) = signed_fec_set(100, 32, [9u8; 32], true, 1, 4);
    ing.ingest(
        &plain(100, ShredKind::Data, 40, false, sha256(&set1[8])),
        1_000,
    );
    for i in 0..4u32 {
        ing.ingest(
            &plain(100, ShredKind::Data, i, i == 3, [i as u8; 32]),
            1_001,
        );
    }
    assert_eq!(ing.slot_status(100).unwrap().last_in_slot_index, Some(3));

    // Signed index 40 (same digest as the plain copy) disproves
    // the plain extent even though it is a dedup duplicate.
    assert!(matches!(
        auth(&mut ing, &set1[8], 1_002),
        AuthIngestOutcome::Verified { .. }
    ));
    let status = ing.slot_status(100).unwrap();
    assert_eq!(status.last_in_slot_index, None);
    assert!(!status.complete);

    // The signed last shred then establishes the real extent.
    assert!(matches!(
        auth(&mut ing, &set1[31], 1_003),
        AuthIngestOutcome::Verified { .. }
    ));
    assert_eq!(ing.slot_status(100).unwrap().last_in_slot_index, Some(63));
}

#[test]
fn signed_parent_equivocation_via_duplicate_metadata_conflicts() {
    // FEC set 0 signs parent 99; FEC set 1 (chained to set 0)
    // signs parent 98 and arrives as a dispute of a plain copy.
    let mut ing = new_ing();
    let (set0, root0) = signed_fec_set(100, 0, [9u8; 32], false, 1, 3);
    let (set1, _root1) = signed_fec_set(100, 32, root0, true, 2, 4);
    ing.ingest(&plain(100, ShredKind::Data, 40, false, [0xee; 32]), 1_000);
    assert!(matches!(
        auth(&mut ing, &set0[0], 1_001),
        AuthIngestOutcome::Verified { .. }
    ));
    assert!(matches!(
        auth(&mut ing, &set1[8], 1_002),
        AuthIngestOutcome::Verified { .. }
    ));
    assert!(ing.slot_status(100).unwrap().conflicted);
    // Authenticated equivocation is permanent: further signed
    // shreds are refused, unlike a plain taint.
    assert_eq!(
        auth(&mut ing, &set0[1], 1_003),
        AuthIngestOutcome::Rejected(AuthReject::SlotConflicted)
    );
}

#[test]
fn dedup_entry_outliving_its_slot_recredits_instead_of_phantom_duplicate() {
    // Evicted complete slot: re-presenting its shred must credit
    // a fresh incarnation, not answer Duplicate for accounting
    // that no longer exists.
    let config = ShredIngestConfig {
        max_tracked_slots: 1,
        ..Default::default()
    };
    let mut ing = ShredIngest::new(config).unwrap();
    assert!(matches!(
        ing.ingest(&plain(100, ShredKind::Data, 0, true, [1u8; 32]), 1_000),
        IngestOutcome::Accepted { .. }
    ));
    assert!(matches!(
        ing.ingest(&plain(101, ShredKind::Data, 0, true, [2u8; 32]), 1_001),
        IngestOutcome::Accepted { .. }
    ));
    assert!(ing.slot_status(100).is_none(), "complete slot evicted");
    assert!(matches!(
        ing.ingest(&plain(100, ShredKind::Data, 0, true, [1u8; 32]), 1_002),
        IngestOutcome::Accepted { .. }
    ));
    assert!(ing.slot_status(100).unwrap().complete);
    assert!(ing.slot_status(101).is_none());

    // Purged slot, authenticated path: Verified must mean slot
    // state and an anchor were actually pinned.
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 1, 3);
    assert!(matches!(
        auth(&mut ing, &set[0], 1_000),
        AuthIngestOutcome::Verified { .. }
    ));
    assert_eq!(ing.purge_stale_slots(10_000, 1_000), 1);
    assert!(ing.slot_status(100).is_none());
    match auth(&mut ing, &set[0], 10_001) {
        AuthIngestOutcome::Verified { outcome, .. } => {
            assert!(matches!(outcome, IngestOutcome::Accepted { .. }))
        }
        other => panic!("expected verified accepted, got {other:?}"),
    }
    assert_eq!(ing.slot_status(100).unwrap().data_present, 1);
}

#[test]
fn fully_authenticated_is_false_once_slot_conflicts() {
    let mut ing = new_ing();
    let (set, _root) = signed_fec_set(100, 0, [9u8; 32], true, 1, 3);
    for shred in set.iter().take(32) {
        assert!(matches!(
            auth(&mut ing, shred, 1_000),
            AuthIngestOutcome::Verified { .. }
        ));
    }
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Ready);
    assert!(r.fully_authenticated);

    // Same leader signs a different root for the same FEC set.
    let (fork, _fork_root) = signed_fec_set(100, 0, [9u8; 32], true, 1, 99);
    assert_eq!(
        auth(&mut ing, &fork[1], 1_001),
        AuthIngestOutcome::Rejected(AuthReject::FecMerkleRootMismatch { fec_set_index: 0 })
    );
    let r = ing.deshred_readiness(100).unwrap();
    assert_eq!(r.state, DeshredState::Conflicted);
    assert!(
        !r.fully_authenticated,
        "conflicted slot must not read fully authenticated"
    );
}
