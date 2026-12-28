//! Track 15/20 Turbine/Shred adversarial tests.
//!
//! Scope, honestly: local models only. No datagram is sent, no peer
//! is contacted, and nothing here proves live UDP behaviour, Agave
//! stake-weighted shuffle compatibility, or wire repair exchange
//! (see `TURBINE_LIVE_PROOF_LABEL`). The invalid-codeword tests
//! exercise the caller-verdict seam (`note_fec_codeword_invalid` /
//! `erasure::verify_codeword`); the Reed-Solomon refutation itself
//! lives in `canonical_net` and is covered by the turbine
//! tests — here the caller's RS verdict is simulated exactly where
//! production glue would deliver it.

use shc_core::auth::sign_message;
use shc_core::erasure::{
    CodewordVerdict, ErasureError, ErasureParams, encode, reconstruct, verify_codeword,
};
use shc_core::hash::sha256;
use shc_core::shred_ingest::{
    AUTHENTICATED_INGEST_LABEL, AuthIngestOutcome, DeshredState, FANOUT_LABEL,
    FecCodewordInvalidOutcome, HARD_MAX_PEERS, IngestOutcome, IngestShred, RepairKey,
    RetransmitDecision, ShredId, ShredIngest, ShredIngestConfig, ShredKind, ShredSource,
    TURBINE_LIVE_PROOF_LABEL, TurbinePeer, leader_fanout_plan, turbine_order_peers, turbine_seed,
};

const SLOT: u64 = 100;
const VERSION: u16 = 42;

fn leader_key() -> [u8; 32] {
    sign_message(&[7u8; 32], b"probe").1
}

fn plain(slot: u64, kind: ShredKind, index: u32, last: bool, tag: u8) -> IngestShred {
    IngestShred {
        slot,
        kind,
        index,
        fec_set_index: index / 32 * 32,
        parent_offset: match kind {
            ShredKind::Data => Some(1),
            ShredKind::Coding => None,
        },
        last_in_slot: last,
        payload_len: 1_051,
        content_digest: [tag; 32],
        source: ShredSource::Turbine,
    }
}

fn data(slot: u64, index: u32, last: bool) -> IngestShred {
    plain(slot, ShredKind::Data, index, last, (index % 251) as u8)
}

fn coding(slot: u64, index: u32) -> IngestShred {
    plain(
        slot,
        ShredKind::Coding,
        index,
        false,
        200u8.wrapping_add(index as u8),
    )
}

/// Synthetic leader-signed 32 data + 32 coding FEC set at `SLOT`
/// (layout as in devnet_turbine_quic). The coding payloads are
/// arbitrary bytes, i.e. NOT the Reed-Solomon parity of the data:
/// every leaf passes parse/Merkle/signature, only codeword
/// validity is broken — exactly the invalid-codeword shape.
fn signed_fec_set() -> Vec<Vec<u8>> {
    let fec = 0u32;
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    for i in 0..32u32 {
        let mut d: Vec<u8> = (0..1203).map(|j| ((j * 7 + 3) % 256) as u8).collect();
        d[64] = 0x96;
        d[65..73].copy_from_slice(&SLOT.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + i).to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&fec.to_le_bytes());
        d[83..85].copy_from_slice(&1u16.to_le_bytes());
        d[85] = if i == 31 { 0xc0 } else { 0 }; // data-complete + last-in-slot
        d[86..88].copy_from_slice(&1051u16.to_le_bytes());
        shreds.push(d);
    }
    for pos in 0..32u32 {
        let mut d: Vec<u8> = (0..1228).map(|j| ((j * 5 + 3) % 256) as u8).collect();
        d[64] = 0x66;
        d[65..73].copy_from_slice(&SLOT.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + pos).to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&fec.to_le_bytes());
        d[83..85].copy_from_slice(&32u16.to_le_bytes());
        d[85..87].copy_from_slice(&32u16.to_le_bytes());
        d[87..89].copy_from_slice(&(pos as u16).to_le_bytes());
        shreds.push(d);
    }
    for shred in shreds.iter_mut() {
        let proof_start = if shred[64] == 0x96 { 1083 } else { 1108 };
        shred[proof_start - 32..proof_start].copy_from_slice(&[9u8; 32]);
    }
    let mut level: Vec<[u8; 32]> = shreds
        .iter()
        .map(|shred| {
            let proof_start = if shred[64] == 0x96 { 1083 } else { 1108 };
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
        let proof_start = if shred[64] == 0x96 { 1083 } else { 1108 };
        let mut index = leaf;
        for (depth, level) in levels.iter().take(6).enumerate() {
            let sibling = level[index ^ 1];
            let at = proof_start + depth * 20;
            shred[at..at + 20].copy_from_slice(&sibling[..20]);
            index /= 2;
        }
    }
    let (signature, _) = sign_message(&[7u8; 32], &root);
    for shred in &mut shreds {
        shred[..64].copy_from_slice(&signature);
    }
    shreds
}

fn auth_ok(ing: &mut ShredIngest, datagram: &[u8], source: ShredSource, now: u64) -> IngestOutcome {
    match ing.ingest_authenticated(datagram, &leader_key(), Some(VERSION), source, now) {
        AuthIngestOutcome::Verified { outcome, .. } => outcome,
        other => panic!("authenticated ingest refused: {other:?}"),
    }
}

fn auth_descriptor(set: &[Vec<u8>], index: u32) -> IngestShred {
    IngestShred {
        slot: SLOT,
        kind: ShredKind::Data,
        index,
        fec_set_index: 0,
        parent_offset: Some(1),
        last_in_slot: index == 31,
        payload_len: set[index as usize].len() as u32,
        content_digest: sha256(&set[index as usize]),
        source: ShredSource::Turbine,
    }
}

// ------------------------------------------------------------------
// FEC invalid codeword: repair path back
// ------------------------------------------------------------------

#[test]
fn fec_codeword_invalid_reopens_repair_and_arrival_completes() {
    let set = signed_fec_set();
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    ing.set_root(SLOT - 1);
    // 31 data (missing 30, last=31 present) + 1 coding = threshold.
    for i in (0..30).chain([31]) {
        auth_ok(&mut ing, &set[i], ShredSource::Turbine, 1_000);
    }
    auth_ok(&mut ing, &set[32], ShredSource::Turbine, 1_001);
    let status = ing.slot_status(SLOT).unwrap();
    assert!(status.complete, "threshold accounting completes");
    assert_eq!(status.data_recovered, 1);
    assert_eq!(
        ing.deshred_readiness(SLOT).unwrap().state,
        DeshredState::ReadyViaFecThreshold
    );
    assert!(ing.missing_data(SLOT, 32).is_empty());

    // Caller ran RS recovery and the codeword was refuted (the
    // coding leaf is not parity of the data). Reporting it must
    // un-complete the slot and reopen repair — previously there
    // was no way back until root pruning.
    assert_eq!(
        ing.note_fec_codeword_invalid(SLOT, 0),
        FecCodewordInvalidOutcome::Recorded {
            revoked_recovered: 1
        }
    );
    let status = ing.slot_status(SLOT).unwrap();
    assert!(!status.complete);
    assert_eq!(status.data_recovered, 0);
    assert_eq!(status.fec_codeword_invalid_sets, 1);
    assert!(!status.conflicted, "present signed leaves stay trusted");
    let readiness = ing.deshred_readiness(SLOT).unwrap();
    assert_eq!(readiness.state, DeshredState::MissingData);
    assert_eq!(readiness.missing_sample, vec![30]);
    assert_eq!(readiness.fec_codeword_invalid_sets, 1);
    let acct = ing.fec_accounting(SLOT, 0).unwrap();
    assert!(acct.codeword_invalid);
    assert_eq!(acct.present(), 32, "census retained");
    assert!(!acct.recoverable(), "refuted set is not recoverable");

    // Duplicate report is idempotent; metrics count it once.
    assert_eq!(
        ing.note_fec_codeword_invalid(SLOT, 0),
        FecCodewordInvalidOutcome::AlreadyRecorded
    );
    assert_eq!(ing.metrics().fec_codeword_invalid_reports, 1);
    assert_eq!(ing.metrics().fec_recovered_revoked, 1);

    // Repair planning now asks for exactly the missing index.
    assert!(ing.register_peer([1u8; 32], 1_000));
    let planned = ing.plan_repairs(5_000, 64);
    assert!(
        planned.iter().any(|p| p.key
            == RepairKey::WindowIndex {
                slot: SLOT,
                index: 30
            }),
        "missing index repair-planned again: {planned:?}"
    );

    // More coding leaves from the refuted set never re-grant
    // threshold credit.
    auth_ok(&mut ing, &set[33], ShredSource::Turbine, 5_001);
    assert!(!ing.slot_status(SLOT).unwrap().complete);
    assert_eq!(ing.slot_status(SLOT).unwrap().data_recovered, 0);

    // The missing data shred arriving (repair) completes the slot
    // on present data alone.
    let outcome = auth_ok(&mut ing, &set[30], ShredSource::Repair, 5_002);
    assert!(matches!(
        outcome,
        IngestOutcome::Accepted {
            slot_complete: true,
            ..
        }
    ));
    let readiness = ing.deshred_readiness(SLOT).unwrap();
    assert_eq!(readiness.state, DeshredState::Ready);
    assert_eq!(readiness.data_recovered, 0);
    assert_eq!(readiness.fec_codeword_invalid_sets, 1);
}

#[test]
fn fec_codeword_invalid_gates_refuse_premature_and_bogus_reports() {
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    assert_eq!(
        ing.note_fec_codeword_invalid(SLOT, 0),
        FecCodewordInvalidOutcome::UnknownSlot
    );
    // 31 leaves: one short of threshold.
    for i in (0..30).chain([31]) {
        ing.ingest(&data(SLOT, i, i == 31), 1_000);
    }
    assert_eq!(
        ing.note_fec_codeword_invalid(SLOT, 0),
        FecCodewordInvalidOutcome::BelowThreshold { present: 31 }
    );
    assert_eq!(
        ing.note_fec_codeword_invalid(SLOT, 16),
        FecCodewordInvalidOutcome::InvalidFecSetIndex
    );
    assert_eq!(
        ing.note_fec_codeword_invalid(SLOT, 32),
        FecCodewordInvalidOutcome::UnknownFecSet
    );
    // The refused premature report did not block later recovery.
    let outcome = ing.ingest(&coding(SLOT, 0), 1_001);
    assert!(matches!(
        outcome,
        IngestOutcome::Accepted {
            recovered_now: 1,
            slot_complete: true,
            ..
        }
    ));
    assert_eq!(ing.metrics().fec_codeword_invalid_reports, 0);
}

#[test]
fn fec_codeword_invalid_one_set_does_not_block_other_set() {
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    // Two FEC sets, extent 63, each missing one data shred and
    // reaching threshold with one coding shred.
    for i in 0..64u32 {
        if i == 5 || i == 40 {
            continue;
        }
        ing.ingest(&data(SLOT, i, i == 63), 1_000);
    }
    ing.ingest(&coding(SLOT, 0), 1_001);
    ing.ingest(&coding(SLOT, 32), 1_001);
    assert!(ing.slot_status(SLOT).unwrap().complete);
    assert_eq!(ing.slot_status(SLOT).unwrap().data_recovered, 2);

    assert_eq!(
        ing.note_fec_codeword_invalid(SLOT, 0),
        FecCodewordInvalidOutcome::Recorded {
            revoked_recovered: 1
        }
    );
    // Only set 0's hole reopens; set 1 keeps its threshold credit.
    assert_eq!(ing.missing_data(SLOT, 64), vec![5]);
    assert_eq!(ing.slot_status(SLOT).unwrap().data_recovered, 1);
    assert!(!ing.slot_status(SLOT).unwrap().complete);

    ing.ingest(&data(SLOT, 5, false), 1_002);
    assert!(ing.slot_status(SLOT).unwrap().complete);
    assert_eq!(
        ing.deshred_readiness(SLOT).unwrap().state,
        DeshredState::ReadyViaFecThreshold,
        "complete via set 1 threshold + set 0 present data"
    );
}

#[test]
fn fec_threshold_exact_boundary_and_coding_only() {
    // Extent known (last=31), 30 data + 1 coding = 31 present:
    // no recovery, both holes listed.
    let mut ing2 = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    for i in (0..29).chain([31]) {
        ing2.ingest(&data(SLOT, i, i == 31), 1_000);
    }
    ing2.ingest(&coding(SLOT, 0), 1_000); // 31 present
    assert_eq!(ing2.missing_data(SLOT, 32), vec![29, 30]);
    assert_eq!(ing2.slot_status(SLOT).unwrap().data_recovered, 0);
    let outcome = ing2.ingest(&coding(SLOT, 1), 1_001); // 32 present
    assert!(matches!(
        outcome,
        IngestOutcome::Accepted {
            recovered_now: 2,
            slot_complete: true,
            ..
        }
    ));

    // Coding-only census plus the last data shred: 31 coding +
    // data 31 = threshold, everything else threshold-accounted.
    let mut ing3 = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    ing3.ingest(&data(SLOT, 31, true), 1_000);
    for i in 0..31u32 {
        ing3.ingest(&coding(SLOT, i), 1_000);
    }
    let status = ing3.slot_status(SLOT).unwrap();
    assert!(status.complete);
    assert_eq!(status.data_present, 1);
    assert_eq!(status.data_recovered, 31);
}

// ------------------------------------------------------------------
// Dedup under loss / duplication / conflict flood
// ------------------------------------------------------------------

#[test]
fn dedup_under_loss_duplication_and_conflict_flood() {
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    // Present: all data except 5, plus coding 0 (threshold met).
    // Every shred presented 3x in a deterministic shuffled order.
    let mut leaves: Vec<IngestShred> = (0..32u32)
        .filter(|&i| i != 5)
        .map(|i| data(SLOT, i, i == 31))
        .collect();
    leaves.push(coding(SLOT, 0));
    let mut presentations: Vec<IngestShred> = leaves
        .iter()
        .copied()
        .cycle()
        .take(leaves.len() * 3)
        .collect();
    // Deterministic Fisher-Yates (xorshift), no fixtures.
    let mut state = 0x1234_5678_9abc_def0u64;
    for i in (1..presentations.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        presentations.swap(i, (state % (i as u64 + 1)) as usize);
    }
    let (mut accepted, mut duplicates) = (0u32, 0u32);
    for shred in &presentations {
        match ing.ingest(shred, 1_000) {
            IngestOutcome::Accepted { .. } => accepted += 1,
            IngestOutcome::Duplicate => duplicates += 1,
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    assert_eq!(accepted, 32, "each distinct leaf accepted once");
    assert_eq!(duplicates, 64, "every re-presentation deduplicated");
    let status = ing.slot_status(SLOT).unwrap();
    assert!(status.complete);
    assert_eq!(status.data_present, 31);
    assert_eq!(status.data_recovered, 1);

    // Conflict flood after completion: a different digest for an
    // existing identity taints the slot and revokes completeness
    // and threshold credit; repeats stay conflicts, never accept.
    let mut evil = data(SLOT, 7, false);
    evil.content_digest = [0xee; 32];
    for _ in 0..50 {
        assert_eq!(ing.ingest(&evil, 1_001), IngestOutcome::Conflict);
    }
    let status = ing.slot_status(SLOT).unwrap();
    assert!(status.conflicted);
    assert!(!status.complete);
    assert_eq!(status.data_recovered, 0);
    assert_eq!(
        ing.deshred_readiness(SLOT).unwrap().state,
        DeshredState::Conflicted
    );
}

#[test]
fn loss_beyond_threshold_missing_and_repair_plan_exact() {
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    ing.set_root(SLOT - 1); // parent known: no orphan candidate
    assert!(ing.register_peer([1u8; 32], 1_000));
    // 29 data + 1 coding = 30 present, holes at 10, 20, 30.
    for i in 0..32u32 {
        if [10, 20, 30].contains(&i) {
            continue;
        }
        ing.ingest(&data(SLOT, i, i == 31), 1_000);
    }
    ing.ingest(&coding(SLOT, 0), 1_000);
    assert_eq!(ing.missing_data(SLOT, 32), vec![10, 20, 30]);
    let planned = ing.plan_repairs(3_000, 64);
    let mut keys: Vec<RepairKey> = planned.iter().map(|p| p.key).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            RepairKey::WindowIndex {
                slot: SLOT,
                index: 10
            },
            RepairKey::WindowIndex {
                slot: SLOT,
                index: 20
            },
            RepairKey::WindowIndex {
                slot: SLOT,
                index: 30
            },
        ],
        "repair asks for exactly the holes, nothing present"
    );
}

// ------------------------------------------------------------------
// Retransmit dedup / rate limits
// ------------------------------------------------------------------

#[test]
fn retransmit_exact_dedup_survives_window_eviction_flood() {
    let set = signed_fec_set();
    let config = ShredIngestConfig {
        dedup_capacity: 4,
        retransmit_per_sec: 10_000,
        retransmit_burst: 10_000,
        ..ShredIngestConfig::default()
    };
    let mut ing = ShredIngest::new(config).unwrap();
    let accepted = IngestOutcome::Accepted {
        recovered_now: 0,
        slot_complete: false,
        repair_fulfilled: false,
    };
    auth_ok(&mut ing, &set[0], ShredSource::Turbine, 1_000);
    assert!(matches!(
        ing.decide_retransmit(&auth_descriptor(&set, 0), &accepted, 1_000),
        RetransmitDecision::Forward { .. }
    ));
    // Flood: 20 more authenticated shreds, each forwarded. Both
    // FIFO windows (capacity 4) evict shred 0 many times over.
    for i in 1..=20u32 {
        auth_ok(&mut ing, &set[i as usize], ShredSource::Turbine, 1_000);
        assert!(matches!(
            ing.decide_retransmit(&auth_descriptor(&set, i), &accepted, 1_000),
            RetransmitDecision::Forward { .. }
        ));
    }
    assert_eq!(ing.metrics().retransmitted, 21);
    // Replay of shred 0 with a fabricated first-seen outcome must
    // still suppress (exact forwarded mask), never re-forward to
    // up to 200 children.
    assert_eq!(
        ing.decide_retransmit(&auth_descriptor(&set, 0), &accepted, 1_001),
        RetransmitDecision::SuppressDuplicate
    );
    // Same identity, wrong digest after eviction: suppresses too
    // (duplicate verdict; digest no longer known to call conflict).
    let mut evil = auth_descriptor(&set, 0);
    evil.content_digest = [0xee; 32];
    assert_eq!(
        ing.decide_retransmit(&evil, &accepted, 1_001),
        RetransmitDecision::SuppressDuplicate
    );
    assert_eq!(ing.metrics().retransmitted, 21, "no re-forward");
    assert!(ing.metrics().retransmit_dedup_suppressed >= 2);
}

#[test]
fn retransmit_duplicate_flood_spends_no_rate_tokens_and_clock_is_clamped() {
    let set = signed_fec_set();
    let config = ShredIngestConfig {
        retransmit_per_sec: 1,
        retransmit_burst: 1,
        ..ShredIngestConfig::default()
    };
    let mut ing = ShredIngest::new(config).unwrap();
    let accepted = IngestOutcome::Accepted {
        recovered_now: 0,
        slot_complete: false,
        repair_fulfilled: false,
    };
    for i in 0..3u32 {
        auth_ok(&mut ing, &set[i as usize], ShredSource::Turbine, 1_000);
    }
    // Duplicate-outcome flood before any forward: no tokens spent.
    for _ in 0..100 {
        assert_eq!(
            ing.decide_retransmit(&auth_descriptor(&set, 0), &IngestOutcome::Duplicate, 1_000),
            RetransmitDecision::SuppressDuplicate
        );
    }
    assert!(matches!(
        ing.decide_retransmit(&auth_descriptor(&set, 0), &accepted, 1_000),
        RetransmitDecision::Forward { .. }
    ));
    // Already-forwarded flood also spends nothing.
    for _ in 0..100 {
        assert_eq!(
            ing.decide_retransmit(&auth_descriptor(&set, 0), &accepted, 1_000),
            RetransmitDecision::SuppressDuplicate
        );
    }
    // Burst spent: shred 1 limited until refill, and a regressed
    // clock grants no tokens.
    assert_eq!(
        ing.decide_retransmit(&auth_descriptor(&set, 1), &accepted, 1_000),
        RetransmitDecision::SuppressRateLimited
    );
    assert_eq!(
        ing.decide_retransmit(&auth_descriptor(&set, 1), &accepted, 0),
        RetransmitDecision::SuppressRateLimited
    );
    assert_eq!(
        ing.decide_retransmit(&auth_descriptor(&set, 1), &accepted, 1_999),
        RetransmitDecision::SuppressRateLimited
    );
    assert!(matches!(
        ing.decide_retransmit(&auth_descriptor(&set, 1), &accepted, 2_000),
        RetransmitDecision::Forward { .. }
    ));
    // Rate-limited shred was not recorded as forwarded: shred 2
    // still forwards after the next refill.
    assert_eq!(
        ing.decide_retransmit(&auth_descriptor(&set, 2), &accepted, 2_000),
        RetransmitDecision::SuppressRateLimited
    );
    assert!(matches!(
        ing.decide_retransmit(&auth_descriptor(&set, 2), &accepted, 3_000),
        RetransmitDecision::Forward { .. }
    ));
    assert_eq!(ing.metrics().retransmitted, 3);
}

#[test]
fn retransmit_burst_does_not_accumulate_beyond_cap_after_idle() {
    let set = signed_fec_set();
    let config = ShredIngestConfig {
        retransmit_per_sec: 1,
        retransmit_burst: 2,
        ..ShredIngestConfig::default()
    };
    let mut ing = ShredIngest::new(config).unwrap();
    let accepted = IngestOutcome::Accepted {
        recovered_now: 0,
        slot_complete: false,
        repair_fulfilled: false,
    };
    for i in 0..3u32 {
        auth_ok(&mut ing, &set[i as usize], ShredSource::Turbine, 1_000);
    }
    // Long idle: exactly the burst (2) forwards, the third waits.
    for i in 0..2u32 {
        assert!(matches!(
            ing.decide_retransmit(&auth_descriptor(&set, i), &accepted, 1_000_000),
            RetransmitDecision::Forward { .. }
        ));
    }
    assert_eq!(
        ing.decide_retransmit(&auth_descriptor(&set, 2), &accepted, 1_000_000),
        RetransmitDecision::SuppressRateLimited
    );
}

// ------------------------------------------------------------------
// Stake-weighted shuffle seam
// ------------------------------------------------------------------

#[test]
fn stake_order_extreme_stakes_sybil_flood_and_duplicate_cap() {
    let leader = [99u8; 32];
    let seed = turbine_seed(&leader, SLOT, 0, ShredKind::Data);
    // One huge-stake peer, one dust peer, 500 zero-stake Sybils,
    // leader present with max stake, duplicates of the dust peer.
    let mut peers = vec![
        TurbinePeer {
            pubkey: [1u8; 32],
            stake: u64::MAX,
        },
        TurbinePeer {
            pubkey: [2u8; 32],
            stake: 1,
        },
        TurbinePeer {
            pubkey: [2u8; 32],
            stake: 5,
        },
        TurbinePeer {
            pubkey: leader,
            stake: u64::MAX,
        },
    ];
    for i in 0..500u32 {
        let mut pubkey = [0u8; 32];
        pubkey[..4].copy_from_slice(&(1_000 + i).to_le_bytes());
        peers.push(TurbinePeer { pubkey, stake: 0 });
    }
    let ordered = turbine_order_peers(&peers, &seed, &leader).unwrap();
    assert_eq!(ordered.len(), 502, "leader removed, duplicate collapsed");
    assert!(ordered.iter().all(|p| p.pubkey != leader));
    assert_eq!(
        ordered
            .iter()
            .find(|p| p.pubkey == [2u8; 32])
            .unwrap()
            .stake,
        5,
        "duplicate collapses to max stake"
    );
    // Every staked peer precedes every zero-stake Sybil: Sybils
    // can fill leaves, never root ahead of stake.
    assert!(ordered[..2].iter().all(|p| p.stake > 0));
    assert!(ordered[2..].iter().all(|p| p.stake == 0));
    // Input-order invariant even at extreme stakes (no overflow
    // in the u128 cross-multiplication).
    let mut reversed = peers.clone();
    reversed.reverse();
    assert_eq!(
        turbine_order_peers(&reversed, &seed, &leader).unwrap(),
        ordered
    );

    // Duplicate flood at the input cap: exactly HARD_MAX_PEERS
    // entries collapse; one more entry is refused, not truncated.
    let mut flood = vec![
        TurbinePeer {
            pubkey: [3u8; 32],
            stake: 7
        };
        HARD_MAX_PEERS - 1
    ];
    flood.push(TurbinePeer {
        pubkey: [4u8; 32],
        stake: 7,
    });
    assert_eq!(
        turbine_order_peers(&flood, &seed, &leader).unwrap().len(),
        2
    );
    flood.push(TurbinePeer {
        pubkey: [3u8; 32],
        stake: 7,
    });
    assert!(turbine_order_peers(&flood, &seed, &leader).is_err());
}

#[test]
fn stake_order_root_weighting_monotonic_not_proportional() {
    // Documented seam: hash/stake root probability is monotonic
    // in stake but not proportional (3:1 roots ~5/6, not 3/4).
    // Pin that honesty with deterministic seeds so a future
    // proportional shuffle is a deliberate, visible change.
    let leader = [99u8; 32];
    let peers = vec![
        TurbinePeer {
            pubkey: [1u8; 32],
            stake: 3,
        },
        TurbinePeer {
            pubkey: [2u8; 32],
            stake: 1,
        },
    ];
    let trials = 2_000u32;
    let mut big_roots = 0u32;
    for index in 0..trials {
        let seed = turbine_seed(&leader, SLOT, index, ShredKind::Data);
        let ordered = turbine_order_peers(&peers, &seed, &leader).unwrap();
        if ordered[0].pubkey == [1u8; 32] {
            big_roots += 1;
        }
    }
    let share = f64::from(big_roots) / f64::from(trials);
    assert!(
        (0.78..0.89).contains(&share),
        "3:1 stake root share {share:.3} (expect ~0.833, not 0.75 proportional)"
    );
}

#[test]
fn leader_fanout_plan_clamps_fanout_to_retransmitter_tree_shape() {
    let leader = [99u8; 32];
    let ordered = vec![[1u8; 32], [2u8; 32], [3u8; 32]];
    let id = ShredId {
        slot: SLOT,
        kind: ShredKind::Data,
        index: 0,
    };
    let zero = leader_fanout_plan(id, &ordered, &leader, 0).unwrap();
    assert_eq!((zero.fanout, zero.fanout_capped), (1, true));
    assert_eq!(zero.children, vec![[1u8; 32]], "leader sends to root only");
    let huge = leader_fanout_plan(id, &ordered, &leader, 10_000).unwrap();
    assert_eq!((huge.fanout, huge.fanout_capped), (200, false));
    let seven = leader_fanout_plan(id, &ordered, &leader, 7).unwrap();
    assert_eq!((seven.fanout, seven.fanout_capped), (7, true));
}

// ------------------------------------------------------------------
// Erasure invalid codeword / duplicate flood
// ------------------------------------------------------------------

fn sample(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

#[test]
fn erasure_invalid_codeword_detected_even_when_data_complete() {
    let params = ErasureParams::new(4, 2).unwrap();
    let data = sample(400, 7);
    let encoded = encode(params, &data).unwrap();
    let all: Vec<Option<&[u8]>> = encoded.shards.iter().map(|s| Some(s.as_slice())).collect();
    assert_eq!(
        verify_codeword(&encoded.manifest, &all),
        Ok(CodewordVerdict::Valid)
    );

    // Corrupt parity shard: hash verdict names it, while
    // reconstruct (data complete) still returns the data — the
    // documented gap verify_codeword exists to close.
    let mut corrupt = encoded.shards[4].clone();
    corrupt[0] ^= 0xff;
    let mut slots = all.clone();
    slots[4] = Some(&corrupt);
    assert_eq!(
        verify_codeword(&encoded.manifest, &slots),
        Ok(CodewordVerdict::ShardHashMismatch { index: 4 })
    );
    assert_eq!(reconstruct(&encoded.manifest, &slots).unwrap(), data);

    // Transplanted parity with its manifest hash transplanted too
    // (forged manifest): hashes pass, parity equation refutes it.
    let other = encode(params, &sample(400, 99)).unwrap();
    let mut manifest = encoded.manifest.clone();
    manifest.shard_hashes[4] = other.manifest.shard_hashes[4];
    let mut slots = all.clone();
    slots[4] = Some(&other.shards[4]);
    assert_eq!(
        verify_codeword(&manifest, &slots),
        Ok(CodewordVerdict::ParityMismatch)
    );
    // And recovery relying on that parity fabricates wrong bytes,
    // caught by the content hash — no bytes returned.
    slots[0] = None;
    slots[5] = None; // only the bad parity can rebuild shard 0
    assert_eq!(
        reconstruct(&manifest, &slots),
        Err(ErasureError::HashMismatch)
    );

    // Partial set: missing verdict, distinct from invalid.
    let mut slots = all.clone();
    slots[1] = None;
    slots[5] = None;
    assert_eq!(
        verify_codeword(&encoded.manifest, &slots),
        Ok(CodewordVerdict::MissingShards { missing: 2 })
    );
    assert_eq!(reconstruct(&encoded.manifest, &slots).unwrap(), data);
}

#[test]
fn erasure_duplicate_transplant_flood_and_corruption_boundary() {
    let params = ErasureParams::new(4, 2).unwrap();
    let data = sample(401, 3);
    let encoded = encode(params, &data).unwrap();
    // Duplicate shard 1 into slot 0 (transplant): index-bound hash
    // drops it; with parity present the data still rebuilds, and
    // repeated presentation is stable (no state to poison).
    for _ in 0..100 {
        let mut slots: Vec<Option<&[u8]>> =
            encoded.shards.iter().map(|s| Some(s.as_slice())).collect();
        slots[0] = Some(&encoded.shards[1]);
        assert_eq!(reconstruct(&encoded.manifest, &slots).unwrap(), data);
        assert_eq!(
            verify_codeword(&encoded.manifest, &slots),
            Ok(CodewordVerdict::ShardHashMismatch { index: 0 })
        );
    }
    // Corrupt 1 + lose 1 = m: rebuilds. Corrupt 1 + lose 2 > m:
    // insufficient, no bytes.
    let mut corrupt = encoded.shards[0].clone();
    corrupt[10] ^= 1;
    let mut slots: Vec<Option<&[u8]>> = encoded.shards.iter().map(|s| Some(s.as_slice())).collect();
    slots[0] = Some(&corrupt);
    slots[1] = None;
    assert_eq!(reconstruct(&encoded.manifest, &slots).unwrap(), data);
    slots[2] = None;
    assert!(matches!(
        reconstruct(&encoded.manifest, &slots),
        Err(ErasureError::InsufficientShards {
            valid: 3,
            needed: 4,
            corrupt: 1
        })
    ));
    // Oversize shard flood: rejected by length before hashing.
    let huge = vec![0u8; 1_000_000];
    let mut slots: Vec<Option<&[u8]>> = encoded.shards.iter().map(|s| Some(s.as_slice())).collect();
    slots[0] = Some(&huge);
    assert!(matches!(
        verify_codeword(&encoded.manifest, &slots),
        Err(ErasureError::WrongShardLength { index: 0, .. })
    ));
}

// ------------------------------------------------------------------
// Honest labels
// ------------------------------------------------------------------

#[test]
fn labels_name_live_udp_proof_gaps() {
    assert!(TURBINE_LIVE_PROOF_LABEL.contains("live UDP proof"));
    assert!(TURBINE_LIVE_PROOF_LABEL.contains("no datagram sent"));
    assert!(TURBINE_LIVE_PROOF_LABEL.contains("Agave"));
    assert!(FANOUT_LABEL.contains("not Agave"));
    assert!(FANOUT_LABEL.contains("no datagram sent"));
    assert!(AUTHENTICATED_INGEST_LABEL.contains("RS codeword validity"));
    assert!(AUTHENTICATED_INGEST_LABEL.contains("unverified"));
}
