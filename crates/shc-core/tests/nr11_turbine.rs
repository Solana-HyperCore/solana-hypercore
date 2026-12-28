//! Turbine shuffle / retransmit / FEC adversarial tests.
//!
//! Local models only: no datagram is sent, no peer contacted,
//! and nothing here proves Agave draw-stream compatibility or
//! live UDP behaviour (see `LIVE_TURBINE_NR11_SEAM`).

use shc_core::auth::sign_message;
use shc_core::erasure::{
    ErasureError, ErasureParams, PartialCodewordVerdict, encode, verify_partial_codeword,
};
use shc_core::hash::sha256;
use shc_core::shred_ingest::{
    AuthIngestOutcome, BandwidthConfigError, FanoutDecision, FanoutTreeError, HARD_MAX_PEERS,
    HARD_MAX_TURBINE_BANDWIDTH_BYTES_PER_SEC, IngestOutcome, IngestShred, LIVE_TURBINE_NR11_SEAM,
    MAX_SHRED_DATAGRAM_BYTES, RetransmitDecision, ShredIngest, ShredIngestConfig, ShredKind,
    ShredSource, TURBINE_SHUFFLE_LABEL, TurbineBandwidthAccount, TurbinePeer,
    fanout_plan_bytes_for, simulate_turbine_delivery, turbine_seed, turbine_shuffle_for_shred,
    turbine_shuffle_peers,
};

const SLOT: u64 = 100;
const VERSION: u16 = 42;

fn peer(tag: u8) -> [u8; 32] {
    [tag; 32]
}

fn tp(tag: u8, stake: u64) -> TurbinePeer {
    TurbinePeer {
        pubkey: peer(tag),
        stake,
    }
}

// ------------------------------------------------------------------
// Canonical-distribution shuffle
// ------------------------------------------------------------------

#[test]
fn shuffle_root_share_is_proportional_to_stake() {
    // The rendezvous model roots a 3:1 pair ~5/6 of the time;
    // canonical weighted sampling must root it 3/4.
    let leader = peer(99);
    let peers = vec![tp(1, 3), tp(2, 1)];
    let trials = 4_000u32;
    let mut big_roots = 0u32;
    for index in 0..trials {
        let ordered =
            turbine_shuffle_for_shred(&peers, &leader, SLOT, index, ShredKind::Data).unwrap();
        if ordered[0].pubkey == peer(1) {
            big_roots += 1;
        }
    }
    let share = f64::from(big_roots) / f64::from(trials);
    assert!(
        (0.70..0.80).contains(&share),
        "3:1 stake root share {share:.3} (expect ~0.75 proportional)"
    );
}

#[test]
fn shuffle_is_permutation_input_order_invariant_and_per_shred() {
    let leader = peer(99);
    let peers: Vec<TurbinePeer> = (1..=30u8).map(|t| tp(t, u64::from(t) * 7)).collect();
    let a = turbine_shuffle_for_shred(&peers, &leader, SLOT, 0, ShredKind::Data).unwrap();
    let mut reversed = peers.clone();
    reversed.reverse();
    assert_eq!(
        turbine_shuffle_for_shred(&reversed, &leader, SLOT, 0, ShredKind::Data).unwrap(),
        a,
        "pure function of peer set + seed"
    );
    let mut seen: Vec<[u8; 32]> = a.iter().map(|p| p.pubkey).collect();
    seen.sort();
    let mut expect: Vec<[u8; 32]> = peers.iter().map(|p| p.pubkey).collect();
    expect.sort();
    assert_eq!(seen, expect, "every peer exactly once");
    // Different shred (index/kind/slot) => different tree, root rotates.
    let mut roots = std::collections::BTreeSet::new();
    for index in 0..100u32 {
        let ordered =
            turbine_shuffle_for_shred(&peers, &leader, SLOT, index, ShredKind::Data).unwrap();
        roots.insert(ordered[0].pubkey);
    }
    assert!(
        roots.len() > 5,
        "root rotates across shreds: {}",
        roots.len()
    );
    assert_ne!(
        turbine_shuffle_for_shred(&peers, &leader, SLOT, 0, ShredKind::Data).unwrap(),
        turbine_shuffle_for_shred(&peers, &leader, SLOT, 0, ShredKind::Coding).unwrap(),
        "data and coding shreds do not share a tree"
    );
    assert!(TURBINE_SHUFFLE_LABEL.contains("not Agave"));
    assert!(!LIVE_TURBINE_NR11_SEAM.is_empty());
}

#[test]
fn shuffle_sybil_zero_stake_never_roots_and_duplicates_buy_nothing() {
    let leader = peer(99);
    let mut peers = vec![tp(1, 1), tp(1, 1), tp(1, 1), tp(99, u64::MAX)];
    for i in 0..500u32 {
        let mut pubkey = [0u8; 32];
        pubkey[..4].copy_from_slice(&(1_000 + i).to_le_bytes());
        peers.push(TurbinePeer { pubkey, stake: 0 });
    }
    for index in 0..50u32 {
        let ordered =
            turbine_shuffle_for_shred(&peers, &leader, SLOT, index, ShredKind::Data).unwrap();
        assert_eq!(ordered.len(), 501, "leader out, duplicates collapsed");
        assert_eq!(ordered[0].pubkey, peer(1), "only staked peer roots");
        assert!(ordered[1..].iter().all(|p| p.stake == 0));
        assert!(ordered.iter().all(|p| p.pubkey != leader));
    }
}

#[test]
fn shuffle_extreme_stakes_no_overflow_and_oversized_refused() {
    let leader = peer(99);
    // Total stake exceeds u64: u128 accounting must hold.
    let peers = vec![tp(1, u64::MAX), tp(2, u64::MAX), tp(3, u64::MAX - 1)];
    let ordered = turbine_shuffle_for_shred(&peers, &leader, SLOT, 0, ShredKind::Data).unwrap();
    assert_eq!(ordered.len(), 3);
    let flood: Vec<TurbinePeer> = (0..=HARD_MAX_PEERS)
        .map(|i| {
            let mut pubkey = [0u8; 32];
            pubkey[..8].copy_from_slice(&(i as u64).to_le_bytes());
            TurbinePeer { pubkey, stake: 1 }
        })
        .collect();
    assert_eq!(
        turbine_shuffle_peers(
            &flood,
            &turbine_seed(&leader, SLOT, 0, ShredKind::Data),
            &leader
        ),
        Err(FanoutTreeError::TooManyPeers {
            got: HARD_MAX_PEERS + 1,
            cap: HARD_MAX_PEERS,
        })
    );
    // Empty / leader-only sets shuffle to empty, not a panic.
    assert!(
        turbine_shuffle_for_shred(&[], &leader, SLOT, 0, ShredKind::Data)
            .unwrap()
            .is_empty()
    );
    assert!(
        turbine_shuffle_for_shred(&[tp(99, 5)], &leader, SLOT, 0, ShredKind::Data)
            .unwrap()
            .is_empty()
    );
}

// ------------------------------------------------------------------
// Bandwidth account
// ------------------------------------------------------------------

#[test]
fn bandwidth_account_all_or_nothing_refill_and_clock_clamp() {
    let mut acct = TurbineBandwidthAccount::new(1_000, 2_000).unwrap();
    assert!(acct.try_charge(2_000, 0));
    assert!(!acct.try_charge(1, 0), "empty budget refuses");
    assert_eq!(acct.charged_bytes(), 2_000);
    assert_eq!(acct.suppressed_charges(), 1);
    // Regressed clock grants nothing.
    assert!(!acct.try_charge(1, 0));
    // 500 ms at 1000 B/s refills exactly 500 bytes.
    assert_eq!(acct.available_bytes(500), 500);
    assert!(!acct.try_charge(501, 500), "all-or-nothing");
    assert!(acct.try_charge(500, 500));
    // Long idle caps at burst, never accumulates beyond.
    assert_eq!(acct.available_bytes(10_000_000), 2_000);
    // Zero charge always succeeds, even empty.
    assert!(acct.try_charge(2_000, 10_000_000));
    assert!(acct.try_charge(0, 10_000_000));
}

#[test]
fn bandwidth_account_config_cannot_disable_budget() {
    assert_eq!(
        TurbineBandwidthAccount::new(0, 1),
        Err(BandwidthConfigError::Zero("bytes_per_sec"))
    );
    assert_eq!(
        TurbineBandwidthAccount::new(1, 0),
        Err(BandwidthConfigError::Zero("burst_bytes"))
    );
    assert!(matches!(
        TurbineBandwidthAccount::new(HARD_MAX_TURBINE_BANDWIDTH_BYTES_PER_SEC + 1, 1),
        Err(BandwidthConfigError::AboveHardCap(_))
    ));
    assert_eq!(
        TurbineBandwidthAccount::new(1, 100_000_000),
        Err(BandwidthConfigError::BurstExceedsRate),
        "huge burst under tiny rate is an amplification window"
    );
    assert_eq!(
        fanout_plan_bytes_for(200, u32::MAX),
        200 * u64::from(MAX_SHRED_DATAGRAM_BYTES),
        "payload length clamped, never trusted"
    );
}

// ------------------------------------------------------------------
// Authenticated shred fixture (layout as in the devnet turbine tests)
// ------------------------------------------------------------------

fn leader_key() -> [u8; 32] {
    sign_message(&[7u8; 32], b"probe").1
}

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
        d[85] = if i == 31 { 0xc0 } else { 0 };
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

fn auth_ingested(
    ing: &mut ShredIngest,
    set: &[Vec<u8>],
    index: u32,
) -> (IngestShred, IngestOutcome) {
    let outcome = match ing.ingest_authenticated(
        &set[index as usize],
        &leader_key(),
        Some(VERSION),
        ShredSource::Turbine,
        1_000,
    ) {
        AuthIngestOutcome::Verified { outcome, .. } => outcome,
        other => panic!("authenticated ingest refused: {other:?}"),
    };
    let shred = IngestShred {
        slot: SLOT,
        kind: ShredKind::Data,
        index,
        fec_set_index: 0,
        parent_offset: Some(1),
        last_in_slot: index == 31,
        payload_len: set[index as usize].len() as u32,
        content_digest: sha256(&set[index as usize]),
        source: ShredSource::Turbine,
    };
    (shred, outcome)
}

fn ingest_with_fanout(fanout: u32) -> ShredIngest {
    ShredIngest::new(ShredIngestConfig {
        retransmit_max_children: fanout,
        ..ShredIngestConfig::default()
    })
    .unwrap()
}

// ------------------------------------------------------------------
// Retransmit fanout + bandwidth + dedup interaction
// ------------------------------------------------------------------

#[test]
fn plan_with_bandwidth_charges_children_times_bytes_and_accounts_metrics() {
    let set = signed_fec_set();
    let mut ing = ingest_with_fanout(2);
    let (shred, outcome) = auth_ingested(&mut ing, &set, 0);
    let ordered = vec![peer(1), peer(2), peer(3)]; // root -> 2 children
    let mut acct = TurbineBandwidthAccount::new(1_000_000, 1_000_000).unwrap();
    let decision = ing.plan_fanout_with_bandwidth(
        &shred,
        &outcome,
        &ordered,
        &peer(1),
        &peer(99),
        1_000,
        &mut acct,
    );
    let FanoutDecision::Forward(plan) = decision else {
        panic!("expected Forward, got {decision:?}");
    };
    assert_eq!(plan.children.len(), 2);
    assert_eq!(acct.charged_bytes(), 2 * 1203);
    assert_eq!(ing.metrics().retransmit_children_planned, 2);
    assert_eq!(ing.metrics().retransmit_bytes_planned, 2 * 1203);

    // Duplicate presentation forwards nothing and charges nothing,
    // however often repeated (duplication flood is free to drop).
    for _ in 0..50 {
        assert_eq!(
            ing.plan_fanout_with_bandwidth(
                &shred,
                &outcome,
                &ordered,
                &peer(1),
                &peer(99),
                1_001,
                &mut acct,
            ),
            FanoutDecision::Suppress(RetransmitDecision::SuppressDuplicate)
        );
    }
    assert_eq!(acct.charged_bytes(), 2 * 1203);
    assert_eq!(ing.metrics().retransmitted, 1);
}

#[test]
fn plan_with_bandwidth_unaffordable_spends_no_dedup_and_retries() {
    let set = signed_fec_set();
    let mut ing = ingest_with_fanout(200);
    let (shred, outcome) = auth_ingested(&mut ing, &set, 0);
    // Root of a 201-peer tree fans out to 200 children:
    // 200 * 1203 bytes, far above a 10k budget.
    let ordered: Vec<[u8; 32]> = (0..201u32)
        .map(|i| {
            let mut p = [0u8; 32];
            p[..4].copy_from_slice(&i.to_le_bytes());
            p
        })
        .collect();
    let mut acct = TurbineBandwidthAccount::new(10_000, 10_000).unwrap();
    assert_eq!(
        ing.plan_fanout_with_bandwidth(
            &shred,
            &outcome,
            &ordered,
            &ordered[0],
            &peer(99),
            1_000,
            &mut acct,
        ),
        FanoutDecision::Suppress(RetransmitDecision::SuppressRateLimited)
    );
    assert_eq!(acct.charged_bytes(), 0);
    assert_eq!(ing.metrics().retransmitted, 0);
    assert_eq!(ing.metrics().retransmit_bandwidth_suppressed, 1);
    // No dedup consumed: with budget, the same shred forwards.
    let mut rich = TurbineBandwidthAccount::new(1_000_000, 1_000_000).unwrap();
    let decision = ing.plan_fanout_with_bandwidth(
        &shred,
        &outcome,
        &ordered,
        &ordered[0],
        &peer(99),
        1_001,
        &mut rich,
    );
    let FanoutDecision::Forward(plan) = decision else {
        panic!("retry must forward, got {decision:?}");
    };
    assert_eq!(plan.children.len(), 200);
    assert_eq!(rich.charged_bytes(), 200 * 1203);
}

#[test]
fn plan_with_bandwidth_invalid_tree_and_leaf_charge_nothing() {
    let set = signed_fec_set();
    let mut ing = ingest_with_fanout(2);
    let (shred, outcome) = auth_ingested(&mut ing, &set, 0);
    let mut acct = TurbineBandwidthAccount::new(1, 1).unwrap();
    // Leader in tree: invalid, nothing charged, gate untouched.
    assert_eq!(
        ing.plan_fanout_with_bandwidth(
            &shred,
            &outcome,
            &[peer(1), peer(99)],
            &peer(1),
            &peer(99),
            1_000,
            &mut acct,
        ),
        FanoutDecision::InvalidTree(FanoutTreeError::LeaderInTree)
    );
    assert_eq!(acct.charged_bytes(), 0);
    // Leaf (zero children) costs zero bytes: forwards on an
    // empty budget after the invalid attempt.
    assert!(acct.try_charge(1, 1_000));
    let decision = ing.plan_fanout_with_bandwidth(
        &shred,
        &outcome,
        &[peer(2), peer(1)],
        &peer(1),
        &peer(99),
        1_001,
        &mut acct,
    );
    let FanoutDecision::Forward(plan) = decision else {
        panic!("leaf must forward, got {decision:?}");
    };
    assert!(plan.children.is_empty());
    assert_eq!(acct.charged_bytes(), 1, "only the manual charge");
}

#[test]
fn plan_fanout_shuffled_uses_shuffle_and_refuses_absent_self() {
    let set = signed_fec_set();
    let mut ing = ingest_with_fanout(2);
    let (shred, outcome) = auth_ingested(&mut ing, &set, 0);
    let peers: Vec<TurbinePeer> = (1..=7u8).map(|t| tp(t, 100)).collect();
    // Absent self: invalid tree, no dedup consumed.
    assert_eq!(
        ing.plan_fanout_shuffled(&shred, &outcome, &peers, &peer(42), &peer(99), 1_000),
        FanoutDecision::InvalidTree(FanoutTreeError::SelfNotInTree)
    );
    let ordered = turbine_shuffle_for_shred(&peers, &peer(99), SLOT, 0, ShredKind::Data).unwrap();
    let root = ordered[0].pubkey;
    let decision = ing.plan_fanout_shuffled(&shred, &outcome, &peers, &root, &peer(99), 1_001);
    let FanoutDecision::Forward(plan) = decision else {
        panic!("root must forward, got {decision:?}");
    };
    assert_eq!(plan.self_index, Some(0));
    assert_eq!(plan.children.len(), 2);
    assert_eq!(
        plan.children,
        vec![ordered[1].pubkey, ordered[2].pubkey],
        "children are the shuffled tree's next layer"
    );
}

// ------------------------------------------------------------------
// Loss / duplication simulation
// ------------------------------------------------------------------

#[test]
fn delivery_simulation_loss_cascades_and_duplicates_ignored() {
    // Layers [1,2,4] at fanout 2 over 7 peers.
    let full = simulate_turbine_delivery(7, 2, &[]).unwrap();
    assert_eq!(full.delivered.len(), 7);
    assert!(full.repair_needed.is_empty());
    assert_eq!(full.edges_attempted, 6);
    assert_eq!(full.edges_delivered, 6);

    // Root loss: nobody receives, no edges attempted.
    let root_lost = simulate_turbine_delivery(7, 2, &[0]).unwrap();
    assert!(root_lost.delivered.is_empty());
    assert_eq!(root_lost.repair_needed.len(), 7);
    assert_eq!(root_lost.edges_attempted, 0);

    // Interior loss (index 1) cascades to its subtree 3,4 only.
    let interior = simulate_turbine_delivery(7, 2, &[1, 1, 999]).unwrap();
    assert_eq!(interior.delivered, vec![0, 2, 5, 6]);
    assert_eq!(interior.repair_needed, vec![1, 3, 4]);
    assert_eq!(interior.edges_delivered, 3);

    // Leaf loss hurts only itself.
    let leaf = simulate_turbine_delivery(7, 2, &[6]).unwrap();
    assert_eq!(leaf.repair_needed, vec![6]);
    assert_eq!(leaf.edges_attempted, 6, "edge to dropped leaf attempted");

    // Fanout-1 chain: one break starves everything below.
    let chain = simulate_turbine_delivery(5, 1, &[2]).unwrap();
    assert_eq!(chain.delivered, vec![0, 1]);
    assert_eq!(chain.repair_needed, vec![2, 3, 4]);

    assert!(simulate_turbine_delivery(7, 0, &[]).is_none());
    assert!(simulate_turbine_delivery(HARD_MAX_PEERS + 1, 2, &[]).is_none());
    assert_eq!(
        simulate_turbine_delivery(0, 2, &[])
            .unwrap()
            .delivered
            .len(),
        0
    );
}

// ------------------------------------------------------------------
// FEC partial codeword
// ------------------------------------------------------------------

fn sample(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

#[test]
fn partial_codeword_consistent_with_surplus_and_corrupt_dropped() {
    let params = ErasureParams::new(4, 2).unwrap();
    let encoded = encode(params, &sample(401, 3)).unwrap();
    let mut slots: Vec<Option<&[u8]>> = encoded.shards.iter().map(|s| Some(s.as_slice())).collect();
    assert_eq!(
        verify_partial_codeword(&encoded.manifest, &slots).unwrap(),
        PartialCodewordVerdict::Consistent {
            valid: 6,
            corrupt: 0,
            surplus: 2
        }
    );
    // One data shard missing, both parity present: still judged.
    slots[1] = None;
    assert_eq!(
        verify_partial_codeword(&encoded.manifest, &slots).unwrap(),
        PartialCodewordVerdict::Consistent {
            valid: 5,
            corrupt: 0,
            surplus: 1
        }
    );
    // Corrupt parity (hash mismatch) is an erasure, not a refutation.
    let mut bad_parity = encoded.shards[5].clone();
    bad_parity[0] ^= 0xff;
    slots[5] = Some(&bad_parity);
    assert_eq!(
        verify_partial_codeword(&encoded.manifest, &slots).unwrap(),
        PartialCodewordVerdict::Consistent {
            valid: 4,
            corrupt: 1,
            surplus: 0
        }
    );
}

#[test]
fn partial_codeword_transplanted_parity_with_hash_is_invalid() {
    // Adversary transplants parity + its manifest hash from a
    // different codeword: every shard hash matches, yet the set
    // is not a codeword. reconstruct() alone would return the
    // data and never notice; the partial check must refute.
    let params = ErasureParams::new(4, 2).unwrap();
    let encoded = encode(params, &sample(401, 3)).unwrap();
    let other = encode(params, &sample(401, 9)).unwrap();
    let mut manifest = encoded.manifest.clone();
    manifest.shard_hashes[4] = other.manifest.shard_hashes[4];
    let mut shards = encoded.shards.clone();
    shards[4] = other.shards[4].clone();
    let slots: Vec<Option<&[u8]>> = shards.iter().map(|s| Some(s.as_slice())).collect();
    assert_eq!(
        verify_partial_codeword(&manifest, &slots).unwrap(),
        PartialCodewordVerdict::InvalidCodeword {
            index: Some(4),
            valid: 6,
            corrupt: 0
        }
    );
}

#[test]
fn partial_codeword_missing_data_plus_transplanted_parity_refuted() {
    // Data missing, recovery would run over transplanted parity:
    // reconstruction fails the content hash => invalid codeword,
    // culprit unknown, bytes never trusted.
    let params = ErasureParams::new(4, 1).unwrap();
    let encoded = encode(params, &sample(400, 3)).unwrap();
    let other = encode(params, &sample(400, 9)).unwrap();
    let mut manifest = encoded.manifest.clone();
    manifest.shard_hashes[4] = other.manifest.shard_hashes[4];
    let mut shards = encoded.shards.clone();
    shards[4] = other.shards[4].clone();
    let mut slots: Vec<Option<&[u8]>> = shards.iter().map(|s| Some(s.as_slice())).collect();
    slots[0] = None;
    assert_eq!(
        verify_partial_codeword(&manifest, &slots).unwrap(),
        PartialCodewordVerdict::InvalidCodeword {
            index: None,
            valid: 4,
            corrupt: 0
        }
    );
}

#[test]
fn partial_codeword_insufficient_is_not_a_refutation() {
    let params = ErasureParams::new(4, 2).unwrap();
    let encoded = encode(params, &sample(401, 3)).unwrap();
    let mut slots: Vec<Option<&[u8]>> = vec![None; 6];
    slots[0] = Some(&encoded.shards[0]);
    slots[4] = Some(&encoded.shards[4]);
    // Duplicated shard in the wrong slot: hash binds the index,
    // so it counts corrupt, never as a second valid leaf.
    slots[1] = Some(&encoded.shards[0]);
    assert_eq!(
        verify_partial_codeword(&encoded.manifest, &slots).unwrap(),
        PartialCodewordVerdict::Insufficient {
            valid: 2,
            corrupt: 1,
            needed: 4
        }
    );
    // Malformed shapes are errors before any hashing.
    assert!(matches!(
        verify_partial_codeword(&encoded.manifest, &slots[..5]),
        Err(ErasureError::WrongShardCount { .. })
    ));
    let oversize = vec![0u8; encoded.manifest.shard_len + 1];
    slots[2] = Some(&oversize);
    assert!(matches!(
        verify_partial_codeword(&encoded.manifest, &slots),
        Err(ErasureError::WrongShardLength { index: 2, .. })
    ));
}

#[test]
fn fec_invalid_codeword_report_reopens_repair_via_ingest() {
    // End-to-end seam: threshold accounting completes the slot,
    // the caller's RS verdict (here: invalid codeword) revokes
    // credit, missing data becomes repair-plannable again, and
    // duplicate reports are idempotent.
    use shc_core::shred_ingest::FecCodewordInvalidOutcome;
    let set = signed_fec_set();
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    ing.set_root(SLOT - 1);
    for i in (0..30).chain([31]) {
        auth_ingested(&mut ing, &set, i);
    }
    // One coding shred reaches the 32-of-64 threshold.
    match ing.ingest_authenticated(
        &set[32],
        &leader_key(),
        Some(VERSION),
        ShredSource::Turbine,
        1_001,
    ) {
        AuthIngestOutcome::Verified { .. } => {}
        other => panic!("coding ingest refused: {other:?}"),
    }
    assert!(ing.slot_status(SLOT).unwrap().complete);
    assert_eq!(
        ing.note_fec_codeword_invalid(SLOT, 0),
        FecCodewordInvalidOutcome::Recorded {
            revoked_recovered: 1
        }
    );
    assert!(!ing.slot_status(SLOT).unwrap().complete);
    assert_eq!(ing.missing_data(SLOT, 10), vec![30]);
    assert_eq!(
        ing.note_fec_codeword_invalid(SLOT, 0),
        FecCodewordInvalidOutcome::AlreadyRecorded
    );
    assert_eq!(ing.metrics().fec_codeword_invalid_reports, 1);
    assert_eq!(ing.metrics().fec_recovered_revoked, 1);
}
