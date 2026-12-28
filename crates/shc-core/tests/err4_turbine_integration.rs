//! (Verified Turbine integration audit):
//! cross-module seams between `shred_ingest`, `repair_service`,
//! `canonical_net`, and `net_runtime`.
//!
//! The single-module files (`err4_turbine_shred`,
//! `err4_turbine_repair`) cover each state machine alone. This
//! file builds the caller glue an integrator must write — there
//! is no production glue: `validator_runtime`/`udp_ingest` never
//! construct `ShredIngest` or `RepairService` — and attacks the
//! seams adversarially: provenance lost in translation
//! (plain/conflicted accounting masks becoming "verified" FEC
//! observations), divergent HighestWindowIndex / root /
//! parent-offset semantics, two repair planners with no shared
//! dedup, canonical wire encoding of planned repairs, Turbine
//! fanout ordering -> leader/root/leaf plans, and FEC-threshold
//! completeness that Reed-Solomon recovery then refutes.
//!
//! Tests whose name/comment says BUG pin current behaviour that
//! is wrong or unsafe at the seam; flip the assertion when the
//! owning module fixes it. Synthetic signed FEC sets only; no
//! peer contacted, no keys beyond fixed test seeds, no
//! Agave-compatibility or Devnet-join claim.

use std::net::SocketAddr;

use shc_core::auth::sign_message;
use shc_core::canonical_net as cnet;
use shc_core::hash::sha256;
use shc_core::net_runtime as net;
use shc_core::repair_service as repair;
use shc_core::shred_ingest as shred;

const VERSION: u16 = 42;
const LEADER_SEED: [u8; 32] = [7u8; 32];
const CHAINED: [u8; 32] = [9u8; 32];
const MAX_SIZE: u16 = 1051; // chained data shred: 88 + 963 payload

fn leader_key() -> [u8; 32] {
    sign_message(&LEADER_SEED, b"probe").1
}

/// One synthetic signed 32 data + 32 coding FEC set, leaf order
/// data then coding. With `parity_valid`, coding shards are the
/// real Reed-Solomon parity of the data erasure shards
/// (`canonical_net::fec_encode_coding_shards`); without it they
/// are signed garbage — individually leader-signed and
/// Merkle-valid, but not a valid codeword.
fn signed_fec_set(
    slot: u64,
    parent_offset: u16,
    last_in_slot: bool,
    payload_tag: u8,
    parity_valid: bool,
) -> Vec<Vec<u8>> {
    let fec = 0u32;
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    for i in 0..32u32 {
        let mut d: Vec<u8> = (0..1203)
            .map(|j| ((j * 7 + i as usize * 13 + usize::from(payload_tag)) % 256) as u8)
            .collect();
        d[64] = 0x96;
        d[65..73].copy_from_slice(&slot.to_le_bytes());
        d[73..77].copy_from_slice(&(fec + i).to_le_bytes());
        d[77..79].copy_from_slice(&VERSION.to_le_bytes());
        d[79..83].copy_from_slice(&fec.to_le_bytes());
        d[83..85].copy_from_slice(&parent_offset.to_le_bytes());
        d[85] = if i == 31 {
            if last_in_slot { 0xc0 } else { 0x40 }
        } else {
            0
        };
        d[86..88].copy_from_slice(&MAX_SIZE.to_le_bytes());
        shreds.push(d);
    }
    // Data erasure shard is datagram[64..1051]; coding shard is
    // datagram[89..1076]; both 987 bytes, neither covers the
    // signature, chained root, or proof inserted below.
    let coding_shards: Vec<Vec<u8>> = if parity_valid {
        let data_shards: Vec<&[u8]> = shreds.iter().map(|d| &d[64..1051]).collect();
        cnet::fec_encode_coding_shards(&data_shards).unwrap()
    } else {
        (0..32)
            .map(|pos| {
                (0..987)
                    .map(|j| ((j * 5 + pos * 29 + usize::from(payload_tag)) % 256) as u8)
                    .collect()
            })
            .collect()
    };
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
        d[89..1076].copy_from_slice(&coding_shards[pos as usize]);
        shreds.push(d);
    }
    for (leaf, s) in shreds.iter_mut().enumerate() {
        let proof_start = if leaf < 32 { 1083 } else { 1108 };
        s[proof_start - 32..proof_start].copy_from_slice(&CHAINED);
    }
    let mut level: Vec<[u8; 32]> = shreds
        .iter()
        .enumerate()
        .map(|(leaf, s)| {
            let proof_start = if leaf < 32 { 1083 } else { 1108 };
            let mut input = vec![0x00];
            input.extend_from_slice(b"SOLANA_MERKLE_SHREDS_LEAF");
            input.extend_from_slice(&s[64..proof_start]);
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
    for (leaf, s) in shreds.iter_mut().enumerate() {
        let proof_start = if leaf < 32 { 1083 } else { 1108 };
        let mut index = leaf;
        for (depth, level) in levels.iter().take(6).enumerate() {
            let sibling = level[index ^ 1];
            let at = proof_start + depth * 20;
            s[at..at + 20].copy_from_slice(&sibling[..20]);
            index /= 2;
        }
    }
    let (signature, _) = sign_message(&LEADER_SEED, &root);
    for s in &mut shreds {
        s[..64].copy_from_slice(&signature);
    }
    shreds
}

fn new_ing_rooted99() -> shred::ShredIngest {
    let mut ing = shred::ShredIngest::new(shred::ShredIngestConfig::default()).unwrap();
    ing.set_root(99);
    ing
}

fn auth(
    ing: &mut shred::ShredIngest,
    datagram: &[u8],
    source: shred::ShredSource,
    now: u64,
) -> shred::AuthIngestOutcome {
    ing.ingest_authenticated(datagram, &leader_key(), Some(VERSION), source, now)
}

fn auth_ok(
    ing: &mut shred::ShredIngest,
    datagram: &[u8],
    source: shred::ShredSource,
    now: u64,
) -> shred::IngestOutcome {
    match auth(ing, datagram, source, now) {
        shred::AuthIngestOutcome::Verified { outcome, .. } => outcome,
        other => panic!("expected Verified, got {other:?}"),
    }
}

/// The evidence glue an integrator must write by hand:
/// `AuthIngestOutcome` carries neither kind/index/fec/version/
/// last-in-slot, so the datagram is re-parsed and the chained
/// root re-sliced here.
fn evidence_from(datagram: &[u8]) -> repair::VerifiedShredEvidence {
    let header = net::parse_canonical_shred(datagram, Some(VERSION)).unwrap();
    let mut chained_root = [0u8; 32];
    chained_root.copy_from_slice(&datagram[header.chained_root_range()]);
    repair::VerifiedShredEvidence {
        slot: header.slot,
        index: header.index,
        fec_set_index: header.fec_set_index,
        kind: match header.kind {
            net::CanonicalShredKind::Data => repair::VerifiedShredKind::Data,
            net::CanonicalShredKind::Coding => repair::VerifiedShredKind::Coding,
        },
        shred_version: header.shred_version,
        leader_signature_verified: true,
        merkle_proof_verified: true,
        chained_root,
        last_in_slot: header.is_last_in_slot(),
    }
}

fn repair_svc(peer_seeds: &[u8]) -> repair::RepairService {
    let cfg = repair::RepairConfig {
        shred_version: VERSION,
        ..Default::default()
    };
    let mut svc = repair::RepairService::new(cfg).unwrap();
    for &seed in peer_seeds {
        svc.upsert_peer(
            repair::PeerInfo {
                id: [seed; 32],
                stake: 1_000,
                endpoint: Some(SocketAddr::from((
                    [93, 184, 216, 34],
                    8_000 + u16::from(seed),
                ))),
                shred_version: VERSION,
            },
            0,
        );
    }
    svc
}

fn dispatch_one(svc: &mut repair::RepairService, now: u64) -> repair::RepairDispatch {
    let outcome = svc.tick(now);
    assert_eq!(outcome.dispatches.len(), 1, "{outcome:?}");
    outcome.dispatches[0]
}

/// Naive mask translation: `FecSetAccounting` masks mix plain
/// and authenticated credits and carry no conflict bit, and
/// `ShredIngest` exposes no authenticated-mask accessor, so
/// this is the only observation an integrator can build from
/// ingest state alone. Several tests show why it is unsafe.
fn naive_observation(ing: &shred::ShredIngest, slot: u64, fec: u32) -> repair::FecSetObservation {
    let acct = ing.fec_accounting(slot, fec).unwrap();
    repair::FecSetObservation {
        slot,
        fec_set_index: fec,
        verified_leaf_mask: u64::from(acct.data_mask) | (u64::from(acct.coding_mask) << 32),
    }
}

fn plain_shred(
    slot: u64,
    kind: shred::ShredKind,
    index: u32,
    last_in_slot: bool,
) -> shred::IngestShred {
    shred::IngestShred {
        slot,
        kind,
        index,
        fec_set_index: 0,
        parent_offset: match kind {
            shred::ShredKind::Data => Some(1),
            shred::ShredKind::Coding => None,
        },
        last_in_slot,
        payload_len: 963,
        content_digest: [index as u8 + 1; 32],
        source: shred::ShredSource::Turbine,
    }
}

// ------------------------------------------------------------------
// Constants / discriminants / costs must agree across modules
// ------------------------------------------------------------------

#[test]
fn constants_discriminants_costs_agree_across_modules() {
    assert_eq!(shred::MAX_SHREDS_PER_SLOT, repair::MAX_SHREDS_PER_SLOT);
    assert_eq!(shred::MAX_SHREDS_PER_SLOT, net::MAX_SHREDS_PER_SLOT);
    assert_eq!(shred::FEC_DATA_SHREDS, repair::FEC_DATA_SHREDS);
    assert_eq!(shred::FEC_CODING_SHREDS, repair::FEC_CODING_SHREDS);
    assert_eq!(u32::from(net::FEC_DATA_SHREDS), shred::FEC_DATA_SHREDS);
    assert_eq!(shred::FEC_RECOVERY_THRESHOLD, repair::FEC_DATA_SHREDS);
    assert_eq!(repair::FEC_SET_LEAVES, 64);
    assert_eq!(
        shred::MAX_ANCESTOR_RESPONSES,
        repair::MAX_ANCESTOR_RESPONSES
    );
    assert_eq!(shred::MAX_ANCESTOR_RESPONSES, cnet::MAX_ANCESTOR_RESPONSES);
    assert_eq!(
        repair::MAX_ORPHAN_RESPONSES,
        cnet::MAX_ORPHAN_REPAIR_RESPONSES
    );
    assert_eq!(shred::MAX_SHRED_SLOT, repair::MAX_REPAIR_SLOT);
    const {
        assert!(
            shred::MAX_SHRED_SLOT < cnet::REPAIR_SLOT_EXCLUSIVE_MAX,
            "every plannable slot must be canonically encodable"
        )
    };
    assert_eq!(
        u64::from(shred::MAX_SHREDS_PER_SLOT),
        cnet::REPAIR_SHRED_INDEX_EXCLUSIVE_MAX
    );
    assert_eq!(
        shred::TURBINE_DATA_PLANE_FANOUT as usize,
        net::TURBINE_DATA_PLANE_FANOUT
    );
    assert_eq!(shred::HARD_MAX_PEERS, repair::HARD_MAX_PEERS);
    assert_eq!(shred::HARD_MAX_OUTSTANDING, repair::HARD_MAX_OUTSTANDING);

    // RepairKey discriminants: both planners and the wire agree.
    let header = cnet::RepairRequestHeader {
        signature: [0; 64],
        sender: [1; 32],
        recipient: [2; 32],
        timestamp_ms: 0,
        nonce: 0,
    };
    let cases = [
        (
            shred::RepairKey::WindowIndex {
                slot: 100,
                index: 3,
            },
            repair::RepairKey::WindowIndex {
                slot: 100,
                index: 3,
            },
            cnet::CanonicalRepairRequest::WindowIndex {
                header,
                slot: 100,
                shred_index: 3,
            },
        ),
        (
            shred::RepairKey::HighestWindowIndex { slot: 100 },
            repair::RepairKey::HighestWindowIndex { slot: 100 },
            cnet::CanonicalRepairRequest::HighestWindowIndex {
                header,
                slot: 100,
                shred_index: 0,
            },
        ),
        (
            shred::RepairKey::Orphan { slot: 100 },
            repair::RepairKey::Orphan { slot: 100 },
            cnet::CanonicalRepairRequest::Orphan { header, slot: 100 },
        ),
        (
            shred::RepairKey::AncestorHashes { slot: 100 },
            repair::RepairKey::AncestorHashes { slot: 100 },
            cnet::CanonicalRepairRequest::AncestorHashes { header, slot: 100 },
        ),
    ];
    for (shred_key, repair_key, wire) in cases {
        assert_eq!(shred_key.discriminant(), repair_key.discriminant());
        assert_eq!(shred_key.discriminant(), wire.discriminant());
        assert_eq!(shred_key.slot(), repair_key.slot());
        // Anti-amplification token costs agree in both directions.
        assert_eq!(
            shred::repair_cost(&shred_key),
            repair::serve_cost(&repair_key)
        );
        assert_eq!(
            shred::repair_cost(&shred_key),
            repair::request_cost(&repair_key)
        );
        let encoded = cnet::encode_canonical_repair_request(&wire);
        assert_eq!(
            u32::from_le_bytes(encoded[..4].try_into().unwrap()),
            wire.discriminant()
        );
        assert_eq!(
            cnet::decode_canonical_repair_request(&encoded).unwrap(),
            wire
        );
    }
}

// ------------------------------------------------------------------
// End-to-end verified path: Turbine -> repair -> deshred
// ------------------------------------------------------------------

#[test]
fn verified_turbine_shred_fulfils_repair_and_deshreds() {
    let set = signed_fec_set(100, 1, true, 3, true);
    let mut ing = new_ing_rooted99();
    for shred_bytes in &set[..31] {
        auth_ok(&mut ing, shred_bytes, shred::ShredSource::Turbine, 1_000);
    }
    // Extent is unknown (no last-in-slot yet), so index 31 is
    // not yet known to exist: missing_data cannot name it and
    // repair for it must be driven by a Highest probe or
    // schedule knowledge, not by missing-index planning.
    assert!(ing.missing_data(100, 32).is_empty());
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        shred::DeshredState::ExtentUnknown
    );

    // Repair the one missing shred through repair_service.
    let mut svc = repair_svc(&[1, 2]);
    assert_eq!(svc.want_shred(100, 31, 1_000), repair::WantOutcome::Added);
    let dispatch = dispatch_one(&mut svc, 1_000);
    assert_eq!(
        dispatch.key,
        repair::RepairKey::WindowIndex {
            slot: 100,
            index: 31
        }
    );

    // Wire response = shred datagram + trailing nonce. A wrong
    // nonce is refused before any ingest work happens.
    let mut packet = set[31].clone();
    packet.extend_from_slice(&dispatch.nonce.to_le_bytes());
    assert!(matches!(
        cnet::split_repair_response_nonce(&packet, dispatch.nonce ^ 1),
        Err(cnet::CanonicalNetError::RepairNonceMismatch { .. })
    ));
    let datagram = cnet::split_repair_response_nonce(&packet, dispatch.nonce).unwrap();
    assert_eq!(datagram, &set[31][..]);

    // Unverified evidence (flags not asserted) never fulfils,
    // even for the exact wanted shred from the expected peer.
    let mut unverified = evidence_from(datagram);
    unverified.leader_signature_verified = false;
    assert!(matches!(
        svc.on_verified_shred_response(&dispatch.peer, dispatch.nonce, &unverified, 1_001),
        repair::VerifiedShredVerdict::Unverified { .. }
    ));
    assert!(svc.is_wanted(&dispatch.key));

    // Authenticated ingest credits it; evidence derived from the
    // same datagram fulfils the repair want.
    let outcome = auth_ok(&mut ing, datagram, shred::ShredSource::Repair, 1_002);
    assert!(matches!(
        outcome,
        shred::IngestOutcome::Accepted {
            slot_complete: true,
            ..
        }
    ));
    assert!(matches!(
        svc.on_verified_shred_response(
            &dispatch.peer,
            dispatch.nonce,
            &evidence_from(datagram),
            1_003
        ),
        repair::VerifiedShredVerdict::Fulfilled { .. }
    ));
    assert!(!svc.is_wanted(&dispatch.key));

    let readiness = ing.deshred_readiness(100).unwrap();
    assert_eq!(readiness.state, shred::DeshredState::Ready);
    assert!(readiness.fully_authenticated);
    assert!(readiness.parent_known);

    // Canonical deshred of the same datagrams joins exactly the
    // ledger regions; FEC completeness counts distinct leaves.
    let headers: Vec<_> = set[..32]
        .iter()
        .map(|d| net::parse_canonical_shred(d, Some(VERSION)).unwrap())
        .collect();
    let pairs: Vec<_> = headers
        .iter()
        .zip(&set[..32])
        .map(|(h, d)| (h, d.as_slice()))
        .collect();
    let run = cnet::deshred_canonical_data_shreds(&pairs).unwrap();
    assert_eq!(run.slot, 100);
    assert_eq!((run.first_index, run.last_index), (0, 31));
    assert!(run.last_in_slot);
    assert_eq!(run.component_ends, vec![31]);
    assert_eq!(run.bytes.len(), 32 * 963);
    let completeness = cnet::canonical_fec_completeness(&pairs).unwrap();
    assert_eq!(completeness.distinct_leaves, 32);
    assert!(completeness.recoverable_in_principle);
    assert!(!completeness.complete, "coding leaves were not presented");

    // One flipped payload byte: signature/root verification
    // refuses it and credits no slot state at all.
    let mut tampered = set[0].clone();
    tampered[200] ^= 0xff;
    let mut fresh = new_ing_rooted99();
    assert!(matches!(
        auth(&mut fresh, &tampered, shred::ShredSource::Turbine, 1_000),
        shred::AuthIngestOutcome::Rejected(_)
    ));
    assert!(fresh.slot_status(100).is_none());
}

// ------------------------------------------------------------------
// BUG: FEC-threshold completeness refuted by Reed-Solomon recovery
// ------------------------------------------------------------------

#[test]
fn fec_threshold_complete_but_invalid_codeword_has_no_repair_path() {
    // Leader-signed set whose coding shreds are NOT the parity
    // of its data. Every shred passes parse + Merkle + leader
    // signature; only RS codeword validity (explicitly unchecked
    // by ingest, see AUTHENTICATED_INGEST_LABEL) is broken.
    let set = signed_fec_set(100, 1, true, 4, false);
    let mut ing = new_ing_rooted99();
    // 31 data (missing 30) + 1 coding = 32-leaf threshold.
    for i in (0..30).chain([31]) {
        auth_ok(&mut ing, &set[i], shred::ShredSource::Turbine, 1_000);
    }
    auth_ok(&mut ing, &set[32], shred::ShredSource::Turbine, 1_001);

    let status = ing.slot_status(100).unwrap();
    assert!(status.complete, "threshold accounting completes the slot");
    assert_eq!(status.data_recovered, 1);
    let readiness = ing.deshred_readiness(100).unwrap();
    assert_eq!(readiness.state, shred::DeshredState::ReadyViaFecThreshold);
    assert!(
        readiness.fully_authenticated,
        "fully-authenticated verdict does not include codeword validity"
    );

    // The recovery the readiness verdict invites then produces
    // wrong bytes silently: with exactly 32 leaves any coding
    // shard defines *a* codeword, so fec_recover_shards
    // succeeds and fabricates a data-30 shard that is not the
    // leader's shred (its header bytes do not even parse as
    // slot 100 / index 30). Nothing in the ingest verdict
    // warns the caller to revalidate recovered shreds.
    let present: Vec<usize> = (0..30).chain([31, 32]).collect();
    let headers: Vec<_> = present
        .iter()
        .map(|&i| net::parse_canonical_shred(&set[i], Some(VERSION)).unwrap())
        .collect();
    let pairs: Vec<_> = headers
        .iter()
        .zip(&present)
        .map(|(h, &i)| (h, set[i].as_slice()))
        .collect();
    let mut shards = cnet::fec_shards_from_shreds(&pairs).unwrap();
    assert_eq!(cnet::fec_recover_shards(&mut shards), Ok(()));
    let recovered = shards[30].as_ref().unwrap();
    assert_ne!(
        recovered.as_slice(),
        &set[30][64..1051],
        "recovered shard is not the leader-signed data shred 30"
    );
    assert!(
        recovered[0] != 0x96
            || recovered[1..9] != 100u64.to_le_bytes()
            || recovered[9..13] != 30u32.to_le_bytes(),
        "recovered shard header does not describe slot 100 index 30"
    );

    // One more coding leaf refutes the codeword outright — but
    // authenticated ingest of that leaf still leaves the slot
    // complete: ingest never runs the codeword check, so the
    // refutation exists only if the caller runs recovery again
    // and knows to distrust the earlier verdict.
    auth_ok(&mut ing, &set[33], shred::ShredSource::Turbine, 1_002);
    assert!(ing.slot_status(100).unwrap().complete);
    let present33: Vec<usize> = (0..30).chain([31, 32, 33]).collect();
    let headers33: Vec<_> = present33
        .iter()
        .map(|&i| net::parse_canonical_shred(&set[i], Some(VERSION)).unwrap())
        .collect();
    let pairs33: Vec<_> = headers33
        .iter()
        .zip(&present33)
        .map(|(h, &i)| (h, set[i].as_slice()))
        .collect();
    let mut shards33 = cnet::fec_shards_from_shreds(&pairs33).unwrap();
    assert_eq!(
        cnet::fec_recover_shards(&mut shards33),
        Err(cnet::CanonicalNetError::FecCodewordMismatch)
    );
    assert!(
        shards33[30].is_none(),
        "failed recovery leaves input unmodified"
    );

    // BUG (deadlock): after that failure there is no way back.
    // missing_data hides the index, plan_repairs skips the
    // complete slot, and repair_service cancels the want as
    // recoverable. No public API invalidates threshold credit
    // or marks a FEC set codeword-invalid, so the slot is stuck
    // "complete" with unrecoverable bytes until root pruning.
    assert!(ing.missing_data(100, 32).is_empty());
    ing.register_peer([1; 32], 1_000);
    let planned = ing.plan_repairs(5_000, 64);
    assert!(
        !planned.iter().any(|p| p.key
            == shred::RepairKey::WindowIndex {
                slot: 100,
                index: 30
            }),
        "complete slot never re-plans the unrecoverable index: {planned:?}"
    );
    let mut svc = repair_svc(&[1]);
    assert_eq!(svc.want_shred(100, 30, 1_000), repair::WantOutcome::Added);
    assert_eq!(
        svc.apply_fec_observation(
            &naive_observation(&ing, 100, 0),
            repair::Priority::High,
            1_001
        ),
        repair::FecWantOutcome::Recoverable {
            verified_leaves: 33,
            cancelled_wants: 1
        }
    );
    assert!(!svc.is_wanted(&repair::RepairKey::WindowIndex {
        slot: 100,
        index: 30
    }));
}

// ------------------------------------------------------------------
// BUG: extent-unknown recoverable set still plans window repair
// ------------------------------------------------------------------

#[test]
fn extent_unknown_recoverable_set_still_plans_window_repair() {
    // Same 32-leaf threshold, but no last-in-slot yet: extent is
    // unknown, so apply_fec_recovery claims nothing and the
    // recoverable hole at index 30 is reported missing and
    // planned for repair — contradicting missing_data's doc
    // ("Indices in FEC-recoverable sets are already accounted
    // as recovered, so everything returned genuinely needs
    // repair") and repair_service's deficit planner, which
    // calls the identical census Recoverable.
    let set = signed_fec_set(100, 1, false, 5, true);
    let mut ing = new_ing_rooted99();
    for i in (0..30).chain([31]) {
        auth_ok(&mut ing, &set[i], shred::ShredSource::Turbine, 1_000);
    }
    auth_ok(&mut ing, &set[32], shred::ShredSource::Turbine, 1_001);

    let acct = ing.fec_accounting(100, 0).unwrap();
    assert!(acct.recoverable());
    assert_eq!(acct.present(), 32);
    assert_eq!(acct.recovered_mask, 0, "no threshold credit without extent");
    assert_eq!(ing.missing_data(100, 32), vec![30]);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        shred::DeshredState::ExtentUnknown
    );

    ing.register_peer([1; 32], 1_000);
    let planned = ing.plan_repairs(3_000, 64);
    assert!(
        planned.iter().any(|p| p.key
            == shred::RepairKey::WindowIndex {
                slot: 100,
                index: 30
            }),
        "shred_ingest repairs a FEC-recoverable index: {planned:?}"
    );
    assert_eq!(
        repair::plan_fec_repair(&naive_observation(&ing, 100, 0)),
        repair::FecRepairPlan::Recoverable {
            verified_leaves: 32
        },
        "repair_service disagrees with shred_ingest on the same census"
    );
}

// ------------------------------------------------------------------
// Provenance lost in translation: plain / conflicted masks
// ------------------------------------------------------------------

#[test]
fn plain_accounting_masks_must_not_become_verified_fec_observation() {
    // 32 unauthenticated plain credits complete the slot in
    // accounting. The only provenance signal is
    // fully_authenticated=false; fec_accounting masks look
    // identical to a fully verified census, and there is no
    // authenticated-mask accessor to build a truthful
    // FecSetObservation from. Naive translation therefore lets
    // an attacker cancel real repair with fake shreds, and a
    // serve gate fed `have = slot_status.complete` serves them.
    let mut ing = new_ing_rooted99();
    for i in 0..32u32 {
        let outcome = ing.ingest(&plain_shred(100, shred::ShredKind::Data, i, i == 31), 1_000);
        assert!(matches!(outcome, shred::IngestOutcome::Accepted { .. }));
    }
    let status = ing.slot_status(100).unwrap();
    assert!(status.complete);
    assert!(!status.conflicted);
    let readiness = ing.deshred_readiness(100).unwrap();
    assert_eq!(readiness.state, shred::DeshredState::Ready);
    assert!(!readiness.fully_authenticated);
    assert_eq!(ing.metrics().auth_verified, 0);

    let mut svc = repair_svc(&[1]);
    assert_eq!(svc.want_shred(100, 30, 1_000), repair::WantOutcome::Added);
    assert_eq!(
        svc.apply_fec_observation(
            &naive_observation(&ing, 100, 0),
            repair::Priority::High,
            1_001
        ),
        repair::FecWantOutcome::Recoverable {
            verified_leaves: 32,
            cancelled_wants: 1
        },
        "plain credits cancel repair when translated naively"
    );
    assert_eq!(
        svc.check_serve(
            &[9; 32],
            repair::RepairKey::WindowIndex {
                slot: 100,
                index: 30
            },
            status.complete,
            1_002
        ),
        repair::ServeDecision::Serve,
        "have=complete loses the unauthenticated provenance"
    );
}

#[test]
fn conflicted_slot_accounting_masks_cancel_repair_if_translated() {
    // Authenticated equivocation: a second leader-signed FEC
    // set for the same slot with a different Merkle root.
    // shred_ingest flags the slot conflicted and never reports
    // it complete/recovered, but FecSetAccounting still shows
    // 32 present leaves with no conflict bit, and
    // FecSetObservation has no field to carry one — so the
    // repair planner cancels wants for a conflicted slot.
    let set_a = signed_fec_set(100, 1, true, 6, true);
    let set_b = signed_fec_set(100, 1, true, 7, true);
    let mut ing = new_ing_rooted99();
    for d in &set_a[..32] {
        auth_ok(&mut ing, d, shred::ShredSource::Turbine, 1_000);
    }
    assert!(ing.slot_status(100).unwrap().complete);
    assert_eq!(
        auth(&mut ing, &set_b[0], shred::ShredSource::Turbine, 1_001),
        shred::AuthIngestOutcome::Rejected(shred::AuthReject::FecMerkleRootMismatch {
            fec_set_index: 0
        })
    );
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted);
    assert!(!status.complete);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        shred::DeshredState::Conflicted
    );
    let acct = ing.fec_accounting(100, 0).unwrap();
    assert_eq!(acct.present(), 32);
    assert!(acct.recoverable());
    assert_eq!(acct.recovered_mask, 0);

    // shred_ingest itself refuses to plan repair for the slot…
    ing.register_peer([1; 32], 1_000);
    let planned = ing.plan_repairs(5_000, 64);
    assert!(
        !planned
            .iter()
            .any(|p| matches!(p.key, shred::RepairKey::WindowIndex { slot: 100, .. })),
        "{planned:?}"
    );
    // …but the translated census cancels repair_service wants.
    let mut svc = repair_svc(&[1]);
    assert_eq!(svc.want_shred(100, 30, 1_000), repair::WantOutcome::Added);
    assert_eq!(
        svc.apply_fec_observation(
            &naive_observation(&ing, 100, 0),
            repair::Priority::High,
            1_001
        ),
        repair::FecWantOutcome::Recoverable {
            verified_leaves: 32,
            cancelled_wants: 1
        }
    );
}

// ------------------------------------------------------------------
// BUG: HighestWindowIndex fulfilment semantics diverge
// ------------------------------------------------------------------

#[test]
fn highest_window_fulfilment_semantics_diverge() {
    // Canonical HighestWindowIndex asks for the peer's highest
    // shred (extent discovery). repair_service treats a
    // non-last report as provisional until corroborated.
    // shred_ingest fulfils the outstanding Highest request —
    // and credits the peer — on ANY authenticated data shred,
    // including index 0, leaving the extent still unknown and
    // re-planning gated on slot staleness.
    let set = signed_fec_set(100, 1, false, 8, true);
    let mut ing = new_ing_rooted99();
    assert!(ing.expect_slot(100, Some(99), 1_000));
    ing.register_peer([1; 32], 1_000);
    let planned = ing.plan_repairs(1_000, 10);
    assert_eq!(planned.len(), 1, "{planned:?}");
    assert_eq!(
        planned[0].key,
        shred::RepairKey::HighestWindowIndex { slot: 100 }
    );

    let outcome = auth_ok(&mut ing, &set[0], shred::ShredSource::Repair, 1_001);
    assert_eq!(
        outcome,
        shred::IngestOutcome::Accepted {
            recovered_now: 0,
            slot_complete: false,
            repair_fulfilled: true,
        },
        "index 0 fulfils an extent-discovery request"
    );
    assert!(ing.outstanding().is_empty());
    assert_eq!(ing.peer_repair_stats(&[1; 32]).unwrap().fulfilled, 1);
    assert_eq!(
        ing.deshred_readiness(100).unwrap().state,
        shred::DeshredState::ExtentUnknown,
        "extent is still unknown after the 'fulfilled' probe"
    );

    // Same response through repair_service: provisional only.
    let mut svc = repair_svc(&[1]);
    assert_eq!(svc.want_highest(100, 1_000), repair::WantOutcome::Added);
    let dispatch = dispatch_one(&mut svc, 1_000);
    assert!(matches!(
        svc.on_verified_shred_response(
            &dispatch.peer,
            dispatch.nonce,
            &evidence_from(&set[0]),
            1_001
        ),
        repair::VerifiedShredVerdict::Provisional {
            reported_index: 0,
            reporters: 1,
            ..
        }
    ));
    assert_eq!(svc.highest_known(100), None);
    assert!(svc.is_wanted(&repair::RepairKey::HighestWindowIndex { slot: 100 }));
}

// ------------------------------------------------------------------
// Canonical wire glue: signing, replay, tamper, clocks, index loss
// ------------------------------------------------------------------

fn signed_canonical(mut request: cnet::CanonicalRepairRequest, sender_seed: &[u8; 32]) -> Vec<u8> {
    let unsigned = cnet::encode_canonical_repair_request(&request);
    let signable = cnet::repair_signable_bytes(&unsigned).unwrap();
    let (signature, _) = sign_message(sender_seed, &signable);
    match &mut request {
        cnet::CanonicalRepairRequest::WindowIndex { header, .. }
        | cnet::CanonicalRepairRequest::HighestWindowIndex { header, .. }
        | cnet::CanonicalRepairRequest::Orphan { header, .. }
        | cnet::CanonicalRepairRequest::AncestorHashes { header, .. } => {
            header.signature = signature;
        }
        cnet::CanonicalRepairRequest::Pong { .. } => panic!("pong has no header"),
    }
    cnet::encode_canonical_repair_request(&request)
}

#[test]
fn canonical_repair_wire_glue_sign_replay_tamper_and_clock() {
    let sender_seed = [11u8; 32];
    let sender = sign_message(&sender_seed, b"probe").1;
    let recipient = [22u8; 32];
    // Planners run on a logical ms clock; the wire header needs
    // wall-clock ms. Feeding the logical clock (1_000) into the
    // header makes every request fail the 10-minute window.
    let wall_ms = 1_700_000_000_000u64;
    let header = |timestamp_ms, nonce| cnet::RepairRequestHeader {
        signature: [0; 64],
        sender,
        recipient,
        timestamp_ms,
        nonce,
    };

    // RepairKey::HighestWindowIndex carries no shred_index, but
    // the wire variant requires one ("highest at or above
    // index"): index 0 and index 31 are different requests and
    // the planner state cannot say which was meant.
    for index in [0u64, 31] {
        let datagram = signed_canonical(
            cnet::CanonicalRepairRequest::HighestWindowIndex {
                header: header(wall_ms, 77),
                slot: 100,
                shred_index: index,
            },
            &sender_seed,
        );
        let decoded = cnet::decode_canonical_repair_request(&datagram).unwrap();
        assert!(matches!(
            decoded,
            cnet::CanonicalRepairRequest::HighestWindowIndex { shred_index, .. }
                if shred_index == index
        ));
        assert_eq!(
            cnet::verify_canonical_repair_request(&datagram, &decoded, &recipient, wall_ms),
            Ok(())
        );
    }

    let datagram = signed_canonical(
        cnet::CanonicalRepairRequest::WindowIndex {
            header: header(wall_ms, 78),
            slot: 100,
            shred_index: 30,
        },
        &sender_seed,
    );
    let decoded = cnet::decode_canonical_repair_request(&datagram).unwrap();
    let mut replay = cnet::RepairReplayCache::new();
    assert_eq!(
        replay.verify_and_record(&datagram, &decoded, &recipient, wall_ms),
        Ok(())
    );
    assert!(matches!(
        replay.verify_and_record(&datagram, &decoded, &recipient, wall_ms),
        Err(cnet::CanonicalNetError::RepairReplayRejected(_))
    ));
    // Wrong recipient and logical-clock timestamp both refuse.
    assert_eq!(
        cnet::verify_canonical_repair_request(&datagram, &decoded, &[33; 32], wall_ms),
        Err(cnet::CanonicalNetError::RepairRecipientMismatch)
    );
    let logical = signed_canonical(
        cnet::CanonicalRepairRequest::WindowIndex {
            header: header(1_000, 79),
            slot: 100,
            shred_index: 30,
        },
        &sender_seed,
    );
    let logical_decoded = cnet::decode_canonical_repair_request(&logical).unwrap();
    assert!(matches!(
        cnet::verify_canonical_repair_request(&logical, &logical_decoded, &recipient, wall_ms),
        Err(cnet::CanonicalNetError::RepairTimestampSkew { .. })
    ));
    // Tampering with the slot after signing breaks the signature.
    let mut tampered = datagram.clone();
    tampered[144] ^= 0x01;
    let tampered_decoded = cnet::decode_canonical_repair_request(&tampered).unwrap();
    assert_eq!(
        cnet::verify_canonical_repair_request(&tampered, &tampered_decoded, &recipient, wall_ms),
        Err(cnet::CanonicalNetError::RepairSignatureInvalid)
    );
}

// ------------------------------------------------------------------
// Two planners, one want: no shared dedup
// ------------------------------------------------------------------

#[test]
fn double_planner_same_want_two_outstanding_no_shared_dedup() {
    // shred_ingest::plan_repairs and repair_service::tick are
    // independent planners over the same RepairKey space with
    // independent nonce spaces and peer tables. Running both
    // (the obvious integration) dispatches the same shred
    // twice; fulfilling one leaves the other outstanding until
    // timeout. An integrator must pick exactly one planner —
    // nothing in either API says so.
    let set = signed_fec_set(100, 1, true, 10, true);
    let mut ing = new_ing_rooted99();
    auth_ok(&mut ing, &set[31], shred::ShredSource::Turbine, 1_000);
    ing.register_peer([1; 32], 1_000);
    let planned = ing.plan_repairs(1_000, 1);
    assert_eq!(planned.len(), 1);
    assert_eq!(
        planned[0].key,
        shred::RepairKey::WindowIndex {
            slot: 100,
            index: 0
        }
    );

    let mut svc = repair_svc(&[1]);
    assert_eq!(svc.want_shred(100, 0, 1_000), repair::WantOutcome::Added);
    let dispatch = dispatch_one(&mut svc, 1_000);
    assert_eq!(
        dispatch.key,
        repair::RepairKey::WindowIndex {
            slot: 100,
            index: 0
        },
        "same want dispatched by both planners"
    );

    // Fulfilling repair_service does not touch shred_ingest's
    // outstanding copy; even a matched response note does not
    // fulfil it — only shred arrival or timeout does.
    assert!(matches!(
        svc.on_verified_shred_response(
            &dispatch.peer,
            dispatch.nonce,
            &evidence_from(&set[0]),
            1_001
        ),
        repair::VerifiedShredVerdict::Fulfilled { .. }
    ));
    assert_eq!(ing.outstanding().len(), 1);
    assert!(matches!(
        ing.note_repair_response(&planned[0].peer, planned[0].nonce, 1_001),
        shred::RepairResponseVerdict::Matched { .. }
    ));
    assert_eq!(ing.outstanding().len(), 1, "match is not fulfilment");
    assert_eq!(
        ing.expire_timeouts(planned[0].deadline_ms),
        vec![shred::RepairKey::WindowIndex {
            slot: 100,
            index: 0
        }]
    );
}

// ------------------------------------------------------------------
// Turbine fanout glue: ordering -> leader/root/leaf plans
// ------------------------------------------------------------------

#[test]
fn fanout_order_leader_root_leaf_glue_and_unvalidated_leader_fanout() {
    let leader = leader_key();
    let mut peers: Vec<shred::TurbinePeer> = (1..=10u8)
        .map(|i| shred::TurbinePeer {
            pubkey: [i; 32],
            stake: if i == 10 { 0 } else { 1_000 },
        })
        .collect();
    // Adversarial gossip input: leader present with huge stake,
    // peer 1 duplicated (1 and 5_000 stake).
    peers.push(shred::TurbinePeer {
        pubkey: leader,
        stake: u64::MAX,
    });
    peers.push(shred::TurbinePeer {
        pubkey: [1; 32],
        stake: 1,
    });
    peers.push(shred::TurbinePeer {
        pubkey: [1; 32],
        stake: 5_000,
    });
    let seed = shred::turbine_seed(&leader, 100, 0, shred::ShredKind::Data);
    assert_ne!(
        seed,
        shred::turbine_seed(&leader, 100, 0, shred::ShredKind::Coding),
        "data/coding shreds of one index get different trees"
    );
    let ordered = shred::turbine_order_peers(&peers, &seed, &leader).unwrap();
    assert_eq!(ordered.len(), 10, "leader removed, duplicates collapsed");
    assert!(!ordered.iter().any(|p| p.pubkey == leader));
    assert_eq!(
        ordered.iter().find(|p| p.pubkey == [1; 32]).unwrap().stake,
        5_000,
        "duplicate collapses to max stake, one tree position"
    );
    assert_eq!(
        ordered.last().unwrap().pubkey,
        [10; 32],
        "zero stake sorts last"
    );
    let ordered_keys: Vec<[u8; 32]> = ordered.iter().map(|p| p.pubkey).collect();

    let shred_id = shred::ShredId {
        slot: 100,
        kind: shred::ShredKind::Data,
        index: 0,
    };
    let leader_plan = shred::leader_fanout_plan(shred_id, &ordered_keys, &leader, 200).unwrap();
    assert_eq!(leader_plan.role, shred::FanoutRole::Leader);
    assert_eq!(leader_plan.children, vec![ordered_keys[0]]);
    // Fixed: leader_fanout_plan clamps fanout to 1..=200,
    // matching retransmitter plans, so layer arithmetic from the
    // leader plan describes the same tree retransmitters plan from.
    let zero = shred::leader_fanout_plan(shred_id, &ordered_keys, &leader, 0).unwrap();
    assert_eq!((zero.fanout, zero.fanout_capped), (1, true));
    let huge = shred::leader_fanout_plan(shred_id, &ordered_keys, &leader, 10_000).unwrap();
    assert_eq!((huge.fanout, huge.fanout_capped), (200, false));

    // Root retransmit plan over the same ordering, gated by
    // authenticated ingest. The IngestShred digest must be
    // sha256(datagram) for chained shreds — that formula is
    // internal to ingest_authenticated and not exposed, so
    // glue that digests differently is silently suppressed.
    let set = signed_fec_set(100, 1, false, 11, true);
    let mut ing = new_ing_rooted99();
    let outcome = auth_ok(&mut ing, &set[0], shred::ShredSource::Turbine, 1_000);
    let ingest_shred = shred::IngestShred {
        slot: 100,
        kind: shred::ShredKind::Data,
        index: 0,
        fec_set_index: 0,
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: 963,
        content_digest: sha256(&set[0]),
        source: shred::ShredSource::Turbine,
    };
    // Invalid tree first: consumes no retransmit state.
    assert_eq!(
        ing.plan_fanout(
            &ingest_shred,
            &outcome,
            &ordered_keys,
            &[99; 32],
            &leader,
            1_000
        ),
        shred::FanoutDecision::InvalidTree(shred::FanoutTreeError::SelfNotInTree)
    );
    let root_plan = match ing.plan_fanout(
        &ingest_shred,
        &outcome,
        &ordered_keys,
        &ordered_keys[0],
        &leader,
        1_000,
    ) {
        shred::FanoutDecision::Forward(plan) => plan,
        other => panic!("expected Forward, got {other:?}"),
    };
    assert_eq!(root_plan.role, shred::FanoutRole::Root);
    assert_eq!(root_plan.layer, Some(0));
    assert_eq!(root_plan.child_indices, net::turbine_children(10, 200, 0));
    assert_eq!(root_plan.children, ordered_keys[1..].to_vec());
    for &child in &root_plan.child_indices {
        assert_eq!(shred::turbine_parent(10, 200, child), Some(0));
    }
    let coverage = shred::fanout_coverage(10, 200);
    assert_eq!(coverage.layers, net::turbine_layer_sizes(10, 200));
    assert_eq!(coverage.layers, vec![1, 9]);
    assert_eq!(coverage.retransmit_edges, 9);
    assert_eq!(coverage.leaf_count, 9);
    // Second presentation of the same shred: duplicate-suppressed.
    assert_eq!(
        ing.plan_fanout(
            &ingest_shred,
            &outcome,
            &ordered_keys,
            &ordered_keys[0],
            &leader,
            1_001
        ),
        shred::FanoutDecision::Suppress(shred::RetransmitDecision::SuppressDuplicate)
    );

    // Wrong-digest glue never forwards, even with a fabricated
    // Accepted outcome for a genuinely authenticated shred.
    let mut fresh = new_ing_rooted99();
    auth_ok(&mut fresh, &set[0], shred::ShredSource::Turbine, 1_000);
    let mut wrong_digest = ingest_shred;
    wrong_digest.content_digest = [0; 32];
    let fabricated = shred::IngestOutcome::Accepted {
        recovered_now: 0,
        slot_complete: false,
        repair_fulfilled: false,
    };
    assert_eq!(
        fresh.decide_retransmit(&wrong_digest, &fabricated, 1_000),
        shred::RetransmitDecision::SuppressSource
    );
    // Source is caller-asserted and not recorded at ingest: the
    // same authenticated shred re-presented as Turbine forwards
    // even if it actually arrived via repair.
    assert!(matches!(
        fresh.decide_retransmit(&ingest_shred, &fabricated, 1_000),
        shred::RetransmitDecision::Forward { .. }
    ));
}

// ------------------------------------------------------------------
// Root / slot-0 / parent-offset semantics diverge
// ------------------------------------------------------------------

#[test]
fn root_parent_offset_and_slot_zero_semantics_diverge() {
    // Slot 0: shred_ingest tracks and completes it; the wire
    // encodes it; repair_service (root defaults to 0, wants at
    // or below root refused) can never repair it.
    let mut ing = shred::ShredIngest::new(shred::ShredIngestConfig::default()).unwrap();
    let genesis = shred::IngestShred {
        slot: 0,
        kind: shred::ShredKind::Data,
        index: 0,
        fec_set_index: 0,
        parent_offset: None,
        last_in_slot: true,
        payload_len: 963,
        content_digest: [1; 32],
        source: shred::ShredSource::Turbine,
    };
    assert!(matches!(
        ing.ingest(&genesis, 1_000),
        shred::IngestOutcome::Accepted {
            slot_complete: true,
            ..
        }
    ));
    let mut svc = repair_svc(&[1]);
    assert_eq!(
        svc.want_shred(0, 0, 1_000),
        repair::WantOutcome::RejectedRooted { root_slot: 0 }
    );
    assert_eq!(
        svc.want_highest(0, 1_000),
        repair::WantOutcome::RejectedRooted { root_slot: 0 }
    );
    let wire = cnet::CanonicalRepairRequest::WindowIndex {
        header: cnet::RepairRequestHeader {
            signature: [0; 64],
            sender: [1; 32],
            recipient: [2; 32],
            timestamp_ms: 0,
            nonce: 1,
        },
        slot: 0,
        shred_index: 0,
    };
    assert_eq!(
        cnet::decode_canonical_repair_request(&cnet::encode_canonical_repair_request(&wire))
            .unwrap(),
        wire
    );

    // Root is Option in shred_ingest (unset = nothing too old)
    // but a concrete 0 in repair_service; the two must be
    // advanced in lockstep by glue or they disagree on what is
    // repairable.
    let mut ing = new_ing_rooted99();
    assert_eq!(
        ing.ingest(&plain_shred(99, shred::ShredKind::Data, 0, false), 1_000),
        shred::IngestOutcome::DroppedTooOld
    );
    assert_eq!(svc.want_shred(99, 0, 1_000), repair::WantOutcome::Added);
    svc.set_root(99);
    assert_eq!(
        svc.want_shred(99, 1, 1_001),
        repair::WantOutcome::RejectedRooted { root_slot: 99 }
    );

    // Parent offset: canonical parse and shred_ingest accept
    // any offset <= slot (u16, up to 65_535); repair_service
    // rejects parent gaps over 4_096. A leader-signed shred
    // with offset 5_000 therefore orphans in shred_ingest but
    // its parent link is Invalid in repair_service, so orphan
    // repair for the gap is never wanted there.
    let set = signed_fec_set(10_000, 5_000, false, 12, true);
    let mut ing = shred::ShredIngest::new(shred::ShredIngestConfig::default()).unwrap();
    auth_ok(&mut ing, &set[0], shred::ShredSource::Turbine, 1_000);
    assert_eq!(ing.slot_status(10_000).unwrap().parent_slot, Some(5_000));
    assert_eq!(
        ing.ancestor_chain(10_000, 16).termination,
        shred::AncestorTermination::UnknownParent { parent: 5_000 }
    );
    let mut svc = repair_svc(&[1]);
    assert_eq!(
        svc.note_slot_parent(10_000, 5_000, 1_000),
        repair::ParentNote::Invalid
    );
    assert_eq!(svc.known_parent(10_000), None);
    assert!(!svc.is_connected(10_000));
}

// ------------------------------------------------------------------
// Ancestor-hash conflict evidence lost in translation
// ------------------------------------------------------------------

#[test]
fn ancestor_hash_conflict_seen_by_repair_service_lost_in_shred_ingest() {
    // repair_service records ancestor hashes and rejects a
    // conflicting hash for the same slot. shred_ingest's
    // note_ancestors accepts the same pairs but stores no hash
    // at all (doc: "Hashes are not verified here"), so feeding
    // both modules the same responses gives opposite verdicts
    // and the conflict evidence exists only on one side.
    let mut svc = repair_svc(&[1]);
    assert_eq!(
        svc.want_ancestor_hashes(100, 1_000),
        repair::WantOutcome::Added
    );
    let dispatch = dispatch_one(&mut svc, 1_000);
    assert_eq!(
        svc.on_ancestor_hashes_response(
            &dispatch.peer,
            dispatch.nonce,
            &[(100, [1; 32]), (99, [2; 32])],
            1_001
        ),
        repair::AncestorHashesVerdict::Accepted {
            recorded: 2,
            already_known: 0
        }
    );
    assert_eq!(
        svc.want_ancestor_hashes(100, 2_000),
        repair::WantOutcome::Added
    );
    let dispatch = dispatch_one(&mut svc, 2_000);
    assert_eq!(
        svc.on_ancestor_hashes_response(&dispatch.peer, dispatch.nonce, &[(100, [9; 32])], 2_001),
        repair::AncestorHashesVerdict::Conflict { slot: 100 }
    );
    assert_eq!(svc.ancestor_hash(100), Some([1; 32]), "first hash kept");

    let mut ing = shred::ShredIngest::new(shred::ShredIngestConfig::default()).unwrap();
    assert!(ing.expect_slot(100, Some(99), 1_000));
    assert_eq!(
        ing.note_ancestors(100, &[(99, [2; 32]), (98, [3; 32])], 1_001),
        Some(2)
    );
    // Conflicting hash for slot 99: accepted, nothing recorded
    // to conflict with.
    assert_eq!(ing.note_ancestors(100, &[(99, [9; 32])], 1_002), Some(0));
    assert_eq!(
        ing.ancestor_chain(100, 16).termination,
        shred::AncestorTermination::NoParentRecorded { slot: 98 }
    );
}
