#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Regression tests for fixes.
use shc_core::auth::sign_message;
use shc_core::canonical_net::*;
use shc_core::cluster::*;
use shc_core::consensus_model::*;
use shc_core::entry_decode::*;
use shc_core::gossip_crds::*;
use shc_core::hash::sha256;
use shc_core::shred_ingest::*;
use shc_core::udp_ingest::*;
use shc_core::validator_runtime::*;

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return out;
        }
    }
}

#[test]
fn b01_fabricated_parsed_crds_rejected() {
    let seed = [7u8; 32];
    let pubkey = sign_message(&seed, b"probe").1;
    // Version data (discriminant 7) signed by owner.
    let mut data = Vec::new();
    data.extend_from_slice(&7u32.to_le_bytes());
    data.extend_from_slice(&pubkey);
    data.extend_from_slice(&1_000u64.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.push(1);
    data.extend_from_slice(&0xabcd_u32.to_le_bytes());
    data.extend_from_slice(&42u32.to_le_bytes());
    let (sig, _) = sign_message(&seed, &data);
    let mut bytes = sig.to_vec();
    bytes.extend_from_slice(&data);
    let value = parse_any_crds_value(&bytes).unwrap();
    assert!(verify_any_crds_value_signature(&bytes, &value).is_ok());
    // Fabricated parsed struct: same signature, different identity hash
    // (stands in for attacker sockets/wallclock) must not verify.
    let mut fabricated = value.clone();
    fabricated.identity_hash = [9u8; 32];
    assert!(verify_any_crds_value_signature(&bytes, &fabricated).is_err());
}

#[test]
fn b03_dedup_eviction_does_not_invert_conflict() {
    let mut cfg = ShredIngestConfig::default();
    cfg.dedup_capacity = 2;
    let mut ing = ShredIngest::new(cfg).unwrap();
    let mk = |slot: u64, index: u32, digest: u8| IngestShred {
        slot,
        kind: ShredKind::Data,
        index,
        fec_set_index: 0,
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: 100,
        content_digest: [digest; 32],
        source: ShredSource::Turbine,
    };
    assert!(matches!(
        ing.ingest(&mk(100, 0, 1), 0),
        shc_core::shred_ingest::IngestOutcome::Accepted { .. }
    ));
    // Evict dedup entry for (100,0).
    ing.ingest(&mk(101, 0, 2), 0);
    ing.ingest(&mk(102, 0, 3), 0);
    // Conflicting copy after eviction: present, digest unknown -> Duplicate,
    // and must not become canonical / conflict the slot.
    assert_eq!(
        ing.ingest(&mk(100, 0, 99), 0),
        shc_core::shred_ingest::IngestOutcome::Duplicate
    );
    assert!(!ing.slot_status(100).unwrap().conflicted);
    assert_eq!(
        ing.ingest(&mk(100, 0, 1), 0),
        shc_core::shred_ingest::IngestOutcome::Duplicate
    );
    assert!(!ing.slot_status(100).unwrap().conflicted);
}

#[test]
fn b09_udp_source_expiry_and_b12_repair_binding() {
    let mut rx = UdpIngestReceiver::new(UdpIngestConfig {
        max_sources: 1,
        ..Default::default()
    })
    .unwrap();
    let ping = |token: u8| {
        let mut d = vec![0u8; 132];
        d[0..4].copy_from_slice(&4u32.to_le_bytes());
        d[36] = token;
        d
    };
    let src1: std::net::SocketAddr = "127.0.0.1:9000".parse().unwrap();
    // Sources key by IP: a different port is the same source.
    let src2: std::net::SocketAddr = "127.0.0.2:9001".parse().unwrap();
    assert!(matches!(
        rx.process_datagram(&ping(1), src1, 0).0,
        shc_core::udp_ingest::IngestOutcome::Accepted(_)
    ));
    assert_eq!(
        rx.process_datagram(&ping(2), src2, 0).0,
        shc_core::udp_ingest::IngestOutcome::SourceTableFull
    );
    // After idle expiry the new source is admitted.
    assert!(matches!(
        rx.process_datagram(&ping(3), src2, 61_000).0,
        shc_core::udp_ingest::IngestOutcome::Accepted(_)
    ));

    assert!(repair_signable_bytes(&[0u8; 200]).is_none());
    assert!(repair_signable_bytes(&ping(1)).is_none());
}

#[test]
fn b10_mixin_budget_and_b11_reconstruct_caps() {
    // Entry with 64 signatures: mixin work >> num_hashes.
    let tx = DecodedEntryTx {
        range: 0..0,
        message_range: 0..0,
        version: EntryTxVersion::Legacy,
        signatures: vec![[1u8; 64]; 64],
    };
    let entry = DecodedEntry {
        index: 0,
        num_hashes: 1,
        hash: [0u8; 32],
        kind: EntryKind::Transactions,
        transactions: vec![tx],
        range: 0..0,
    };
    assert!(poh_entry_next_hash(&[0u8; 32], &entry, &sha256, 10).is_err());
    assert!(poh_entry_next_hash(&[0u8; 32], &entry, &sha256, 10_000).is_ok());

    // Absurd shred index cannot be Complete.
    let batch = encode_entry_batch(
        &[EntryEncodeInput {
            num_hashes: 1,
            hash: [3u8; 32],
            transactions: &[],
        }],
        &EntryDecodeLimits::default(),
    )
    .unwrap();
    let report = reconstruct_block(
        &[ComponentInput {
            slot: 1,
            first_shred_index: 40_000,
            last_shred_index: 40_000,
            data_complete_end: true,
            last_in_slot: true,
            bytes: &batch,
        }],
        &EntryDecodeLimits::default(),
        &BlockExpectations::default(),
    )
    .unwrap();
    assert!(!report.is_complete());
    // Zero-hash tick cannot be Complete.
    let batch0 = encode_entry_batch(
        &[EntryEncodeInput {
            num_hashes: 0,
            hash: [3u8; 32],
            transactions: &[],
        }],
        &EntryDecodeLimits::default(),
    )
    .unwrap();
    let report = reconstruct_block(
        &[ComponentInput {
            slot: 1,
            first_shred_index: 0,
            last_shred_index: 0,
            data_complete_end: true,
            last_in_slot: true,
            bytes: &batch0,
        }],
        &EntryDecodeLimits::default(),
        &BlockExpectations {
            expected_ticks: None,
            hashes_per_tick: None,
            require_final_tick: false,
        },
    )
    .unwrap();
    assert!(!report.is_complete());
}

#[test]
fn b14_b15_b16_b17_b18() {
    // Duplicate validator deduped.
    let entries = vec![
        StakeEntry {
            validator: sim_validator(1),
            stake_lamports: 10,
        },
        StakeEntry {
            validator: sim_validator(1),
            stake_lamports: 99,
        },
        StakeEntry {
            validator: sim_validator(2),
            stake_lamports: 5,
        },
    ];
    let sorted = canonical_sort_stakes(&entries);
    assert_eq!(sorted.len(), 2);
    assert_eq!(sorted[0].stake_lamports, 99);

    // Defensive BitVec.
    let bv = BitVecU8 {
        blocks: vec![0xff],
        bit_len: u64::MAX,
    };
    assert!(bv.get(0));
    assert!(!bv.get(100));
    assert_eq!(bv.count_set(), 8);

    // Zero chunks rejected.
    let mut asm = DuplicateShredAssembler::new(3, 10);
    let v = DuplicateShredValue {
        from: [1u8; 32],
        wallclock: 1,
        slot: 1,
        unused: 0,
        shred_type: 165,
        num_chunks: 0,
        chunk_index: 0,
        chunk: vec![1],
    };
    assert_eq!(asm.add(&v), ChunkOutcome::RejectedTooManyChunks);

    // Jitter validated even for timeout < 4.
    let filter = ParsedCrdsFilter {
        keys: vec![1],
        blocks: vec![u64::MAX],
        bit_len: 64,
        num_bits_set: 64,
        mask: 0,
        mask_bits: 0,
    };
    assert!(pull_response_selected(&filter, &[0u8; 32], 0, 0, 100, 3).is_err());
}

#[test]
fn b26_b27_b28_b29() {
    let snap = StakeSnapshot::new(
        0,
        vec![StakeEntry {
            validator: sim_validator(1),
            stake_lamports: 100,
        }],
    )
    .unwrap();
    assert!(simulate_leader_schedule(&snap, 0, u64::MAX / 2, 1).is_err());
    // Tally only from aggregate_votes; exact threshold.
    let tally = aggregate_votes(
        &snap,
        &[VoteEntry {
            validator: sim_validator(1),
            round: 1,
            for_block: true,
        }],
    )
    .unwrap();
    assert_eq!(
        evaluate_finality(&tally).unwrap(),
        FinalityThresholdOutcome::FastThresholdMet
    );
    // Rooted tower: conflicting vote at root never allowed.
    let mut tower = LegacyVoteTower::new();
    let troot = |slot: u64| {
        let mut r = [0u8; 32];
        r[..8].copy_from_slice(&slot.to_le_bytes());
        r
    };
    for slot in 1..=40u64 {
        let parent = (slot > 1).then(|| troot(slot - 1));
        let _ = tower.push_vote(slot, troot(slot), parent);
    }
    if let Some(root) = tower.root_slot() {
        assert!(!tower.conflicting_vote_allowed_at(root));
        assert!(!tower.conflicting_vote_allowed_at(0));
    }
    // Equivocator cannot manufacture outcome.
    let snap2 = StakeSnapshot::new(
        0,
        vec![
            StakeEntry {
                validator: sim_validator(1),
                stake_lamports: 90,
            },
            StakeEntry {
                validator: sim_validator(2),
                stake_lamports: 10,
            },
        ],
    )
    .unwrap();
    let root = [3u8; 32];
    let votes = [
        AlpenglowVote {
            validator: sim_validator(1),
            slot: 5,
            kind: AlpenglowVoteKind::Notarize,
            root: Some(root),
        },
        AlpenglowVote {
            validator: sim_validator(1),
            slot: 5,
            kind: AlpenglowVoteKind::Notarize,
            root: Some([4u8; 32]),
        },
    ];
    let report = evaluate_alpenglow_certificates(&snap2, 5, root, &votes).unwrap();
    assert_eq!(report.outcome, AlpenglowFinalityModel::Undecided);
    assert_eq!(report.conflicting_validators.len(), 1);
}

#[test]
fn b37_gate_duplicate_digest_and_b41_b42_b43() {
    let proof = |kind: ProofKind, digest: u8| GateProof {
        kind,
        evidence_digest: [digest; 32],
        epoch: 7,
        valid_from_slot: 100,
        valid_until_slot: 1_000,
    };
    let evidence = GateEvidence {
        canonical_networking: Some(proof(ProofKind::CanonicalNetworking, 9)),
        canonical_consensus: Some(proof(ProofKind::CanonicalConsensus, 9)),
        agave_differential: Some(proof(ProofKind::AgaveDifferential, 11)),
        stake: Some(proof(ProofKind::Stake, 12)),
        key_custody: Some(proof(ProofKind::KeyCustody, 13)),
    };
    let report = evaluate_validator_gate(&evidence, 7, 110);
    assert!(!report.ready);
    assert!(
        report
            .invalid
            .iter()
            .any(|i| i.reason == ProofInvalidReason::DuplicateDigest)
    );

    // Huge next_batch rejected before allocation.
    let line = "SHC_NODE_REPORT_V1 node=0 root=".to_string()
        + &"00".repeat(32)
        + " next_batch=999999999 offered=0 accepted=0 executed=0 committed=0 failed=0 duplicate_txs=0 duplicate_deliveries=0 dropped_batches=0 buffered_batches=0 buffered_txs=0 buffered_ids= cpb_dev= timed_offered=0 timed_accepted=0 timed_executed=0 timed_committed=0 elapsed_us=0";
    assert!(NodeProcessReport::from_line(&line, 10).is_err());

    // NaN coordinator wall rejected.
    let config = HarnessConfig::default();
    assert!(aggregate_node_reports(&config, Vec::new(), f64::NAN).is_err());

    // Harness helpers do not panic on accounts=0; cluster bounded.
    let mut cfg = HarnessConfig::default();
    cfg.accounts = 0;
    let _ = harness_batch(&cfg, 0);
    let _ = harness_genesis(&cfg);
    assert!(Cluster::new(10_000, Vec::new(), ClusterConfig::default()).is_err());
}

#[test]
fn b45_socket_public_only() {
    let ci = CanonicalContactInfo {
        pubkey: [1u8; 32],
        wallclock: 1,
        outset: 0,
        shred_version: 1,
        version: CanonicalVersion {
            major: 1,
            minor: 0,
            patch: 0,
            commit: 0,
            feature_set: 0,
            client: 0,
        },
        addrs: vec!["127.0.0.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
        sockets: vec![
            ContactInfoSocket {
                key: 0,
                addr: "127.0.0.1:8000".parse().unwrap(),
            },
            ContactInfoSocket {
                key: 1,
                addr: "8.8.8.8:8000".parse().unwrap(),
            },
            ContactInfoSocket {
                key: 2,
                addr: "169.254.169.254:80".parse().unwrap(),
            },
        ],
        extensions: Vec::new(),
    };
    assert!(ci.socket(0).is_none());
    assert!(ci.socket_allow_private(0).is_some());
    assert!(ci.socket(1).is_some());
    assert!(ci.socket(2).is_none());
    let _ = varint(1);
}
