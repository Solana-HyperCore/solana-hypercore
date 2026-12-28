#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Tests for the standalone snapshot bootstrap + genesis observation
//! model. The module is not wired into `lib.rs` by this track, so it
//! is included by path exactly as a future `pub mod` would expose it.
//! Hash values here are deterministic stand-ins: the model compares
//! hash equality/accounting only (caller computes observed hashes
//! with an established primitive in production wiring).

#[path = "../src/snapshot_bootstrap.rs"]
mod snapshot_bootstrap;

use snapshot_bootstrap::*;

const SLOTS_PER_EPOCH: u64 = 100;

fn hash(seed: u8) -> Hash32 {
    let mut value = [seed; 32];
    value[0] = seed.wrapping_add(1); // never the zero hash for seed 255 either
    value
}

fn genesis() -> Hash32 {
    hash(0xA1)
}

fn pin() -> GenesisPin {
    GenesisPin {
        genesis_hash: genesis(),
        shred_version: Some(42),
        slots_per_epoch: SLOTS_PER_EPOCH,
    }
}

fn observation(head_slot: u64) -> GenesisObservation {
    GenesisObservation {
        genesis_hash: genesis(),
        shred_version: 42,
        observed_head_slot: head_slot,
        source: ObservationSource::PublicRpcReadOnly,
    }
}

/// Manifest with `chunks` chunks of 10 bytes (last chunk may be the
/// same size; total is exactly chunks*10 for simple accounting).
struct TestHasher;
impl SnapshotHasher for TestHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> Hash32 {
        let mut out = [0u8; 32];
        let mut state: u64 = 0xcbf29ce484222325;
        for byte in domain.iter().chain(parts.iter().flat_map(|p| p.iter())) {
            state ^= *byte as u64;
            state = state.wrapping_mul(0x100000001b3);
            out[(state % 32) as usize] ^= (state >> 32) as u8;
        }
        if out == [0; 32] {
            out[0] = 1;
        }
        out
    }
}
fn chunk_bytes(seed: u8, index: u32) -> Vec<u8> {
    (0..10u8)
        .map(|i| seed.wrapping_add(index as u8).wrapping_add(i))
        .collect()
}
fn manifest(slot: u64, kind: SnapshotKind, chunks: u32, seed: u8) -> BootstrapManifest {
    let mut m = BootstrapManifest {
        version: MANIFEST_VERSION,
        genesis_hash: genesis(),
        slot,
        epoch: slot / SLOTS_PER_EPOCH,
        slots_per_epoch: SLOTS_PER_EPOCH,
        kind,
        total_len: chunks as u64 * 10,
        chunk_size: 10,
        chunk_hashes: (0..chunks)
            .map(|i| hash(seed.wrapping_add(i as u8)))
            .collect(),
        content_hash: hash(seed.wrapping_add(0x40)),
        state_root: hash(seed.wrapping_add(0x60)),
        account_count: 1,
    };
    m.chunk_hashes = (0..chunks)
        .map(|i| derive_chunk_hash(&TestHasher, &m, i, &chunk_bytes(seed, i)).unwrap())
        .collect();
    // Bytes-held completion requires the content hash to
    // derive from chunk hashes + root + geometry; producers finalize.
    m.finalize_content_hash(&TestHasher).unwrap();
    m
}

fn full(slot: u64, chunks: u32, seed: u8) -> BootstrapManifest {
    manifest(slot, SnapshotKind::Full, chunks, seed)
}

fn incremental(slot: u64, base: &BootstrapManifest, chunks: u32, seed: u8) -> BootstrapManifest {
    manifest(
        slot,
        SnapshotKind::Incremental {
            base_slot: base.slot,
            base_content_hash: base.content_hash,
        },
        chunks,
        seed,
    )
}

fn offer(manifest: &BootstrapManifest, index: u32) -> ChunkOffer {
    ChunkOffer {
        identity: manifest.identity(),
        index,
        observed_len: manifest.expected_chunk_len(index).unwrap_or(10),
        observed_hash: manifest
            .chunk_hashes
            .get(index as usize)
            .copied()
            .unwrap_or_else(|| hash(0xEE)),
    }
}

fn machine_at_genesis(head_slot: u64) -> BootstrapMachine {
    let mut machine = BootstrapMachine::new(pin()).unwrap();
    machine.observe_genesis(observation(head_slot)).unwrap();
    machine
}

/// Drive a machine with a 2-stage chain (full@100, inc@140) to
/// snapshot-verified.
fn machine_snapshot_verified() -> BootstrapMachine {
    let stage0 = full(100, 3, 0x10);
    let stage1 = incremental(140, &stage0, 2, 0x20);
    let mut machine = machine_at_genesis(150);
    machine
        .begin_snapshot(vec![stage0.clone(), stage1.clone()])
        .unwrap();
    for index in 0..3 {
        machine
            .accept_chunk_bytes(index, &chunk_bytes(0x10, index), &TestHasher)
            .unwrap();
    }
    for index in 0..2 {
        machine
            .accept_chunk_bytes(index, &chunk_bytes(0x20, index), &TestHasher)
            .unwrap();
    }
    assert!(matches!(machine.phase(), Phase::SnapshotVerified { .. }));
    machine
}

fn machine_observer_ready() -> BootstrapMachine {
    let mut machine = machine_snapshot_verified();
    let root = hash(0x77);
    machine.begin_replay(143, root).unwrap();
    machine.record_replay_slot(141, None).unwrap();
    machine.record_replay_slot(142, None).unwrap();
    machine.record_replay_slot(143, Some(root)).unwrap();
    assert!(machine.is_observer_ready());
    machine
}

// ---------------------------------------------------------------------------
// Genesis observation
// ---------------------------------------------------------------------------

#[test]
fn genesis_observation_matches_pin_and_computes_epoch() {
    let facts = observation(250).validate_against(&pin()).unwrap();
    assert_eq!(facts.genesis_hash, genesis());
    assert_eq!(facts.head_epoch, 2);
    assert_eq!(pin().epoch_of(99), 0);
    assert_eq!(pin().epoch_of(100), 1);
    // Operator-config observations are checked against the pin too.
    let mut local = observation(250);
    local.source = ObservationSource::OperatorConfig;
    assert_eq!(local.validate_against(&pin()).unwrap(), facts);
}

#[test]
fn genesis_peer_advertisement_alone_is_refused_without_quarantine() {
    let mut machine = BootstrapMachine::new(pin()).unwrap();
    let mut obs = observation(10);
    obs.source = ObservationSource::PeerAdvertised;
    assert_eq!(
        machine.observe_genesis(obs).unwrap_err(),
        BootstrapError::UntrustedGenesisSource
    );
    // Not quarantined: a better source can retry.
    assert_eq!(machine.phase(), &Phase::AwaitingGenesis);
    machine.observe_genesis(observation(10)).unwrap();
}

#[test]
fn genesis_mismatch_quarantines_until_operator_reset() {
    let mut machine = BootstrapMachine::new(pin()).unwrap();
    let mut obs = observation(10);
    obs.genesis_hash = hash(0xB2);
    assert_eq!(
        machine.observe_genesis(obs).unwrap_err(),
        BootstrapError::GenesisMismatch
    );
    assert_eq!(
        machine.phase(),
        &Phase::Quarantined {
            reason: QuarantineReason::Genesis
        }
    );
    // Even a correct observation cannot auto-recover quarantine.
    assert_eq!(
        machine.observe_genesis(observation(10)).unwrap_err(),
        BootstrapError::Quarantined
    );
    machine.reset();
    assert_eq!(machine.status().resets, 1);
    machine.observe_genesis(observation(10)).unwrap();
}

#[test]
fn shred_version_mismatch_quarantines_and_unpinned_accepts_any() {
    let mut machine = BootstrapMachine::new(pin()).unwrap();
    let mut obs = observation(10);
    obs.shred_version = 43;
    assert_eq!(
        machine.observe_genesis(obs).unwrap_err(),
        BootstrapError::ShredVersionMismatch {
            pinned: 42,
            observed: 43
        }
    );
    assert!(matches!(machine.phase(), Phase::Quarantined { .. }));

    let unpinned = GenesisPin {
        shred_version: None,
        ..pin()
    };
    let mut machine = BootstrapMachine::new(unpinned).unwrap();
    machine.observe_genesis(obs).unwrap();
}

#[test]
fn invalid_pin_is_rejected() {
    assert!(
        BootstrapMachine::new(GenesisPin {
            genesis_hash: ZERO_HASH,
            ..pin()
        })
        .is_err()
    );
    assert!(
        BootstrapMachine::new(GenesisPin {
            slots_per_epoch: 0,
            ..pin()
        })
        .is_err()
    );
    assert!(
        BootstrapMachine::new(GenesisPin {
            slots_per_epoch: MAX_SLOTS_PER_EPOCH + 1,
            ..pin()
        })
        .is_err()
    );
}

#[test]
fn genesis_cannot_be_observed_twice() {
    let mut machine = machine_at_genesis(10);
    assert!(matches!(
        machine.observe_genesis(observation(11)),
        Err(BootstrapError::WrongPhase(_))
    ));
}

// ---------------------------------------------------------------------------
// Manifest validation and codec
// ---------------------------------------------------------------------------

#[test]
fn manifest_encode_decode_round_trip_full_and_incremental() {
    let stage0 = full(100, 3, 0x10);
    let stage1 = incremental(140, &stage0, 2, 0x20);
    for manifest in [stage0, stage1] {
        let encoded = manifest.encode().unwrap();
        assert_eq!(
            encoded.len(),
            MANIFEST_HEADER_BYTES + manifest.chunk_hashes.len() * 32
        );
        assert_eq!(BootstrapManifest::decode(&encoded).unwrap(), manifest);
    }
}

#[test]
fn manifest_validation_rejects_inconsistent_fields() {
    let base = full(100, 3, 0x10);
    let mut cases: Vec<BootstrapManifest> = Vec::new();
    let mut m = base.clone();
    m.version = 2;
    cases.push(m);
    let mut m = base.clone();
    m.genesis_hash = ZERO_HASH;
    cases.push(m);
    let mut m = base.clone();
    m.content_hash = ZERO_HASH;
    cases.push(m);
    let mut m = base.clone();
    m.state_root = ZERO_HASH;
    cases.push(m);
    let mut m = base.clone();
    m.epoch = 99;
    cases.push(m);
    let mut m = base.clone();
    m.chunk_size = 0;
    cases.push(m);
    let mut m = base.clone();
    m.chunk_size = MAX_CHUNK_BYTES + 1;
    cases.push(m);
    let mut m = base.clone();
    m.total_len = 0;
    cases.push(m);
    let mut m = base.clone();
    m.total_len = MAX_TOTAL_LEN + 1;
    cases.push(m);
    let mut m = base.clone();
    m.chunk_hashes.pop(); // count inconsistent with total_len
    cases.push(m);
    let mut m = base.clone();
    m.chunk_hashes[1] = ZERO_HASH;
    cases.push(m);
    let mut m = base.clone();
    m.account_count = MAX_ACCOUNT_COUNT + 1;
    cases.push(m);
    let mut m = base.clone();
    m.slots_per_epoch = 0;
    cases.push(m);
    for case in cases {
        assert!(case.validate().is_err(), "{case:?}");
        assert!(case.encode().is_err());
    }
    // Incremental-specific: base not before slot, zero base hash, gap.
    let mut m = incremental(140, &base, 2, 0x20);
    m.kind = SnapshotKind::Incremental {
        base_slot: 140,
        base_content_hash: base.content_hash,
    };
    assert!(m.validate().is_err());
    let mut m = incremental(140, &base, 2, 0x20);
    m.kind = SnapshotKind::Incremental {
        base_slot: 100,
        base_content_hash: ZERO_HASH,
    };
    assert!(m.validate().is_err());
    // Build at a valid slot first (derive_chunk_hash validates),
    // then move the slot past the incremental gap bound.
    let mut far = incremental(140, &base, 2, 0x20);
    far.slot = 100 + MAX_INCREMENTAL_SLOT_GAP + 1;
    far.epoch = far.slot / SLOTS_PER_EPOCH;
    assert!(far.validate().is_err());
}

#[test]
fn manifest_decode_rejects_malformed_bytes() {
    let encoded = full(100, 3, 0x10).encode().unwrap();

    let mut bad = encoded.clone();
    bad[0] ^= 0xff; // magic
    assert!(BootstrapManifest::decode(&bad).is_err());

    let mut bad = encoded.clone();
    bad[8] = 9; // version
    assert!(BootstrapManifest::decode(&bad).is_err());

    let mut bad = encoded.clone();
    bad[10] = 7; // kind tag
    assert!(BootstrapManifest::decode(&bad).is_err());

    let mut bad = encoded.clone();
    bad[11] = 1; // reserved
    assert!(BootstrapManifest::decode(&bad).is_err());

    // Truncations at every prefix length: error, never panic.
    for len in 0..encoded.len() {
        assert!(
            BootstrapManifest::decode(&encoded[..len]).is_err(),
            "len {len}"
        );
    }
    // Trailing byte.
    let mut bad = encoded.clone();
    bad.push(0);
    assert!(BootstrapManifest::decode(&bad).is_err());
    // Oversize input rejected before parsing.
    assert!(BootstrapManifest::decode(&vec![0u8; MAX_MANIFEST_BYTES + 1]).is_err());
    // Full snapshot smuggling incremental base fields.
    let mut bad = encoded.clone();
    bad[100] = 1; // inside base_slot region
    assert!(BootstrapManifest::decode(&bad).is_err());
}

#[test]
fn manifest_expected_chunk_len_tail() {
    let mut m = full(100, 3, 0x10);
    m.total_len = 25; // 10 + 10 + 5
    m.validate().unwrap();
    assert_eq!(m.expected_chunk_len(0), Some(10));
    assert_eq!(m.expected_chunk_len(2), Some(5));
    assert_eq!(m.expected_chunk_len(3), None);
}

// ---------------------------------------------------------------------------
// Incremental chain validation
// ---------------------------------------------------------------------------

#[test]
fn valid_chain_summary_is_exact() {
    let stage0 = full(100, 3, 0x10);
    let stage1 = incremental(140, &stage0, 2, 0x20);
    let stage2 = incremental(141, &stage1, 1, 0x30);
    let summary = validate_chain(&[stage0, stage1, stage2.clone()], &pin()).unwrap();
    assert_eq!(summary.stages, 3);
    assert_eq!(summary.full_slot, 100);
    assert_eq!(summary.final_slot, 141);
    assert_eq!(summary.final_state_root, stage2.state_root);
    assert_eq!(summary.incremental_stages, 2);
    assert_eq!(summary.total_payload_bytes, 30 + 20 + 10);
    assert_eq!(summary.total_chunks, 6);
}

#[test]
fn chain_rejects_bad_shapes() {
    let stage0 = full(100, 3, 0x10);
    let stage1 = incremental(140, &stage0, 2, 0x20);

    assert!(validate_chain(&[], &pin()).is_err());
    // Starts incremental.
    assert!(validate_chain(std::slice::from_ref(&stage1), &pin()).is_err());
    // Second full.
    assert!(validate_chain(&[stage0.clone(), full(140, 2, 0x20)], &pin()).is_err());
    // Wrong base hash.
    let mut wrong_base = stage1.clone();
    wrong_base.kind = SnapshotKind::Incremental {
        base_slot: 100,
        base_content_hash: hash(0x99),
    };
    assert!(validate_chain(&[stage0.clone(), wrong_base], &pin()).is_err());
    // Wrong base slot (skips a stage).
    let stage2 = incremental(150, &stage1, 1, 0x30);
    assert!(validate_chain(&[stage0.clone(), stage2], &pin()).is_err());
    // Non-increasing slot (base references previous, slot equal to it
    // fails manifest validation first — either way rejected).
    let mut same_slot = incremental(140, &stage0, 2, 0x20);
    same_slot.slot = 100;
    same_slot.epoch = 1;
    assert!(validate_chain(&[stage0.clone(), same_slot], &pin()).is_err());
    // Foreign genesis.
    let mut foreign = stage0.clone();
    foreign.genesis_hash = hash(0xB2);
    assert!(validate_chain(&[foreign], &pin()).is_err());
    // Different slots-per-epoch than pin.
    let mut other_epoch = stage0.clone();
    other_epoch.slots_per_epoch = 50;
    other_epoch.epoch = 2;
    assert!(validate_chain(&[other_epoch], &pin()).is_err());
    // Over-long chain rejected on length before stage checks.
    let long: Vec<BootstrapManifest> = (0..=MAX_CHAIN_LEN).map(|_| stage0.clone()).collect();
    assert!(matches!(
        validate_chain(&long, &pin()),
        Err(BootstrapError::InvalidChain(_))
    ));
}

// ---------------------------------------------------------------------------
// Chunk ledger accounting
// ---------------------------------------------------------------------------

#[test]
fn ledger_accepts_out_of_order_and_reports_exact_progress() {
    let m = full(100, 4, 0x10);
    let mut ledger = ChunkLedger::new(m.clone()).unwrap();
    assert_eq!(ledger.progress_permille(), 0);
    assert_eq!(ledger.unverified_indices(), vec![0, 1, 2, 3]);
    assert_eq!(ledger.unverified_ranges(), vec![(0, 4)]);

    let outcome = ledger.accept(offer(&m, 2)).unwrap();
    assert_eq!(
        outcome,
        AcceptOutcome::Verified {
            index: 2,
            verified: 1,
            total: 4
        }
    );
    assert_eq!(ledger.progress_permille(), 250);
    assert_eq!(ledger.unverified_ranges(), vec![(0, 2), (3, 4)]);
    assert_eq!(ledger.verified_bytes(), 10);

    for index in [0, 1, 3] {
        ledger.accept(offer(&m, index)).unwrap();
    }
    assert!(ledger.is_complete());
    assert_eq!(ledger.progress_permille(), 1_000);
    assert_eq!(ledger.verified_bytes(), 40);
    assert!(ledger.unverified_indices().is_empty());
    let acc = ledger.accounting();
    assert_eq!(acc.offers, 4);
    assert_eq!(acc.offered_bytes, 40);
    assert_eq!(acc.corrupt_rejected, 0);
}

#[test]
fn ledger_duplicate_corrupt_foreign_length_and_range_accounting() {
    let m = full(100, 3, 0x10);
    let other = full(100, 3, 0x50);
    let mut ledger = ChunkLedger::new(m.clone()).unwrap();
    ledger.accept(offer(&m, 0)).unwrap();

    // Correct duplicate: counted, progress unchanged.
    assert_eq!(
        ledger.accept(offer(&m, 0)).unwrap(),
        AcceptOutcome::Duplicate { index: 0 }
    );
    assert_eq!(ledger.verified_count(), 1);

    // Corrupt duplicate of a verified chunk: rejected, stays verified.
    let mut corrupt = offer(&m, 0);
    corrupt.observed_hash = hash(0xEE);
    assert_eq!(
        ledger.accept(corrupt).unwrap_err(),
        BootstrapError::CorruptChunk { index: 0 }
    );
    assert_eq!(ledger.verified_count(), 1);

    // Corrupt new chunk: not stored, retry with correct hash works.
    let mut corrupt = offer(&m, 1);
    corrupt.observed_hash = hash(0xEE);
    assert!(ledger.accept(corrupt).is_err());
    assert_eq!(ledger.missing_indices(), vec![1, 2]);
    ledger.accept(offer(&m, 1)).unwrap();

    // Foreign identity, wrong length, out of range.
    assert_eq!(
        ledger.accept(offer(&other, 2)).unwrap_err(),
        BootstrapError::ForeignChunk { index: 2 }
    );
    let mut wrong_len = offer(&m, 2);
    wrong_len.observed_len = 9;
    assert_eq!(
        ledger.accept(wrong_len).unwrap_err(),
        BootstrapError::WrongChunkLength {
            index: 2,
            expected: 10,
            actual: 9
        }
    );
    assert_eq!(
        ledger.accept(offer(&m, 3)).unwrap_err(),
        BootstrapError::ChunkIndexOutOfRange {
            index: 3,
            chunk_count: 3
        }
    );

    let acc = ledger.accounting();
    assert_eq!(acc.offers, 8);
    assert_eq!(acc.duplicate_offers, 1);
    assert_eq!(acc.duplicate_bytes, 10);
    assert_eq!(acc.corrupt_rejected, 2);
    assert_eq!(acc.corrupt_bytes, 20);
    assert_eq!(acc.foreign_rejected, 1);
    assert_eq!(acc.length_rejected, 1);
    assert_eq!(acc.out_of_range_rejected, 1);
    assert_eq!(ledger.verified_count(), 2);
}

#[test]
fn ledger_progress_floors_never_rounds_up() {
    let m = full(100, 3, 0x10);
    let mut ledger = ChunkLedger::new(m.clone()).unwrap();
    ledger.accept(offer(&m, 0)).unwrap();
    ledger.accept(offer(&m, 1)).unwrap();
    assert_eq!(ledger.progress_permille(), 666);
    assert!(!ledger.is_complete());
}

// ---------------------------------------------------------------------------
// Corruption / resume
// ---------------------------------------------------------------------------

#[test]
fn resume_claims_must_reverify_before_counting() {
    let m = full(100, 4, 0x10);
    let mut ledger = ChunkLedger::new(m.clone()).unwrap();
    for index in [0, 1, 2] {
        ledger.accept(offer(&m, index)).unwrap();
    }
    let encoded = ledger.export_resume().encode().unwrap();
    let decoded = ResumeState::decode(&encoded).unwrap();
    let mut resumed = ChunkLedger::resume(m.clone(), decoded).unwrap();

    // Claims do not count as progress until re-verified.
    assert_eq!(resumed.verified_count(), 0);
    assert_eq!(resumed.claimed_count(), 3);
    assert_eq!(resumed.progress_permille(), 0);
    assert_eq!(resumed.missing_indices(), vec![3]);
    assert_eq!(resumed.unverified_indices(), vec![0, 1, 2, 3]);
    // Offer history survives the restart.
    assert_eq!(resumed.accounting().offers, 3);

    let outcome = resumed.accept(offer(&m, 1)).unwrap();
    assert_eq!(
        outcome,
        AcceptOutcome::Reverified {
            index: 1,
            verified: 1,
            total: 4
        }
    );
    assert_eq!(resumed.accounting().reverified_chunks, 1);
}

#[test]
fn corrupt_reoffer_demotes_claim_to_missing() {
    let m = full(100, 2, 0x10);
    let mut ledger = ChunkLedger::new(m.clone()).unwrap();
    ledger.accept(offer(&m, 0)).unwrap();
    let resume = ledger.export_resume();
    let mut resumed = ChunkLedger::resume(m.clone(), resume).unwrap();
    assert_eq!(resumed.claimed_count(), 1);

    // Local state was corrupted: re-offered bytes hash differently.
    let mut corrupt = offer(&m, 0);
    corrupt.observed_hash = hash(0xEE);
    assert!(resumed.accept(corrupt).is_err());
    assert_eq!(resumed.claimed_count(), 0);
    assert_eq!(resumed.missing_indices(), vec![0, 1]);
    // Fresh correct chunk still accepted afterwards.
    resumed.accept(offer(&m, 0)).unwrap();
    assert_eq!(resumed.verified_count(), 1);
}

#[test]
fn resume_rejects_identity_mismatch_and_bad_claims() {
    let m = full(100, 3, 0x10);
    let other = full(100, 3, 0x50);
    let mut ledger = ChunkLedger::new(m.clone()).unwrap();
    ledger.accept(offer(&m, 0)).unwrap();
    let resume = ledger.export_resume();

    assert!(ChunkLedger::resume(other, resume.clone()).is_err());

    let mut bad = resume.clone();
    bad.claimed_indices = vec![3]; // out of range for 3 chunks
    bad.accounting.offers = 5;
    assert!(ChunkLedger::resume(m.clone(), bad).is_err());

    let mut bad = resume.clone();
    bad.claimed_indices = vec![1, 1]; // not strictly increasing
    bad.accounting.offers = 5;
    assert!(ChunkLedger::resume(m.clone(), bad).is_err());

    let mut bad = resume;
    bad.accounting.offers = 0; // fewer offers than claims: forged
    assert!(ChunkLedger::resume(m, bad).is_err());
}

#[test]
fn resume_codec_rejects_malformed_bytes() {
    let m = full(100, 3, 0x10);
    let mut ledger = ChunkLedger::new(m).unwrap();
    ledger.accept(offer(ledger.manifest(), 0)).unwrap();
    let encoded = ledger.export_resume().encode().unwrap();
    assert_eq!(
        ResumeState::decode(&encoded).unwrap().claimed_indices,
        vec![0]
    );
    for len in 0..encoded.len() {
        assert!(ResumeState::decode(&encoded[..len]).is_err(), "len {len}");
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(ResumeState::decode(&trailing).is_err());
    let mut bad_magic = encoded.clone();
    bad_magic[0] ^= 0xff;
    assert!(ResumeState::decode(&bad_magic).is_err());
    // Claimed-but-unverified chunks are not exported as progress.
    let m2 = full(100, 2, 0x10);
    let mut first = ChunkLedger::new(m2.clone()).unwrap();
    first.accept(offer(&m2, 0)).unwrap();
    let resumed = ChunkLedger::resume(m2, first.export_resume()).unwrap();
    assert!(resumed.export_resume().claimed_indices.is_empty());
}

// ---------------------------------------------------------------------------
// State machine end to end
// ---------------------------------------------------------------------------

#[test]
fn happy_path_genesis_snapshot_replay_observer() {
    let stage0 = full(100, 3, 0x10);
    let stage1 = incremental(140, &stage0, 2, 0x20);
    let mut machine = machine_at_genesis(150);
    let summary = machine
        .begin_snapshot(vec![stage0.clone(), stage1.clone()])
        .unwrap();
    assert_eq!(summary.stages, 2);
    assert_eq!(
        machine.phase(),
        &Phase::SnapshotSyncing {
            stage: 0,
            stages: 2,
            slot: 100
        }
    );

    // Corrupt chunk mid-sync is rejected and does not advance.
    let mut corrupt = offer(&stage0, 0);
    corrupt.observed_hash = hash(0xEE);
    assert!(machine.accept_chunk(corrupt).is_err());
    assert_eq!(machine.current_ledger().unwrap().verified_count(), 0);

    let mut advanced = false;
    for index in 0..3 {
        let outcome = machine.accept_chunk(offer(&stage0, index)).unwrap();
        advanced |= outcome.stage_advanced;
        assert!(!outcome.snapshot_verified);
    }
    assert!(advanced);
    assert_eq!(
        machine.phase(),
        &Phase::SnapshotSyncing {
            stage: 1,
            stages: 2,
            slot: 140
        }
    );
    // Stage-0 chunks are foreign to stage 1 now.
    assert!(matches!(
        machine.accept_chunk(offer(&stage0, 0)),
        Err(BootstrapError::ForeignChunk { .. })
    ));

    let mut claimed = false;
    for index in 0..2 {
        claimed |= machine
            .accept_chunk(offer(&stage1, index))
            .unwrap()
            .snapshot_hash_claimed;
    }
    assert!(claimed);
    assert_eq!(
        machine.phase(),
        &Phase::SnapshotHashClaimed {
            slot: 140,
            state_root: stage1.state_root
        }
    );
    // Hash-claimed cannot replay; use bytes-verified machine.
    assert!(machine.begin_replay(143, hash(0x77)).is_err());
    let mut machine = machine_snapshot_verified();
    assert!(machine.current_ledger().is_none());
    assert!(!machine.is_observer_ready());

    let root = hash(0x77);
    machine.begin_replay(143, root).unwrap();
    assert_eq!(
        machine.phase(),
        &Phase::Replaying {
            next_slot: 141,
            target_slot: 143
        }
    );
    // Skip and duplicate are refused, state unchanged.
    assert_eq!(
        machine.record_replay_slot(142, None).unwrap_err(),
        BootstrapError::NonSequentialSlot {
            expected: 141,
            actual: 142
        }
    );
    machine.record_replay_slot(141, None).unwrap();
    assert!(machine.record_replay_slot(141, None).is_err());
    // Early root claim refused.
    assert!(machine.record_replay_slot(142, Some(root)).is_err());
    machine.record_replay_slot(142, None).unwrap();
    // Final slot needs the root.
    assert!(machine.record_replay_slot(143, None).is_err());
    machine.record_replay_slot(143, Some(root)).unwrap();
    assert_eq!(
        machine.phase(),
        &Phase::ObserverReady {
            slot: 143,
            state_root: root
        }
    );
    assert!(machine.status().observer_ready);
    assert!(!machine.status().validator_ready);
}

#[test]
fn validator_ready_is_unreachable_in_every_phase() {
    let claim = ConsensusProofClaim {
        slot: 143,
        state_root: hash(0x77),
        signer_count: 1_000,
        stake_lamports: u64::MAX,
    };
    let mut machine = BootstrapMachine::new(pin()).unwrap();
    assert_eq!(
        machine.request_validator_ready(None).unwrap_err(),
        BootstrapError::NotObserverReady
    );
    assert_eq!(
        machine.request_validator_ready(Some(claim)).unwrap_err(),
        BootstrapError::NotObserverReady
    );

    let mut machine = machine_snapshot_verified();
    assert_eq!(
        machine.request_validator_ready(Some(claim)).unwrap_err(),
        BootstrapError::NotObserverReady
    );

    let mut machine = machine_observer_ready();
    assert_eq!(
        machine.request_validator_ready(None).unwrap_err(),
        BootstrapError::ConsensusProofMissing
    );
    // Even a maximal claim is unverifiable here, never accepted.
    assert_eq!(
        machine.request_validator_ready(Some(claim)).unwrap_err(),
        BootstrapError::ConsensusProofUnverifiable
    );
    assert!(!machine.is_validator_ready());
    assert!(machine.is_observer_ready());
    assert!(machine.validator_ready_blocker().contains("consensus"));
}

#[test]
fn snapshot_choice_bounds_ahead_and_stale() {
    let stage0 = full(100, 1, 0x10);
    // Snapshot ahead of observed head.
    let mut machine = machine_at_genesis(99);
    assert_eq!(
        machine.begin_snapshot(vec![stage0.clone()]).unwrap_err(),
        BootstrapError::SnapshotAheadOfHead {
            snapshot_slot: 100,
            head_slot: 99
        }
    );
    // Snapshot too stale for bounded replay.
    let mut machine = machine_at_genesis(100 + MAX_REPLAY_SLOTS + 1);
    assert!(matches!(
        machine.begin_snapshot(vec![stage0.clone()]),
        Err(BootstrapError::SnapshotTooStale { .. })
    ));
    // Exactly at the replay bound is allowed.
    let mut machine = machine_at_genesis(100 + MAX_REPLAY_SLOTS);
    machine.begin_snapshot(vec![stage0]).unwrap();
}

#[test]
fn phase_order_is_enforced() {
    let stage0 = full(100, 1, 0x10);
    let mut machine = BootstrapMachine::new(pin()).unwrap();
    assert!(machine.begin_snapshot(vec![stage0.clone()]).is_err());
    assert!(machine.accept_chunk(offer(&stage0, 0)).is_err());
    assert!(machine.begin_replay(100, hash(0x77)).is_err());
    assert!(machine.record_replay_slot(101, None).is_err());
    assert!(machine.observe_next_slot(101, hash(0x77)).is_err());

    let mut machine = machine_at_genesis(150);
    assert!(machine.begin_replay(100, hash(0x77)).is_err());
    machine.begin_snapshot(vec![stage0.clone()]).unwrap();
    // Cannot restart snapshot choice mid-sync.
    assert!(machine.begin_snapshot(vec![stage0]).is_err());
}

#[test]
fn zero_length_replay_checks_snapshot_root() {
    let mut machine = machine_snapshot_verified();
    let stage1_root = incremental(140, &full(100, 3, 0x10), 2, 0x20).state_root;
    machine.begin_replay(140, stage1_root).unwrap();
    assert!(machine.is_observer_ready());

    let mut machine = machine_snapshot_verified();
    assert_eq!(
        machine.begin_replay(140, hash(0x99)).unwrap_err(),
        BootstrapError::ReplayRootMismatch
    );
    assert!(matches!(machine.phase(), Phase::Quarantined { .. }));
}

#[test]
fn replay_root_mismatch_quarantines() {
    let mut machine = machine_snapshot_verified();
    machine.begin_replay(141, hash(0x77)).unwrap();
    assert_eq!(
        machine
            .record_replay_slot(141, Some(hash(0x99)))
            .unwrap_err(),
        BootstrapError::ReplayRootMismatch
    );
    assert_eq!(
        machine.phase(),
        &Phase::Quarantined {
            reason: QuarantineReason::ReplayRoot
        }
    );
    assert!(!machine.is_observer_ready());
    machine.reset();
    assert_eq!(machine.phase(), &Phase::AwaitingGenesis);
}

#[test]
fn replay_target_bounds() {
    let mut machine = machine_snapshot_verified();
    assert!(machine.begin_replay(139, hash(0x77)).is_err());
    assert!(machine.begin_replay(140, ZERO_HASH).is_err());
    assert!(
        machine
            .begin_replay(140 + MAX_REPLAY_SLOTS + 1, hash(0x77))
            .is_err()
    );
    // Failed attempts leave the machine snapshot-verified.
    assert!(matches!(machine.phase(), Phase::SnapshotVerified { .. }));
    machine.begin_replay(141, hash(0x77)).unwrap();
}

#[test]
fn observer_follows_sequential_slots_only() {
    let mut machine = machine_observer_ready();
    machine.observe_next_slot(144, hash(0x78)).unwrap();
    assert_eq!(
        machine.phase(),
        &Phase::ObserverReady {
            slot: 144,
            state_root: hash(0x78)
        }
    );
    assert_eq!(
        machine.observe_next_slot(146, hash(0x79)).unwrap_err(),
        BootstrapError::NonSequentialSlot {
            expected: 145,
            actual: 146
        }
    );
    assert!(machine.observe_next_slot(145, ZERO_HASH).is_err());
    assert!(machine.observe_next_slot(144, hash(0x79)).is_err());
}

#[test]
fn machine_resume_mid_stage_reverifies_claims() {
    let stage0 = full(100, 3, 0x10);
    let mut machine = machine_at_genesis(150);
    machine.begin_snapshot(vec![stage0.clone()]).unwrap();
    machine.accept_chunk(offer(&stage0, 0)).unwrap();
    machine.accept_chunk(offer(&stage0, 2)).unwrap();
    let resume = machine.current_ledger().unwrap().export_resume();

    // Simulated restart: fresh machine, same chain, resume claims.
    let mut restarted = machine_at_genesis(150);
    restarted.begin_snapshot(vec![stage0.clone()]).unwrap();
    restarted.resume_current_stage(resume).unwrap();
    assert_eq!(restarted.current_ledger().unwrap().verified_count(), 0);
    assert_eq!(restarted.current_ledger().unwrap().claimed_count(), 2);
    for index in 0..3 {
        restarted
            .accept_chunk_bytes(index, &chunk_bytes(0x10, index), &TestHasher)
            .unwrap();
    }
    assert!(matches!(restarted.phase(), Phase::SnapshotVerified { .. }));
    assert_eq!(
        restarted
            .current_ledger()
            .map(|l| l.accounting().reverified_chunks),
        None // ledger consumed at snapshot-verified
    );

    // Resume for the wrong stage identity is refused.
    let mut machine = machine_at_genesis(150);
    machine.begin_snapshot(vec![stage0]).unwrap();
    let foreign_resume = ResumeState {
        identity: full(100, 3, 0x50).identity(),
        claimed_indices: vec![],
        accounting: ChunkAccounting::default(),
    };
    assert!(machine.resume_current_stage(foreign_resume).is_err());
}

// ---------------------------------------------------------------------------
// Bounds and hostile-input robustness
// ---------------------------------------------------------------------------

#[test]
fn bounds_constants_are_consistent() {
    assert_eq!(MAX_TOTAL_LEN, MAX_CHUNKS as u64 * MAX_CHUNK_BYTES as u64);
    assert_eq!(
        MAX_MANIFEST_BYTES,
        MANIFEST_HEADER_BYTES + MAX_CHUNKS as usize * 32
    );
    const {
        assert!(MAX_CHAIN_LEN >= 2);
        assert!(MAX_REPLAY_SLOTS >= MAX_INCREMENTAL_SLOT_GAP);
    }
}

/// Deterministic LCG so mutation tests need no external crates.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

#[test]
fn mutated_manifest_and_resume_bytes_never_panic() {
    let manifest_bytes = full(100, 4, 0x10).encode().unwrap();
    let mut ledger = ChunkLedger::new(full(100, 4, 0x10)).unwrap();
    ledger.accept(offer(ledger.manifest(), 0)).unwrap();
    let resume_bytes = ledger.export_resume().encode().unwrap();

    let mut rng = Lcg(0x5eed);
    for _ in 0..2_000 {
        for original in [&manifest_bytes, &resume_bytes] {
            let mut mutated = original.clone();
            let flips = 1 + (rng.next() % 4) as usize;
            for _ in 0..flips {
                let pos = (rng.next() as usize) % mutated.len();
                mutated[pos] ^= (rng.next() % 255 + 1) as u8;
            }
            // Any outcome is acceptable except a panic; accepted
            // manifests must still validate and re-encode canonically.
            if let Ok(decoded) = BootstrapManifest::decode(&mutated) {
                decoded.validate().unwrap();
                assert_eq!(decoded.encode().unwrap(), mutated);
            }
            if let Ok(decoded) = ResumeState::decode(&mutated) {
                assert_eq!(decoded.encode().unwrap(), mutated);
            }
        }
        // Random garbage of random length.
        let len = (rng.next() % 512) as usize;
        let garbage: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let _ = BootstrapManifest::decode(&garbage);
        let _ = ResumeState::decode(&garbage);
    }
}

#[test]
fn random_machine_operations_never_reach_validator_ready() {
    let stage0 = full(100, 2, 0x10);
    let stage1 = incremental(110, &stage0, 2, 0x20);
    let mut rng = Lcg(0xbadc0de);
    for _round in 0..200 {
        let mut machine = BootstrapMachine::new(pin()).unwrap();
        for _step in 0..40 {
            match rng.next() % 8 {
                0 => {
                    let _ = machine.observe_genesis(observation(120));
                }
                1 => {
                    let _ = machine.begin_snapshot(vec![stage0.clone(), stage1.clone()]);
                }
                2 => {
                    let index = (rng.next() % 4) as u32;
                    let _ = machine.accept_chunk(offer(&stage0, index));
                }
                3 => {
                    let index = (rng.next() % 4) as u32;
                    let _ = machine.accept_chunk(offer(&stage1, index));
                }
                4 => {
                    let _ = machine.begin_replay(112, hash(0x77));
                }
                5 => {
                    let slot = 100 + rng.next() % 20;
                    let root = if rng.next().is_multiple_of(2) {
                        Some(hash(0x77))
                    } else {
                        None
                    };
                    let _ = machine.record_replay_slot(slot, root);
                }
                6 => {
                    let slot = 100 + rng.next() % 20;
                    let _ = machine.observe_next_slot(slot, hash(0x78));
                }
                _ => {
                    let claim = ConsensusProofClaim {
                        slot: 112,
                        state_root: hash(0x77),
                        signer_count: u32::MAX,
                        stake_lamports: u64::MAX,
                    };
                    assert!(machine.request_validator_ready(Some(claim)).is_err());
                }
            }
            assert!(!machine.is_validator_ready());
            assert!(!machine.status().validator_ready);
        }
    }
}

#[test]
fn ledger_counters_saturate_instead_of_overflowing() {
    let m = full(100, 1, 0x10);
    let resume = ResumeState {
        identity: m.identity(),
        claimed_indices: vec![],
        accounting: ChunkAccounting {
            offers: u64::MAX,
            offered_bytes: u64::MAX,
            ..ChunkAccounting::default()
        },
    };
    let mut ledger = ChunkLedger::resume(m.clone(), resume).unwrap();
    ledger.accept(offer(&m, 0)).unwrap();
    assert_eq!(ledger.accounting().offers, u64::MAX);
    assert_eq!(ledger.accounting().offered_bytes, u64::MAX);
}
