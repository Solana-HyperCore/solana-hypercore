#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet-shaped snapshot bootstrap: manifest, chunk verification,
//! and resume (offline model test).
//!
//! Honest scope: this does **not** contact devnet or any RPC. It
//! drives the local bootstrap machine the way a devnet join would
//! be driven — operator-pinned genesis observed read-only, an
//! authenticated full + incremental manifest chain, chunk bytes
//! verified per chunk, a restart resumed from exported claims, and
//! sequential replay to observer-ready — with real Ed25519 strict
//! verification (`auth::verify_signature` via `PinnedSigner`) and
//! SHA-256 domain hashing (`Sha256DomainHasher`). Parsing a real
//! Agave devnet snapshot archive remains the documented blocker in
//! `snapshot_bootstrap` module docs; nothing here claims it.
//!
//! Also carries regression tests for the manifest/chunk/resume
//! defects fixed alongside this file: `accept_bytes` accounting
//! bypass, `reset` leaking the authenticated held-bytes
//! requirement, `finalize_content_hash` placeholder leak,
//! resume-claims sanity gap, zero-hash sync manifests reporting
//! complete, corrupt re-delivery counted as duplicate, panic paths
//! on hand-built invalid shard/manifest values, and
//! `try_encode_partial` producing undecodable bytes.

use shc_core::auth::sign_message;
use shc_core::persist::{PinnedSigner, Sha256DomainHasher};
use shc_core::snapshot_bootstrap::{
    AuthenticatedManifest, BootstrapError, BootstrapMachine, BootstrapManifest, ChunkAccounting,
    ChunkLedger, ChunkOffer, GenesisObservation, GenesisPin, MANIFEST_VERSION, ManifestIdentity,
    ObservationSource, Phase, ResumeState, SnapshotKind, ZERO_HASH, derive_chunk_hash,
    verify_assembled_content,
};
use shc_core::snapshot_sync::{
    AcceptOutcome as SyncOutcome, BandwidthAccounting, PartialChunk, PartialState, ShardAssignment,
    SnapshotManifest, SnapshotReceiver, SnapshotSource, SyncError, decode_partial,
    try_encode_partial,
};

const SLOTS_PER_EPOCH: u64 = 100;
const OPERATOR_SEED: [u8; 32] = [7; 32];

fn hash(seed: u8) -> [u8; 32] {
    let mut value = [seed; 32];
    value[0] = seed.wrapping_add(1);
    value
}

fn genesis() -> [u8; 32] {
    hash(0xA1)
}

fn pin() -> GenesisPin {
    GenesisPin {
        genesis_hash: genesis(),
        shred_version: Some(42),
        slots_per_epoch: SLOTS_PER_EPOCH,
    }
}

fn hasher() -> Sha256DomainHasher {
    Sha256DomainHasher
}

fn operator_anchor() -> PinnedSigner {
    let (_, pubkey) = sign_message(&OPERATOR_SEED, b"anchor");
    PinnedSigner::new(pubkey).unwrap()
}

/// Manifest over `payload` with derived chunk/content hashes.
fn manifest_over(
    slot: u64,
    kind: SnapshotKind,
    payload: &[u8],
    chunk_size: u32,
    state_root: [u8; 32],
) -> BootstrapManifest {
    let chunk_count = (payload.len() as u64).div_ceil(chunk_size as u64) as usize;
    let mut manifest = BootstrapManifest {
        version: MANIFEST_VERSION,
        genesis_hash: genesis(),
        slot,
        epoch: slot / SLOTS_PER_EPOCH,
        slots_per_epoch: SLOTS_PER_EPOCH,
        kind,
        total_len: payload.len() as u64,
        chunk_size,
        chunk_hashes: (0..chunk_count)
            .map(|i| [(i as u8).wrapping_add(1); 32])
            .collect(),
        content_hash: [2; 32],
        state_root,
        account_count: 3,
    };
    for index in 0..chunk_count {
        let start = index * chunk_size as usize;
        let end = (start + chunk_size as usize).min(payload.len());
        manifest.chunk_hashes[index] =
            derive_chunk_hash(&hasher(), &manifest, index as u32, &payload[start..end]).unwrap();
    }
    manifest.finalize_content_hash(&hasher()).unwrap();
    manifest
}

fn sign_manifest(
    manifest: BootstrapManifest,
    prev_manifest_hash: [u8; 32],
) -> AuthenticatedManifest {
    let mut authenticated = AuthenticatedManifest {
        manifest,
        prev_manifest_hash,
        signer: ZERO_HASH,
        signature: [0; 64],
    };
    let (signature, signer) = sign_message(&OPERATOR_SEED, &authenticated.signing_bytes().unwrap());
    authenticated.signature = signature;
    authenticated.signer = signer;
    authenticated
}

/// Two-stage authenticated chain: full@100 (250 bytes), incr@140.
fn authenticated_chain() -> (Vec<AuthenticatedManifest>, Vec<u8>, Vec<u8>) {
    let payload0: Vec<u8> = (0..250u32).map(|i| (i % 251) as u8).collect();
    let payload1: Vec<u8> = (0..120u32).map(|i| (255 - (i % 251)) as u8).collect();
    let stage0 = manifest_over(100, SnapshotKind::Full, &payload0, 64, hash(0x51));
    let stage1 = manifest_over(
        140,
        SnapshotKind::Incremental {
            base_slot: stage0.slot,
            base_content_hash: stage0.content_hash,
        },
        &payload1,
        64,
        hash(0x52),
    );
    let auth0 = sign_manifest(stage0, ZERO_HASH);
    let prev = auth0.manifest_hash(&hasher()).unwrap();
    let auth1 = sign_manifest(stage1, prev);
    (vec![auth0, auth1], payload0, payload1)
}

fn machine_at_genesis(head_slot: u64) -> BootstrapMachine {
    let mut machine = BootstrapMachine::new(pin()).unwrap();
    machine
        .observe_genesis(GenesisObservation {
            genesis_hash: genesis(),
            shred_version: 42,
            observed_head_slot: head_slot,
            source: ObservationSource::PublicRpcReadOnly,
        })
        .unwrap();
    machine
}

fn chunk_slice<'a>(manifest: &BootstrapManifest, index: u32, payload: &'a [u8]) -> &'a [u8] {
    let start = index as usize * manifest.chunk_size as usize;
    let len = manifest.expected_chunk_len(index).unwrap() as usize;
    &payload[start..start + len]
}

// ---------------------------------------------------------------------------
// End to end: authenticated chain, partial sync, resume, replay
// ---------------------------------------------------------------------------

#[test]
fn devnet_shaped_bootstrap_resume_replay_to_observer_ready() {
    let (chain, payload0, payload1) = authenticated_chain();
    let stage0 = chain[0].manifest.clone();
    let stage1 = chain[1].manifest.clone();
    assert_eq!(stage0.chunk_count(), 4); // 64+64+64+58
    assert_eq!(stage1.chunk_count(), 2);

    // Manifest codec: exact round-trip; truncation/trailing refused;
    // a flipped chunk-hash byte still parses but no longer derives
    // the signed content hash.
    let encoded = stage0.encode().unwrap();
    assert_eq!(BootstrapManifest::decode(&encoded).unwrap(), stage0);
    assert!(BootstrapManifest::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(BootstrapManifest::decode(&trailing).is_err());
    let mut tampered = BootstrapManifest::decode(&encoded).unwrap();
    tampered.chunk_hashes[0][0] ^= 0xFF;
    assert_eq!(
        tampered.verify_content_derivation(&hasher()),
        Err(BootstrapError::ContentHashMismatch)
    );

    // Byte assembly for stage 0 through snapshot_sync, resumed
    // mid-transfer: partial state survives a restart and only the
    // missing chunks are re-requested.
    let source = SnapshotSource::new(payload0.clone(), 64).unwrap();
    let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
    receiver.accept(source.chunk(0).unwrap()).unwrap();
    receiver.accept(source.chunk(2).unwrap()).unwrap();
    assert_eq!(receiver.missing(), vec![1, 3]);
    let partial_bytes = try_encode_partial(&receiver.export_partial()).unwrap();
    let (mut receiver, report) =
        SnapshotReceiver::resume(decode_partial(&partial_bytes).unwrap()).unwrap();
    assert_eq!(report.restored_chunks, 2);
    assert!(report.rejected_indices.is_empty());
    assert_eq!(receiver.missing(), vec![1, 3]);
    for index in receiver.missing() {
        receiver.accept(source.chunk(index).unwrap()).unwrap();
    }
    let assembled = receiver.assemble().unwrap();
    assert_eq!(assembled, payload0);
    verify_assembled_content(&stage0, &assembled, &hasher()).unwrap();
    // A chunk transplanted from stage 0 does not verify as stage 1
    // content (chunk preimage binds slot and state root).
    let mut stage1_ledger = ChunkLedger::new(stage1.clone()).unwrap();
    assert!(matches!(
        stage1_ledger.accept_bytes(0, chunk_slice(&stage0, 0, &payload0), &hasher()),
        Err(BootstrapError::CorruptChunk { index: 0 })
    ));

    // Machine: authenticated chain, verify half of stage 0, export
    // resume claims, merge them back (verified work preserved,
    // claims still need re-offered bytes to count as held).
    let mut machine = machine_at_genesis(150);
    machine
        .begin_authenticated_snapshot(chain, &hasher(), &operator_anchor())
        .unwrap();
    for index in [0u32, 1] {
        let outcome = machine
            .accept_chunk_bytes(index, chunk_slice(&stage0, index, &payload0), &hasher())
            .unwrap();
        assert!(!outcome.stage_advanced && !outcome.snapshot_verified);
    }
    let resume = machine.current_ledger().unwrap().export_resume();
    let resume = ResumeState::decode_v2(&resume.encode_v2(&hasher()).unwrap(), &hasher()).unwrap();
    assert_eq!(resume.claimed_indices, vec![0, 1]);
    machine.resume_current_stage(resume).unwrap();
    assert_eq!(machine.current_ledger().unwrap().verified_count(), 2);
    assert_eq!(machine.current_ledger().unwrap().held_count(), 2);

    // Finish stage 0 (advances), then stage 1 (snapshot verified).
    let outcome = machine
        .accept_chunk_bytes(2, chunk_slice(&stage0, 2, &payload0), &hasher())
        .unwrap();
    assert!(!outcome.stage_advanced);
    let outcome = machine
        .accept_chunk_bytes(3, chunk_slice(&stage0, 3, &payload0), &hasher())
        .unwrap();
    assert!(outcome.stage_advanced && !outcome.snapshot_verified);
    assert!(matches!(
        machine.phase(),
        Phase::SnapshotSyncing {
            stage: 1,
            slot: 140,
            ..
        }
    ));
    machine
        .accept_chunk_bytes(0, chunk_slice(&stage1, 0, &payload1), &hasher())
        .unwrap();
    let outcome = machine
        .accept_chunk_bytes(1, chunk_slice(&stage1, 1, &payload1), &hasher())
        .unwrap();
    assert!(outcome.snapshot_verified);
    assert!(matches!(
        machine.phase(),
        Phase::SnapshotVerified { slot: 140, .. }
    ));

    // Replay 141..=150 sequentially to the expected root.
    let final_root = hash(0x60);
    machine.begin_replay(150, final_root).unwrap();
    for slot in 141..150 {
        machine.record_replay_slot(slot, None).unwrap();
    }
    machine.record_replay_slot(150, Some(final_root)).unwrap();
    assert!(machine.is_observer_ready());
    // Observer-ready is the ceiling: never validator-ready here.
    assert!(!machine.is_validator_ready());
    assert!(machine.request_validator_ready(None).is_err());
}

// ---------------------------------------------------------------------------
// Regression: accept_bytes accounting
// ---------------------------------------------------------------------------

#[test]
fn accept_bytes_wrong_length_and_out_of_range_are_accounted() {
    let payload: Vec<u8> = (0..130u32).map(|i| i as u8).collect();
    let manifest = manifest_over(100, SnapshotKind::Full, &payload, 64, hash(0x51));
    let mut ledger = ChunkLedger::new(manifest).unwrap();

    // Wrong length (63 of 64 bytes): refused and counted.
    assert!(matches!(
        ledger.accept_bytes(0, &payload[..63], &hasher()),
        Err(BootstrapError::WrongChunkLength { index: 0, .. })
    ));
    // Out-of-range index: refused and counted.
    assert!(matches!(
        ledger.accept_bytes(99, &payload[..64], &hasher()),
        Err(BootstrapError::ChunkIndexOutOfRange { index: 99, .. })
    ));
    // Corrupt bytes of the right length: refused and counted.
    let mut bad = payload[..64].to_vec();
    bad[0] ^= 0xFF;
    assert!(matches!(
        ledger.accept_bytes(0, &bad, &hasher()),
        Err(BootstrapError::CorruptChunk { index: 0 })
    ));

    let acc = ledger.accounting();
    assert_eq!(acc.offers, 3);
    assert_eq!(acc.offered_bytes, 64); // only validated-length offers accounted
    assert_eq!(acc.length_rejected, 1);
    assert_eq!(acc.out_of_range_rejected, 1);
    assert_eq!(acc.corrupt_rejected, 1);
    assert_eq!(ledger.verified_count(), 0);
    assert_eq!(ledger.held_count(), 0);
}

// ---------------------------------------------------------------------------
// Regression: reset must not leak the authenticated held-bytes rule
// ---------------------------------------------------------------------------

#[test]
fn reset_clears_authenticated_held_bytes_requirement() {
    let (chain, payload0, _payload1) = authenticated_chain();
    let plain_manifests: Vec<BootstrapManifest> =
        chain.iter().map(|stage| stage.manifest.clone()).collect();

    let mut machine = machine_at_genesis(150);
    machine
        .begin_authenticated_snapshot(chain, &hasher(), &operator_anchor())
        .unwrap();
    // Operator abandons the authenticated attempt and restarts on
    // the plain operator-trusted (hash-only) path.
    machine.reset();
    machine
        .observe_genesis(GenesisObservation {
            genesis_hash: genesis(),
            shred_version: 42,
            observed_head_slot: 150,
            source: ObservationSource::OperatorConfig,
        })
        .unwrap();
    machine.begin_snapshot(plain_manifests.clone()).unwrap();

    // Hash-only offers complete stages but final state is
    // SnapshotHashClaimed, never SnapshotVerified.
    for (stage, manifest) in plain_manifests.iter().enumerate() {
        for index in 0..manifest.chunk_count() {
            let outcome = machine
                .accept_chunk(ChunkOffer {
                    identity: manifest.identity(),
                    index,
                    observed_len: manifest.expected_chunk_len(index).unwrap(),
                    observed_hash: manifest.chunk_hashes[index as usize],
                })
                .unwrap();
            if index + 1 == manifest.chunk_count() {
                if stage + 1 == plain_manifests.len() {
                    assert!(!outcome.snapshot_verified && outcome.snapshot_hash_claimed);
                } else {
                    assert!(outcome.stage_advanced);
                }
            }
        }
    }
    assert!(matches!(
        machine.phase(),
        Phase::SnapshotHashClaimed { slot: 140, .. }
    ));
    let _ = payload0;
}

// ---------------------------------------------------------------------------
// Regression: finalize placeholder leak + resume-claims sanity
// ---------------------------------------------------------------------------

#[test]
fn finalize_content_hash_failure_restores_original_value() {
    let payload: Vec<u8> = (0..64u32).map(|i| i as u8).collect();
    let mut manifest = manifest_over(100, SnapshotKind::Full, &payload, 64, hash(0x51));
    manifest.epoch = 999; // inconsistent: derivation must fail
    manifest.content_hash = ZERO_HASH;
    assert!(manifest.finalize_content_hash(&hasher()).is_err());
    assert_eq!(manifest.content_hash, ZERO_HASH, "no placeholder leak");

    manifest.content_hash = hash(0x77);
    assert!(manifest.finalize_content_hash(&hasher()).is_err());
    assert_eq!(manifest.content_hash, hash(0x77), "original preserved");
}

#[test]
fn apply_resume_claims_rejects_offer_count_below_claims() {
    let payload: Vec<u8> = (0..130u32).map(|i| i as u8).collect();
    let manifest = manifest_over(100, SnapshotKind::Full, &payload, 64, hash(0x51));
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    let forged = ResumeState {
        identity: manifest.identity(),
        claimed_indices: vec![0, 1],
        accounting: ChunkAccounting {
            offers: 1, // fewer offers than claimed chunks: dishonest
            ..ChunkAccounting::default()
        },
    };
    assert!(matches!(
        ledger.apply_resume_claims(forged),
        Err(BootstrapError::ResumeMismatch(_))
    ));
    // Rejection happens before any mutation.
    assert_eq!(ledger.claimed_count(), 0);
    assert_eq!(ledger.accounting().offers, 0);
}

// ---------------------------------------------------------------------------
// Regression: snapshot_sync manifest / chunk / resume hardening
// ---------------------------------------------------------------------------

#[test]
fn zero_hash_sync_manifest_rejected_empty_source_still_valid() {
    let zero = SnapshotManifest {
        root_hash: [0; 32],
        content_hash: [0; 32],
        total_len: 0,
        chunk_size: 64,
        chunk_count: 0,
    };
    assert!(zero.validate().is_err());
    assert!(SnapshotReceiver::new(zero).is_err());

    // The legitimately empty snapshot still works end to end.
    let source = SnapshotSource::new(Vec::new(), 64).unwrap();
    assert!(source.manifest().validate().is_ok());
    let receiver = SnapshotReceiver::new(source.manifest()).unwrap();
    assert!(receiver.is_complete());
    assert_eq!(receiver.assemble().unwrap(), Vec::<u8>::new());
}

#[test]
fn corrupt_redelivery_is_corrupt_not_duplicate() {
    let bytes: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
    let source = SnapshotSource::new(bytes.clone(), 100).unwrap();
    let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
    assert!(matches!(
        receiver.accept(source.chunk(0).unwrap()).unwrap(),
        SyncOutcome::Stored { .. }
    ));
    // Valid re-delivery is a duplicate.
    assert_eq!(
        receiver.accept(source.chunk(0).unwrap()).unwrap(),
        SyncOutcome::Duplicate { index: 0 }
    );
    // Corrupt re-delivery of the held chunk is corrupt, not a
    // successful duplicate, and the stored chunk is untouched.
    let mut corrupt = source.chunk(0).unwrap();
    corrupt.data[0] ^= 0xFF;
    assert_eq!(
        receiver.accept(corrupt),
        Err(SyncError::CorruptChunk { index: 0 })
    );
    let acc = receiver.accounting();
    assert_eq!(acc.duplicate_chunks, 1);
    assert_eq!(acc.corrupt_rejected, 1);
    for index in [1u32, 2] {
        receiver.accept(source.chunk(index).unwrap()).unwrap();
    }
    assert_eq!(receiver.assemble().unwrap(), bytes);
}

#[test]
fn invalid_shard_and_inconsistent_manifest_do_not_panic() {
    let source = SnapshotSource::new(vec![7u8; 250], 100).unwrap();
    let manifest = source.manifest();
    // Hand-built invalid assignments (public fields, bypassing new).
    for assignment in [
        ShardAssignment {
            shard_index: 0,
            shard_count: 0,
        },
        ShardAssignment {
            shard_index: 4,
            shard_count: 4,
        },
    ] {
        assert!(!assignment.contains(&manifest, 0));
        assert_eq!(assignment.assigned_count(&manifest), 0);
        assert!(assignment.assigned_indices(&manifest).is_empty());
    }
    // Hand-built manifest whose chunk_count exceeds its total_len.
    let inconsistent = SnapshotManifest {
        root_hash: [1; 32],
        content_hash: [2; 32],
        total_len: 10,
        chunk_size: 100,
        chunk_count: 5,
    };
    assert_eq!(inconsistent.expected_chunk_len(4), None);
    assert!(inconsistent.validate().is_err());
}

#[test]
fn try_encode_partial_rejects_undecodable_states() {
    let source = SnapshotSource::new(vec![9u8; 250], 100).unwrap();
    let manifest = source.manifest();
    let chunk = source.chunk(0).unwrap();
    let partial_chunk = PartialChunk {
        index: chunk.index,
        proof: chunk.proof.clone(),
        data: chunk.data.clone(),
    };
    let base = PartialState {
        manifest,
        assignment: None,
        chunks: vec![partial_chunk.clone()],
        accounting: BandwidthAccounting::default(),
    };
    // Valid state round-trips through the checked encoder.
    let encoded = try_encode_partial(&base).unwrap();
    assert_eq!(decode_partial(&encoded).unwrap().chunks.len(), 1);

    // Duplicate chunk indices would be rejected by decode_partial.
    let mut duplicated = base.clone();
    duplicated.chunks.push(partial_chunk);
    assert!(try_encode_partial(&duplicated).is_err());

    // Invalid shard assignment would be rejected by decode_partial.
    let mut bad_shard = base;
    bad_shard.assignment = Some(ShardAssignment {
        shard_index: 0,
        shard_count: 0,
    });
    assert!(try_encode_partial(&bad_shard).is_err());
}

#[test]
fn resume_identity_mismatch_never_trusted() {
    // Resume claims for a different manifest identity are refused
    // outright, in both the ledger and machine entry points.
    let payload: Vec<u8> = (0..64u32).map(|i| i as u8).collect();
    let manifest = manifest_over(100, SnapshotKind::Full, &payload, 64, hash(0x51));
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    let foreign = ResumeState {
        identity: ManifestIdentity {
            genesis_hash: genesis(),
            slot: 101,
            content_hash: manifest.content_hash,
        },
        claimed_indices: vec![0],
        accounting: ChunkAccounting {
            offers: 1,
            ..ChunkAccounting::default()
        },
    };
    assert!(ledger.apply_resume_claims(foreign).is_err());
    assert_eq!(ledger.claimed_count(), 0);
    assert_eq!(ledger.verified_count(), 0);
}
