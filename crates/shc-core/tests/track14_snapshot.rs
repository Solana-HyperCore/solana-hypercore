//! Snapshot download / verify / root match, chunk
//! authentication, resume, and tamper rejection.
//!
//! Covers both layers: `snapshot_sync` (Merkle-proof chunk download,
//! partial-state resume) and `snapshot_bootstrap` (signer-pinned
//! authenticated manifest chain, chunk-byte ledger, resume claims,
//! high-water freshness, replay root gate). Real primitives only:
//! Ed25519 via `auth::sign_message` + `persist::PinnedSigner`,
//! SHA-256 domain hashing via `persist::Sha256DomainHasher`.
//!
//! Regressions pinned here:
//! * a re-delivered chunk whose `chunk_hash` field was tampered
//!   must be Corrupt, not a valid Duplicate (sync fast path);
//! * `sync_round` refuses a transport serving a different manifest
//!   before fetching;
//! * pinned resume refuses a swapped/forged partial-state manifest;
//! * advancing the high-water mark to a newer slot via replay does
//!   not carry the previous slot's manifest hash forward (no false
//!   fork for the genuine manifest at the new slot).

use shc_core::auth::sign_message;
use shc_core::persist::{PinnedSigner, Sha256DomainHasher};
use shc_core::snapshot_bootstrap::{
    AcceptOutcome as BootAccept, AuthenticatedManifest, BootstrapError, BootstrapMachine,
    BootstrapManifest, ChunkLedger, ChunkOffer, GenesisObservation, GenesisPin, HighWaterMark,
    MANIFEST_VERSION, ObservationSource, Phase, ResumeState, SnapshotKind, ZERO_HASH,
    check_derived_state_root, derive_chunk_hash, verify_assembled_content,
    verify_authenticated_chain,
};
use shc_core::snapshot_sync::{
    AcceptOutcome as SyncAccept, BandwidthAccounting, ChunkTransport, InMemoryTransport,
    PartialChunk, ShardAssignment, SnapshotChunk, SnapshotManifest, SnapshotReceiver,
    SnapshotSource, SyncError, decode_partial, sync_round, sync_until_complete, try_encode_partial,
};

const SLOTS_PER_EPOCH: u64 = 100;
const OPERATOR_SEED: [u8; 32] = *b"operator-seed-fixture-0123456789";
const ATTACKER_SEED: [u8; 32] = *b"attacker-seed-fixture-9876543210";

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
fn payload(len: usize, mul: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| ((i * mul + 7) % 251) as u8)
        .collect()
}

/// Bootstrap manifest over `bytes` with derived chunk/content hashes.
fn manifest_over(
    slot: u64,
    kind: SnapshotKind,
    bytes: &[u8],
    chunk_size: u32,
    state_root: [u8; 32],
) -> BootstrapManifest {
    let chunk_count = (bytes.len() as u64).div_ceil(chunk_size as u64) as usize;
    let mut manifest = BootstrapManifest {
        version: MANIFEST_VERSION,
        genesis_hash: genesis(),
        slot,
        epoch: slot / SLOTS_PER_EPOCH,
        slots_per_epoch: SLOTS_PER_EPOCH,
        kind,
        total_len: bytes.len() as u64,
        chunk_size,
        chunk_hashes: (0..chunk_count)
            .map(|i| {
                let mut h = [1; 32];
                h[..8].copy_from_slice(&(i as u64).to_le_bytes());
                h
            })
            .collect(),
        content_hash: [2; 32],
        state_root,
        account_count: 3,
    };
    for index in 0..chunk_count {
        let start = index * chunk_size as usize;
        let end = (start + chunk_size as usize).min(bytes.len());
        manifest.chunk_hashes[index] =
            derive_chunk_hash(&hasher(), &manifest, index as u32, &bytes[start..end]).unwrap();
    }
    manifest.finalize_content_hash(&hasher()).unwrap();
    manifest
}

fn sign_manifest(
    seed: &[u8; 32],
    manifest: BootstrapManifest,
    prev_manifest_hash: [u8; 32],
) -> AuthenticatedManifest {
    let mut authenticated = AuthenticatedManifest {
        manifest,
        prev_manifest_hash,
        signer: ZERO_HASH,
        signature: [0; 64],
    };
    let (signature, signer) = sign_message(seed, &authenticated.signing_bytes().unwrap());
    authenticated.signature = signature;
    authenticated.signer = signer;
    authenticated
}

/// Authenticated chain full@100 (250B/64 = 4 chunks) + inc@140 (120B/64 = 2).
fn authenticated_chain() -> (Vec<AuthenticatedManifest>, Vec<u8>, Vec<u8>) {
    let payload0 = payload(250, 31);
    let payload1 = payload(120, 17);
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
    let auth0 = sign_manifest(&OPERATOR_SEED, stage0, ZERO_HASH);
    let prev = auth0.manifest_hash(&hasher()).unwrap();
    let auth1 = sign_manifest(&OPERATOR_SEED, stage1, prev);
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

fn chunk_slice<'a>(manifest: &BootstrapManifest, index: u32, bytes: &'a [u8]) -> &'a [u8] {
    let start = index as usize * manifest.chunk_size as usize;
    let len = manifest.expected_chunk_len(index).unwrap() as usize;
    &bytes[start..start + len]
}

// ---------------------------------------------------------------------------
// snapshot_sync: download, per-chunk auth, root/content match
// ---------------------------------------------------------------------------

#[test]
fn sync_download_tamper_matrix_then_heals_to_root_match() {
    let bytes = payload(2_500, 31);
    let source = SnapshotSource::new(bytes.clone(), 256).unwrap();
    let manifest = source.manifest();
    assert_eq!(manifest.chunk_count, 10);
    assert_eq!(manifest.expected_chunk_len(9), Some(196));
    let mut receiver = SnapshotReceiver::new(manifest).unwrap();

    // Out-of-order valid chunks store.
    for index in [9u32, 0, 5] {
        assert!(matches!(
            receiver.accept(source.chunk(index).unwrap()).unwrap(),
            SyncAccept::Stored { .. }
        ));
    }
    assert_eq!(receiver.missing(), vec![1, 2, 3, 4, 6, 7, 8]);

    // Every tamper flavour is rejected and stores nothing.
    let mut data_flip = source.chunk(1).unwrap();
    data_flip.data[0] ^= 0xff;
    let mut hash_flip = source.chunk(2).unwrap();
    hash_flip.chunk_hash[0] ^= 0xff;
    let mut proof_flip = source.chunk(3).unwrap();
    proof_flip.proof[0].sibling[0] ^= 0xff;
    let mut side_flip = source.chunk(4).unwrap();
    side_flip.proof[0].sibling_is_left = !side_flip.proof[0].sibling_is_left;
    // Transplant: chunk 6's bytes/proof/hash relabelled as index 7
    // (leaf binds index, so this cannot verify at position 7).
    let mut transplant = source.chunk(6).unwrap();
    transplant.index = 7;
    for (chunk, index) in [
        (data_flip, 1),
        (hash_flip, 2),
        (proof_flip, 3),
        (side_flip, 4),
        (transplant, 7),
    ] {
        assert_eq!(
            receiver.accept(chunk).unwrap_err(),
            SyncError::CorruptChunk { index }
        );
    }
    // Foreign snapshot, wrong root field, wrong total, wrong length.
    let foreign = SnapshotSource::new(payload(2_500, 13), 256).unwrap();
    assert_eq!(
        receiver.accept(foreign.chunk(1).unwrap()).unwrap_err(),
        SyncError::ForeignChunk { index: 1 }
    );
    let mut root_flip = source.chunk(1).unwrap();
    root_flip.root_hash[0] ^= 0xff;
    assert_eq!(
        receiver.accept(root_flip).unwrap_err(),
        SyncError::ForeignChunk { index: 1 }
    );
    let mut total_flip = source.chunk(1).unwrap();
    total_flip.total_chunks = 11;
    assert_eq!(
        receiver.accept(total_flip).unwrap_err(),
        SyncError::ForeignChunk { index: 1 }
    );
    let mut truncated = source.chunk(1).unwrap();
    truncated.data.pop();
    assert_eq!(
        receiver.accept(truncated).unwrap_err(),
        SyncError::WrongChunkLength {
            index: 1,
            expected: 256,
            actual: 255
        }
    );
    let mut extended = source.chunk(9).unwrap();
    extended.data.push(0);
    assert!(matches!(
        receiver.accept(extended).unwrap_err(),
        SyncError::WrongChunkLength { index: 9, .. }
    ));
    // Nothing tampered was stored; progress is exactly the 3 valid.
    assert_eq!(receiver.received_count(), 3);
    assert_eq!(receiver.missing(), vec![1, 2, 3, 4, 6, 7, 8]);
    assert_eq!(receiver.accounting().corrupt_rejected, 5);
    assert_eq!(receiver.accounting().foreign_rejected, 3);
    assert!(matches!(
        receiver.assemble().unwrap_err(),
        SyncError::Incomplete { .. }
    ));

    // Re-request exactly the missing chunks; assembly matches the
    // pinned root and content hash exactly.
    let mut transport = InMemoryTransport::new(source.clone());
    let reports = sync_until_complete(&mut receiver, &mut transport, 4).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].requested, 7);
    assert!(reports[0].complete);
    let assembled = receiver.assemble().unwrap();
    assert_eq!(assembled, bytes);
    let rebuilt = SnapshotSource::new(assembled, 256).unwrap().manifest();
    assert_eq!(rebuilt.root_hash, manifest.root_hash);
    assert_eq!(rebuilt.content_hash, manifest.content_hash);
    assert!(receiver.coverage().snapshot_complete);

    // Exact re-delivery is a Duplicate; a re-delivery with ANY
    // tampered field is Corrupt, never Duplicate (the
    // duplicate fast path must authenticate `chunk_hash` too).
    assert_eq!(
        receiver.accept(source.chunk(0).unwrap()).unwrap(),
        SyncAccept::Duplicate { index: 0 }
    );
    let mut dup_hash = source.chunk(0).unwrap();
    dup_hash.chunk_hash[0] ^= 0xff;
    assert_eq!(
        receiver.accept(dup_hash).unwrap_err(),
        SyncError::CorruptChunk { index: 0 }
    );
    let mut dup_data = source.chunk(0).unwrap();
    dup_data.data[0] ^= 0xff;
    assert_eq!(
        receiver.accept(dup_data).unwrap_err(),
        SyncError::CorruptChunk { index: 0 }
    );
    let mut dup_proof = source.chunk(0).unwrap();
    dup_proof.proof[0].sibling[0] ^= 0xff;
    assert_eq!(
        receiver.accept(dup_proof).unwrap_err(),
        SyncError::CorruptChunk { index: 0 }
    );
    assert_eq!(receiver.accounting().duplicate_chunks, 1);
    assert_eq!(receiver.assemble().unwrap(), bytes);
}

#[test]
fn sync_assemble_root_and_content_gates() {
    let bytes = payload(1_000, 31);
    let source = SnapshotSource::new(bytes.clone(), 256).unwrap();

    // Content hash tampered in the manifest: chunk proofs still
    // verify against the root, but assembly refuses (RootMismatch).
    let mut bad_content = source.manifest();
    bad_content.content_hash[0] ^= 0xff;
    let mut receiver = SnapshotReceiver::new(bad_content).unwrap();
    for index in 0..4 {
        receiver.accept(source.chunk(index).unwrap()).unwrap();
    }
    assert_eq!(receiver.assemble().unwrap_err(), SyncError::RootMismatch);

    // Root tampered in the manifest: every chunk is foreign.
    let mut bad_root = source.manifest();
    bad_root.root_hash[0] ^= 0xff;
    let mut receiver = SnapshotReceiver::new(bad_root).unwrap();
    assert_eq!(
        receiver.accept(source.chunk(0).unwrap()).unwrap_err(),
        SyncError::ForeignChunk { index: 0 }
    );

    // Inconsistent geometry / zero hashes never construct a receiver.
    let mut bad_geom = source.manifest();
    bad_geom.chunk_count = 99;
    assert!(SnapshotReceiver::new(bad_geom).is_err());
    let mut zero_root = source.manifest();
    zero_root.root_hash = [0; 32];
    assert!(SnapshotReceiver::new(zero_root).is_err());

    // Empty snapshot: honest empty manifest assembles; forged
    // content or root for the empty snapshot is refused at
    // receiver creation (empty root/content must derive,
    // so a forged empty manifest can never report complete).
    let empty = SnapshotSource::new(Vec::new(), 256).unwrap();
    let receiver = SnapshotReceiver::new(empty.manifest()).unwrap();
    assert_eq!(receiver.assemble().unwrap(), Vec::<u8>::new());
    let mut forged = empty.manifest();
    forged.content_hash = hash(0x77);
    assert!(SnapshotReceiver::new(forged).is_err());
    let mut forged = empty.manifest();
    forged.root_hash = hash(0x78);
    assert!(SnapshotReceiver::new(forged).is_err());
}

// --- custom transports for sync_round discipline ---

struct WrongManifestTransport {
    manifest: SnapshotManifest,
    fetches: usize,
}
impl ChunkTransport for WrongManifestTransport {
    fn manifest(&self) -> SnapshotManifest {
        self.manifest
    }
    fn fetch(&mut self, _indices: &[u32]) -> Result<Vec<SnapshotChunk>, SyncError> {
        self.fetches += 1;
        Ok(Vec::new())
    }
    fn accounting(&self) -> BandwidthAccounting {
        BandwidthAccounting::default()
    }
}

struct ScriptedTransport {
    source: SnapshotSource,
    mode: u8, // 0 oversized, 1 duplicate-only, 2 corrupt-only
}
impl ChunkTransport for ScriptedTransport {
    fn manifest(&self) -> SnapshotManifest {
        self.source.manifest()
    }
    fn fetch(&mut self, indices: &[u32]) -> Result<Vec<SnapshotChunk>, SyncError> {
        Ok(match self.mode {
            // One more chunk than requested.
            0 => indices
                .iter()
                .chain(indices.first())
                .map(|&i| self.source.chunk(i).unwrap())
                .collect(),
            // Always re-send chunk 0, whatever was requested.
            1 => vec![self.source.chunk(0).unwrap()],
            // Send the first requested chunk, corrupted.
            _ => {
                let mut chunk = self.source.chunk(indices[0]).unwrap();
                chunk.data[0] ^= 0xff;
                vec![chunk]
            }
        })
    }
    fn accounting(&self) -> BandwidthAccounting {
        BandwidthAccounting::default()
    }
}

#[test]
fn sync_round_transport_discipline() {
    let bytes = payload(1_000, 31);
    let source = SnapshotSource::new(bytes, 256).unwrap();
    let other = SnapshotSource::new(payload(1_000, 13), 256).unwrap();

    // Wrong-manifest transport: refused before any fetch, receiver
    // untouched.
    let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
    let mut wrong = WrongManifestTransport {
        manifest: other.manifest(),
        fetches: 0,
    };
    assert!(matches!(
        sync_round(&mut receiver, &mut wrong).unwrap_err(),
        SyncError::InvalidManifest(_)
    ));
    assert_eq!(wrong.fetches, 0);
    assert_eq!(receiver.accounting().chunks_transferred, 0);
    assert_eq!(receiver.missing(), vec![0, 1, 2, 3]);

    // Oversized response: refused whole, nothing accepted/counted.
    let mut oversized = ScriptedTransport {
        source: source.clone(),
        mode: 0,
    };
    assert_eq!(
        sync_round(&mut receiver, &mut oversized).unwrap_err(),
        SyncError::TransportOversized {
            requested: 4,
            fetched: 5
        }
    );
    assert_eq!(receiver.received_count(), 0);
    assert_eq!(receiver.accounting().chunks_transferred, 0);

    // Duplicate-only transport: no progress, sync stops after one
    // round instead of looping, missing list stays exact.
    receiver.accept(source.chunk(0).unwrap()).unwrap();
    let mut dup_only = ScriptedTransport {
        source: source.clone(),
        mode: 1,
    };
    let reports = sync_until_complete(&mut receiver, &mut dup_only, 8).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].duplicates, 1);
    assert_eq!(reports[0].stored, 0);
    assert!(!reports[0].complete);
    assert_eq!(receiver.missing(), vec![1, 2, 3]);

    // Corrupt-only transport: rejected each round, no progress stop.
    let mut corrupt_only = ScriptedTransport {
        source: source.clone(),
        mode: 2,
    };
    let reports = sync_until_complete(&mut receiver, &mut corrupt_only, 8).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].rejected, 1);
    assert_eq!(receiver.missing(), vec![1, 2, 3]);
    assert_eq!(receiver.accounting().corrupt_rejected, 1);
}

#[test]
fn sync_resume_tamper_and_pinned_manifest() {
    let bytes = payload(2_000, 31);
    let source = SnapshotSource::new(bytes.clone(), 256).unwrap();
    let manifest = source.manifest();
    let mut receiver = SnapshotReceiver::new(manifest).unwrap();
    for index in [0u32, 2, 5] {
        receiver.accept(source.chunk(index).unwrap()).unwrap();
    }
    let partial = receiver.export_partial();
    let encoded = try_encode_partial(&partial).unwrap();

    // Codec tamper: payload flip, trailer flip, truncate, extend.
    for mutated in [
        {
            let mut m = encoded.clone();
            m[20] ^= 0xff;
            m
        },
        {
            let mut m = encoded.clone();
            let last = m.len() - 1;
            m[last] ^= 0xff;
            m
        },
        encoded[..encoded.len() - 1].to_vec(),
        {
            let mut m = encoded.clone();
            m.push(0);
            m
        },
    ] {
        assert!(decode_partial(&mutated).is_err());
    }

    // Clean pinned resume restores exactly the held chunks, then
    // only the missing ones are fetched and assembly root-matches.
    let decoded = decode_partial(&encoded).unwrap();
    let (mut resumed, report) =
        SnapshotReceiver::resume_with_expected_manifest(decoded, manifest).unwrap();
    assert_eq!(report.restored_chunks, 3);
    assert!(report.rejected_indices.is_empty());
    assert_eq!(resumed.missing(), vec![1, 3, 4, 6, 7]);
    let mut transport = InMemoryTransport::new(source.clone());
    let reports = sync_until_complete(&mut resumed, &mut transport, 4).unwrap();
    assert_eq!(reports[0].requested, 5);
    assert_eq!(resumed.assemble().unwrap(), bytes);

    // Corrupt local chunk data / proof: dropped on resume, missing
    // again, the rest restore.
    let mut corrupt_data = partial.clone();
    corrupt_data.chunks[1].data[0] ^= 0xff;
    let (resumed, report) = SnapshotReceiver::resume(corrupt_data).unwrap();
    assert_eq!(report.restored_chunks, 2);
    assert_eq!(report.rejected_indices, vec![2]);
    assert!(resumed.missing().contains(&2));

    let mut corrupt_proof = partial.clone();
    corrupt_proof.chunks[0].proof[0].sibling[0] ^= 0xff;
    let (_, report) = SnapshotReceiver::resume(corrupt_proof).unwrap();
    assert_eq!(report.restored_chunks, 2);
    assert_eq!(report.rejected_indices, vec![0]);

    // Duplicate index in local state: second copy rejected.
    let mut duplicated = partial.clone();
    duplicated.chunks.push(partial.chunks[0].clone());
    let (_, report) = SnapshotReceiver::resume(duplicated).unwrap();
    assert_eq!(report.restored_chunks, 3);
    assert_eq!(report.rejected_indices, vec![0]);

    // Forged-manifest swap: a complete partial state for a
    // *different* snapshot restores fine through plain resume
    // (embedded manifest is trusted there — documented), but pinned
    // resume refuses it before restoring anything.
    let foreign = SnapshotSource::new(payload(2_000, 13), 256).unwrap();
    let mut foreign_receiver = SnapshotReceiver::new(foreign.manifest()).unwrap();
    let mut foreign_transport = InMemoryTransport::new(foreign.clone());
    sync_until_complete(&mut foreign_receiver, &mut foreign_transport, 2).unwrap();
    let foreign_partial = foreign_receiver.export_partial();
    assert_eq!(
        SnapshotReceiver::resume_with_expected_manifest(foreign_partial.clone(), manifest)
            .unwrap_err(),
        SyncError::InvalidPartialState("partial manifest does not match pinned manifest")
    );
    let (plain, report) = SnapshotReceiver::resume(foreign_partial).unwrap();
    assert_eq!(report.restored_chunks, 8);
    assert!(plain.is_complete());
    assert_ne!(plain.manifest().root_hash, manifest.root_hash);
}

#[test]
fn sync_shard_resume_rejects_unassigned_local_chunk() {
    let bytes = payload(10_000, 31);
    let source = SnapshotSource::new(bytes, 100).unwrap();
    let manifest = source.manifest();
    let assignment = ShardAssignment::new(1, 4).unwrap();
    let mut receiver = SnapshotReceiver::for_shard(manifest, assignment).unwrap();
    for chunk in source.chunks_for_shard(assignment).into_iter().take(10) {
        receiver.accept(chunk).unwrap();
    }
    assert_eq!(receiver.assigned_count(), 25);
    // Inject a valid-but-unassigned chunk into local partial state.
    let unassigned = (0..100)
        .find(|&i| !assignment.contains(&manifest, i))
        .unwrap();
    let chunk = source.chunk(unassigned).unwrap();
    let mut partial = receiver.export_partial();
    partial.chunks.push(PartialChunk {
        index: chunk.index,
        proof: chunk.proof,
        data: chunk.data,
    });
    let (resumed, report) =
        SnapshotReceiver::resume_with_expected_manifest(partial, manifest).unwrap();
    assert_eq!(report.restored_chunks, 10);
    assert_eq!(report.rejected_indices, vec![unassigned]);
    assert_eq!(resumed.missing().len(), 15);
    assert_eq!(resumed.coverage().coverage_permille, 100); // 10/100, floored exact
    // A shard can never assemble the snapshot, even when complete.
    let mut resumed = resumed;
    let mut transport = InMemoryTransport::new(source);
    let reports = sync_until_complete(&mut resumed, &mut transport, 2).unwrap();
    assert!(reports[0].complete);
    assert_eq!(resumed.coverage().coverage_permille, 250);
    assert!(!resumed.coverage().snapshot_complete);
    assert_eq!(
        resumed.assemble().unwrap_err(),
        SyncError::PartialShard {
            assigned: 25,
            total: 100
        }
    );
    assert_eq!(resumed.assemble_shard().unwrap().len(), 25);
}

// ---------------------------------------------------------------------------
// snapshot_bootstrap: authenticated download, root match, replay
// ---------------------------------------------------------------------------

#[test]
fn bootstrap_authenticated_download_verify_root_replay() {
    let (chain, payload0, payload1) = authenticated_chain();
    let mut machine = machine_at_genesis(150);
    let summary = machine
        .begin_authenticated_snapshot(chain.clone(), &hasher(), &operator_anchor())
        .unwrap();
    assert_eq!(summary.final_slot, 140);
    assert_eq!(summary.final_state_root, hash(0x52));

    // Hash-only offer verifies the hash but holds no bytes; in
    // authenticated mode it can never complete a stage alone.
    let stage0 = &chain[0].manifest;
    machine
        .accept_chunk(ChunkOffer {
            identity: stage0.identity(),
            index: 0,
            observed_len: 64,
            observed_hash: stage0.chunk_hashes[0],
        })
        .unwrap();
    let ledger = machine.current_ledger().unwrap();
    assert_eq!(ledger.verified_count(), 1);
    assert_eq!(ledger.held_count(), 0);
    assert!(!ledger.is_content_complete());
    // Re-offering the actual bytes marks them held (duplicate hash).
    machine
        .accept_chunk_bytes(0, chunk_slice(stage0, 0, &payload0), &hasher())
        .unwrap();
    assert_eq!(machine.current_ledger().unwrap().held_count(), 1);

    // Corrupt byte and foreign-stage bytes are rejected per chunk.
    let mut corrupt = chunk_slice(stage0, 1, &payload0).to_vec();
    corrupt[0] ^= 0xff;
    assert_eq!(
        machine
            .accept_chunk_bytes(1, &corrupt, &hasher())
            .unwrap_err(),
        BootstrapError::CorruptChunk { index: 1 }
    );
    assert_eq!(
        machine
            .accept_chunk_bytes(1, chunk_slice(&chain[1].manifest, 0, &payload1), &hasher())
            .unwrap_err(),
        BootstrapError::CorruptChunk { index: 1 }
    );
    assert_eq!(
        machine.current_ledger().unwrap().missing_indices(),
        vec![1, 2, 3]
    );

    // Finish stage 0 out of order; stage advances exactly once.
    let mut advanced = false;
    for index in [3u32, 1, 2] {
        let outcome = machine
            .accept_chunk_bytes(index, chunk_slice(stage0, index, &payload0), &hasher())
            .unwrap();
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

    // Stage 1 bytes complete the snapshot: verified, root pinned,
    // high-water recorded with the final manifest hash.
    let stage1 = &chain[1].manifest;
    machine
        .accept_chunk_bytes(1, chunk_slice(stage1, 1, &payload1), &hasher())
        .unwrap();
    let outcome = machine
        .accept_chunk_bytes(0, chunk_slice(stage1, 0, &payload1), &hasher())
        .unwrap();
    assert!(outcome.snapshot_verified);
    assert_eq!(
        machine.phase(),
        &Phase::SnapshotVerified {
            slot: 140,
            state_root: hash(0x52)
        }
    );
    let mark = machine.export_high_water().unwrap();
    assert_eq!(mark.slot, 140);
    assert_eq!(mark.state_root, hash(0x52));
    assert_ne!(mark.manifest_hash, ZERO_HASH);

    // Assembled-content + derived-root gates (restore-to-root).
    verify_assembled_content(stage0, &payload0, &hasher()).unwrap();
    verify_assembled_content(stage1, &payload1, &hasher()).unwrap();
    check_derived_state_root(stage1, hash(0x52)).unwrap();
    assert_eq!(
        check_derived_state_root(stage1, hash(0x53)).unwrap_err(),
        BootstrapError::StateRootMismatch
    );
    assert_eq!(
        check_derived_state_root(stage1, ZERO_HASH).unwrap_err(),
        BootstrapError::StateRootMismatch
    );

    // Replay to the head with exact root match -> observer-ready,
    // never validator-ready.
    machine.begin_replay(150, hash(0x77)).unwrap();
    for slot in 141..150 {
        machine.record_replay_slot(slot, None).unwrap();
    }
    machine.record_replay_slot(150, Some(hash(0x77))).unwrap();
    assert!(machine.is_observer_ready());
    assert!(!machine.is_validator_ready());
    assert_eq!(
        machine.request_validator_ready(None).unwrap_err(),
        BootstrapError::ConsensusProofMissing
    );
}

#[test]
fn bootstrap_authenticated_chain_tamper_matrix() {
    let (chain, payload0, _payload1) = authenticated_chain();
    let anchor = operator_anchor();
    verify_authenticated_chain(&chain, &pin(), &hasher(), &anchor).unwrap();
    let prev = chain[0].manifest_hash(&hasher()).unwrap();

    // Attacker-signed stage 0 (valid signature, wrong key).
    let mut tampered = chain.clone();
    tampered[0] = sign_manifest(&ATTACKER_SEED, chain[0].manifest.clone(), ZERO_HASH);
    assert_eq!(
        verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::SignerNotPinned
    );
    // Signer field swapped to attacker's key, operator signature kept.
    let (_, attacker_pubkey) = sign_message(&ATTACKER_SEED, b"x");
    let mut tampered = chain.clone();
    tampered[1].signer = attacker_pubkey;
    assert_eq!(
        verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::SignerNotPinned
    );
    // Signature byte flip / zero signature.
    let mut tampered = chain.clone();
    tampered[1].signature[0] ^= 0xff;
    assert!(matches!(
        verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::Unauthenticated(_)
    ));
    let mut tampered = chain.clone();
    tampered[0].signature = [0; 64];
    assert!(matches!(
        verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::Unauthenticated(_)
    ));
    // Broken hash-chain link (prev zeroed / forged).
    let mut tampered = chain.clone();
    tampered[1].prev_manifest_hash = ZERO_HASH;
    assert!(matches!(
        verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::Unauthenticated(_)
    ));
    // Reordered / dropped stages.
    let reordered = vec![chain[1].clone(), chain[0].clone()];
    assert!(matches!(
        verify_authenticated_chain(&reordered, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::InvalidChain(_)
    ));
    assert!(matches!(
        verify_authenticated_chain(&chain[1..], &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::InvalidChain(_)
    ));
    // Spliced incremental from another chain: link breaks; even
    // re-signed onto our prev hash, its base reference is foreign.
    let other_payload = payload(120, 29);
    // Correct base reference but wrong hash-chain link.
    let linked_wrong = manifest_over(
        140,
        SnapshotKind::Incremental {
            base_slot: 100,
            base_content_hash: chain[0].manifest.content_hash,
        },
        &other_payload,
        64,
        hash(0x52),
    );
    let spliced = vec![
        chain[0].clone(),
        sign_manifest(&OPERATOR_SEED, linked_wrong, hash(0x67)),
    ];
    assert!(matches!(
        verify_authenticated_chain(&spliced, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::Unauthenticated(_)
    ));
    // Correct link but foreign base reference.
    let based_wrong = manifest_over(
        140,
        SnapshotKind::Incremental {
            base_slot: 100,
            base_content_hash: hash(0x66),
        },
        &other_payload,
        64,
        hash(0x52),
    );
    let spliced = vec![
        chain[0].clone(),
        sign_manifest(&OPERATOR_SEED, based_wrong, prev),
    ];
    assert!(matches!(
        verify_authenticated_chain(&spliced, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::InvalidChain(_)
    ));
    // Content-hash tamper: unsigned -> signature fails; operator
    // re-signed -> derivation still refuses it.
    let mut manifest = chain[0].manifest.clone();
    manifest.content_hash[0] ^= 0xff;
    let tampered = vec![
        AuthenticatedManifest {
            manifest: manifest.clone(),
            ..chain[0].clone()
        },
        chain[1].clone(),
    ];
    assert!(verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).is_err());
    let tampered = vec![sign_manifest(&OPERATOR_SEED, manifest, ZERO_HASH)];
    assert_eq!(
        verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::ContentHashMismatch
    );
    // State-root tamper re-signed without re-deriving content:
    // content derivation binds the root, so it refuses.
    let mut manifest = chain[0].manifest.clone();
    manifest.state_root = hash(0x99);
    let tampered = vec![sign_manifest(&OPERATOR_SEED, manifest, ZERO_HASH)];
    assert_eq!(
        verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::ContentHashMismatch
    );
    // Chunk-hash tamper, content re-derived, operator re-signed:
    // the chain authenticates (signer attested it) but the real
    // chunk bytes no longer verify against it at download time.
    let mut manifest = chain[0].manifest.clone();
    manifest.chunk_hashes[1][0] ^= 0xff;
    manifest.finalize_content_hash(&hasher()).unwrap();
    let tampered = vec![sign_manifest(&OPERATOR_SEED, manifest.clone(), ZERO_HASH)];
    verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).unwrap();
    assert_eq!(
        verify_assembled_content(&manifest, &payload0, &hasher()).unwrap_err(),
        BootstrapError::CorruptChunk { index: 1 }
    );
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    assert_eq!(
        ledger
            .accept_bytes(1, chunk_slice(&manifest, 1, &payload0), &hasher())
            .unwrap_err(),
        BootstrapError::CorruptChunk { index: 1 }
    );
    // Genesis tamper, fully re-derived and re-signed: pin refuses.
    let mut manifest = chain[0].manifest.clone();
    manifest.genesis_hash = hash(0xB2);
    for index in 0..manifest.chunk_count() {
        manifest.chunk_hashes[index as usize] = derive_chunk_hash(
            &hasher(),
            &manifest,
            index,
            chunk_slice(&manifest, index, &payload0),
        )
        .unwrap();
    }
    manifest.finalize_content_hash(&hasher()).unwrap();
    let tampered = vec![sign_manifest(&OPERATOR_SEED, manifest, ZERO_HASH)];
    assert!(matches!(
        verify_authenticated_chain(&tampered, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::InvalidChain(_)
    ));

    // Envelope codec tamper: signature flip decodes but never
    // verifies; truncation/trailing bytes never decode.
    let encoded = chain[1].encode().unwrap();
    assert_eq!(AuthenticatedManifest::decode(&encoded).unwrap(), chain[1]);
    let mut flipped = encoded.clone();
    flipped[80] ^= 0xff; // inside signature field
    let decoded = AuthenticatedManifest::decode(&flipped).unwrap();
    assert!(decoded.verify(&anchor).is_err());
    assert!(AuthenticatedManifest::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut extended = encoded.clone();
    extended.push(0);
    assert!(AuthenticatedManifest::decode(&extended).is_err());
}

#[test]
fn bootstrap_chunk_hash_binding_and_assembled_tamper() {
    let bytes = payload(250, 31);
    let manifest = manifest_over(100, SnapshotKind::Full, &bytes, 64, hash(0x51));
    let chunk0 = chunk_slice(&manifest, 0, &bytes);
    let base = derive_chunk_hash(&hasher(), &manifest, 0, chunk0).unwrap();
    assert_eq!(base, manifest.chunk_hashes[0]);
    // Same bytes at a different index / slot / root / genesis /
    // geometry hash differently: no transplant verifies.
    assert_ne!(
        derive_chunk_hash(&hasher(), &manifest, 1, chunk0).unwrap(),
        base
    );
    for mutate in [
        |m: &mut BootstrapManifest| m.slot = 101,
        |m: &mut BootstrapManifest| m.state_root = hash(0x52),
        |m: &mut BootstrapManifest| m.genesis_hash = hash(0xB2),
    ] {
        let mut other = manifest.clone();
        mutate(&mut other);
        other.epoch = other.slot / SLOTS_PER_EPOCH;
        assert_ne!(
            derive_chunk_hash(&hasher(), &other, 0, chunk0).unwrap(),
            base
        );
    }
    // Wrong length / out-of-range index are exact errors.
    assert!(matches!(
        derive_chunk_hash(&hasher(), &manifest, 0, &chunk0[..63]).unwrap_err(),
        BootstrapError::WrongChunkLength { index: 0, .. }
    ));
    assert!(matches!(
        derive_chunk_hash(&hasher(), &manifest, 4, chunk0).unwrap_err(),
        BootstrapError::ChunkIndexOutOfRange { index: 4, .. }
    ));

    // Assembled bytes: swap, flip, truncate, extend all refused
    // with the first bad chunk identified.
    verify_assembled_content(&manifest, &bytes, &hasher()).unwrap();
    let mut swapped = bytes.clone();
    swapped[0..64].copy_from_slice(&bytes[64..128]);
    swapped[64..128].copy_from_slice(&bytes[0..64]);
    assert_eq!(
        verify_assembled_content(&manifest, &swapped, &hasher()).unwrap_err(),
        BootstrapError::CorruptChunk { index: 0 }
    );
    let mut flipped = bytes.clone();
    flipped[249] ^= 0xff;
    assert_eq!(
        verify_assembled_content(&manifest, &flipped, &hasher()).unwrap_err(),
        BootstrapError::CorruptChunk { index: 3 }
    );
    assert!(matches!(
        verify_assembled_content(&manifest, &bytes[..249], &hasher()).unwrap_err(),
        BootstrapError::WrongChunkLength { .. }
    ));
    let mut extended = bytes.clone();
    extended.push(0);
    assert!(verify_assembled_content(&manifest, &extended, &hasher()).is_err());

    // Manifest codec: chunk-hash flip decodes (inspectable) but
    // content derivation refuses; magic/truncate/extend never decode.
    let encoded = manifest.encode().unwrap();
    assert_eq!(BootstrapManifest::decode(&encoded).unwrap(), manifest);
    let mut flipped = encoded.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0xff;
    let decoded = BootstrapManifest::decode(&flipped).unwrap();
    assert_eq!(
        decoded.verify_content_derivation(&hasher()).unwrap_err(),
        BootstrapError::ContentHashMismatch
    );
    let mut bad_magic = encoded.clone();
    bad_magic[0] ^= 0xff;
    assert!(BootstrapManifest::decode(&bad_magic).is_err());
    assert!(BootstrapManifest::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut extended = encoded;
    extended.push(0);
    assert!(BootstrapManifest::decode(&extended).is_err());
}

#[test]
fn bootstrap_resume_claims_reverify_and_codec_tamper() {
    let bytes = payload(250, 31);
    let manifest = manifest_over(100, SnapshotKind::Full, &bytes, 64, hash(0x51));
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    for index in [0u32, 2] {
        ledger
            .accept_bytes(index, chunk_slice(&manifest, index, &bytes), &hasher())
            .unwrap();
    }
    let resume = ledger.export_resume();
    assert_eq!(resume.claimed_indices, vec![0, 2]);

    // V2 codec round-trips all counters; any tamper is refused.
    let encoded = resume.encode_v2(&hasher()).unwrap();
    assert_eq!(ResumeState::decode_v2(&encoded, &hasher()).unwrap(), resume);
    let mut flipped = encoded.clone();
    flipped[40] ^= 0xff;
    assert!(ResumeState::decode_v2(&flipped, &hasher()).is_err());
    assert!(ResumeState::decode_v2(&encoded[..encoded.len() - 1], &hasher()).is_err());
    let mut extended = encoded.clone();
    extended.push(0);
    assert!(ResumeState::decode_v2(&extended, &hasher()).is_err());

    // Claims count for nothing until re-offered and re-verified.
    let mut resumed = ChunkLedger::resume(manifest.clone(), resume.clone()).unwrap();
    assert_eq!(resumed.claimed_count(), 2);
    assert_eq!(resumed.verified_count(), 0);
    assert_eq!(resumed.held_count(), 0);
    assert_eq!(resumed.progress_permille(), 0);
    assert_eq!(resumed.missing_indices(), vec![1, 3]);
    assert_eq!(resumed.unverified_indices(), vec![0, 1, 2, 3]);

    // Corrupt re-offer demotes the claim to missing.
    let mut corrupt = chunk_slice(&manifest, 0, &bytes).to_vec();
    corrupt[0] ^= 0xff;
    assert_eq!(
        resumed.accept_bytes(0, &corrupt, &hasher()).unwrap_err(),
        BootstrapError::CorruptChunk { index: 0 }
    );
    assert_eq!(resumed.claimed_count(), 1);
    assert_eq!(resumed.missing_indices(), vec![0, 1, 3]);

    // Correct bytes re-verify + hold; hash-only re-offer of the
    // other claim verifies without holding, so content completion
    // still requires its bytes.
    assert!(matches!(
        resumed
            .accept_bytes(0, chunk_slice(&manifest, 0, &bytes), &hasher())
            .unwrap(),
        BootAccept::Verified { .. }
    ));
    assert!(matches!(
        resumed
            .accept(ChunkOffer {
                identity: manifest.identity(),
                index: 2,
                observed_len: 64,
                observed_hash: manifest.chunk_hashes[2],
            })
            .unwrap(),
        BootAccept::Reverified { .. }
    ));
    for index in [1u32, 3] {
        resumed
            .accept_bytes(index, chunk_slice(&manifest, index, &bytes), &hasher())
            .unwrap();
    }
    assert!(resumed.is_hash_complete());
    assert!(!resumed.is_content_complete());
    resumed
        .accept_bytes(2, chunk_slice(&manifest, 2, &bytes), &hasher())
        .unwrap();
    assert!(resumed.is_content_complete());

    // Identity mismatch / bad claims are refused outright.
    let other = manifest_over(101, SnapshotKind::Full, &bytes, 64, hash(0x51));
    assert!(matches!(
        ChunkLedger::resume(other, resume.clone()).unwrap_err(),
        BootstrapError::ResumeMismatch(_)
    ));
    for claimed in [vec![4], vec![2, 2], vec![3, 1]] {
        let bad = ResumeState {
            claimed_indices: claimed,
            ..resume.clone()
        };
        assert!(ChunkLedger::resume(manifest.clone(), bad).is_err());
    }
    let mut lying = resume.clone();
    lying.accounting.offers = 1; // fewer offers than claimed chunks
    assert!(ChunkLedger::resume(manifest.clone(), lying).is_err());

    // Machine-level resume preserves chunks verified this session.
    let mut machine = machine_at_genesis(150);
    machine.begin_snapshot(vec![manifest.clone()]).unwrap();
    machine
        .accept_chunk_bytes(0, chunk_slice(&manifest, 0, &bytes), &hasher())
        .unwrap();
    machine.resume_current_stage(resume).unwrap();
    let ledger = machine.current_ledger().unwrap();
    assert_eq!(ledger.verified_count(), 1);
    assert_eq!(ledger.claimed_count(), 1); // only index 2 became a claim
    assert_eq!(ledger.held_count(), 1);
}

#[test]
fn high_water_advance_clears_stale_manifest_binding() {
    // Direct mark semantics (regression).
    let mut mark = HighWaterMark {
        genesis_hash: genesis(),
        slot: 140,
        state_root: hash(0x52),
        manifest_hash: hash(0x60),
    };
    // Same-slot advance with no manifest hash keeps the binding;
    // a different manifest at that slot is still a fork.
    assert!(!mark.advance(genesis(), 140, hash(0x52), ZERO_HASH).unwrap());
    assert_eq!(mark.manifest_hash, hash(0x60));
    assert_eq!(
        mark.check_candidate(genesis(), 140, hash(0x52), Some(hash(0x61)))
            .unwrap_err(),
        BootstrapError::ForkAtHighWater { slot: 140 }
    );
    // Advancing to a newer slot without a manifest hash clears the
    // stale binding instead of pairing slot 150 with slot 140's
    // manifest: the genuine manifest at 150 is not a false fork,
    // while rollback and root-fork are still refused.
    assert!(mark.advance(genesis(), 150, hash(0x77), ZERO_HASH).unwrap());
    assert_eq!(mark.slot, 150);
    assert_eq!(mark.manifest_hash, ZERO_HASH);
    mark.check_candidate(genesis(), 150, hash(0x77), Some(hash(0x61)))
        .unwrap();
    assert_eq!(
        mark.check_candidate(genesis(), 149, hash(0x52), None)
            .unwrap_err(),
        BootstrapError::RollbackDetected {
            slot: 149,
            high_water_slot: 150
        }
    );
    assert_eq!(
        mark.check_candidate(genesis(), 150, hash(0x78), None)
            .unwrap_err(),
        BootstrapError::ForkAtHighWater { slot: 150 }
    );
    // Same-slot fill-in still records a manifest hash once known.
    assert!(
        mark.advance(genesis(), 150, hash(0x77), hash(0x61))
            .unwrap()
    );
    assert_eq!(mark.manifest_hash, hash(0x61));

    // Machine level: authenticated verify at 140, replay to 150,
    // exported mark is at 150 with no stale manifest binding, and
    // re-bootstrapping the 140 chain after reset is a rollback.
    let (chain, payload0, payload1) = authenticated_chain();
    let mut machine = machine_at_genesis(150);
    machine
        .begin_authenticated_snapshot(chain.clone(), &hasher(), &operator_anchor())
        .unwrap();
    for index in 0..4 {
        machine
            .accept_chunk_bytes(
                index,
                chunk_slice(&chain[0].manifest, index, &payload0),
                &hasher(),
            )
            .unwrap();
    }
    for index in 0..2 {
        machine
            .accept_chunk_bytes(
                index,
                chunk_slice(&chain[1].manifest, index, &payload1),
                &hasher(),
            )
            .unwrap();
    }
    machine.begin_replay(150, hash(0x77)).unwrap();
    for slot in 141..150 {
        machine.record_replay_slot(slot, None).unwrap();
    }
    machine.record_replay_slot(150, Some(hash(0x77))).unwrap();
    let mark = machine.export_high_water().unwrap();
    assert_eq!(mark.slot, 150);
    assert_eq!(mark.state_root, hash(0x77));
    assert_eq!(mark.manifest_hash, ZERO_HASH);

    machine.reset();
    machine
        .observe_genesis(GenesisObservation {
            genesis_hash: genesis(),
            shred_version: 42,
            observed_head_slot: 150,
            source: ObservationSource::OperatorConfig,
        })
        .unwrap();
    assert_eq!(
        machine
            .begin_authenticated_snapshot(chain, &hasher(), &operator_anchor())
            .unwrap_err(),
        BootstrapError::RollbackDetected {
            slot: 140,
            high_water_slot: 150
        }
    );

    // Restart from the persisted mark: a genuine snapshot at the
    // marked slot/root begins (no false fork); a forked root at
    // the same slot is refused.
    let persisted = HighWaterMark::decode(&mark.encode().unwrap()).unwrap();
    let genuine = manifest_over(150, SnapshotKind::Full, &payload0, 64, hash(0x77));
    let genuine = vec![sign_manifest(&OPERATOR_SEED, genuine, ZERO_HASH)];
    let mut restarted = BootstrapMachine::with_high_water(pin(), persisted).unwrap();
    restarted
        .observe_genesis(GenesisObservation {
            genesis_hash: genesis(),
            shred_version: 42,
            observed_head_slot: 150,
            source: ObservationSource::PublicRpcReadOnly,
        })
        .unwrap();
    restarted
        .begin_authenticated_snapshot(genuine, &hasher(), &operator_anchor())
        .unwrap();

    let forked = manifest_over(150, SnapshotKind::Full, &payload0, 64, hash(0x78));
    let forked = vec![sign_manifest(&OPERATOR_SEED, forked, ZERO_HASH)];
    let mut restarted = BootstrapMachine::with_high_water(pin(), persisted).unwrap();
    restarted
        .observe_genesis(GenesisObservation {
            genesis_hash: genesis(),
            shred_version: 42,
            observed_head_slot: 150,
            source: ObservationSource::PublicRpcReadOnly,
        })
        .unwrap();
    assert_eq!(
        restarted
            .begin_authenticated_snapshot(forked, &hasher(), &operator_anchor())
            .unwrap_err(),
        BootstrapError::ForkAtHighWater { slot: 150 }
    );
}
