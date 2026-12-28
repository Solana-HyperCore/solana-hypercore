//! Snapshot_sync tamper / resume / root.
//!
//! Regression tests for four defects found by audit:
//! 1. Merkle proof side-bits were not bound to the chunk index, so
//!    flipping a side bit on a self-duplicated step (odd chunk
//!    count, last chunk) produced a second, malleated proof that
//!    verified, stored, exported, and resumed.
//! 2. Resume re-verification leaked rejection counters into the
//!    resumed receiver's fresh accounting (corrupt/not-assigned
//!    counts with zero chunks transferred), reintroducing forgeable
//!    accounting that resume is supposed to discard.
//! 3. The partial-state codec silently zeroed the stored counters,
//!    so `decode_partial(try_encode_partial(export)) != export`.
//! 4. A manifest whose `content_hash` does not match the data its
//!    `root_hash` commits to reported `is_complete` /
//!    `snapshot_complete` once every chunk arrived; only
//!    `assemble()` caught the mismatch.
//!
//! Plus tamper pins: same-shape transplant with relabelled
//! root/total, partial index swap, and codec tamper with a
//! recomputed (unkeyed) integrity trailer.

use shc_core::hash::hash_domain;
use shc_core::snapshot_sync::{
    AcceptOutcome, InMemoryTransport, PartialChunk, ShardAssignment, SnapshotReceiver,
    SnapshotSource, SyncError, decode_partial, sync_until_complete, try_encode_partial,
};

fn payload(len: usize, seed: u32) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u32 * 31 + seed) % 251) as u8)
        .collect()
}

/// 5 chunks: the last chunk is duplicated at two Merkle levels, so
/// its first two proof steps are self-siblings. Flipping either
/// side bit leaves the folded hash unchanged unless verification
/// binds the side to the chunk index position.
#[test]
fn proof_side_flip_on_self_duplicated_last_chunk_is_corrupt() {
    let bytes = payload(500, 7);
    let source = SnapshotSource::new(bytes.clone(), 100).unwrap();
    assert_eq!(source.manifest().chunk_count, 5);
    let genuine = source.chunk(4).unwrap();
    assert_eq!(genuine.proof.len(), 3);
    assert!(!genuine.proof[0].sibling_is_left);
    assert!(!genuine.proof[1].sibling_is_left);
    assert!(genuine.proof[2].sibling_is_left);

    for step in [0usize, 1] {
        let mut malleated = genuine.clone();
        malleated.proof[step].sibling_is_left = true;
        let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
        assert_eq!(
            receiver.accept(malleated),
            Err(SyncError::CorruptChunk { index: 4 }),
            "side flip at self-duplicated step {step} must not verify"
        );
        assert_eq!(receiver.received_count(), 0);
        assert_eq!(receiver.accounting().corrupt_rejected, 1);
    }

    // A malleated re-delivery of an already-held chunk is corrupt,
    // never a successful Duplicate.
    let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
    receiver.accept(genuine.clone()).unwrap();
    let mut malleated = genuine.clone();
    malleated.proof[0].sibling_is_left = true;
    assert_eq!(
        receiver.accept(malleated),
        Err(SyncError::CorruptChunk { index: 4 })
    );
    assert_eq!(receiver.accounting().duplicate_chunks, 0);
    assert_eq!(receiver.accounting().corrupt_rejected, 1);
    // The genuine re-delivery is still a duplicate, and the held
    // chunk is untouched.
    assert_eq!(
        receiver.accept(genuine).unwrap(),
        AcceptOutcome::Duplicate { index: 4 }
    );

    // A malleated proof persisted in partial state is rejected on
    // resume and the chunk is missing again (healable by re-request).
    let mut partial = receiver.export_partial();
    partial.chunks[0].proof[1].sibling_is_left = true;
    let (resumed, report) = SnapshotReceiver::resume(partial).unwrap();
    assert_eq!(report.restored_chunks, 0);
    assert_eq!(report.rejected_indices, vec![4]);
    assert!(resumed.missing().contains(&4));
}

/// Resume discards caller accounting and recomputes stored counters
/// from re-verification. Rejected local chunks are reported in
/// `ResumeReport`; they must not also inflate the resumed
/// receiver's transfer/rejection counters (nothing was transferred).
#[test]
fn resume_rejections_do_not_pollute_fresh_accounting() {
    let bytes = payload(10_000, 31);
    let source = SnapshotSource::new(bytes, 100).unwrap();
    let manifest = source.manifest();
    let assignment = ShardAssignment::new(1, 4).unwrap();
    let mut receiver = SnapshotReceiver::for_shard(manifest, assignment).unwrap();
    let assigned = source.chunks_for_shard(assignment);
    for chunk in assigned.iter().take(10).cloned() {
        receiver.accept(chunk).unwrap();
    }
    let corrupt_index = assigned[3].index;
    let unassigned_index = (0..manifest.chunk_count)
        .find(|&i| !assignment.contains(&manifest, i))
        .unwrap();

    let mut partial = receiver.export_partial();
    // Tamper one held chunk's data in local storage.
    let held = partial
        .chunks
        .iter_mut()
        .find(|c| c.index == corrupt_index)
        .unwrap();
    held.data[0] ^= 0xff;
    // Inject a valid chunk outside the assigned shard.
    let foreign = source.chunk(unassigned_index).unwrap();
    partial.chunks.push(PartialChunk {
        index: foreign.index,
        proof: foreign.proof,
        data: foreign.data,
    });
    // Forge caller accounting; resume must discard all of it.
    partial.accounting.chunks_transferred = u64::MAX;
    partial.accounting.corrupt_rejected = u64::MAX;
    partial.accounting.not_assigned_rejected = u64::MAX;

    let (resumed, report) =
        SnapshotReceiver::resume_with_expected(partial, manifest, Some(assignment)).unwrap();
    assert_eq!(report.restored_chunks, 9);
    assert!(report.rejected_indices.contains(&corrupt_index));
    assert!(report.rejected_indices.contains(&unassigned_index));

    let acc = resumed.accounting();
    assert_eq!(acc.chunks_transferred, 0, "resume transfers nothing");
    assert_eq!(acc.payload_bytes_transferred, 0);
    assert_eq!(acc.wire_bytes_transferred, 0);
    assert_eq!(acc.corrupt_rejected, 0, "rejection lives in ResumeReport");
    assert_eq!(acc.not_assigned_rejected, 0);
    assert_eq!(acc.foreign_rejected, 0);
    assert_eq!(acc.duplicate_chunks, 0);
    // Stored counters are recomputed from what actually re-verified.
    assert_eq!(acc.chunks_stored, 9);
    assert_eq!(acc.payload_bytes_stored, 900);
    assert_eq!(resumed.received_count(), 9);
}

/// The checked codec round-trips an exported partial state exactly,
/// including stored accounting (derived on decode from the chunk
/// list, since the wire format carries only transfer counters).
#[test]
fn partial_codec_roundtrip_preserves_exported_state_exactly() {
    let bytes = payload(2_000, 13);
    let source = SnapshotSource::new(bytes, 256).unwrap();
    let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
    for index in [0u32, 2, 5] {
        receiver.accept(source.chunk(index).unwrap()).unwrap();
    }
    // One duplicate and one corrupt offer, so every counter family
    // is non-trivial in the export.
    receiver.accept(source.chunk(2).unwrap()).unwrap();
    let mut corrupt = source.chunk(1).unwrap();
    corrupt.data[0] ^= 0xff;
    assert!(receiver.accept(corrupt).is_err());

    let partial = receiver.export_partial();
    assert_eq!(partial.accounting.chunks_stored, 3);
    assert_eq!(partial.accounting.payload_bytes_stored, 768);
    let decoded = decode_partial(&try_encode_partial(&partial).unwrap()).unwrap();
    assert_eq!(decoded, partial, "codec must not silently drop counters");
}

/// Root-valid chunks under a manifest whose content hash commits to
/// different bytes: every chunk is present, but the snapshot must
/// never report complete; `assemble()` remains the final gate.
#[test]
fn content_hash_mismatch_never_reports_snapshot_complete() {
    let bytes = payload(1_000, 41);
    let source = SnapshotSource::new(bytes.clone(), 256).unwrap();
    let honest = source.manifest();
    let mut mismatched = honest;
    mismatched.content_hash[0] ^= 0xff;
    assert!(mismatched.validate().is_ok(), "shape is consistent");

    let mut receiver = SnapshotReceiver::new(mismatched).unwrap();
    for index in 0..honest.chunk_count {
        assert!(matches!(
            receiver.accept(source.chunk(index).unwrap()).unwrap(),
            AcceptOutcome::Stored { .. }
        ));
    }
    assert_eq!(receiver.received_count(), honest.chunk_count);
    assert!(receiver.missing().is_empty());
    assert!(
        !receiver.is_complete(),
        "content-unverified snapshot is not complete"
    );
    let coverage = receiver.coverage();
    assert_eq!(coverage.received_chunks, coverage.total_chunks);
    assert!(coverage.assigned_complete, "all assigned chunks present");
    assert!(
        !coverage.snapshot_complete,
        "snapshot_complete requires content verification"
    );
    assert_eq!(receiver.assemble(), Err(SyncError::RootMismatch));

    // The same state through resume: restored, still not complete.
    let (resumed, report) = SnapshotReceiver::resume(receiver.export_partial()).unwrap();
    assert_eq!(report.restored_chunks, honest.chunk_count);
    assert!(!resumed.is_complete());
    assert!(!resumed.coverage().snapshot_complete);
    assert_eq!(resumed.assemble(), Err(SyncError::RootMismatch));

    // Control: the honest manifest completes and assembles.
    let mut honest_receiver = SnapshotReceiver::new(honest).unwrap();
    let mut transport = InMemoryTransport::new(source);
    let reports = sync_until_complete(&mut honest_receiver, &mut transport, 2).unwrap();
    assert!(reports[0].complete);
    assert!(honest_receiver.is_complete());
    assert!(honest_receiver.coverage().snapshot_complete);
    assert_eq!(honest_receiver.assemble().unwrap(), bytes);
}

/// Same shape, different snapshot: relabelling a foreign chunk's
/// root/total fields to match this receiver does not help it; the
/// proof still fails against the pinned root.
#[test]
fn same_shape_transplant_with_relabelled_root_is_corrupt() {
    let source = SnapshotSource::new(payload(1_000, 3), 256).unwrap();
    let foreign = SnapshotSource::new(payload(1_000, 99), 256).unwrap();
    assert_eq!(
        source.manifest().chunk_count,
        foreign.manifest().chunk_count
    );
    assert_ne!(source.manifest().root_hash, foreign.manifest().root_hash);

    let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
    let mut transplant = foreign.chunk(1).unwrap();
    transplant.root_hash = source.manifest().root_hash;
    transplant.total_chunks = source.manifest().chunk_count;
    assert_eq!(
        receiver.accept(transplant),
        Err(SyncError::CorruptChunk { index: 1 })
    );
    assert_eq!(receiver.received_count(), 0);
}

/// Swapping the index fields of two same-length partial chunks:
/// the leaf binds the index, so both are rejected on resume.
#[test]
fn partial_index_swap_rejected_on_resume() {
    let source = SnapshotSource::new(payload(1_000, 5), 256).unwrap();
    let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
    for index in [0u32, 1, 2] {
        receiver.accept(source.chunk(index).unwrap()).unwrap();
    }
    let mut partial = receiver.export_partial();
    partial.chunks[0].index = 1;
    partial.chunks[1].index = 0;
    let (resumed, report) = SnapshotReceiver::resume(partial).unwrap();
    assert_eq!(report.restored_chunks, 1);
    assert_eq!(report.rejected_indices, vec![1, 0]);
    assert_eq!(resumed.missing(), vec![0, 1, 3]);
}

/// Codec tamper with a recomputed integrity trailer (the trailer is
/// unkeyed): decode succeeds, but resume re-verification against
/// the pinned manifest drops the tampered chunk.
#[test]
fn codec_tamper_with_recomputed_trailer_dropped_on_resume() {
    let bytes = payload(2_000, 17);
    let source = SnapshotSource::new(bytes.clone(), 256).unwrap();
    let manifest = source.manifest();
    let mut receiver = SnapshotReceiver::new(manifest).unwrap();
    for index in [0u32, 2, 5] {
        receiver.accept(source.chunk(index).unwrap()).unwrap();
    }
    let partial = receiver.export_partial();
    let mut encoded = try_encode_partial(&partial).unwrap();

    // Locate the first chunk's data: magic(8) + root(32) +
    // content(32) + total(8) + chunk_size(4) + count(4) +
    // assignment flag(1) + counters(64) + stored count(4) +
    // index(4) + proof_len(4) + proof steps(33 each) + data_len(4).
    let proof_len = partial.chunks[0].proof.len();
    let data_offset = 8 + 32 + 32 + 8 + 4 + 4 + 1 + 64 + 4 + 4 + 4 + proof_len * 33 + 4;
    encoded[data_offset] ^= 0xff;
    // Recompute the unkeyed trailer so decode accepts the bytes.
    let trailer = hash_domain(
        b"shc/snapshot-sync/partial/v1",
        &[&encoded[..encoded.len() - 32]],
    );
    let split = encoded.len() - 32;
    encoded[split..].copy_from_slice(&trailer);

    let decoded = decode_partial(&encoded).unwrap();
    let (mut resumed, report) =
        SnapshotReceiver::resume_with_expected(decoded, manifest, None).unwrap();
    assert_eq!(report.restored_chunks, 2);
    assert_eq!(report.rejected_indices, vec![0]);
    assert!(resumed.missing().contains(&0));

    // Re-request heals to the exact pinned root/content.
    let mut transport = InMemoryTransport::new(source);
    sync_until_complete(&mut resumed, &mut transport, 2).unwrap();
    assert!(resumed.is_complete());
    assert_eq!(resumed.assemble().unwrap(), bytes);
}
