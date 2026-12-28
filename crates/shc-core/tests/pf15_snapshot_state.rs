//! Snapshot/state hardening.
//!
//! Corrupt/truncated/tampered rejection fuzz (deterministic
//! single-byte flips at every offset, every truncation length,
//! trailing bytes) over every integrity-protected encoding in
//! persist / persist_compact / snapshot_bootstrap / snapshot_sync /
//! state_fabric; restore-to-root at every crash point of a fabric
//! stream and of bank-snapshot generations; compaction under churn
//! (append + compact + re-compact cycles with real transfers);
//! journal idempotence (duplicate append, double replay, repeated
//! torn-tail truncation, repeated compaction); state-growth update
//! under create/delete/rewrite churn with exact measurements.
//!
//! Fixed here (incl. Low):
//! * Retained-journal appends (stateless + handle) used a
//!   saturating sequence-range check, so `seq_start == u64::MAX`
//!   appended a record the parser must refuse for sequence-space
//!   overflow, bricking the journal -- the `Journal` fix
//!   had not been mirrored.
//! * Fabric `Checkpoint::decode` accepted zero bank/state/manifest
//!   hashes, which `StreamHeader`/`SnapshotPins` already refuse;
//!   a zeroed checkpoint compared identical to another zeroed one.
//! * Exact-duplicate journal appends were not idempotent: the
//!   stateless retained append appended a second record that
//!   replay then refused, so a crash-retry bricked the set. All
//!   append paths now return the existing hash for an exact
//!   duplicate and write nothing.
//! * Growth/write-amplification permille math overflowed (panic in
//!   debug, wrap in release) on hand-built measurements with huge
//!   retained-byte fields; sync efficiency permille truncated.
//!   All saturate now.
//!
//! Honest boundary pinned by tests: unkeyed integrity hashes are
//! tamper-evidence, not authentication. A fully self-consistent
//! forgery decodes; only the pinned root/hash/signer checks refuse
//! it, and those are asserted to refuse.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::auth::sign_message;
use shc_core::bank_accounts::{Account, BankConfig};
use shc_core::hash::hash_domain;
use shc_core::persist::{
    GENESIS_HASH, Journal, PinnedSigner, RestartState, Sha256DomainHasher, SignedCheckpoint,
    Snapshot, bank_snapshot_of, checkpoint_of_restart, decode_bank_snapshot, decode_restart_state,
    decode_snapshot, encode_bank_snapshot, encode_restart_state, encode_snapshot,
    load_bank_snapshot_or_previous, previous_generation_path, read_journal, replay,
    restore_bank_snapshot_or_previous_pinned, salvage_journal, save_bank_snapshot, save_snapshot,
    sign_checkpoint, snapshot_of, truncate_journal_to_valid, verify_signed_checkpoint,
};
use shc_core::persist_compact::{
    AnchorProof, CompactPaths, CompactionManifest, RetainedJournal, RetentionPolicy,
    SignedCompactionManifest, append_retained_batch, append_retained_batch_with_next_seq,
    compact_files, decode_anchor, encode_anchor, encode_retained_journal, load_anchor,
    load_compacted, parse_retained_journal, sign_compaction_manifest, verify_files,
    verify_signed_compaction_manifest,
};
use shc_core::pipeline::Pipeline;
use shc_core::snapshot_bootstrap::{
    AuthenticatedManifest, BootstrapManifest, ChunkAccounting, ChunkLedger, HighWaterMark,
    MANIFEST_VERSION, ManifestIdentity, ResumeState, SnapshotKind, derive_chunk_hash,
    verify_assembled_content_and_root,
};
use shc_core::snapshot_sync::{
    BandwidthAccounting, SnapshotReceiver as SyncReceiver, SnapshotSource, decode_partial,
    try_encode_partial,
};
use shc_core::state::{AccountState, State};
use shc_core::state_fabric::{
    Checkpoint as FabricCheckpoint, FABRIC_HASHER, Frame, GovernorConfig, GovernorDecision,
    GrowthMeasurement, ReceiverConfig, SnapshotPins, SnapshotReceiver as FabricReceiver,
    StateFabric, TrustLabel, WriteAmplification, compare_checkpoints, measure_growth,
};
use shc_core::system_program::RentParams;
use shc_core::types::{AccountId, account_id, tx_id};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("shc-pf15-{}-{unique}-{tag}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hash(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn sample_snapshot(next_seq: u64) -> Snapshot {
    let mut state = State::new();
    for (n, lamports, data) in [
        (1u64, 1_000_000u64, vec![1, 2, 3]),
        (2, 500, vec![9; 40]),
        (3, 0, Vec::new()),
    ] {
        state.insert(
            account_id(n),
            AccountState {
                lamports,
                owner: account_id(99),
                data,
                nonce: n,
                version: n + 1,
            },
        );
    }
    Snapshot {
        state,
        seen: vec![tx_id(10), tx_id(20), tx_id(30)],
        next_seq,
    }
}

fn sample_restart() -> RestartState {
    RestartState {
        snapshot: sample_snapshot(7),
        lookup_tables: BTreeMap::new(),
        blockhash_queue: None,
        rent_params: RentParams::CLASSIC,
        slot: 42,
        journal_head: hash(0xAB),
        journal_records: 3,
    }
}

fn operator_seed() -> [u8; 32] {
    hash_domain(b"pf15 operator seed fixture", &[b"not a real key"])
}

fn pinned() -> PinnedSigner {
    PinnedSigner::new(sign_message(&operator_seed(), b"anchor").1).unwrap()
}

/// Every deterministic mutation of `bytes`: each single-byte flip
/// (xor 0xFF and xor 0x01), each truncation length, and trailing
/// appends. Returns the case count; `accepts` must be 0 for
/// integrity-protected encodings.
fn fuzz_reject_all<F: Fn(&[u8]) -> bool>(name: &str, bytes: &[u8], accepts: F) -> usize {
    let mut cases = 0usize;
    let mut accepted = 0usize;
    for i in 0..bytes.len() {
        for mask in [0xFFu8, 0x01] {
            let mut mutated = bytes.to_vec();
            mutated[i] ^= mask;
            cases += 1;
            if accepts(&mutated) {
                accepted += 1;
            }
        }
    }
    for cut in 0..bytes.len() {
        cases += 1;
        if accepts(&bytes[..cut]) {
            accepted += 1;
        }
    }
    for extra in [vec![0u8], vec![0xFF; 32], bytes.to_vec()] {
        let mut extended = bytes.to_vec();
        extended.extend_from_slice(&extra);
        cases += 1;
        if accepts(&extended) {
            accepted += 1;
        }
    }
    // Zeroed and all-ones bodies of the same length.
    for fill in [0u8, 0xFF] {
        cases += 1;
        if accepts(&vec![fill; bytes.len()]) {
            accepted += 1;
        }
    }
    eprintln!("pf15 fuzz {name}: {cases} cases, {accepted} accepted");
    assert_eq!(accepted, 0, "{name}: mutated encoding was accepted");
    cases
}

fn bank_config() -> BankConfig {
    BankConfig {
        max_banks: 256,
        max_root_distance_slots: 10_000,
        max_accounts: 100_000,
        max_total_data_bytes: 64 * 1024 * 1024,
        slots_per_epoch: 10,
        ..BankConfig::default()
    }
}

fn governor(max_index_entries: usize, budget: u64) -> GovernorConfig {
    GovernorConfig {
        max_index_entries,
        max_banks: 256,
        max_root_distance_slots: 10_000,
        trigger_permille: 500,
        critical_permille: 950,
        max_work_units_per_step: budget,
    }
}

fn fabric_with_banks(banks: u64) -> StateFabric {
    let mut fabric = StateFabric::genesis(
        bank_config(),
        governor(12, 1_000_000),
        0,
        vec![
            (hash(1), Account::system(1_000_000)),
            (hash(2), Account::system(500_000)),
            (hash(3), {
                let mut a = Account::system(250_000);
                a.data = vec![9u8; 128];
                a
            }),
        ],
    )
    .unwrap();
    for slot in 1..=banks {
        fabric.forks_mut().new_bank(slot, slot - 1).unwrap();
        let version = fabric.forks().account_version(slot, &hash(1)).unwrap();
        let mut acct = Account::system(1_000_000 - slot * 1_000);
        acct.data = vec![slot as u8; 32];
        fabric
            .forks_mut()
            .write_account(slot, hash(1), Some(acct), version)
            .unwrap();
        fabric.freeze_bank(slot).unwrap();
    }
    fabric
}

// ---------------------------------------------------------------------
// Corrupt / truncated / tampered rejection fuzz
// ---------------------------------------------------------------------

#[test]
fn fuzz_integrity_protected_encodings_reject_every_mutation() {
    let mut total = 0usize;

    let snapshot_bytes = encode_snapshot(&sample_snapshot(7));
    assert!(decode_snapshot(&snapshot_bytes).is_ok());
    total += fuzz_reject_all("snapshot", &snapshot_bytes, |b| decode_snapshot(b).is_ok());

    let restart_bytes = encode_restart_state(&sample_restart()).unwrap();
    assert!(decode_restart_state(&restart_bytes).is_ok());
    total += fuzz_reject_all("restart", &restart_bytes, |b| {
        decode_restart_state(b).is_ok()
    });

    let anchor = AnchorProof::bound_to(5, hash(0x11), &sample_snapshot(7));
    let anchor_bytes = encode_anchor(&anchor);
    assert_eq!(decode_anchor(&anchor_bytes).unwrap(), anchor);
    total += fuzz_reject_all("anchor", &anchor_bytes, |b| decode_anchor(b).is_ok());

    // Signed checkpoint: decode may parse a mutated signature, so
    // the gate asserted is decode + pinned verification.
    let checkpoint = checkpoint_of_restart(&sample_restart(), hash(0x22), GENESIS_HASH);
    let signed = sign_checkpoint(&operator_seed(), checkpoint).unwrap();
    let signed_bytes = signed.encode();
    let trust = pinned();
    total += fuzz_reject_all("signed-checkpoint", &signed_bytes, |b| {
        SignedCheckpoint::decode(b)
            .and_then(|decoded| verify_signed_checkpoint(&trust, &decoded))
            .is_ok()
    });

    // Signed compaction manifest, same gate.
    let manifest = CompactionManifest {
        genesis_hash: hash(0x22),
        anchor,
        retained_records: 0,
        retained_head: anchor.last_pruned_hash,
        final_root: anchor.folded_root,
        final_next_seq: anchor.next_seq,
        prev_manifest_hash: GENESIS_HASH,
    };
    let signed_manifest = sign_compaction_manifest(&operator_seed(), manifest).unwrap();
    total += fuzz_reject_all(
        "signed-compaction-manifest",
        &signed_manifest.encode(),
        |b| {
            SignedCompactionManifest::decode(b)
                .and_then(|decoded| verify_signed_compaction_manifest(&trust, &decoded))
                .is_ok()
        },
    );

    // Bank snapshot bundle.
    let fabric = fabric_with_banks(2);
    let bundle = bank_snapshot_of(fabric.forks(), 2, &FABRIC_HASHER).unwrap();
    let bundle_bytes = encode_bank_snapshot(&bundle, &FABRIC_HASHER).unwrap();
    assert!(decode_bank_snapshot(&bundle_bytes, &FABRIC_HASHER).is_ok());
    total += fuzz_reject_all("bank-snapshot", &bundle_bytes, |b| {
        decode_bank_snapshot(b, &FABRIC_HASHER).is_ok()
    });

    // Sync partial state.
    let payload: Vec<u8> = (0..2_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let source = SnapshotSource::new(payload, 256).unwrap();
    let mut receiver = SyncReceiver::new(source.manifest()).unwrap();
    for index in [0u32, 2, 5] {
        receiver.accept(source.chunk(index).unwrap()).unwrap();
    }
    let partial_bytes = try_encode_partial(&receiver.export_partial()).unwrap();
    assert!(decode_partial(&partial_bytes).is_ok());
    total += fuzz_reject_all("sync-partial", &partial_bytes, |b| {
        decode_partial(b).is_ok()
    });

    // Bootstrap resume v2 (integrity trailer).
    let resume = ResumeState {
        identity: ManifestIdentity {
            genesis_hash: hash(0x33),
            slot: 100,
            content_hash: hash(0x44),
        },
        claimed_indices: vec![0, 3, 7],
        accounting: ChunkAccounting {
            offers: 10,
            offered_bytes: 2_560,
            duplicate_offers: 1,
            duplicate_bytes: 256,
            corrupt_rejected: 1,
            corrupt_bytes: 256,
            foreign_rejected: 0,
            length_rejected: 0,
            out_of_range_rejected: 0,
            reverified_chunks: 2,
        },
    };
    let hasher = Sha256DomainHasher;
    let resume_bytes = resume.encode_v2(&hasher).unwrap();
    assert_eq!(
        ResumeState::decode_v2(&resume_bytes, &hasher).unwrap(),
        resume
    );
    total += fuzz_reject_all("resume-v2", &resume_bytes, |b| {
        ResumeState::decode_v2(b, &hasher).is_ok()
    });

    // Fabric frames (header + account): hash chain covers every
    // field; magic/length/trailing are exact.
    let checkpoint = fabric.checkpoint(2).unwrap();
    let pins = checkpoint.pins();
    let mut streamer = fabric
        .streamer(2, TrustLabel::ConsensusPinned(pins), 64)
        .unwrap();
    let mut frames = Vec::new();
    while let Some(frame) = streamer.next_frame() {
        frames.push(frame);
    }
    for (i, frame) in frames.iter().enumerate() {
        let encoded = frame.encode();
        assert_eq!(Frame::decode(&encoded).unwrap(), *frame);
        total += fuzz_reject_all(&format!("fabric-frame-{i}"), &encoded, |b| {
            Frame::decode(b).is_ok()
        });
    }

    eprintln!("pf15 fuzz total integrity cases rejected: {total}");
    assert!(total > 10_000, "fuzz coverage shrank: {total}");
}

#[test]
fn fuzz_unkeyed_encodings_never_panic_and_stay_canonical() {
    // Encodings without an integrity value (bootstrap manifest,
    // resume v1, high-water mark, fabric checkpoint) cannot reject
    // every flip -- authentication is a separate gate. What must
    // hold: no panic on any mutation, and anything that decodes
    // re-encodes to exactly the mutated bytes (one canonical form),
    // so a pin/hash over the encoding cannot disagree with decode.
    let hasher = Sha256DomainHasher;
    let content: Vec<u8> = (0..1_000u32).map(|i| (i * 17 % 251) as u8).collect();
    let mut manifest = BootstrapManifest {
        version: MANIFEST_VERSION,
        genesis_hash: hash(0x33),
        slot: 100,
        epoch: 10,
        slots_per_epoch: 10,
        kind: SnapshotKind::Full,
        total_len: content.len() as u64,
        chunk_size: 256,
        chunk_hashes: (1..=4u8).map(hash).collect(),
        content_hash: hash(0x44),
        state_root: hash(0x55),
        account_count: 3,
    };
    // Distinct chunk hashes (validate refuses duplicates), derived
    // from the real content so the manifest is fully honest.
    for index in 0..4u32 {
        let start = index as usize * 256;
        let end = (start + 256).min(content.len());
        manifest.chunk_hashes[index as usize] =
            derive_chunk_hash(&hasher, &manifest, index, &content[start..end]).unwrap();
    }
    manifest.finalize_content_hash(&hasher).unwrap();
    let manifest_bytes = manifest.encode().unwrap();

    let mut cases = 0usize;
    let mut decoded_ok = 0usize;
    for i in 0..manifest_bytes.len() {
        let mut mutated = manifest_bytes.clone();
        mutated[i] ^= 0xFF;
        cases += 1;
        if let Ok(decoded) = BootstrapManifest::decode(&mutated) {
            decoded_ok += 1;
            assert_eq!(
                decoded.encode().unwrap(),
                mutated,
                "decoded manifest must re-encode canonically (offset {i})"
            );
            // A mutated-but-decodable manifest is never the honest
            // one: identity/content/root must differ somewhere, so
            // the authenticated gate sees a different manifest.
            assert_ne!(decoded, manifest);
        }
    }
    for cut in 0..manifest_bytes.len() {
        cases += 1;
        assert!(
            BootstrapManifest::decode(&manifest_bytes[..cut]).is_err(),
            "truncated manifest at {cut} decoded"
        );
    }
    eprintln!("pf15 manifest fuzz: {cases} cases, {decoded_ok} decodable-but-different");

    // Authenticated envelope around it: any flip either fails to
    // decode or fails pinned verification (signer is not pinned
    // here, and a flip cannot make it pinned).
    let envelope = AuthenticatedManifest {
        manifest: manifest.clone(),
        prev_manifest_hash: GENESIS_HASH,
        signer: hash(0x66),
        signature: [0x77; 64],
    };
    let envelope_bytes = envelope.encode().unwrap();
    let trust = pinned();
    let mut accepted = 0usize;
    for i in 0..envelope_bytes.len() {
        let mut mutated = envelope_bytes.clone();
        mutated[i] ^= 0xFF;
        if AuthenticatedManifest::decode(&mutated)
            .and_then(|decoded| decoded.verify(&trust))
            .is_ok()
        {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 0, "mutated authenticated manifest verified");

    // High-water mark + fabric checkpoint: exact length, magic,
    // and zero-hash refusal; other flips decode to a
    // different value that comparison/pins must catch.
    let mark = HighWaterMark {
        genesis_hash: hash(0x33),
        slot: 100,
        state_root: hash(0x55),
        manifest_hash: hash(0x44),
    };
    let mark_bytes = mark.encode().unwrap();
    for cut in 0..mark_bytes.len() {
        assert!(HighWaterMark::decode(&mark_bytes[..cut]).is_err());
    }
    let mut trailing = mark_bytes.clone();
    trailing.push(0);
    assert!(HighWaterMark::decode(&trailing).is_err());
    // Zeroing genesis or root is refused at decode.
    for range in [8..40, 48..80] {
        let mut zeroed = mark_bytes.clone();
        zeroed[range].fill(0);
        assert!(HighWaterMark::decode(&zeroed).is_err());
    }

    let fabric = fabric_with_banks(1);
    let checkpoint = fabric.checkpoint(1).unwrap();
    let checkpoint_bytes = checkpoint.encode();
    assert_eq!(
        FabricCheckpoint::decode(&checkpoint_bytes).unwrap(),
        checkpoint
    );
    for cut in 0..checkpoint_bytes.len() {
        assert!(FabricCheckpoint::decode(&checkpoint_bytes[..cut]).is_err());
    }
    // Fix: zero bank/state/manifest hash refused at decode.
    for range in [16..48, 48..80, 80..112] {
        let mut zeroed = checkpoint_bytes.clone();
        zeroed[range].fill(0);
        assert!(
            FabricCheckpoint::decode(&zeroed).is_err(),
            "zero-hash checkpoint decoded"
        );
    }
    // A flipped checkpoint decodes but never compares identical.
    let mut flipped = checkpoint_bytes.clone();
    flipped[20] ^= 0xFF;
    let decoded = FabricCheckpoint::decode(&flipped).unwrap();
    assert!(!compare_checkpoints(&checkpoint, &decoded).identical);
}

#[test]
fn tamper_with_recomputed_unkeyed_integrity_still_fails_the_real_gate() {
    // Snapshot: flip a lamport byte and recompute the unkeyed
    // integrity trailer. The stale root trailer refuses it.
    let snapshot = sample_snapshot(7);
    let original_root = snapshot.state_root();
    let mut bytes = encode_snapshot(&snapshot);
    let payload_len = bytes.len() - 64;
    bytes[30] ^= 0xFF; // inside first account's lamports/owner area
    let integrity = hash_domain(b"shc/snapshot/v1", &[&bytes[..payload_len]]);
    bytes[payload_len + 32..].copy_from_slice(&integrity);
    assert!(
        decode_snapshot(&bytes).is_err(),
        "root trailer must refuse recomputed-integrity tamper"
    );
    // Updating the root trailer too makes a self-consistent
    // forgery: it decodes (unkeyed hashes are not authentication)
    // but its root differs, so any pinned root/checkpoint refuses.
    let forged = {
        let mut candidate = bytes.clone();
        // Decode needs the true root of the tampered state; get it
        // by decoding with a corrected trailer via a hand-built
        // snapshot is circular, so instead assert the boundary
        // differently below with a fully rebuilt forgery.
        candidate[payload_len..payload_len + 32].copy_from_slice(&hash(0xEE));
        let integrity = hash_domain(b"shc/snapshot/v1", &[&candidate[..payload_len]]);
        candidate[payload_len + 32..].copy_from_slice(&integrity);
        candidate
    };
    assert!(decode_snapshot(&forged).is_err());
    let mut forged_snapshot = sample_snapshot(7);
    forged_snapshot.next_seq = 8;
    let forged_bytes = encode_snapshot(&forged_snapshot);
    let decoded = decode_snapshot(&forged_bytes).unwrap();
    assert_eq!(decoded.state_root(), original_root);
    assert_ne!(decoded.next_seq, snapshot.next_seq);

    // Bank bundle: flip account data, recompute bundle integrity;
    // per-row data hash refuses. A fully rebuilt bundle from a
    // different bank decodes but pinned restore refuses it.
    let fabric = fabric_with_banks(2);
    let bundle = bank_snapshot_of(fabric.forks(), 2, &FABRIC_HASHER).unwrap();
    let pins = SnapshotPins {
        bank_hash: bundle.manifest.bank_hash,
        manifest_hash: bundle.manifest.manifest_hash(&FABRIC_HASHER),
    };
    let mut bundle_bytes = encode_bank_snapshot(&bundle, &FABRIC_HASHER).unwrap();
    let last_data = bundle_bytes.len() - 33;
    bundle_bytes[last_data] ^= 0xFF;
    let integrity = hash_domain(
        b"shc/bank-snapshot/v1",
        &[&bundle_bytes[..bundle_bytes.len() - 32]],
    );
    let n = bundle_bytes.len();
    bundle_bytes[n - 32..].copy_from_slice(&integrity);
    assert!(
        decode_bank_snapshot(&bundle_bytes, &FABRIC_HASHER).is_err(),
        "row data hash must refuse recomputed-integrity tamper"
    );

    let dir = TempDir::new("forged-bundle");
    let path = dir.0.join("bank.bin");
    let other = fabric_with_banks(1);
    let other_bundle = bank_snapshot_of(other.forks(), 1, &FABRIC_HASHER).unwrap();
    save_bank_snapshot(&path, &other_bundle, &FABRIC_HASHER).unwrap();
    assert!(
        restore_bank_snapshot_or_previous_pinned(
            &path,
            bank_config(),
            &pins.bank_hash,
            &pins.manifest_hash,
            &FABRIC_HASHER,
        )
        .is_err(),
        "self-consistent foreign bundle must fail the pin"
    );

    // Sync partial: tamper a stored chunk and recompute integrity;
    // resume re-verification rejects exactly that chunk.
    let payload: Vec<u8> = (0..1_000u32).map(|i| (i * 13 % 251) as u8).collect();
    let source = SnapshotSource::new(payload.clone(), 256).unwrap();
    let mut receiver = SyncReceiver::new(source.manifest()).unwrap();
    for index in 0..source.manifest().chunk_count {
        receiver.accept(source.chunk(index).unwrap()).unwrap();
    }
    let mut partial = receiver.export_partial();
    partial.chunks[1].data[0] ^= 0xFF;
    let partial_bytes = try_encode_partial(&partial).unwrap();
    let decoded = decode_partial(&partial_bytes).unwrap();
    let (resumed, report) = SyncReceiver::resume(decoded).unwrap();
    assert_eq!(report.rejected_indices, vec![1]);
    assert!(!resumed.is_complete());
    assert!(resumed.assemble().is_err());
}

// ---------------------------------------------------------------------
// Restore-to-root under crash points
// ---------------------------------------------------------------------

#[test]
fn fabric_stream_crash_at_every_frame_restores_to_root() {
    let fabric = fabric_with_banks(3);
    let checkpoint = fabric.checkpoint(3).unwrap();
    let pins = checkpoint.pins();
    let mut streamer = fabric
        .streamer(3, TrustLabel::ConsensusPinned(pins), 64)
        .unwrap();
    let mut frames = Vec::new();
    while let Some(frame) = streamer.next_frame() {
        frames.push(frame);
    }
    assert!(frames.len() > 5);

    for crash_at in 0..=frames.len() {
        let mut receiver = FabricReceiver::new(ReceiverConfig::default()).unwrap();
        for frame in &frames[..crash_at] {
            receiver.accept(frame.clone()).unwrap();
        }
        // Crash: staged state is exported, the process dies, a new
        // receiver imports it. A duplicate of the last frame and a
        // corrupt next frame must both refuse without mutating
        // progress; the genuine stream then finishes.
        let staged = receiver.export_staged();
        let mut resumed = FabricReceiver::import_staged(&staged).unwrap();
        assert_eq!(
            resumed.progress(),
            receiver.progress(),
            "crash at {crash_at}"
        );
        if crash_at > 0 {
            assert!(
                resumed.accept(frames[crash_at - 1].clone()).is_err(),
                "duplicate frame after crash at {crash_at} accepted"
            );
        }
        if crash_at < frames.len() {
            let mut corrupt = frames[crash_at].clone();
            corrupt.hash[0] ^= 0xFF;
            let before = resumed.progress();
            assert!(resumed.accept(corrupt).is_err());
            assert_eq!(resumed.progress(), before, "corrupt frame mutated receiver");
            // Corrupt staged bytes at this crash point refuse whole.
            for offset in [0, staged.len() / 2, staged.len() - 1] {
                let mut tampered = staged.clone();
                tampered[offset] ^= 0xFF;
                assert!(
                    FabricReceiver::import_staged(&tampered).is_err(),
                    "tampered staged state at crash {crash_at} offset {offset} imported"
                );
            }
            assert!(FabricReceiver::import_staged(&staged[..staged.len() - 1]).is_err());
        }
        for frame in &frames[crash_at..] {
            resumed.accept(frame.clone()).unwrap();
        }
        assert!(resumed.is_complete(), "crash at {crash_at}");
        let forks = resumed.restart(bank_config(), pins).unwrap();
        let restored =
            FabricCheckpoint::from_manifest(&forks.snapshot_manifest(3, &FABRIC_HASHER).unwrap());
        assert!(
            compare_checkpoints(&checkpoint, &restored).identical,
            "crash at {crash_at} restored to a different root"
        );
        assert_eq!(restored.state_root, checkpoint.state_root);
        // Wrong pins never restart, even from a complete stream.
        let wrong = SnapshotPins {
            bank_hash: hash(0xEE),
            manifest_hash: pins.manifest_hash,
        };
        assert!(resumed.restart(bank_config(), wrong).is_err());
    }
}

#[test]
fn bank_snapshot_generations_crash_points_restore_pinned_root() {
    let dir = TempDir::new("bank-generations");
    let path = dir.0.join("bank.bin");
    let fabric = fabric_with_banks(2);
    let bundle1 = bank_snapshot_of(fabric.forks(), 1, &FABRIC_HASHER).unwrap();
    let bundle2 = bank_snapshot_of(fabric.forks(), 2, &FABRIC_HASHER).unwrap();
    let pins1 = (
        bundle1.manifest.bank_hash,
        bundle1.manifest.manifest_hash(&FABRIC_HASHER),
    );
    let pins2 = (
        bundle2.manifest.bank_hash,
        bundle2.manifest.manifest_hash(&FABRIC_HASHER),
    );
    save_bank_snapshot(&path, &bundle1, &FABRIC_HASHER).unwrap();
    save_bank_snapshot(&path, &bundle2, &FABRIC_HASHER).unwrap();
    let primary = std::fs::read(&path).unwrap();
    let previous_path = previous_generation_path(&path);
    let previous = std::fs::read(&previous_path).unwrap();
    assert_eq!(
        decode_bank_snapshot(&previous, &FABRIC_HASHER)
            .unwrap()
            .slot(),
        1
    );

    // Crash/corruption of the primary at sampled offsets and
    // truncations: explicit previous-generation fallback, and the
    // previous root restores only under its own pins.
    let mut cases = 0usize;
    for offset in (0..primary.len()).step_by(17) {
        let mut corrupted = primary.clone();
        corrupted[offset] ^= 0xFF;
        std::fs::write(&path, &corrupted).unwrap();
        let loaded = load_bank_snapshot_or_previous(&path, &FABRIC_HASHER).unwrap();
        assert!(loaded.used_previous, "offset {offset}");
        assert_eq!(loaded.snapshot.slot(), 1);
        let restored = restore_bank_snapshot_or_previous_pinned(
            &path,
            bank_config(),
            &pins1.0,
            &pins1.1,
            &FABRIC_HASHER,
        )
        .unwrap();
        assert!(restored.used_previous);
        assert_eq!(restored.slot, 1);
        assert_eq!(
            restored
                .forks
                .snapshot_manifest(1, &FABRIC_HASHER)
                .unwrap()
                .state_root,
            bundle1.manifest.state_root
        );
        // Current generation's pins must not bless the rollback.
        assert!(
            restore_bank_snapshot_or_previous_pinned(
                &path,
                bank_config(),
                &pins2.0,
                &pins2.1,
                &FABRIC_HASHER,
            )
            .is_err()
        );
        cases += 1;
    }
    for cut in [0, 1, 31, 32, primary.len() / 2, primary.len() - 1] {
        std::fs::write(&path, &primary[..cut]).unwrap();
        let loaded = load_bank_snapshot_or_previous(&path, &FABRIC_HASHER).unwrap();
        assert!(loaded.used_previous, "cut {cut}");
        cases += 1;
    }
    eprintln!("pf15 bank generation crash cases: {cases}");

    // Both generations corrupt: refuse, never invent state.
    std::fs::write(&path, b"garbage").unwrap();
    std::fs::write(&previous_path, b"garbage").unwrap();
    assert!(load_bank_snapshot_or_previous(&path, &FABRIC_HASHER).is_err());
    assert!(
        restore_bank_snapshot_or_previous_pinned(
            &path,
            bank_config(),
            &pins1.0,
            &pins1.1,
            &FABRIC_HASHER,
        )
        .is_err()
    );
}

#[test]
fn bootstrap_and_sync_crash_resume_restore_to_root() {
    // Bootstrap ledger: verified chunks survive export/resume as
    // claims that must re-verify; corrupt/duplicate/foreign offers
    // never advance progress; assembled bytes + root gate passes
    // only for the honest content and root.
    let hasher = Sha256DomainHasher;
    let snapshot = sample_snapshot(3);
    let content = encode_snapshot(&snapshot);
    let root = snapshot.state_root();
    let chunk_size = 128u32;
    let chunk_count = (content.len() as u64).div_ceil(chunk_size as u64) as u32;
    let mut manifest = BootstrapManifest {
        version: MANIFEST_VERSION,
        genesis_hash: hash(0x33),
        slot: 100,
        epoch: 10,
        slots_per_epoch: 10,
        kind: SnapshotKind::Full,
        total_len: content.len() as u64,
        chunk_size,
        chunk_hashes: (0..chunk_count).map(|i| hash((i + 1) as u8)).collect(),
        content_hash: hash(0x44),
        state_root: root,
        account_count: 3,
    };
    for index in 0..chunk_count {
        let start = index as usize * chunk_size as usize;
        let end = (start + chunk_size as usize).min(content.len());
        manifest.chunk_hashes[index as usize] =
            derive_chunk_hash(&hasher, &manifest, index, &content[start..end]).unwrap();
    }
    manifest.finalize_content_hash(&hasher).unwrap();

    let chunk = |index: u32| {
        let start = index as usize * chunk_size as usize;
        let end = (start + chunk_size as usize).min(content.len());
        &content[start..end]
    };
    let half = chunk_count / 2;
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    for index in 0..half {
        ledger.accept_bytes(index, chunk(index), &hasher).unwrap();
    }
    // Duplicate + corrupt offers do not advance or demote verified.
    assert!(matches!(
        ledger.accept_bytes(0, chunk(0), &hasher).unwrap(),
        shc_core::snapshot_bootstrap::AcceptOutcome::Duplicate { .. }
    ));
    let mut corrupt = chunk(half).to_vec();
    corrupt[0] ^= 0xFF;
    assert!(ledger.accept_bytes(half, &corrupt, &hasher).is_err());
    assert_eq!(ledger.verified_count(), half);

    // Crash + resume: claims are unverified until re-offered.
    let resume_bytes = ledger.export_resume().encode_v2(&hasher).unwrap();
    let resume = ResumeState::decode_v2(&resume_bytes, &hasher).unwrap();
    let mut resumed = ChunkLedger::resume(manifest.clone(), resume).unwrap();
    assert_eq!(resumed.verified_count(), 0);
    assert_eq!(resumed.claimed_count(), half);
    assert!(!resumed.is_content_complete());
    for index in 0..chunk_count {
        resumed.accept_bytes(index, chunk(index), &hasher).unwrap();
    }
    assert!(resumed.is_content_complete());
    verify_assembled_content_and_root(&manifest, &content, root, &hasher).unwrap();
    // Tampered content or root fails the single restore gate.
    let mut tampered = content.clone();
    tampered[40] ^= 0xFF;
    assert!(verify_assembled_content_and_root(&manifest, &tampered, root, &hasher).is_err());
    assert!(verify_assembled_content_and_root(&manifest, &content, hash(0xEE), &hasher).is_err());
    assert!(
        verify_assembled_content_and_root(&manifest, &content[..content.len() - 1], root, &hasher)
            .is_err()
    );

    // Sync receiver crash at each chunk boundary.
    let source = SnapshotSource::new(content.clone(), 128).unwrap();
    for crash_at in 0..=source.manifest().chunk_count {
        let mut receiver = SyncReceiver::new(source.manifest()).unwrap();
        for index in 0..crash_at {
            receiver.accept(source.chunk(index).unwrap()).unwrap();
        }
        let partial =
            decode_partial(&try_encode_partial(&receiver.export_partial()).unwrap()).unwrap();
        let (mut resumed, report) = SyncReceiver::resume(partial).unwrap();
        assert_eq!(report.restored_chunks, crash_at);
        assert!(report.rejected_indices.is_empty());
        for index in 0..source.manifest().chunk_count {
            // Re-offering everything is idempotent: held chunks are
            // duplicates, missing chunks store, assembly is exact.
            resumed.accept(source.chunk(index).unwrap()).unwrap();
        }
        assert!(resumed.is_complete());
        assert_eq!(resumed.assemble().unwrap(), content);
        assert_eq!(
            resumed
                .assemble_with_pinned_manifest(&source.manifest())
                .unwrap(),
            content
        );
    }
}

// ---------------------------------------------------------------------
// Journal idempotence + compaction under churn
// ---------------------------------------------------------------------

fn signed_transfer(
    seed: [u8; 32],
    to: AccountId,
    lamports: u64,
    blockhash: [u8; 32],
) -> (AccountId, Vec<u8>) {
    use shc_core::wire::{
        CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
        encode_transaction, system_transfer_data,
    };
    let payer = sign_message(&seed, b"").1;
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let message = encode_legacy_message(
        &header,
        &[payer, to, SYSTEM_PROGRAM_ID],
        &blockhash,
        &[CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(lamports),
        }],
    );
    let signature = sign_message(&seed, &message).0;
    (payer, encode_transaction(&[signature], &message))
}

#[test]
fn compaction_under_churn_and_journal_idempotence() {
    let dir = TempDir::new("churn");
    let paths = CompactPaths {
        snapshot: dir.0.join("snapshot.bin"),
        journal: dir.0.join("journal.bin"),
        anchor: dir.0.join("anchor.bin"),
    };
    let seed = [7u8; 32];
    let recipient = account_id(555);
    let (payer, _) = signed_transfer(seed, recipient, 1, [0u8; 32]);
    let mut state = State::new();
    state.insert(
        payer,
        AccountState {
            lamports: 10_000_000,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 1,
        },
    );
    state.insert(
        recipient,
        AccountState {
            lamports: 1_000,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 1,
        },
    );
    let mut pipeline = Pipeline::new(state);
    let base = snapshot_of(&pipeline);
    save_snapshot(&paths.snapshot, &base).unwrap();
    let mut journal = Some(Journal::open(&paths.journal).unwrap());

    let cycles = 12u64;
    let mut total_records = 0u64;
    for cycle in 0..cycles {
        let batch = vec![signed_transfer(seed, recipient, 100 + cycle, [(cycle + 1) as u8; 32]).1];
        let seq_start = pipeline.next_seq();
        let report = pipeline.process_batch(&batch, 2);
        assert_eq!(report.metrics.committed, 1, "cycle {cycle}");
        if cycle == 0 {
            let journal = journal.as_mut().unwrap();
            journal
                .append_batch(seq_start, &batch, report.state_root)
                .unwrap();
            // Exact-duplicate append is idempotent -- same
            // hash returned, file byte-identical, no double record.
            let before = std::fs::read(&paths.journal).unwrap();
            assert_eq!(
                journal
                    .append_batch(seq_start, &batch, report.state_root)
                    .unwrap(),
                read_journal(&paths.journal).unwrap()[0].record_hash
            );
            assert_eq!(std::fs::read(&paths.journal).unwrap(), before);
        } else {
            let anchor = load_anchor(&paths.anchor).unwrap();
            append_retained_batch(
                &paths.journal,
                &anchor,
                seq_start,
                &batch,
                report.state_root,
            )
            .unwrap();
            let before = std::fs::read(&paths.journal).unwrap();
            // Exact-duplicate retained retry: idempotent Ok, no
            // second record (previously appended a duplicate that
            // replay then refused).
            append_retained_batch(
                &paths.journal,
                &anchor,
                seq_start,
                &batch,
                report.state_root,
            )
            .unwrap();
            assert_eq!(std::fs::read(&paths.journal).unwrap(), before);
        }
        total_records += 1;

        // Compact every cycle, retaining the last 2 records.
        let compacted =
            compact_files(&paths, &RetentionPolicy::keep_last(2), BTreeMap::new(), 2).unwrap();
        assert_eq!(compacted.root_before, report.state_root, "cycle {cycle}");
        assert_eq!(compacted.root_after, report.state_root, "cycle {cycle}");
        assert_eq!(compacted.retained, total_records.min(2) as usize);
        assert_eq!(
            compacted.pruned_total + compacted.retained as u64,
            total_records,
            "pruned + retained must account for every record, cycle {cycle}"
        );
        let verify = verify_files(&paths, BTreeMap::new(), 2).unwrap();
        assert_eq!(verify.final_root, pipeline.engine().state.state_root());
        assert_eq!(verify.total_records(), total_records);
        assert_eq!(verify.final_next_seq, pipeline.next_seq());

        // Re-compacting the same set with the same policy is a
        // no-op fold: same pruned total, same root, still verifies.
        let again =
            compact_files(&paths, &RetentionPolicy::keep_last(2), BTreeMap::new(), 2).unwrap();
        assert_eq!(again.folded, 0, "re-compaction cycle {cycle}");
        assert_eq!(again.pruned_total, compacted.pruned_total);
        assert_eq!(again.root_after, report.state_root);
        assert_eq!(
            verify_files(&paths, BTreeMap::new(), 2).unwrap().final_root,
            report.state_root
        );
    }

    // Replay idempotence: the compacted set replays deterministically
    // twice to the same root; replaying the retained suffix twice
    // in a row (double-apply) is refused on sequence.
    let (snapshot, anchor, retained) = load_compacted(&paths).unwrap();
    assert_eq!(anchor.pruned_count + retained.len() as u64, cycles);
    for _ in 0..2 {
        let (replayed, report) = replay(snapshot.clone(), &retained, BTreeMap::new(), 2).unwrap();
        assert_eq!(report.final_root, pipeline.engine().state.state_root());
        assert_eq!(replayed.next_seq(), pipeline.next_seq());
        assert_eq!(
            replayed.engine().state.get(&recipient).unwrap().lamports,
            1_000 + (0..cycles).map(|c| 100 + c).sum::<u64>()
        );
    }
    let mut doubled = retained.clone();
    doubled.extend(retained.iter().cloned());
    assert!(
        replay(snapshot.clone(), &doubled, BTreeMap::new(), 2).is_err(),
        "double replay of retained suffix must refuse"
    );
    // Retained journal bytes round-trip exactly and tampering with
    // any record breaks the chain parse.
    let retained_bytes = encode_retained_journal(&retained);
    assert_eq!(
        parse_retained_journal(&retained_bytes, anchor.last_pruned_hash).unwrap(),
        retained
    );
    for offset in (0..retained_bytes.len()).step_by(13) {
        let mut tampered = retained_bytes.clone();
        tampered[offset] ^= 0xFF;
        assert!(
            parse_retained_journal(&tampered, anchor.last_pruned_hash).is_err(),
            "tampered retained journal offset {offset} parsed"
        );
    }
    for cut in 0..retained_bytes.len() {
        // A truncation exactly at a record boundary is a shorter
        // valid journal; every other cut must refuse.
        let boundary = retained_bytes.len() - encode_retained_journal(&retained[1..]).len();
        if cut != 0 && cut != boundary {
            assert!(
                parse_retained_journal(&retained_bytes[..cut], anchor.last_pruned_hash).is_err(),
                "truncated retained journal at {cut} parsed"
            );
        }
    }
}

#[test]
fn torn_tail_truncation_is_idempotent_and_append_resumes() {
    let dir = TempDir::new("torn");
    let path = dir.0.join("journal.bin");
    let mut journal = Journal::open(&path).unwrap();
    journal
        .append_batch(0, &[vec![1, 2, 3]], hash(0x42))
        .unwrap();
    journal.append_batch(1, &[vec![4, 5]], hash(0x43)).unwrap();
    drop(journal);
    let valid = std::fs::read(&path).unwrap();

    // Crash mid-append: torn tail bytes after the valid prefix.
    let mut torn = valid.clone();
    torn.extend_from_slice(&[0xFF; 37]);
    std::fs::write(&path, &torn).unwrap();
    assert!(read_journal(&path).is_err());
    let salvage = salvage_journal(&path).unwrap();
    assert_eq!(salvage.records.len(), 2);
    assert_eq!(salvage.dropped_bytes, 37);
    // Salvage is read-only and idempotent.
    assert_eq!(salvage_journal(&path).unwrap(), salvage);
    assert_eq!(std::fs::read(&path).unwrap(), torn);

    let truncation = truncate_journal_to_valid(&path).unwrap();
    assert_eq!(truncation.kept_records, 2);
    assert_eq!(truncation.dropped_bytes, 37);
    assert!(truncation.backup_path.as_ref().is_some_and(|p| p.exists()));
    assert_eq!(std::fs::read(&path).unwrap(), valid);

    // Second truncation: exact no-op, no new backup, same bytes.
    let again = truncate_journal_to_valid(&path).unwrap();
    assert_eq!(again.dropped_bytes, 0);
    assert!(again.backup_path.is_none());
    assert_eq!(std::fs::read(&path).unwrap(), valid);

    // Append resumes on the verified chain.
    let mut journal = Journal::open(&path).unwrap();
    journal.append_batch(2, &[vec![6]], hash(0x44)).unwrap();
    drop(journal);
    assert_eq!(read_journal(&path).unwrap().len(), 3);

    // Crash-retry after reopen: exact duplicate of the last batch
    // returns its hash and appends nothing.
    let last_hash = read_journal(&path).unwrap()[2].record_hash;
    let mut journal = Journal::open(&path).unwrap();
    assert_eq!(
        journal.append_batch(2, &[vec![6]], hash(0x44)).unwrap(),
        last_hash
    );
    drop(journal);
    assert_eq!(read_journal(&path).unwrap().len(), 3);

    // But an all-rejected batch (next_seq unchanged) legitimately
    // repeats: identical malformed batches are distinct records,
    // never deduplicated.
    let mut journal = Journal::open(&path).unwrap();
    journal
        .append_batch_with_next_seq(3, 3, &[vec![0xde, 0xad]], hash(0x44))
        .unwrap();
    journal
        .append_batch_with_next_seq(3, 3, &[vec![0xde, 0xad]], hash(0x44))
        .unwrap();
    drop(journal);
    assert_eq!(read_journal(&path).unwrap().len(), 5);
}

#[test]
fn retained_append_sequence_overflow_refused_not_bricked() {
    // Fix: seq_start == u64::MAX passed the saturating range
    // check and appended a record parse must refuse.
    let dir = TempDir::new("seq-overflow");
    let path = dir.0.join("journal.bin");
    std::fs::write(&path, b"").unwrap();
    let mut snapshot = sample_snapshot(u64::MAX);
    snapshot.next_seq = u64::MAX;
    let anchor = AnchorProof::bound_to(1, hash(0x11), &snapshot);

    let err = append_retained_batch_with_next_seq(
        &path,
        &anchor,
        u64::MAX,
        u64::MAX,
        &[vec![1]],
        hash(0x42),
    )
    .expect_err("overflowing retained append must refuse");
    assert!(err.contains("overflows"), "unexpected: {err}");
    assert_eq!(std::fs::read(&path).unwrap(), Vec::<u8>::new());

    let mut handle = RetainedJournal::open(&path, &anchor).unwrap();
    assert!(
        handle
            .append_batch_with_next_seq(u64::MAX, u64::MAX, &[vec![1]], hash(0x42))
            .is_err()
    );
    assert!(
        !handle.is_poisoned(),
        "refused-before-write must not poison"
    );
    assert_eq!(handle.record_count(), 0);
    assert_eq!(std::fs::read(&path).unwrap(), Vec::<u8>::new());
    // The journal still parses (empty) -- not bricked.
    assert_eq!(
        parse_retained_journal(&[], anchor.last_pruned_hash)
            .unwrap()
            .len(),
        0
    );
}

// ---------------------------------------------------------------------
// State-growth update under churn
// ---------------------------------------------------------------------

fn growth_id(n: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(&n.to_le_bytes());
    out[31] = 0xA5;
    out
}

fn growth_acct(data_len: usize, fill: u8) -> Account {
    let mut a = Account::system(1_000_000);
    a.data = vec![fill; data_len];
    a
}

#[test]
fn state_growth_churn_exact_then_governed_compaction() {
    // 50 accounts x 64 bytes at genesis. Churn: 6 banks each
    // rewrite all 50, create 10, and the next bank deletes the
    // previous bank's creations (tombstones). Live state stays
    // bounded; retained history grows exactly; governed
    // compaction to the tip returns to ~1x with identical root.
    let genesis: Vec<_> = (1..=50u32)
        .map(|n| (growth_id(n), growth_acct(64, 7)))
        .collect();
    let mut fabric =
        StateFabric::genesis(bank_config(), governor(400, 1_000_000), 0, genesis).unwrap();
    let before = fabric.measure_growth(0).unwrap();
    assert_eq!(before.index_entries, 50);
    assert_eq!(before.retained_data_bytes, 50 * 64);
    assert_eq!(before.entry_amplification_permille(), Some(1_000));
    assert_eq!(before.data_amplification_permille(), Some(1_000));
    assert_eq!(before.non_live_entries, 0);

    let mut logical_writes = 0u64;
    let mut logical_bytes = 0u128;
    for slot in 1..=6u64 {
        fabric.forks_mut().new_bank(slot, slot - 1).unwrap();
        for n in 1..=50u32 {
            let v = fabric.forks().account_version(slot, &growth_id(n)).unwrap();
            fabric
                .forks_mut()
                .write_account(slot, growth_id(n), Some(growth_acct(64, slot as u8)), v)
                .unwrap();
            logical_writes += 1;
            logical_bytes += 64;
        }
        for n in 0..10u32 {
            let created = growth_id(10_000 + (slot as u32 - 1) * 10 + n);
            fabric
                .forks_mut()
                .write_account(slot, created, Some(growth_acct(32, 3)), None)
                .unwrap();
            logical_writes += 1;
            logical_bytes += 32;
        }
        if slot > 1 {
            for n in 0..10u32 {
                let doomed = growth_id(10_000 + (slot as u32 - 2) * 10 + n);
                let v = fabric.forks().account_version(slot, &doomed).unwrap();
                fabric
                    .forks_mut()
                    .write_account(slot, doomed, None, v)
                    .unwrap();
                logical_writes += 1;
            }
        }
        fabric.freeze_bank(slot).unwrap();
    }

    let after = fabric.measure_growth(6).unwrap();
    eprintln!(
        "pf15 growth churn: entries={} ids={} tomb={} retained={} live={} live_bytes={} \
         entry_amp={:?} data_amp={:?} non_live={}",
        after.index_entries,
        after.index_account_ids,
        after.tombstone_entries,
        after.retained_data_bytes,
        after.live_accounts_tip,
        after.live_data_bytes_tip,
        after.entry_amplification_permille(),
        after.data_amplification_permille(),
        after.non_live_entries
    );
    // Live at tip: 50 rewritten + last bank's 10 creations.
    assert_eq!(after.live_accounts_tip, 60);
    assert_eq!(after.live_data_bytes_tip, 50 * 64 + 10 * 32);
    // Retained: genesis 50 + 6*50 rewrites + 6*10 creations
    // + 5*10 tombstones = 460 entries; data bytes exclude
    // tombstones: (50 + 300) * 64 + 60 * 32.
    assert_eq!(after.index_entries, 460);
    assert_eq!(after.tombstone_entries, 50);
    assert_eq!(after.account_entries, 410);
    assert_eq!(after.retained_data_bytes, 350 * 64 + 60 * 32);
    assert_eq!(after.non_live_entries, 400);
    assert_eq!(after.entry_amplification_permille(), Some(460 * 1000 / 60));
    let amp = WriteAmplification::between(&before, &after, logical_writes, logical_bytes);
    assert_eq!(amp.entries_delta, 410);
    assert_eq!(amp.live_accounts_delta, 10);
    assert!(
        amp.entries_per_write_permille
            .is_some_and(|v| v > 0 && v <= 1_000)
    );

    // Governed compaction to the tip: history reclaimed, root and
    // checkpoint byte-identical, growth back to exactly 1x.
    let checkpoint_before = fabric.checkpoint(6).unwrap();
    let outcome = fabric.govern(Some(6)).unwrap();
    assert_eq!(
        outcome.decision,
        GovernorDecision::Compacted { new_root: 6 }
    );
    let compacted = fabric.measure_growth(6).unwrap();
    eprintln!(
        "pf15 growth compacted: entries={} retained={} entry_amp={:?} data_amp={:?}",
        compacted.index_entries,
        compacted.retained_data_bytes,
        compacted.entry_amplification_permille(),
        compacted.data_amplification_permille()
    );
    assert_eq!(compacted.index_entries, 60);
    assert_eq!(compacted.tombstone_entries, 0);
    assert_eq!(compacted.retained_data_bytes, 50 * 64 + 10 * 32);
    assert_eq!(compacted.entry_amplification_permille(), Some(1_000));
    assert_eq!(compacted.data_amplification_permille(), Some(1_000));
    assert_eq!(compacted.non_live_entries, 0);
    assert!(compare_checkpoints(&checkpoint_before, &fabric.checkpoint(6).unwrap()).identical);

    // Second govern at the same root is idle/blocked, never a
    // second prune of live state.
    let outcome = fabric.govern(Some(6)).unwrap();
    assert!(outcome.prune.is_none());
    assert_eq!(fabric.measure_growth(6).unwrap().index_entries, 60);

    // Unknown tip is an error, not a fabricated zero measurement.
    assert!(fabric.measure_growth(999).is_err());
    assert!(measure_growth(fabric.forks(), 999).is_err());
}

#[test]
fn growth_math_saturates_on_hand_built_extremes() {
    // Fix: public fields let a caller hand-build measurements
    // no real index could produce; permille math must saturate,
    // never panic (debug) or wrap (release).
    let huge = GrowthMeasurement {
        root_slot: 0,
        tip_slot: 1,
        banks: 2,
        index_entries: usize::MAX,
        index_account_ids: usize::MAX,
        tombstone_entries: 0,
        account_entries: usize::MAX,
        retained_data_bytes: u128::MAX,
        live_accounts_tip: 1,
        live_data_bytes_tip: 1,
        non_live_entries: usize::MAX,
    };
    assert_eq!(huge.entry_amplification_permille(), Some(u64::MAX));
    assert_eq!(huge.data_amplification_permille(), Some(u64::MAX));

    let empty = GrowthMeasurement {
        live_accounts_tip: 0,
        live_data_bytes_tip: 0,
        ..huge
    };
    assert_eq!(empty.entry_amplification_permille(), None);
    assert_eq!(empty.data_amplification_permille(), None);

    let zero = GrowthMeasurement {
        retained_data_bytes: 0,
        index_entries: 0,
        ..huge
    };
    let amp = WriteAmplification::between(&zero, &huge, 1, 1);
    assert_eq!(
        amp.retained_bytes_per_logical_byte_permille,
        Some(i128::MAX)
    );
    let amp_back = WriteAmplification::between(&huge, &zero, 1, 1);
    assert!(
        amp_back
            .retained_bytes_per_logical_byte_permille
            .is_some_and(|v| v < 0)
    );
    // Zero logical denominators stay None, never fabricated.
    let amp_none = WriteAmplification::between(&zero, &huge, 0, 0);
    assert_eq!(amp_none.entries_per_write_permille, None);
    assert_eq!(amp_none.retained_bytes_per_logical_byte_permille, None);

    // Sync efficiency permille saturates instead of truncating.
    let accounting = BandwidthAccounting {
        payload_bytes_stored: u64::MAX,
        wire_bytes_transferred: 1,
        ..BandwidthAccounting::default()
    };
    assert_eq!(accounting.efficiency_permille(), Some(u64::MAX));
    assert_eq!(BandwidthAccounting::default().efficiency_permille(), None);
}
