//! Track 15/20: snapshot/state-store crash safety.
//!
//! Kill-at-every-point style sweeps (every truncation offset and
//! every single-byte flip) over the journal, snapshot, restart
//! envelope, anchor, and signed envelopes; authenticated snapshot
//! verification (pinned-signer checkpoint, signed compaction
//! manifest, authenticated bootstrap restore); restore-to-root
//! replay with tampered-but-rehashed records; compaction
//! correctness across retention policies; and a mixed-generation
//! crash matrix for `compact_files` / `recover_compacted_files`.
//!
//! Two defects fixed in `persist_compact` and pinned here:
//! 1. A fold-nothing compaction of a plain set stages a `.next`
//!    anchor with the pruned count unchanged. Recovery required
//!    `pruned_count > live` to finish it, while `compact_files`
//!    refused to stage over it — an operator deadlock after a
//!    crash before commit.
//! 2. Recovery finished a `.next` generation on total/root/head
//!    equality alone, which does not bind the folded snapshot's
//!    seen-set: a crafted `.next` with the seen-set emptied and
//!    every unkeyed hash recomputed was installed over a valid
//!    live set, re-enabling replay of folded transactions.
//!    Recovery now recomputes the exact compaction of the live
//!    set and finishes `.next` only on exact equality.
//!
//! Trust labels: snapshot/journal/anchor hashes are unkeyed
//! tamper-evidence. A consistently rewritten set verifies
//! unkeyed (pinned explicitly below); authentication is only
//! the operator-pinned Ed25519 signer.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::auth::sign_message;
use shc_core::hash::hash_domain;
use shc_core::persist::{
    GENESIS_HASH, Journal, JournalRecord, PinnedSigner, RestartState, Sha256DomainHasher,
    SignedCheckpoint, Snapshot, checkpoint_of_restart, decode_restart_state, decode_snapshot,
    encode_restart_state, encode_snapshot, load_snapshot, load_snapshot_or_previous,
    pipeline_from_snapshot, previous_generation_path, read_journal, replay, salvage_journal,
    save_snapshot, sign_checkpoint, snapshot_of, truncate_journal_to_valid,
    verify_restart_against_checkpoint_pinned, verify_signed_checkpoint,
};
use shc_core::persist_compact::{
    AnchorProof, CompactPaths, RecoveryAction, RetentionPolicy, append_retained_batch,
    check_compaction_manifest_not_rolled_back, compact, compact_files, compaction_manifest_of,
    decode_anchor, encode_anchor, encode_retained_journal, load_anchor, load_compacted,
    read_retained_journal, record_encoded_len, recover_compacted_files, salvage_retained_journal,
    sign_compaction_manifest, truncate_retained_journal_to_valid, verify_anchor_binding,
    verify_compacted, verify_compacted_against_manifest, verify_files,
};
use shc_core::pipeline::Pipeline;
use shc_core::snapshot_bootstrap::{
    AuthenticatedManifest, BootstrapManifest, GenesisPin, HighWaterMark, MANIFEST_VERSION,
    SnapshotKind, ZERO_HASH, derive_chunk_hash, verify_authenticated_restore,
};
use shc_core::state::{AccountState, State};
use shc_core::system_program::RentParams;
use shc_core::types::{AccountId, account_id, tx_id};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        // CARGO_TARGET_TMPDIR (on the workspace disk), not
        // env::temp_dir: /tmp is a small tmpfs that parallel test
        // tracks fill, which failed these tests with StorageFull.
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("shc-nr15-{}-{unique}-{tag}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn paths(&self) -> CompactPaths {
        CompactPaths {
            snapshot: self.0.join("snapshot.bin"),
            journal: self.0.join("journal.bin"),
            anchor: self.0.join("anchor.bin"),
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn snapshot_with(next_seq: u64, mut seen: Vec<[u8; 32]>) -> Snapshot {
    seen.sort_unstable();
    seen.dedup();
    let mut state = State::new();
    state.insert(
        account_id(1),
        AccountState {
            lamports: 1_000,
            owner: [0; 32],
            data: vec![1, 2, 3],
            nonce: 0,
            version: 1,
        },
    );
    Snapshot {
        state,
        seen,
        next_seq,
    }
}

fn restart_with(slot: u64, next_seq: u64, journal_records: u64, head: [u8; 32]) -> RestartState {
    RestartState {
        snapshot: snapshot_with(next_seq, vec![tx_id(1), tx_id(2)]),
        lookup_tables: BTreeMap::new(),
        blockhash_queue: None,
        rent_params: RentParams::CLASSIC,
        slot,
        journal_head: head,
        journal_records,
    }
}

fn operator_seed() -> [u8; 32] {
    hash_domain(b"nr15 operator seed fixture", &[b"not a real key"])
}

fn attacker_seed() -> [u8; 32] {
    hash_domain(b"nr15 attacker seed fixture", &[b"not a real key"])
}

fn pinned(seed: &[u8; 32]) -> PinnedSigner {
    PinnedSigner::new(sign_message(seed, b"anchor").1).unwrap()
}

/// Signed legacy System Program transfer wire transaction.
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

struct FourBatches {
    _dir: TempDir,
    paths: CompactPaths,
    base: Snapshot,
    records: Vec<JournalRecord>,
    final_root: [u8; 32],
    recipient: AccountId,
}

/// Plain set: funded payer snapshot + journal of four real
/// one-transfer batches (100/200/300/400), written through the
/// real journal. Recipient ends at 2_000, `next_seq` at 4.
fn setup_four_batches(tag: &str) -> FourBatches {
    let dir = TempDir::new(tag);
    let paths = dir.paths();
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
    save_snapshot(&paths.snapshot, &base).expect("save base snapshot");
    let mut journal = Journal::open(&paths.journal).expect("open journal");
    for (i, amount) in [100u64, 200, 300, 400].iter().enumerate() {
        let batch = vec![signed_transfer(seed, recipient, *amount, [(i + 1) as u8; 32]).1];
        let seq_start = pipeline.next_seq();
        let report = pipeline.process_batch(&batch, 2);
        assert_eq!(report.metrics.committed, 1, "batch {i} must commit");
        journal
            .append_batch(seq_start, &batch, report.state_root)
            .expect("journal batch");
    }
    drop(journal);

    let final_root = pipeline.engine().state.state_root();
    let records = read_journal(&paths.journal).expect("read journal");
    assert_eq!(records.len(), 4);
    FourBatches {
        _dir: dir,
        paths,
        base,
        records,
        final_root,
        recipient,
    }
}

/// Recompute a record's hash from its fields, as an attacker who
/// rewrites the journal consistently would.
fn rehash(record: &mut JournalRecord) {
    let mut payload = Vec::new();
    payload.extend_from_slice(&record.seq_start.to_le_bytes());
    payload.extend_from_slice(&record.prev_hash);
    payload.extend_from_slice(&record.expected_root);
    payload.extend_from_slice(&(record.wire_txs.len() as u64).to_le_bytes());
    for tx in &record.wire_txs {
        payload.extend_from_slice(&(tx.len() as u64).to_le_bytes());
        payload.extend_from_slice(tx);
    }
    record.record_hash = hash_domain(b"shc/journal-record/v1", &[&payload]);
}

/// Rebuild the hash chain from `from` onward after tampering.
fn rechain(records: &mut [JournalRecord], from: usize) {
    for i in from..records.len() {
        if i > 0 {
            records[i].prev_hash = records[i - 1].record_hash;
        }
        rehash(&mut records[i]);
    }
}

// ---------------------------------------------------------------------
// Kill-at-every-point: journal truncation and bit flips
// ---------------------------------------------------------------------

#[test]
fn journal_kill_at_every_byte_salvages_exact_prefix() {
    let dir = TempDir::new("journal-kill");
    let path = dir.0.join("journal.bin");
    let mut journal = Journal::open(&path).unwrap();
    let mut boundaries = vec![0u64];
    for (seq, tx) in [vec![1u8], vec![2u8; 5], vec![3u8; 2]].iter().enumerate() {
        journal
            .append_batch(seq as u64, std::slice::from_ref(tx), [0x41 + seq as u8; 32])
            .unwrap();
        boundaries.push(std::fs::metadata(&path).unwrap().len());
    }
    drop(journal);
    let full = std::fs::read(&path).unwrap();
    assert_eq!(full.len() as u64, *boundaries.last().unwrap());

    // A crash can tear the append at any byte: salvage must report
    // exactly the complete records before the tear, and a strict
    // read must succeed only at a record boundary.
    for cut in 0..=full.len() {
        std::fs::write(&path, &full[..cut]).unwrap();
        let complete = boundaries.iter().filter(|&&b| b <= cut as u64).count() - 1;
        let salvage = salvage_journal(&path).unwrap();
        assert_eq!(salvage.records.len(), complete, "cut {cut}");
        assert_eq!(salvage.valid_bytes, boundaries[complete], "cut {cut}");
        assert_eq!(
            salvage.dropped_bytes,
            cut as u64 - boundaries[complete],
            "cut {cut}"
        );
        assert_eq!(
            salvage.reason.is_none(),
            cut as u64 == boundaries[complete],
            "cut {cut} reason {:?}",
            salvage.reason
        );
        assert_eq!(
            read_journal(&path).map(|r| r.len()),
            if cut as u64 == boundaries[complete] {
                Ok(complete)
            } else {
                Err(read_journal(&path).unwrap_err())
            },
            "cut {cut} strict read"
        );
    }

    // Explicit recovery at representative tears: truncate to the
    // verified prefix (tail preserved), reopen, and the next
    // append chains onto the last kept record.
    for cut in [1usize, 40, boundaries[1] as usize + 3, full.len() - 1] {
        std::fs::write(&path, &full[..cut]).unwrap();
        let complete = boundaries.iter().filter(|&&b| b <= cut as u64).count() - 1;
        let truncation = truncate_journal_to_valid(&path).unwrap();
        assert_eq!(truncation.kept_records, complete, "cut {cut}");
        assert_eq!(truncation.dropped_bytes, cut as u64 - boundaries[complete]);
        assert!(
            truncation.backup_path.is_some_and(|p| p.exists()),
            "cut {cut} torn tail preserved"
        );
        let mut journal = Journal::open(&path).unwrap();
        let expected_prev = if complete == 0 {
            GENESIS_HASH
        } else {
            read_journal(&path).unwrap()[complete - 1].record_hash
        };
        assert_eq!(journal.last_hash(), expected_prev, "cut {cut}");
        journal
            .append_batch(complete as u64, &[vec![9u8]], [0x55; 32])
            .unwrap();
        drop(journal);
        let records = read_journal(&path).unwrap();
        assert_eq!(records.len(), complete + 1, "cut {cut}");
        assert_eq!(records[complete].prev_hash, expected_prev, "cut {cut}");
    }
}

#[test]
fn journal_bitflip_at_every_byte_ends_prefix_at_that_record() {
    let dir = TempDir::new("journal-flip");
    let path = dir.0.join("journal.bin");
    let mut journal = Journal::open(&path).unwrap();
    let mut boundaries = vec![0u64];
    for seq in 0..3u64 {
        journal
            .append_batch(seq, &[vec![seq as u8; 4]], [0x41 + seq as u8; 32])
            .unwrap();
        boundaries.push(std::fs::metadata(&path).unwrap().len());
    }
    drop(journal);
    let full = std::fs::read(&path).unwrap();

    for offset in 0..full.len() {
        let record_index = (0..3)
            .find(|&i| (offset as u64) < boundaries[i + 1])
            .unwrap();
        let mut corrupted = full.clone();
        corrupted[offset] ^= 0xff;
        std::fs::write(&path, &corrupted).unwrap();
        assert!(
            read_journal(&path).is_err(),
            "flip at {offset} must not read as valid history"
        );
        assert!(
            Journal::open(&path).is_err(),
            "flip at {offset} must not be extendable"
        );
        let salvage = salvage_journal(&path).unwrap();
        assert_eq!(
            salvage.records.len(),
            record_index,
            "flip at {offset}: prefix ends at the corrupt record, later records never kept"
        );
        assert_eq!(
            salvage.valid_bytes, boundaries[record_index],
            "flip {offset}"
        );
    }
}

#[test]
fn retained_journal_kill_at_every_byte_salvages_exact_prefix() {
    let setup = setup_four_batches("retained-kill");
    compact_files(
        &setup.paths,
        &RetentionPolicy::keep_last(2),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    let anchor = load_anchor(&setup.paths.anchor).unwrap();
    let full = std::fs::read(&setup.paths.journal).unwrap();
    let first_len = record_encoded_len(&setup.records[2]) as usize;
    let boundaries = [0usize, first_len, full.len()];

    for cut in 0..=full.len() {
        std::fs::write(&setup.paths.journal, &full[..cut]).unwrap();
        let complete = boundaries.iter().filter(|&&b| b <= cut).count() - 1;
        let salvage = salvage_retained_journal(&setup.paths.journal, &anchor).unwrap();
        assert_eq!(salvage.records.len(), complete, "cut {cut}");
        assert_eq!(
            salvage.valid_bytes, boundaries[complete] as u64,
            "cut {cut}"
        );
        assert_eq!(
            read_retained_journal(&setup.paths.journal, &anchor).is_ok(),
            cut == boundaries[complete],
            "cut {cut}"
        );
    }

    // Torn retained tail: truncate, then appends continue the
    // anchor chain at the true next sequence.
    std::fs::write(&setup.paths.journal, &full[..full.len() - 7]).unwrap();
    let truncation = truncate_retained_journal_to_valid(&setup.paths.journal, &anchor).unwrap();
    assert_eq!(truncation.kept_records, 1);
    assert_eq!(
        truncation.dropped_bytes,
        (full.len() - 7 - first_len) as u64
    );
    append_retained_batch(
        &setup.paths.journal,
        &anchor,
        99,
        &[vec![0xde, 0xad]],
        setup.records[3].expected_root,
    )
    .unwrap_err(); // seq_start must continue the kept record, not jump ahead
    let kept = read_retained_journal(&setup.paths.journal, &anchor).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0], setup.records[2]);
    // Re-driving the dropped batch restores the exact final root.
    append_retained_batch(
        &setup.paths.journal,
        &anchor,
        3,
        &setup.records[3].wire_txs,
        setup.final_root,
    )
    .unwrap();
    let verify = verify_files(&setup.paths, BTreeMap::new(), 1).unwrap();
    assert_eq!(verify.final_root, setup.final_root);
    assert_eq!(verify.retained_records, 2);
}

// ---------------------------------------------------------------------
// Corrupt snapshot / envelope rejection at every byte
// ---------------------------------------------------------------------

#[test]
fn snapshot_restart_anchor_every_truncation_and_bitflip_rejected() {
    let snapshot = snapshot_with(3, vec![tx_id(1), tx_id(2)]);
    let snapshot_bytes = encode_snapshot(&snapshot);
    assert_eq!(decode_snapshot(&snapshot_bytes).unwrap(), snapshot);

    let restart = restart_with(7, 3, 2, [9; 32]);
    let restart_bytes = encode_restart_state(&restart).unwrap();
    assert_eq!(decode_restart_state(&restart_bytes).unwrap(), restart);

    let anchor = AnchorProof::bound_to(2, [8; 32], &snapshot);
    let anchor_bytes = encode_anchor(&anchor);
    assert_eq!(decode_anchor(&anchor_bytes).unwrap(), anchor);

    // Every truncation, every single-byte flip, and one trailing
    // byte: none may decode. (Integrity trailers cover the whole
    // payload, so there is no ignored byte to flip.)
    for cut in 0..snapshot_bytes.len() {
        assert!(
            decode_snapshot(&snapshot_bytes[..cut]).is_err(),
            "snapshot cut {cut}"
        );
    }
    for cut in 0..restart_bytes.len() {
        assert!(
            decode_restart_state(&restart_bytes[..cut]).is_err(),
            "restart cut {cut}"
        );
    }
    for cut in 0..anchor_bytes.len() {
        assert!(
            decode_anchor(&anchor_bytes[..cut]).is_err(),
            "anchor cut {cut}"
        );
    }
    for offset in 0..snapshot_bytes.len() {
        let mut corrupted = snapshot_bytes.clone();
        corrupted[offset] ^= 0xff;
        assert!(
            decode_snapshot(&corrupted).is_err(),
            "snapshot flip {offset}"
        );
    }
    for offset in 0..restart_bytes.len() {
        let mut corrupted = restart_bytes.clone();
        corrupted[offset] ^= 0xff;
        assert!(
            decode_restart_state(&corrupted).is_err(),
            "restart flip {offset}"
        );
    }
    for offset in 0..anchor_bytes.len() {
        let mut corrupted = anchor_bytes.clone();
        corrupted[offset] ^= 0xff;
        assert!(decode_anchor(&corrupted).is_err(), "anchor flip {offset}");
    }
    let mut trailing = snapshot_bytes.clone();
    trailing.push(0);
    assert!(
        decode_snapshot(&trailing).is_err(),
        "snapshot trailing byte"
    );
    let mut trailing = restart_bytes.clone();
    trailing.push(0);
    assert!(
        decode_restart_state(&trailing).is_err(),
        "restart trailing byte"
    );
    let mut trailing = anchor_bytes.clone();
    trailing.push(0);
    assert!(decode_anchor(&trailing).is_err(), "anchor trailing byte");
}

#[test]
fn snapshot_generations_corrupt_primary_falls_back_deleted_primary_does_not() {
    let dir = TempDir::new("snapshot-generations");
    let path = dir.0.join("snapshot.bin");
    save_snapshot(&path, &snapshot_with(0, Vec::new())).unwrap();
    save_snapshot(&path, &snapshot_with(1, vec![tx_id(1)])).unwrap();
    assert_eq!(load_snapshot(&path).unwrap().next_seq, 1);
    assert_eq!(
        load_snapshot(&previous_generation_path(&path))
            .unwrap()
            .next_seq,
        0
    );

    // Rollback, same-seq fork, and seen-set pruning saves are all
    // refused and leave the installed snapshot untouched.
    assert!(save_snapshot(&path, &snapshot_with(0, vec![tx_id(1)])).is_err());
    let mut fork = snapshot_with(1, vec![tx_id(1)]);
    fork.state.insert(
        account_id(2),
        AccountState {
            lamports: 5,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 1,
        },
    );
    assert!(
        save_snapshot(&path, &fork).is_err(),
        "same-seq fork refused"
    );
    assert!(
        save_snapshot(&path, &snapshot_with(2, Vec::new())).is_err(),
        "seen-set pruning refused"
    );
    assert_eq!(load_snapshot(&path).unwrap().next_seq, 1);

    // Corrupt primary: explicit, reported fallback to previous.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[20] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let loaded = load_snapshot_or_previous(&path).unwrap();
    assert!(loaded.used_previous);
    assert_eq!(loaded.snapshot.next_seq, 0);
    assert!(loaded.primary_error.is_some());

    // Deleted primary is not corruption: no silent rollback to
    // the previous generation.
    std::fs::remove_file(&path).unwrap();
    assert!(
        load_snapshot_or_previous(&path).is_err(),
        "missing primary must not silently roll back"
    );
}

// ---------------------------------------------------------------------
// Restore-to-root replay
// ---------------------------------------------------------------------

#[test]
fn restore_replay_reproduces_root_and_rehashed_tamper_is_caught() {
    let setup = setup_four_batches("restore-root");
    let (pipeline, report) =
        replay(setup.base.clone(), &setup.records, BTreeMap::new(), 2).expect("honest replay");
    assert_eq!(report.batches, 4);
    assert_eq!(report.final_root, setup.final_root);
    assert_eq!(pipeline.next_seq(), 4);
    assert_eq!(
        pipeline
            .engine()
            .state
            .get(&setup.recipient)
            .unwrap()
            .lamports,
        2_000
    );
    // Restored seen-set: every journaled transaction is a duplicate
    // if resubmitted after restore.
    let restored = snapshot_of(&pipeline);
    assert_eq!(restored.seen.len(), 4);
    let mut pipeline = pipeline_from_snapshot(restored, BTreeMap::new());
    let report = pipeline.process_batch(&setup.records[3].wire_txs, 1);
    assert_eq!(report.metrics.committed, 0, "duplicate after restore");

    // Tamper an expected root and rebuild the whole hash chain:
    // the journal is internally consistent, replay still refuses
    // at exactly that batch.
    let mut tampered = setup.records.clone();
    tampered[2].expected_root[0] ^= 0xff;
    rechain(&mut tampered, 2);
    let err = replay(setup.base.clone(), &tampered, BTreeMap::new(), 1)
        .err()
        .expect("rehashed root tamper");
    assert!(
        err.contains("root mismatch at batch 2"),
        "unexpected: {err}"
    );

    // Tamper transaction bytes and rehash: the batch no longer
    // produces its recorded root.
    let mut tampered = setup.records.clone();
    tampered[1].wire_txs[0][10] ^= 0xff;
    rechain(&mut tampered, 1);
    let err = replay(setup.base.clone(), &tampered, BTreeMap::new(), 1)
        .err()
        .expect("rehashed tx tamper");
    assert!(err.contains("batch 1"), "unexpected: {err}");

    // Snapshot/journal mismatch: wrong base sequence, dropped
    // first batch, and reordered batches all refuse.
    let mut wrong_base = setup.base.clone();
    wrong_base.next_seq = 1;
    assert!(replay(wrong_base, &setup.records, BTreeMap::new(), 1).is_err());
    assert!(replay(setup.base.clone(), &setup.records[1..], BTreeMap::new(), 1).is_err());
    let mut reordered = setup.records.clone();
    reordered.swap(1, 2);
    assert!(replay(setup.base.clone(), &reordered, BTreeMap::new(), 1).is_err());
}

// ---------------------------------------------------------------------
// Authenticated verification: signed checkpoint over restart state
// ---------------------------------------------------------------------

#[test]
fn signed_checkpoint_authenticates_restart_and_rejects_substitutions() {
    let genesis = [0xA1; 32];
    let restart = restart_with(10, 4, 4, [9; 32]);
    let checkpoint = checkpoint_of_restart(&restart, genesis, GENESIS_HASH);
    let signed = sign_checkpoint(&operator_seed(), checkpoint).unwrap();
    let trust = pinned(&operator_seed());

    let verified = verify_restart_against_checkpoint_pinned(
        &trust,
        &signed,
        &restart,
        genesis,
        Some(GENESIS_HASH),
        None,
    )
    .expect("honest checkpoint");
    assert_eq!(verified, checkpoint);

    // Wrong genesis pin / wrong ancestry pin.
    assert!(
        verify_restart_against_checkpoint_pinned(
            &trust,
            &signed,
            &restart,
            [0xA2; 32],
            Some(GENESIS_HASH),
            None
        )
        .is_err()
    );
    assert!(
        verify_restart_against_checkpoint_pinned(
            &trust,
            &signed,
            &restart,
            genesis,
            Some([3; 32]),
            None
        )
        .is_err()
    );

    // A valid signature from any other key is not authentication.
    let attacker_signed = sign_checkpoint(&attacker_seed(), checkpoint).unwrap();
    assert!(verify_signed_checkpoint(&trust, &attacker_signed).is_err());
    assert!(
        verify_restart_against_checkpoint_pinned(
            &trust,
            &attacker_signed,
            &restart,
            genesis,
            Some(GENESIS_HASH),
            None
        )
        .is_err()
    );

    // Substituted restart state under the genuine checkpoint:
    // seen-set emptied, slot advanced, journal re-paired, config
    // changed — each breaks a bound field.
    let mut substituted = restart.clone();
    substituted.snapshot.seen.clear();
    assert!(
        verify_restart_against_checkpoint_pinned(
            &trust,
            &signed,
            &substituted,
            genesis,
            Some(GENESIS_HASH),
            None
        )
        .is_err(),
        "seen-set substitution"
    );
    let mut substituted = restart.clone();
    substituted.slot += 1;
    assert!(
        verify_restart_against_checkpoint_pinned(
            &trust,
            &signed,
            &substituted,
            genesis,
            Some(GENESIS_HASH),
            None
        )
        .is_err(),
        "slot substitution"
    );
    let mut substituted = restart.clone();
    substituted.journal_head = [8; 32];
    assert!(
        verify_restart_against_checkpoint_pinned(
            &trust,
            &signed,
            &substituted,
            genesis,
            Some(GENESIS_HASH),
            None
        )
        .is_err(),
        "journal pairing substitution"
    );
    let mut substituted = restart.clone();
    substituted
        .lookup_tables
        .insert(account_id(9), vec![account_id(2)]);
    assert!(
        verify_restart_against_checkpoint_pinned(
            &trust,
            &signed,
            &substituted,
            genesis,
            Some(GENESIS_HASH),
            None
        )
        .is_err(),
        "config substitution"
    );

    // Rollback: an older genuine checkpoint against a newer
    // high-water mark is refused.
    let newer = checkpoint_of_restart(&restart_with(11, 5, 5, [7; 32]), genesis, GENESIS_HASH);
    assert!(
        verify_restart_against_checkpoint_pinned(
            &trust,
            &signed,
            &restart,
            genesis,
            Some(GENESIS_HASH),
            Some(&newer)
        )
        .is_err(),
        "rolled-back checkpoint"
    );

    // Envelope codec: every truncation refused; every bit flip
    // either fails to decode or fails pinned verification.
    let encoded = signed.encode();
    assert_eq!(SignedCheckpoint::decode(&encoded).unwrap(), signed);
    for cut in 0..encoded.len() {
        assert!(
            SignedCheckpoint::decode(&encoded[..cut]).is_err(),
            "cut {cut}"
        );
    }
    for offset in 0..encoded.len() {
        let mut corrupted = encoded.clone();
        corrupted[offset] ^= 0xff;
        let authenticated = SignedCheckpoint::decode(&corrupted)
            .and_then(|decoded| verify_signed_checkpoint(&trust, &decoded));
        assert!(
            authenticated.is_err(),
            "flip {offset} must not authenticate"
        );
    }
}

// ---------------------------------------------------------------------
// Compaction correctness
// ---------------------------------------------------------------------

#[test]
fn compaction_every_retention_policy_preserves_root_and_suffix() {
    let setup = setup_four_batches("compact-policies");
    for keep in 0..=4usize {
        let compacted = compact(
            setup.base.clone(),
            &setup.records,
            None,
            &RetentionPolicy::keep_last(keep),
            BTreeMap::new(),
            1,
        )
        .unwrap_or_else(|e| panic!("keep_last({keep}): {e}"));
        assert_eq!(compacted.report.records_before, 4);
        assert_eq!(compacted.report.folded, 4 - keep, "keep {keep}");
        assert_eq!(compacted.report.retained, keep, "keep {keep}");
        assert_eq!(compacted.report.pruned_total, (4 - keep) as u64);
        assert_eq!(compacted.report.root_before, setup.final_root);
        assert_eq!(compacted.report.root_after, setup.final_root, "keep {keep}");
        assert_eq!(
            compacted.retained,
            setup.records[4 - keep..].to_vec(),
            "keep {keep}: retained suffix is byte-exact history"
        );
        assert_eq!(compacted.anchor.pruned_count, (4 - keep) as u64);
        assert_eq!(
            compacted.anchor.last_pruned_hash,
            if keep == 4 {
                GENESIS_HASH
            } else {
                setup.records[3 - keep].record_hash
            },
            "keep {keep} anchor head"
        );
        assert_eq!(compacted.snapshot.next_seq, (4 - keep) as u64);
        assert_eq!(compacted.snapshot.seen.len(), 4 - keep, "keep {keep} seen");
        verify_anchor_binding(&compacted.snapshot, &compacted.anchor, &compacted.retained).unwrap();
        let verify = verify_compacted(
            &compacted.snapshot,
            &compacted.anchor,
            &compacted.retained,
            BTreeMap::new(),
            1,
        )
        .unwrap();
        assert_eq!(verify.final_root, setup.final_root, "keep {keep}");
        assert_eq!(verify.final_next_seq, 4, "keep {keep}");
        assert_eq!(
            verify.head_hash, setup.records[3].record_hash,
            "keep {keep}"
        );
        assert_eq!(verify.total_records(), 4, "keep {keep}");
    }

    // Byte budgets at exact boundaries, and combined limits
    // (stricter wins). All four records encode to the same length.
    let one = record_encoded_len(&setup.records[0]);
    assert!(setup.records.iter().all(|r| record_encoded_len(r) == one));
    for (policy, retained) in [
        (RetentionPolicy::max_bytes(0), 0usize),
        (RetentionPolicy::max_bytes(one - 1), 0),
        (RetentionPolicy::max_bytes(one), 1),
        (RetentionPolicy::max_bytes(2 * one), 2),
        (RetentionPolicy::max_bytes(2 * one - 1), 1),
        (
            RetentionPolicy {
                keep_last_entries: Some(3),
                max_retained_bytes: Some(one),
            },
            1,
        ),
        (
            RetentionPolicy {
                keep_last_entries: Some(1),
                max_retained_bytes: Some(4 * one),
            },
            1,
        ),
        (RetentionPolicy::default(), 4),
        (RetentionPolicy::fold_all(), 0),
    ] {
        let compacted = compact(
            setup.base.clone(),
            &setup.records,
            None,
            &policy,
            BTreeMap::new(),
            1,
        )
        .unwrap();
        assert_eq!(compacted.retained.len(), retained, "policy {policy:?}");
        assert_eq!(
            compacted.report.root_after, setup.final_root,
            "policy {policy:?}"
        );
        assert!(
            compacted.report.journal_bytes_retained
                <= policy.max_retained_bytes.unwrap_or(u64::MAX),
            "policy {policy:?} budget"
        );
    }

    // Re-compaction accumulates the anchor and still lands on the
    // same root; a prior anchor that does not bind the base, and
    // a broken input chain, are refused.
    let first = compact(
        setup.base.clone(),
        &setup.records,
        None,
        &RetentionPolicy::keep_last(2),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    let second = compact(
        first.snapshot.clone(),
        &first.retained,
        Some(&first.anchor),
        &RetentionPolicy::fold_all(),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    assert_eq!(second.anchor.pruned_count, 4);
    assert_eq!(second.anchor.last_pruned_hash, setup.records[3].record_hash);
    assert_eq!(second.report.root_after, setup.final_root);
    assert_eq!(second.snapshot.seen.len(), 4);

    let foreign_anchor = AnchorProof::bound_to(2, [8; 32], &setup.base);
    assert!(
        compact(
            first.snapshot.clone(),
            &first.retained,
            Some(&foreign_anchor),
            &RetentionPolicy::fold_all(),
            BTreeMap::new(),
            1
        )
        .is_err(),
        "prior anchor must bind the base"
    );
    let mut broken = setup.records.clone();
    broken[2].prev_hash = [6; 32];
    rehash(&mut broken[2]);
    assert!(
        compact(
            setup.base.clone(),
            &broken,
            None,
            &RetentionPolicy::keep_last(1),
            BTreeMap::new(),
            1
        )
        .is_err(),
        "broken input chain refused"
    );

    // Tampered retained suffix with recomputed hashes: replay
    // catches the root; reordering breaks the chain binding.
    let compacted = compact(
        setup.base.clone(),
        &setup.records,
        None,
        &RetentionPolicy::keep_last(2),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    let mut tampered = compacted.retained.clone();
    tampered[0].expected_root[0] ^= 0xff;
    rechain(&mut tampered, 0);
    assert!(
        verify_compacted(
            &compacted.snapshot,
            &compacted.anchor,
            &tampered,
            BTreeMap::new(),
            1
        )
        .is_err(),
        "rehashed retained root tamper"
    );
    let mut reordered = compacted.retained.clone();
    reordered.swap(0, 1);
    assert!(
        verify_compacted(
            &compacted.snapshot,
            &compacted.anchor,
            &reordered,
            BTreeMap::new(),
            1
        )
        .is_err(),
        "reordered retained suffix"
    );
}

#[test]
fn signed_compaction_manifest_authenticates_set_unkeyed_anchor_does_not() {
    let setup = setup_four_batches("signed-manifest");
    let genesis = [0xA1; 32];
    let compacted = compact(
        setup.base.clone(),
        &setup.records,
        None,
        &RetentionPolicy::keep_last(1),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    let manifest = compaction_manifest_of(
        &compacted.snapshot,
        &compacted.anchor,
        &compacted.retained,
        genesis,
        GENESIS_HASH,
        BTreeMap::new(),
        1,
    )
    .unwrap();
    let signed = sign_compaction_manifest(&operator_seed(), manifest).unwrap();
    let trust = pinned(&operator_seed());
    verify_compacted_against_manifest(
        &trust,
        &signed,
        &compacted.snapshot,
        &compacted.anchor,
        &compacted.retained,
        genesis,
        Some(GENESIS_HASH),
        None,
        BTreeMap::new(),
        1,
    )
    .expect("honest signed manifest");

    // Attacker-signed manifest over the same set: refused.
    let attacker_signed = sign_compaction_manifest(&attacker_seed(), manifest).unwrap();
    assert!(
        verify_compacted_against_manifest(
            &trust,
            &attacker_signed,
            &compacted.snapshot,
            &compacted.anchor,
            &compacted.retained,
            genesis,
            Some(GENESIS_HASH),
            None,
            BTreeMap::new(),
            1
        )
        .is_err()
    );

    // Seen-set emptied and anchor rebound with recomputed unkeyed
    // hashes: the unkeyed set verifies (documented limit), the
    // signed manifest refuses it. This is why startup must pin
    // the signer, not just verify files.
    let mut substituted_snapshot = compacted.snapshot.clone();
    substituted_snapshot.seen.clear();
    let substituted_anchor = AnchorProof::bound_to(
        compacted.anchor.pruned_count,
        compacted.anchor.last_pruned_hash,
        &substituted_snapshot,
    );
    verify_compacted(
        &substituted_snapshot,
        &substituted_anchor,
        &compacted.retained,
        BTreeMap::new(),
        1,
    )
    .expect("unkeyed hashes alone cannot detect consistent rewrite");
    assert!(
        verify_compacted_against_manifest(
            &trust,
            &signed,
            &substituted_snapshot,
            &substituted_anchor,
            &compacted.retained,
            genesis,
            Some(GENESIS_HASH),
            None,
            BTreeMap::new(),
            1
        )
        .is_err(),
        "signed manifest binds the seen-set"
    );

    // Rollback/fork gate: an earlier compaction's manifest at the
    // same total is not the high-water's successor.
    let earlier = compact(
        setup.base.clone(),
        &setup.records,
        None,
        &RetentionPolicy::keep_last(3),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    let earlier_manifest = compaction_manifest_of(
        &earlier.snapshot,
        &earlier.anchor,
        &earlier.retained,
        genesis,
        GENESIS_HASH,
        BTreeMap::new(),
        1,
    )
    .unwrap();
    assert!(check_compaction_manifest_not_rolled_back(&manifest, &earlier_manifest).is_err());
    assert!(check_compaction_manifest_not_rolled_back(&manifest, &manifest).is_ok());

    // Envelope codec sweeps.
    let encoded = signed.encode();
    for cut in 0..encoded.len() {
        assert!(
            shc_core::persist_compact::SignedCompactionManifest::decode(&encoded[..cut]).is_err(),
            "cut {cut}"
        );
    }
    for offset in 0..encoded.len() {
        let mut corrupted = encoded.clone();
        corrupted[offset] ^= 0xff;
        let authenticated = shc_core::persist_compact::SignedCompactionManifest::decode(&corrupted)
            .and_then(|decoded| {
                shc_core::persist_compact::verify_signed_compaction_manifest(&trust, &decoded)
            });
        assert!(
            authenticated.is_err(),
            "flip {offset} must not authenticate"
        );
    }
}

// ---------------------------------------------------------------------
// Crash matrix: every mixed live generation recovers to the root
// ---------------------------------------------------------------------

type PlainSetBytes = (Vec<u8>, Vec<u8>);
type CompactedSetBytes = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Capture (old plain set, new compacted set) file bytes.
fn old_and_new_generations(setup: &FourBatches) -> (PlainSetBytes, CompactedSetBytes) {
    let old = (
        std::fs::read(&setup.paths.snapshot).unwrap(),
        std::fs::read(&setup.paths.journal).unwrap(),
    );
    compact_files(
        &setup.paths,
        &RetentionPolicy::keep_last(1),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    let new = (
        std::fs::read(&setup.paths.snapshot).unwrap(),
        std::fs::read(&setup.paths.journal).unwrap(),
        std::fs::read(&setup.paths.anchor).unwrap(),
    );
    (old, new)
}

fn write_generation(paths: &CompactPaths, snapshot: &[u8], journal: &[u8], anchor: Option<&[u8]>) {
    std::fs::write(&paths.snapshot, snapshot).unwrap();
    std::fs::write(&paths.journal, journal).unwrap();
    match anchor {
        Some(bytes) => std::fs::write(&paths.anchor, bytes).unwrap(),
        None => {
            let _ = std::fs::remove_file(&paths.anchor);
        }
    }
}

/// Final root of whatever valid set is live (plain or compacted).
fn live_final_root(paths: &CompactPaths) -> [u8; 32] {
    if paths.anchor.exists() {
        verify_files(paths, BTreeMap::new(), 1).unwrap().final_root
    } else {
        let snapshot = load_snapshot(&paths.snapshot).unwrap();
        let records = read_journal(&paths.journal).unwrap();
        replay(snapshot, &records, BTreeMap::new(), 1)
            .unwrap()
            .1
            .final_root
    }
}

#[test]
fn crash_at_every_commit_point_recovers_to_same_root() {
    let setup = setup_four_batches("crash-matrix");
    let (old, new) = old_and_new_generations(&setup);
    let next = setup.paths.next_paths();
    let previous = setup.paths.previous_paths();

    // Commit replaces snapshot, then journal, then anchor. A
    // crash can leave any subset replaced (mask bit = new file).
    // Both complete generations survive beside the live set, as
    // compact_files leaves them. Every mask must recover to a
    // verified set at the pre-compaction final root — never a
    // mixed set accepted as valid, never a different root.
    for mask in 0..8u8 {
        write_generation(&next, &new.0, &new.1, Some(&new.2));
        write_generation(&previous, &old.0, &old.1, None);
        write_generation(
            &setup.paths,
            if mask & 1 != 0 { &new.0 } else { &old.0 },
            if mask & 2 != 0 { &new.1 } else { &old.1 },
            if mask & 4 != 0 { Some(&new.2) } else { None },
        );
        let recovery = recover_compacted_files(&setup.paths, BTreeMap::new(), 1)
            .unwrap_or_else(|e| panic!("mask {mask:03b} with next generation: {e}"));
        assert_eq!(
            recovery.verify.final_root, setup.final_root,
            "mask {mask:03b}"
        );
        assert_eq!(recovery.verify.total_records(), 4, "mask {mask:03b}");
        assert_eq!(
            live_final_root(&setup.paths),
            setup.final_root,
            "mask {mask:03b} live set after recovery"
        );
    }

    // Same matrix with no `.next` (crash after cleanup, or next
    // lost): recovery must finish from live or restore `.prev`,
    // still at the same root and total.
    for mask in 0..8u8 {
        let _ = std::fs::remove_file(&next.snapshot);
        let _ = std::fs::remove_file(&next.journal);
        let _ = std::fs::remove_file(&next.anchor);
        write_generation(&previous, &old.0, &old.1, None);
        write_generation(
            &setup.paths,
            if mask & 1 != 0 { &new.0 } else { &old.0 },
            if mask & 2 != 0 { &new.1 } else { &old.1 },
            if mask & 4 != 0 { Some(&new.2) } else { None },
        );
        let recovery = recover_compacted_files(&setup.paths, BTreeMap::new(), 1)
            .unwrap_or_else(|e| panic!("mask {mask:03b} without next generation: {e}"));
        assert_eq!(
            recovery.verify.final_root, setup.final_root,
            "mask {mask:03b}"
        );
        assert_eq!(recovery.verify.total_records(), 4, "mask {mask:03b}");
        assert_eq!(
            live_final_root(&setup.paths),
            setup.final_root,
            "mask {mask:03b} live set after recovery"
        );
    }

    // Corrupt one live file at a time (bit flip), generations
    // intact: recovery still lands on the same root.
    for which in 0..3 {
        write_generation(&next, &new.0, &new.1, Some(&new.2));
        write_generation(&previous, &old.0, &old.1, None);
        let mut snapshot = new.0.clone();
        let mut journal = new.1.clone();
        let mut anchor = new.2.clone();
        match which {
            0 => snapshot[20] ^= 0xff,
            1 => journal[12] ^= 0xff,
            _ => anchor[20] ^= 0xff,
        }
        write_generation(&setup.paths, &snapshot, &journal, Some(&anchor));
        let recovery = recover_compacted_files(&setup.paths, BTreeMap::new(), 1)
            .unwrap_or_else(|e| panic!("corrupt live file {which}: {e}"));
        assert_eq!(recovery.verify.final_root, setup.final_root, "file {which}");
        assert_eq!(
            live_final_root(&setup.paths),
            setup.final_root,
            "file {which}"
        );
    }
}

/// Regression 1: crash after staging a fold-nothing
/// compaction of a plain set (anchor staged, pruned count still
/// 0). Recovery must finish it; before the fix it reported
/// LiveValid and `compact_files` then refused to stage over the
/// staged generation, deadlocking the operator.
#[test]
fn recovery_finishes_fold_nothing_compaction_of_plain_set() {
    let setup = setup_four_batches("fold-nothing");
    // Stage exactly what compact_files(keep-everything) stages:
    // same snapshot, same journal, genesis anchor.
    let next = setup.paths.next_paths();
    std::fs::copy(&setup.paths.snapshot, &next.snapshot).unwrap();
    std::fs::copy(&setup.paths.journal, &next.journal).unwrap();
    let anchor = AnchorProof::genesis(&setup.base);
    std::fs::write(&next.anchor, encode_anchor(&anchor)).unwrap();
    assert!(!setup.paths.anchor.exists(), "live set is plain");

    let recovery = recover_compacted_files(&setup.paths, BTreeMap::new(), 1).unwrap();
    assert_eq!(recovery.action, RecoveryAction::CompletedNextGeneration);
    assert_eq!(recovery.verify.pruned_count, 0);
    assert_eq!(recovery.verify.final_root, setup.final_root);
    assert!(setup.paths.anchor.exists(), "anchor installed");
    assert!(!next.anchor.exists(), "next generation cleaned");
    verify_files(&setup.paths, BTreeMap::new(), 1).unwrap();

    // And compaction proceeds afterwards — no deadlock.
    let report = compact_files(
        &setup.paths,
        &RetentionPolicy::keep_last(1),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    assert_eq!(report.pruned_total, 3);
    assert_eq!(report.root_after, setup.final_root);
}

/// Regression 2: a crafted `.next` that is the genuine
/// compaction except the folded seen-set is emptied (anchor
/// rebound, unkeyed hashes recomputed) verifies as a set and
/// matches live total/root/head — but it is not the exact
/// compaction of the live set, so recovery must not install it
/// over the valid live set.
#[test]
fn recovery_does_not_finish_next_with_emptied_seen_set() {
    let setup = setup_four_batches("seen-emptied-next");
    let compacted = compact(
        setup.base.clone(),
        &setup.records,
        None,
        &RetentionPolicy::keep_last(1),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    assert_eq!(compacted.snapshot.seen.len(), 3);

    let mut crafted_snapshot = compacted.snapshot.clone();
    crafted_snapshot.seen.clear();
    let crafted_anchor = AnchorProof::bound_to(
        compacted.anchor.pruned_count,
        compacted.anchor.last_pruned_hash,
        &crafted_snapshot,
    );
    let next = setup.paths.next_paths();
    std::fs::write(&next.snapshot, encode_snapshot(&crafted_snapshot)).unwrap();
    std::fs::write(&next.journal, encode_retained_journal(&compacted.retained)).unwrap();
    std::fs::write(&next.anchor, encode_anchor(&crafted_anchor)).unwrap();
    // The crafted generation verifies unkeyed at the same root.
    let next_verify = verify_files(&next, BTreeMap::new(), 1).unwrap();
    assert_eq!(next_verify.final_root, setup.final_root);
    assert_eq!(next_verify.total_records(), 4);

    let live_snapshot_before = std::fs::read(&setup.paths.snapshot).unwrap();
    let recovery = recover_compacted_files(&setup.paths, BTreeMap::new(), 1).unwrap();
    assert_eq!(
        recovery.action,
        RecoveryAction::LiveValid,
        "crafted next must not be finished over valid live set"
    );
    assert!(
        !setup.paths.anchor.exists(),
        "live set untouched (still plain)"
    );
    assert_eq!(
        std::fs::read(&setup.paths.snapshot).unwrap(),
        live_snapshot_before
    );
    assert!(
        next.anchor.exists(),
        "crafted generation preserved for operator"
    );

    // Control: the genuine exact compaction beside the same live
    // set is finished.
    std::fs::write(&next.snapshot, encode_snapshot(&compacted.snapshot)).unwrap();
    std::fs::write(&next.anchor, encode_anchor(&compacted.anchor)).unwrap();
    let recovery = recover_compacted_files(&setup.paths, BTreeMap::new(), 1).unwrap();
    assert_eq!(recovery.action, RecoveryAction::CompletedNextGeneration);
    let (snapshot, anchor, retained) = load_compacted(&setup.paths).unwrap();
    assert_eq!(snapshot.seen.len(), 3, "folded seen-set installed intact");
    assert_eq!(anchor.pruned_count, 3);
    assert_eq!(retained.len(), 1);
    assert_eq!(live_final_root(&setup.paths), setup.final_root);
}

// ---------------------------------------------------------------------
// Authenticated bootstrap restore over real snapshot bytes
// ---------------------------------------------------------------------

#[test]
fn authenticated_bootstrap_restore_binds_bytes_root_and_signer() {
    let setup = setup_four_batches("bootstrap-restore");
    // The snapshot being bootstrapped is the folded state after
    // all four batches; its bytes are the assembled content.
    let folded = compact(
        setup.base.clone(),
        &setup.records,
        None,
        &RetentionPolicy::fold_all(),
        BTreeMap::new(),
        1,
    )
    .unwrap();
    let bytes = encode_snapshot(&folded.snapshot);
    let genesis = [0xA1; 32];
    let pin = GenesisPin {
        genesis_hash: genesis,
        shred_version: Some(42),
        slots_per_epoch: 100,
    };

    let chunk_size = 64u32;
    let chunk_count = (bytes.len() as u64).div_ceil(chunk_size as u64) as usize;
    let mut manifest = BootstrapManifest {
        version: MANIFEST_VERSION,
        genesis_hash: genesis,
        slot: 100,
        epoch: 1,
        slots_per_epoch: 100,
        kind: SnapshotKind::Full,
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
        state_root: setup.final_root,
        account_count: 2,
    };
    for index in 0..chunk_count {
        let start = index * chunk_size as usize;
        let end = (start + chunk_size as usize).min(bytes.len());
        manifest.chunk_hashes[index] = derive_chunk_hash(
            &Sha256DomainHasher,
            &manifest,
            index as u32,
            &bytes[start..end],
        )
        .unwrap();
    }
    manifest.finalize_content_hash(&Sha256DomainHasher).unwrap();

    let sign = |seed: &[u8; 32], manifest: BootstrapManifest| {
        let mut authenticated = AuthenticatedManifest {
            manifest,
            prev_manifest_hash: ZERO_HASH,
            signer: ZERO_HASH,
            signature: [0; 64],
        };
        let (signature, signer) = sign_message(seed, &authenticated.signing_bytes().unwrap());
        authenticated.signature = signature;
        authenticated.signer = signer;
        authenticated
    };
    let chain = vec![sign(&operator_seed(), manifest.clone())];
    let trust = pinned(&operator_seed());
    let decode_root = |slices: &[&[u8]]| {
        decode_snapshot(slices[0])
            .ok()
            .map(|snapshot| snapshot.state_root())
    };

    // Honest restore: proof carries the recomputed root.
    let proof = verify_authenticated_restore(
        &chain,
        &pin,
        &[&bytes],
        &Sha256DomainHasher,
        &trust,
        None,
        decode_root,
    )
    .expect("honest authenticated restore");
    assert_eq!(proof.state_root(), setup.final_root);
    assert_eq!(proof.final_slot(), 100);
    assert_eq!(proof.stages(), 1);

    // Attacker-signed chain over identical content: refused
    // before the decoder runs.
    let attacker_chain = vec![sign(&attacker_seed(), manifest.clone())];
    assert!(
        verify_authenticated_restore(
            &attacker_chain,
            &pin,
            &[&bytes],
            &Sha256DomainHasher,
            &trust,
            None,
            decode_root
        )
        .is_err()
    );

    // Corrupt, truncated, and extended assembled bytes: refused.
    let mut corrupted = bytes.clone();
    corrupted[30] ^= 0xff;
    assert!(
        verify_authenticated_restore(
            &chain,
            &pin,
            &[&corrupted],
            &Sha256DomainHasher,
            &trust,
            None,
            decode_root
        )
        .is_err(),
        "corrupt chunk bytes"
    );
    assert!(
        verify_authenticated_restore(
            &chain,
            &pin,
            &[&bytes[..bytes.len() - 1]],
            &Sha256DomainHasher,
            &trust,
            None,
            decode_root
        )
        .is_err(),
        "truncated assembled bytes"
    );
    let mut extended = bytes.clone();
    extended.push(0);
    assert!(
        verify_authenticated_restore(
            &chain,
            &pin,
            &[&extended],
            &Sha256DomainHasher,
            &trust,
            None,
            decode_root
        )
        .is_err(),
        "extended assembled bytes"
    );

    // Operator-signed manifest attesting a different root over
    // the same bytes: content verifies, restore-to-root refuses.
    let mut wrong_root_manifest = manifest.clone();
    wrong_root_manifest.state_root = [0x77; 32];
    // Chunk hashes bind the root, so re-derive them and the
    // content hash for the wrong-root manifest, then sign it.
    for index in 0..chunk_count {
        let start = index * chunk_size as usize;
        let end = (start + chunk_size as usize).min(bytes.len());
        wrong_root_manifest.chunk_hashes[index] = derive_chunk_hash(
            &Sha256DomainHasher,
            &wrong_root_manifest,
            index as u32,
            &bytes[start..end],
        )
        .unwrap();
    }
    wrong_root_manifest
        .finalize_content_hash(&Sha256DomainHasher)
        .unwrap();
    let wrong_root_chain = vec![sign(&operator_seed(), wrong_root_manifest)];
    assert!(
        verify_authenticated_restore(
            &wrong_root_chain,
            &pin,
            &[&bytes],
            &Sha256DomainHasher,
            &trust,
            None,
            decode_root
        )
        .is_err(),
        "decoded root must equal signer-attested root"
    );

    // High-water rollback: a mark past this slot refuses the
    // (validly signed) older snapshot.
    let mark = HighWaterMark {
        genesis_hash: genesis,
        slot: 101,
        state_root: [0x66; 32],
        manifest_hash: ZERO_HASH,
    };
    assert!(
        verify_authenticated_restore(
            &chain,
            &pin,
            &[&bytes],
            &Sha256DomainHasher,
            &trust,
            Some(&mark),
            decode_root
        )
        .is_err(),
        "rollback past high-water mark"
    );

    // Envelope codec: every truncation refused; every bit flip
    // fails decode or pinned verification.
    let encoded = chain[0].encode().unwrap();
    assert_eq!(AuthenticatedManifest::decode(&encoded).unwrap(), chain[0]);
    for cut in 0..encoded.len() {
        assert!(
            AuthenticatedManifest::decode(&encoded[..cut]).is_err(),
            "cut {cut}"
        );
    }
    for offset in 0..encoded.len() {
        let mut corrupted = encoded.clone();
        corrupted[offset] ^= 0xff;
        let authenticated =
            AuthenticatedManifest::decode(&corrupted).and_then(|decoded| decoded.verify(&trust));
        assert!(
            authenticated.is_err(),
            "flip {offset} must not authenticate"
        );
    }
}
