//! Journal/snapshot corruption gaps where a
//! progress-dimension bump laundered a fork, and where the
//! in-memory journal verifiers accepted history the file parser
//! refuses.
//!
//! Fixed here:
//! * `save_restart_state` compared the full progress tuple
//!   `(slot, next_seq, journal_records)`, so bumping only the slot
//!   (or journal record count) installed a *different snapshot*
//!   at the same `next_seq` over the primary -- and beside a
//!   loadable previous generation after the primary was deleted.
//!   `save_snapshot` and the checkpoint chain already refuse
//!   same-`next_seq` different snapshot/seen as a fork.
//! * `save_anchor` had the same shape: bumping `pruned_count`
//!   installed an anchor bound to a different folded snapshot at
//!   the same `next_seq` (or downgraded a bound anchor to a
//!   legacy unbound one), re-anchoring the retained journal to
//!   forked state.
//! * `verify_chain` (and therefore `verify_anchor_binding` /
//!   `load_compacted`, which do not replay) accepted hash-valid
//!   but sequence-discontinuous or sequence-overflowing records
//!   that `parse_retained_journal` refuses, and anchor binding
//!   never checked that the first retained record continues the
//!   folded snapshot's `next_seq`.
//! * `verify_restart_journal_binding` compared only record count
//!   and head hash, so a spliced/discontinuous/corrupt-hash
//!   journal with a matching count/head "paired" with the restart
//!   state until replay happened to run.
//! * `check_compaction_manifest_not_rolled_back` exempted a
//!   same-`final_next_seq` different-`final_root` candidate when
//!   it was prev-linked to the high-water manifest, so a signed
//!   fork branch descending from high-water passed the rollback
//!   gate and the manifest chain (the checkpoint chain refuses
//!   the same shape unconditionally).
//! * Retained-journal appends (stateless and handle) lacked the
//!   pre/post-write path-identity proof `Journal::append_batch`
//!   got in a path swap during the append reported
//!   success for a record absent at the journal path.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::hash::hash_domain;
use shc_core::persist::{
    GENESIS_HASH, JournalRecord, PinnedSigner, RestartState, Snapshot, load_restart_state,
    previous_generation_path, save_restart_state, verify_restart_journal_binding,
};
use shc_core::persist_compact::{
    AnchorProof, CompactionManifest, RetainedJournal, append_retained_batch,
    check_compaction_manifest_not_rolled_back, encode_retained_journal, load_anchor,
    parse_retained_journal, read_retained_journal, save_anchor, sign_compaction_manifest,
    verify_anchor_binding, verify_chain, verify_compaction_manifest_chain,
};
use shc_core::state::{AccountState, State};
use shc_core::system_program::RentParams;
use shc_core::types::{account_id, tx_id};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "shc-cont2-15-{}-{unique}-{tag}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn snapshot_with(next_seq: u64, lamports: u64, seen: Vec<[u8; 32]>) -> Snapshot {
    let mut state = State::new();
    state.insert(
        account_id(1),
        AccountState {
            lamports,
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

fn restart_with(
    slot: u64,
    next_seq: u64,
    lamports: u64,
    journal_records: u64,
    journal_head: [u8; 32],
) -> RestartState {
    RestartState {
        snapshot: snapshot_with(next_seq, lamports, vec![tx_id(1)]),
        lookup_tables: BTreeMap::new(),
        blockhash_queue: None,
        rent_params: RentParams::CLASSIC,
        slot,
        journal_head,
        journal_records,
    }
}

/// One hash-valid journal record built exactly as the format
/// defines it, so tests can build journals no honest append path
/// would produce (sequence gaps, overflow) with correct hashes.
fn record(seq_start: u64, prev_hash: [u8; 32], txs: &[Vec<u8>]) -> JournalRecord {
    let mut payload = Vec::new();
    payload.extend_from_slice(&seq_start.to_le_bytes());
    payload.extend_from_slice(&prev_hash);
    payload.extend_from_slice(&[0x42; 32]); // expected_root
    payload.extend_from_slice(&(txs.len() as u64).to_le_bytes());
    for tx in txs {
        payload.extend_from_slice(&(tx.len() as u64).to_le_bytes());
        payload.extend_from_slice(tx);
    }
    JournalRecord {
        seq_start,
        wire_txs: txs.to_vec(),
        expected_root: [0x42; 32],
        prev_hash,
        record_hash: hash_domain(b"shc/journal-record/v1", &[&payload]),
    }
}

#[test]
fn restart_save_slot_bump_cannot_launder_snapshot_fork() {
    let dir = TempDir::new("restart-slot-fork");
    let path = dir.0.join("restart.bin");
    save_restart_state(&path, &restart_with(1, 1, 100, 1, [9; 32])).unwrap();

    // Slot bump only, same next_seq, different balances: a fork,
    // not progress (mirrors save_snapshot / checkpoint chain).
    let err = save_restart_state(&path, &restart_with(2, 1, 999, 1, [9; 32]))
        .expect_err("slot-bumped snapshot fork refused");
    assert!(
        err.to_string().contains("same next_seq"),
        "unexpected: {err}"
    );
    // Journal-record bump only, same next_seq, different snapshot.
    let err = save_restart_state(&path, &restart_with(1, 1, 999, 2, [7; 32]))
        .expect_err("journal-bumped snapshot fork refused");
    assert!(
        err.to_string().contains("same next_seq"),
        "unexpected: {err}"
    );
    // Seen-set change at the same next_seq is also a fork, even
    // with identical accounts (no seen pruning/growth without
    // sequence progress).
    let mut seen_fork = restart_with(2, 1, 100, 1, [9; 32]);
    seen_fork.snapshot.seen = vec![tx_id(1), tx_id(2)];
    assert!(
        save_restart_state(&path, &seen_fork).is_err(),
        "seen-set fork at same next_seq refused"
    );
    // Existing state untouched by every refusal.
    let loaded = load_restart_state(&path).unwrap();
    assert_eq!((loaded.slot, loaded.snapshot.next_seq), (1, 1));
    assert_eq!(
        loaded.state_root(),
        restart_with(1, 1, 100, 1, [9; 32]).state_root()
    );

    // Legitimate no-sequence-progress saves still install: slot
    // advance with the identical snapshot, then journal growth
    // (a rejected batch) with the identical snapshot.
    save_restart_state(&path, &restart_with(2, 1, 100, 1, [9; 32]))
        .expect("slot progress, identical snapshot");
    save_restart_state(&path, &restart_with(3, 1, 100, 2, [7; 32]))
        .expect("journal growth, identical snapshot");
    // Sequence progress may carry a different snapshot.
    save_restart_state(&path, &restart_with(4, 2, 999, 2, [7; 32]))
        .expect("next_seq progress with new snapshot");
    assert_eq!(load_restart_state(&path).unwrap().snapshot.next_seq, 2);
}

#[test]
fn restart_save_slot_bump_cannot_fork_previous_generation() {
    let dir = TempDir::new("restart-slot-fork-prev");
    let path = dir.0.join("restart.bin");
    save_restart_state(&path, &restart_with(1, 1, 100, 0, GENESIS_HASH)).unwrap();
    save_restart_state(&path, &restart_with(2, 2, 200, 0, GENESIS_HASH)).unwrap();
    // Previous generation is slot 1 / next_seq 1 / lamports 100.
    // Deleting the primary must not let a slot-bumped fork of
    // that generation install beside it.
    std::fs::remove_file(&path).unwrap();
    let err = save_restart_state(&path, &restart_with(9, 1, 999, 0, GENESIS_HASH))
        .expect_err("slot-bumped fork of previous generation refused");
    assert!(
        err.to_string().contains("previous generation"),
        "unexpected: {err}"
    );
    assert!(!path.exists(), "refused save installs nothing");

    // Slot progress carrying the previous generation's exact
    // snapshot still installs.
    save_restart_state(&path, &restart_with(9, 1, 100, 0, GENESIS_HASH))
        .expect("slot progress past previous generation");
    assert_eq!(load_restart_state(&path).unwrap().slot, 9);
    assert_eq!(
        load_restart_state(&previous_generation_path(&path))
            .unwrap()
            .slot,
        1,
        "previous generation preserved"
    );
}

#[test]
fn anchor_save_pruned_bump_cannot_launder_folded_snapshot_fork() {
    let dir = TempDir::new("anchor-pruned-fork");
    let path = dir.0.join("anchor.bin");
    let folded = snapshot_with(1, 100, vec![tx_id(1)]);
    let a1 = AnchorProof::bound_to(1, [9; 32], &folded);
    save_anchor(&path, &a1).unwrap();

    // Pruned-count bump, same next_seq, different folded
    // snapshot: re-anchoring the retained journal to forked
    // state, not compaction progress.
    let fork = AnchorProof::bound_to(2, [8; 32], &snapshot_with(1, 999, vec![tx_id(1)]));
    let err = save_anchor(&path, &fork).expect_err("pruned-bumped anchor fork refused");
    assert!(err.contains("same next_seq"), "unexpected: {err}");
    // Downgrading a bound anchor to a legacy unbound one at the
    // same next_seq (pruned bumped) is refused too: the seen-set
    // / snapshot binding must not silently drop.
    let downgrade = AnchorProof::new(2, [8; 32], folded.state_root(), 1);
    assert!(
        save_anchor(&path, &downgrade).is_err(),
        "bound-to-legacy anchor downgrade refused"
    );
    assert_eq!(load_anchor(&path).unwrap(), a1, "anchor untouched");

    // Folding a rejected batch: pruned grows, folded snapshot
    // identical, next_seq unchanged -- legitimate compaction.
    let a2 = AnchorProof::bound_to(2, [8; 32], &folded);
    save_anchor(&path, &a2).expect("fold rejected batch, identical snapshot");
    // Sequence progress may bind a different folded snapshot.
    let a3 = AnchorProof::bound_to(3, [7; 32], &snapshot_with(2, 999, vec![tx_id(1)]));
    save_anchor(&path, &a3).expect("next_seq progress with new snapshot");
    assert_eq!(load_anchor(&path).unwrap(), a3);
}

#[test]
fn anchor_save_pruned_bump_cannot_fork_previous_generation() {
    let dir = TempDir::new("anchor-pruned-fork-prev");
    let path = dir.0.join("anchor.bin");
    let a1 = AnchorProof::bound_to(1, [9; 32], &snapshot_with(1, 100, vec![tx_id(1)]));
    let a2 = AnchorProof::bound_to(2, [8; 32], &snapshot_with(2, 200, vec![tx_id(1)]));
    save_anchor(&path, &a1).unwrap();
    save_anchor(&path, &a2).unwrap();
    // Previous generation is a1. Deleting the primary must not
    // let a pruned-bumped fork of a1's next_seq install beside it.
    std::fs::remove_file(&path).unwrap();
    let fork = AnchorProof::bound_to(5, [6; 32], &snapshot_with(1, 999, vec![tx_id(1)]));
    let err = save_anchor(&path, &fork).expect_err("fork of previous anchor refused");
    assert!(err.contains("previous generation"), "unexpected: {err}");
    assert!(!path.exists(), "refused save installs nothing");

    // Genuine progress past the previous generation installs.
    save_anchor(&path, &a2).expect("restore progress past previous");
    assert_eq!(load_anchor(&path).unwrap(), a2);
}

#[test]
fn verify_chain_rejects_sequence_discontinuity_like_the_parser() {
    // Hash-valid gap: record 0 consumes at most seq 0..=1,
    // record 1 starts at 5. The file parser refuses this; the
    // in-memory verifier must not bless it.
    let first = record(0, GENESIS_HASH, &[vec![1]]);
    let second = record(5, first.record_hash, &[vec![2]]);
    let records = vec![first.clone(), second];
    let err = verify_chain(&records, GENESIS_HASH).expect_err("seq gap refused");
    assert!(err.contains("sequence discontinuity"), "unexpected: {err}");
    assert!(
        parse_retained_journal(&encode_retained_journal(&records), GENESIS_HASH).is_err(),
        "parser and verifier agree"
    );

    // Backwards sequence.
    let first = record(10, GENESIS_HASH, &[vec![1], vec![2]]);
    let second = record(9, first.record_hash, &[vec![3]]);
    assert!(verify_chain(&[first, second], GENESIS_HASH).is_err());

    // Sequence-space overflow in a single record.
    let overflow = record(u64::MAX, GENESIS_HASH, &[vec![1]]);
    let err = verify_chain(&[overflow], GENESIS_HASH).expect_err("overflow refused");
    assert!(err.contains("overflows"), "unexpected: {err}");

    // Legitimate rejected-transaction ranges still verify: a
    // batch whose transactions were all rejected leaves the
    // sequence unchanged, partial acceptance lands in range.
    let a = record(77, GENESIS_HASH, &[vec![1], vec![2]]);
    let b = record(77, a.record_hash, &[vec![3]]);
    let c = record(78, b.record_hash, &[vec![4]]);
    verify_chain(&[a, b, c], GENESIS_HASH).expect("rejected-range chain verifies");
}

#[test]
fn anchor_binding_requires_retained_journal_to_continue_snapshot() {
    let snapshot = snapshot_with(10, 100, vec![tx_id(1)]);
    let anchor = AnchorProof::bound_to(1, [9; 32], &snapshot);

    // Retained suffix starting past the folded snapshot's
    // next_seq: hash chain links to the anchor, but a batch is
    // missing between snapshot and journal.
    let gap = record(11, [9; 32], &[vec![1]]);
    let err = verify_anchor_binding(&snapshot, &anchor, &[gap])
        .expect_err("retained journal not continuing snapshot refused");
    assert!(err.contains("next_seq"), "unexpected: {err}");

    // Retained suffix starting behind the snapshot (already
    // folded batch presented again).
    let behind = record(9, [9; 32], &[vec![1]]);
    assert!(verify_anchor_binding(&snapshot, &anchor, &[behind]).is_err());

    // Exact continuation, and the empty retained journal, bind.
    let exact = record(10, [9; 32], &[vec![1]]);
    verify_anchor_binding(&snapshot, &anchor, &[exact]).expect("exact continuation binds");
    verify_anchor_binding(&snapshot, &anchor, &[]).expect("empty retained binds");
}

#[test]
fn restart_journal_binding_rejects_spliced_or_corrupt_journal() {
    // Sequence gap with matching count/head: count+head alone
    // used to "pair" this journal with the restart state.
    let first = record(0, GENESIS_HASH, &[vec![1]]);
    let second = record(5, first.record_hash, &[vec![2]]);
    let restart = restart_with(1, 0, 100, 2, second.record_hash);
    let err = verify_restart_journal_binding(&restart, &[first.clone(), second])
        .expect_err("discontinuous journal does not pair");
    assert!(err.contains("sequence"), "unexpected: {err}");

    // First record does not continue the snapshot's next_seq.
    let shifted = record(3, GENESIS_HASH, &[vec![1]]);
    let restart = restart_with(1, 0, 100, 1, shifted.record_hash);
    assert!(verify_restart_journal_binding(&restart, &[shifted]).is_err());

    // Corrupt record contents under a matching stored head:
    // the record hash no longer recomputes.
    let mut corrupt = record(0, GENESIS_HASH, &[vec![1]]);
    let restart = restart_with(1, 0, 100, 1, corrupt.record_hash);
    corrupt.wire_txs = vec![vec![9]];
    let err = verify_restart_journal_binding(&restart, &[corrupt])
        .expect_err("corrupt record does not pair");
    assert!(err.contains("hash"), "unexpected: {err}");

    // Chain break between records (second record spliced from
    // another journal, hashes recomputed, head matching).
    let first = record(0, GENESIS_HASH, &[vec![1]]);
    let spliced = record(1, [0x77; 32], &[vec![2]]);
    let restart = restart_with(1, 0, 100, 2, spliced.record_hash);
    assert!(verify_restart_journal_binding(&restart, &[first, spliced]).is_err());

    // The genuine journal pairs.
    let first = record(0, GENESIS_HASH, &[vec![1]]);
    let second = record(1, first.record_hash, &[vec![2]]);
    let restart = restart_with(1, 0, 100, 2, second.record_hash);
    verify_restart_journal_binding(&restart, &[first, second]).expect("genuine journal pairs");
}

#[test]
fn manifest_same_final_seq_root_fork_refused_even_when_prev_linked() {
    let folded = snapshot_with(1, 100, vec![tx_id(1)]);
    let high = CompactionManifest {
        genesis_hash: [0xA1; 32],
        anchor: AnchorProof::bound_to(1, [9; 32], &folded),
        retained_records: 1,
        retained_head: [8; 32],
        final_root: [0xB1; 32],
        final_next_seq: 1,
        prev_manifest_hash: GENESIS_HASH,
    };
    // Descends from high-water (prev-linked), total records
    // grow, but final_next_seq is unchanged while the final
    // root differs: a fork branch, not compaction progress.
    let fork = CompactionManifest {
        genesis_hash: [0xA1; 32],
        anchor: AnchorProof::bound_to(2, [7; 32], &folded),
        retained_records: 1,
        retained_head: [6; 32],
        final_root: [0xB2; 32],
        final_next_seq: 1,
        prev_manifest_hash: high.manifest_hash(),
    };
    let err = check_compaction_manifest_not_rolled_back(&high, &fork)
        .expect_err("prev-linked same-seq root fork refused");
    assert!(err.contains("fork"), "unexpected: {err}");

    // The signed chain refuses the same shape.
    let seed = hash_domain(b"cont2-15 operator seed fixture", &[b"not a real key"]);
    let signed_high = sign_compaction_manifest(&seed, high).unwrap();
    let signed_fork = sign_compaction_manifest(&seed, fork).unwrap();
    let trust = PinnedSigner::new(signed_high.signer).unwrap();
    assert!(
        verify_compaction_manifest_chain(&trust, &[signed_high, signed_fork]).is_err(),
        "manifest chain refuses same-seq root fork"
    );

    // Legitimate direct compaction successor: the retained
    // record is folded, total/final_next_seq/final_root/head
    // unchanged, prev-linked. Still passes both gates.
    let successor = CompactionManifest {
        genesis_hash: [0xA1; 32],
        anchor: AnchorProof::bound_to(2, [8; 32], &folded),
        retained_records: 0,
        retained_head: [8; 32],
        final_root: [0xB1; 32],
        final_next_seq: 1,
        prev_manifest_hash: high.manifest_hash(),
    };
    check_compaction_manifest_not_rolled_back(&high, &successor)
        .expect("direct compaction successor passes");
    let signed_successor = sign_compaction_manifest(&seed, successor).unwrap();
    let tip = verify_compaction_manifest_chain(&trust, &[signed_high, signed_successor])
        .expect("successor chain verifies");
    assert_eq!(tip.anchor.pruned_count, 2);
}

#[test]
fn retained_append_paths_still_append_and_verify() {
    // Normal-path regression for the path-identity proofs added
    // to both retained append forms: appends land at the journal
    // path and the resulting journal verifies against the anchor.
    let dir = TempDir::new("retained-append");
    let journal_path = dir.0.join("journal.bin");
    std::fs::write(&journal_path, []).unwrap();
    let snapshot = snapshot_with(0, 100, Vec::new());
    let anchor = AnchorProof::genesis(&snapshot);

    append_retained_batch(&journal_path, &anchor, 0, &[vec![1]], [0x42; 32])
        .expect("stateless retained append");
    let mut journal = RetainedJournal::open(&journal_path, &anchor).expect("open retained");
    journal
        .append_batch(1, &[vec![2]], [0x43; 32])
        .expect("handle retained append");
    assert!(!journal.is_poisoned());
    drop(journal);

    let records = read_retained_journal(&journal_path, &anchor).expect("retained verifies");
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].seq_start, 1);
    verify_anchor_binding(&snapshot, &anchor, &records).expect("binding verifies");
}
