//! Persistence auth/TOCTOU/crash regressions.
//!
//! Fixed here: hash-valid but sequence-discontinuous journals
//! (gap/overlap/backwards `seq_start`, sequence-space overflow)
//! read and opened cleanly and were extended by appends,
//! bricking replay instead of refusing at open / ending the
//! salvage prefix at the break; `append_batch_with_next_seq`
//! accepted a `u64::MAX` sequence range that parsing must
//! refuse; restart saves compared only journal record count,
//! so a higher-slot candidate re-paired the snapshot with a
//! forked journal (same count, foreign head -- or grown count,
//! same head) over either generation; installs/appends/
//! truncations reported success without re-proving the path
//! still named the inode they wrote (path swap during the
//! operation = silent loss); a lookup table containing the
//! System Program id (all-zero address, a legitimate entry)
//! made restart state unencodable; checkpoint-chain
//! verification had no genesis-pinned form, so a foreign-genesis
//! chain under the same operator key verified for a caller that
//! forgot to compare the tip genesis.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::hash::hash_domain;
use shc_core::persist::{
    Checkpoint, GENESIS_HASH, Journal, PinnedSigner, RestartState, Snapshot, decode_restart_state,
    encode_restart_state, load_restart_state, load_snapshot, pipeline_from_restart,
    previous_generation_path, read_journal, salvage_journal, save_restart_state, save_snapshot,
    sign_checkpoint, truncate_journal_to_valid, validate_restart_state, verify_checkpoint_chain,
    verify_checkpoint_chain_pinned,
};
use shc_core::state::{AccountState, State};
use shc_core::system_program::RentParams;
use shc_core::types::{account_id, tx_id};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("shc-cont16-{}-{unique}-{tag}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn snapshot_with(next_seq: u64, seen: Vec<[u8; 32]>) -> Snapshot {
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

fn restart_with(
    slot: u64,
    next_seq: u64,
    journal_records: u64,
    journal_head: [u8; 32],
) -> RestartState {
    RestartState {
        snapshot: snapshot_with(next_seq, vec![tx_id(1)]),
        lookup_tables: BTreeMap::new(),
        blockhash_queue: None,
        rent_params: RentParams::CLASSIC,
        slot,
        journal_head,
        journal_records,
    }
}

/// One hash-valid journal record, exactly as the format defines
/// it, so tests can build journals no honest append path would
/// produce (discontinuous seq, overflow) with correct hashes.
fn record_bytes(seq_start: u64, prev_hash: [u8; 32], txs: &[Vec<u8>]) -> (Vec<u8>, [u8; 32]) {
    let mut payload = Vec::new();
    payload.extend_from_slice(&seq_start.to_le_bytes());
    payload.extend_from_slice(&prev_hash);
    payload.extend_from_slice(&[0x42; 32]); // expected_root
    payload.extend_from_slice(&(txs.len() as u64).to_le_bytes());
    for tx in txs {
        payload.extend_from_slice(&(tx.len() as u64).to_le_bytes());
        payload.extend_from_slice(tx);
    }
    let record_hash = hash_domain(b"shc/journal-record/v1", &[&payload]);
    let mut out = Vec::new();
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&record_hash);
    (out, record_hash)
}

#[test]
fn sequence_discontinuous_journal_refused_at_read_open_and_salvage() {
    let dir = TempDir::new("seq-gap");
    let path = dir.0.join("journal.bin");
    // Record 0 consumes at most seq 0..=1; record 1 starts at 5.
    let (first, hash_a) = record_bytes(0, GENESIS_HASH, &[vec![1]]);
    let (second, _) = record_bytes(5, hash_a, &[vec![2]]);
    let mut bytes = first.clone();
    bytes.extend_from_slice(&second);
    std::fs::write(&path, &bytes).unwrap();

    let err = read_journal(&path).expect_err("gap must not read as valid history");
    assert!(err.contains("sequence discontinuity"), "unexpected: {err}");
    assert!(
        Journal::open(&path).is_err(),
        "open must refuse to extend discontinuous history"
    );

    // Salvage ends the verified prefix at the break; truncation
    // preserves the dropped record and the journal is then
    // appendable at the true next sequence.
    let salvage = salvage_journal(&path).unwrap();
    assert_eq!(salvage.records.len(), 1);
    assert_eq!(salvage.valid_bytes, first.len() as u64);
    assert_eq!(salvage.dropped_bytes, second.len() as u64);
    assert!(
        salvage
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("sequence discontinuity")),
        "salvage reason: {:?}",
        salvage.reason
    );
    let truncation = truncate_journal_to_valid(&path).unwrap();
    assert_eq!(truncation.kept_records, 1);
    assert!(truncation.backup_path.is_some_and(|p| p.exists()));
    assert_eq!(read_journal(&path).unwrap().len(), 1);
    let mut journal = Journal::open(&path).unwrap();
    journal.append_batch(1, &[vec![3]], [0x43; 32]).unwrap();
    drop(journal);
    assert_eq!(read_journal(&path).unwrap().len(), 2);
}

#[test]
fn sequence_backwards_and_overlap_refused_rejected_range_accepted() {
    let dir = TempDir::new("seq-range");
    let path = dir.0.join("journal.bin");

    // Backwards: 10 (2 txs, next in 10..=12) then 9.
    let (first, hash_a) = record_bytes(10, GENESIS_HASH, &[vec![1], vec![2]]);
    let (second, _) = record_bytes(9, hash_a, &[vec![3]]);
    std::fs::write(&path, [first.clone(), second].concat()).unwrap();
    let err = read_journal(&path).expect_err("backwards seq refused");
    assert!(err.contains("sequence discontinuity"), "unexpected: {err}");

    // Overlap past the range: 10 (2 txs) then 13 skips a seq no
    // accepted transaction could have consumed.
    let (second, _) = record_bytes(13, hash_a, &[vec![3]]);
    std::fs::write(&path, [first, second].concat()).unwrap();
    assert!(read_journal(&path).is_err(), "seq gap past range refused");

    // Legitimate rejected-transaction ranges: first seq is
    // unconstrained (snapshot pairing binds it), a batch whose
    // transactions were all rejected leaves seq unchanged, and
    // partial acceptance lands inside the range.
    let (a, hash_a) = record_bytes(77, GENESIS_HASH, &[vec![1], vec![2]]);
    let (b, hash_b) = record_bytes(77, hash_a, &[vec![3]]); // all rejected
    let (c, _) = record_bytes(78, hash_b, &[vec![4]]); // one accepted
    std::fs::write(&path, [a, b, c].concat()).unwrap();
    let records = read_journal(&path).expect("rejected-range journal is valid");
    assert_eq!(records.len(), 3);
    assert_eq!(records[2].seq_start, 78);
}

#[test]
fn sequence_overflow_record_and_append_refused_without_bricking() {
    let dir = TempDir::new("seq-overflow");
    let path = dir.0.join("journal.bin");
    let (record, _) = record_bytes(u64::MAX, GENESIS_HASH, &[vec![1]]);
    std::fs::write(&path, &record).unwrap();
    let err = read_journal(&path).expect_err("overflow record refused");
    assert!(err.contains("overflows"), "unexpected: {err}");
    assert!(Journal::open(&path).is_err());

    // The append path must not write such a record either, even
    // when the caller reports every transaction rejected.
    std::fs::remove_file(&path).unwrap();
    let mut journal = Journal::open(&path).unwrap();
    let err = journal
        .append_batch_with_next_seq(u64::MAX, u64::MAX, &[vec![1]], [0x42; 32])
        .expect_err("overflow append refused");
    assert!(err.contains("overflows"), "unexpected: {err}");
    assert!(!journal.is_poisoned(), "bounds refusal must not poison");
    assert_eq!(journal.record_count(), 0);
    journal.append_batch(0, &[vec![1]], [0x42; 32]).unwrap();
    drop(journal);
    assert_eq!(read_journal(&path).unwrap().len(), 1);
}

#[test]
fn restart_save_refuses_journal_pairing_fork_despite_slot_progress() {
    let dir = TempDir::new("restart-journal-fork");
    let path = dir.0.join("restart.bin");
    save_restart_state(&path, &restart_with(1, 1, 1, [9; 32])).unwrap();

    // Same record count, foreign head, higher slot/seq: a forked
    // journal pairing, not progress.
    let err = save_restart_state(&path, &restart_with(2, 2, 1, [8; 32]))
        .expect_err("same-count foreign head refused");
    assert!(err.to_string().contains("journal pairing forks"), "{err}");
    // Grown count, same head: a hash chain head cannot stay put.
    let err = save_restart_state(&path, &restart_with(2, 2, 2, [9; 32]))
        .expect_err("grown-count same head refused");
    assert!(err.to_string().contains("journal pairing forks"), "{err}");
    // Existing state untouched by both refusals.
    let loaded = load_restart_state(&path).unwrap();
    assert_eq!((loaded.slot, loaded.journal_records), (1, 1));
    assert_eq!(loaded.journal_head, [9; 32]);

    // Unchanged pairing with slot progress, then genuine journal
    // growth with a new head, both install.
    save_restart_state(&path, &restart_with(2, 1, 1, [9; 32]))
        .expect("same pairing, slot progress");
    save_restart_state(&path, &restart_with(3, 2, 2, [7; 32]))
        .expect("journal growth with new head");
    let loaded = load_restart_state(&path).unwrap();
    assert_eq!((loaded.slot, loaded.journal_records), (3, 2));
    assert_eq!(loaded.journal_head, [7; 32]);
}

#[test]
fn restart_save_refuses_journal_pairing_fork_against_previous_generation() {
    let dir = TempDir::new("restart-journal-fork-prev");
    let path = dir.0.join("restart.bin");
    save_restart_state(&path, &restart_with(1, 1, 1, [9; 32])).unwrap();
    save_restart_state(&path, &restart_with(2, 2, 2, [7; 32])).unwrap();
    // Previous generation is now the slot-1 / 1-record / head-9
    // state. Deleting the primary must not let a fork of that
    // pairing install beside it.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        load_restart_state(&previous_generation_path(&path))
            .unwrap()
            .journal_head,
        [9; 32]
    );
    let err = save_restart_state(&path, &restart_with(3, 3, 1, [8; 32]))
        .expect_err("fork against previous generation refused");
    assert!(err.to_string().contains("previous generation"), "{err}");
    let err = save_restart_state(&path, &restart_with(3, 3, 2, [9; 32]))
        .expect_err("grown-count same head against previous refused");
    assert!(err.to_string().contains("previous generation"), "{err}");
    assert!(!path.exists(), "refused saves install nothing");

    // Genuine progress past the previous generation installs.
    save_restart_state(&path, &restart_with(3, 3, 2, [7; 32])).unwrap();
    assert_eq!(load_restart_state(&path).unwrap().slot, 3);
}

#[test]
fn lookup_table_may_contain_system_program_address() {
    let mut restart = restart_with(1, 1, 0, GENESIS_HASH);
    restart
        .lookup_tables
        .insert(account_id(5), vec![[0; 32], account_id(2)]);
    validate_restart_state(&restart).expect("system program entry is valid");
    let bytes = encode_restart_state(&restart).expect("encodes");
    let decoded = decode_restart_state(&bytes).expect("decodes");
    assert_eq!(
        decoded.lookup_tables[&account_id(5)],
        vec![[0; 32], account_id(2)]
    );
    let pipeline = pipeline_from_restart(decoded).expect("restores");
    assert_eq!(pipeline.next_seq(), 1);

    // Save/load through disk as well (crash-recovery path).
    let dir = TempDir::new("lookup-zero");
    let path = dir.0.join("restart.bin");
    save_restart_state(&path, &restart).unwrap();
    assert_eq!(
        load_restart_state(&path).unwrap().lookup_tables[&account_id(5)][0],
        [0; 32]
    );

    // A duplicate entry -- including a second zero -- and a zero
    // table id are still refused.
    let mut duplicate = restart.clone();
    duplicate
        .lookup_tables
        .insert(account_id(6), vec![[0; 32], [0; 32]]);
    assert!(validate_restart_state(&duplicate).is_err());
    let mut zero_table = restart;
    zero_table
        .lookup_tables
        .insert([0; 32], vec![account_id(2)]);
    assert!(validate_restart_state(&zero_table).is_err());
}

#[test]
fn checkpoint_chain_pinned_binds_genesis() {
    let seed = hash_domain(b"cont16 operator seed fixture", &[b"not a real key"]);
    let genesis = [0xA1; 32];
    let checkpoint = |slot: u64, prev: [u8; 32]| Checkpoint {
        genesis_hash: genesis,
        slot,
        state_root: [0xB1; 32],
        snapshot_hash: [0xB2; 32],
        config_hash: [0xB3; 32],
        seen_hash: [0xB4; 32],
        next_seq: slot,
        journal_head: GENESIS_HASH,
        journal_records: 0,
        prev_checkpoint_hash: prev,
    };
    let first = sign_checkpoint(&seed, checkpoint(1, GENESIS_HASH)).unwrap();
    let second = sign_checkpoint(&seed, checkpoint(2, first.checkpoint.checkpoint_hash())).unwrap();
    let anchor = PinnedSigner::new(first.signer).unwrap();
    let chain = [first, second];

    // Unpinned verification proves internal consistency only.
    assert_eq!(verify_checkpoint_chain(&anchor, &chain).unwrap().slot, 2);
    // Pinned form accepts the operator's genesis, refuses a
    // foreign one and a zero pin.
    assert_eq!(
        verify_checkpoint_chain_pinned(&anchor, &chain, genesis)
            .unwrap()
            .slot,
        2
    );
    let err = verify_checkpoint_chain_pinned(&anchor, &chain, [0xA2; 32])
        .expect_err("foreign genesis refused");
    assert!(err.contains("genesis"), "unexpected: {err}");
    assert!(verify_checkpoint_chain_pinned(&anchor, &chain, [0; 32]).is_err());
}

#[test]
fn crash_recovery_roundtrip_still_proves_installed_state() {
    // Exercises the post-write path-identity proofs on the
    // normal (unswapped) path: snapshot install, journal
    // appends, torn-tail truncation, and continued appends all
    // report success only for state proven at the path.
    let dir = TempDir::new("crash-roundtrip");
    let snapshot_path = dir.0.join("snapshot.bin");
    let journal_path = dir.0.join("journal.bin");
    save_snapshot(&snapshot_path, &snapshot_with(0, Vec::new())).unwrap();
    assert_eq!(load_snapshot(&snapshot_path).unwrap().next_seq, 0);

    let mut journal = Journal::open(&journal_path).unwrap();
    journal.append_batch(0, &[vec![1]], [0x42; 32]).unwrap();
    journal.append_batch(1, &[vec![2]], [0x43; 32]).unwrap();
    drop(journal);

    // Torn tail from a crash mid-append.
    let mut bytes = std::fs::read(&journal_path).unwrap();
    bytes.extend_from_slice(&[0xFF; 13]);
    std::fs::write(&journal_path, &bytes).unwrap();
    assert!(read_journal(&journal_path).is_err());
    let truncation = truncate_journal_to_valid(&journal_path).unwrap();
    assert_eq!(truncation.kept_records, 2);
    assert_eq!(truncation.dropped_bytes, 13);

    let mut journal = Journal::open(&journal_path).unwrap();
    journal.append_batch(2, &[vec![3]], [0x44; 32]).unwrap();
    drop(journal);
    let records = read_journal(&journal_path).unwrap();
    assert_eq!(records.len(), 3);
    assert_eq!(records[2].seq_start, 2);
}
