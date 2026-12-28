//! Snapshot/Bank/AccountsDB root-match, resume,
//! and tamper fixes.
//!
//! Regressions pinned here:
//! * Bank manifest rows' `data_len` is bound into the state root:
//!   swapping two rows' lengths (same total/root/bank hash before
//!   the fix) no longer passes trusted-bank-hash verification or
//!   restore.
//! * `set_root_verified` proves stored root/bank hash match the
//!   AccountsDB index before irreversible pruning.
//! * Bootstrap bytes-held completion requires the manifest
//!   `content_hash` to derive from chunk hashes + state root +
//!   geometry: a root/account-count-tampered manifest copy keeping
//!   the original content hash (hence original resume identity)
//!   cannot verify attacker bytes or advance the high-water mark,
//!   even with honest resume claims merged in.
//! * Sync: forged empty manifests are refused at receiver
//!   creation (empty root/content must derive); pinned resume can
//!   pin the shard assignment as well as the manifest; shard
//!   assembly root-matches and coverage bytes are exact after
//!   resume.

use shc_core::bank_accounts::{Account, BankConfig, BankError, BankForks, BankHasher, Hash32};
use shc_core::persist::Sha256DomainHasher;
use shc_core::snapshot_bootstrap::{
    BootstrapError, BootstrapMachine, BootstrapManifest, ChunkLedger, GenesisObservation,
    GenesisPin, MANIFEST_VERSION, ObservationSource, Phase, SnapshotKind, derive_chunk_hash,
};
use shc_core::snapshot_sync::{
    InMemoryTransport, ShardAssignment, SnapshotReceiver, SnapshotSource, SyncError,
    sync_until_complete,
};

// --- bank hasher (deterministic, binds domain + every part) ---
struct TestHasher;
impl BankHasher for TestHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> Hash32 {
        let mut out = [0u8; 32];
        for lane in 0..4u64 {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325 ^ lane.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut mix = |bytes: &[u8]| {
                for &byte in bytes {
                    hash ^= byte as u64;
                    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                }
            };
            mix(&(domain.len() as u64).to_le_bytes());
            mix(domain);
            for part in parts {
                mix(&(part.len() as u64).to_le_bytes());
                mix(part);
            }
            out[lane as usize * 8..lane as usize * 8 + 8].copy_from_slice(&hash.to_le_bytes());
        }
        out
    }
}
const H: TestHasher = TestHasher;

fn id(seed: u8) -> [u8; 32] {
    [seed; 32]
}
fn bank_config() -> BankConfig {
    BankConfig {
        max_banks: 64,
        max_root_distance_slots: 1_000,
        max_accounts: 1_000,
        max_total_data_bytes: 1_000_000,
        slots_per_epoch: 10,
        ..BankConfig::default()
    }
}
fn acct(lamports: u64, data_len: usize, fill: u8) -> Account {
    let mut account = Account::system(lamports);
    account.data = vec![fill; data_len];
    account
}

#[test]
fn bank_data_len_swap_fails_trusted_verify_and_restore() {
    let forks = BankForks::genesis(
        bank_config(),
        0,
        vec![
            (id(1), acct(5_000_000, 10, 7)),
            (id(2), acct(5_000_000, 100, 9)),
        ],
        &H,
    )
    .unwrap();
    let manifest = forks.snapshot_manifest(0, &H).unwrap();
    assert_eq!(manifest.accounts[0].data_len, 10);
    assert_eq!(manifest.accounts[1].data_len, 100);
    let data: Vec<([u8; 32], Vec<u8>)> = forks
        .live_accounts(0)
        .unwrap()
        .into_iter()
        .map(|(account_id, _, account)| (account_id, account.data.clone()))
        .collect();

    // Tamper: swap per-row lengths. Total, ids, lamports, owners,
    // data hashes unchanged — before this kept the same root
    // and bank hash and passed trusted verification.
    let mut tampered = manifest.clone();
    tampered.accounts[0].data_len = 100;
    tampered.accounts[1].data_len = 10;
    assert_eq!(tampered.total_data_bytes, manifest.total_data_bytes);
    assert_ne!(
        tampered.recomputed_state_root(&H),
        tampered.state_root,
        "swapped data_len must change the recomputed root"
    );
    assert_eq!(
        tampered.verify_against_trusted_bank_hash(&H, &manifest.bank_hash),
        Err(BankError::ManifestInvalid("state root mismatch"))
    );
    assert!(
        BankForks::restore_from_snapshot(
            bank_config(),
            &tampered,
            data.clone(),
            &manifest.bank_hash,
            &H,
        )
        .is_err(),
        "length-swapped manifest must not restore under the trusted hash"
    );

    // Honest manifest still restores root-exact and resumes writes.
    let mut restored =
        BankForks::restore_from_snapshot(bank_config(), &manifest, data, &manifest.bank_hash, &H)
            .unwrap();
    assert_eq!(restored.root_slot(), 0);
    assert_eq!(restored.state_root(0, &H).unwrap(), manifest.state_root);
    assert_eq!(restored.snapshot_manifest(0, &H).unwrap(), manifest);
    restored.new_bank(1, 0).unwrap();
    let version = restored.account_version(1, &id(1)).unwrap();
    restored
        .write_account(1, id(1), Some(acct(4_999_999, 10, 7)), version)
        .unwrap();
    restored.freeze_bank(1, &H).unwrap();
    assert_ne!(
        restored.bank(1).unwrap().state_root.unwrap(),
        manifest.state_root
    );
}

#[test]
fn bank_set_root_verified_gates_pruning_on_root_match() {
    let mut forks =
        BankForks::genesis(bank_config(), 0, vec![(id(1), acct(5_000_000, 10, 7))], &H).unwrap();
    forks.new_bank(10, 0).unwrap();
    let version = forks.account_version(10, &id(1)).unwrap();
    forks
        .write_account(10, id(1), Some(acct(4_000_000, 10, 7)), version)
        .unwrap();

    // Open bank: refused, nothing pruned/rooted.
    assert!(forks.set_root_verified(10, &H).is_err());
    assert_eq!(forks.root_slot(), 0);
    assert_eq!(forks.bank_slots(), vec![0, 10]);

    let bank_hash = forks.freeze_bank(10, &H).unwrap();
    let root = forks.bank(10).unwrap().state_root.unwrap();
    forks.new_bank(11, 10).unwrap(); // open descendant survives rooting
    let report = forks.set_root_verified(10, &H).unwrap();
    assert_eq!(report.old_root, 0);
    assert_eq!(report.new_root, 10);
    assert_eq!(report.live_at_root, 1);
    assert_eq!(forks.root_slot(), 10);
    assert_eq!(forks.bank(10).unwrap().bank_hash, Some(bank_hash));
    assert_eq!(forks.state_root(10, &H).unwrap(), root);
    // Descendant still sees rooted state exactly.
    assert_eq!(
        forks.get_account(11, &id(1)).unwrap().unwrap().1.lamports,
        4_000_000
    );
    // Non-advancing root refused without mutation.
    assert_eq!(
        forks.set_root_verified(10, &H),
        Err(BankError::RootNotAdvancing {
            slot: 10,
            root_slot: 10
        })
    );
    assert_eq!(forks.root_slot(), 10);
}

// --- bootstrap helpers ---
const SLOTS_PER_EPOCH: u64 = 100;
fn hash(seed: u8) -> [u8; 32] {
    let mut value = [seed; 32];
    value[0] = seed.wrapping_add(1);
    value
}
fn genesis() -> [u8; 32] {
    hash(0xA1)
}
fn payload(len: usize, mul: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| ((i * mul + 7) % 251) as u8)
        .collect()
}
fn manifest_over(
    slot: u64,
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
        state_root,
        account_count: 3,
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
    manifest
}
fn machine_at_genesis(head_slot: u64) -> BootstrapMachine {
    let mut machine = BootstrapMachine::new(GenesisPin {
        genesis_hash: genesis(),
        shred_version: Some(42),
        slots_per_epoch: SLOTS_PER_EPOCH,
    })
    .unwrap();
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

/// Recompute chunk hashes for a tampered manifest over the same
/// bytes, keeping the honest content hash (same resume identity).
fn retamper_chunk_hashes(manifest: &mut BootstrapManifest, bytes: &[u8]) {
    for index in 0..manifest.chunk_count() {
        manifest.chunk_hashes[index as usize] = derive_chunk_hash(
            &Sha256DomainHasher,
            manifest,
            index,
            chunk_slice(manifest, index, bytes),
        )
        .unwrap();
    }
}

#[test]
fn bootstrap_root_tampered_manifest_same_identity_cannot_verify_bytes_or_resume() {
    let bytes = payload(250, 31);
    let honest = manifest_over(100, &bytes, 64, hash(0x51));

    // Honest control: bytes verify, snapshot-verified, high-water set.
    let mut machine = machine_at_genesis(150);
    machine.begin_snapshot(vec![honest.clone()]).unwrap();
    machine
        .accept_chunk_bytes(0, chunk_slice(&honest, 0, &bytes), &Sha256DomainHasher)
        .unwrap();
    let resume = machine.current_ledger().unwrap().export_resume();
    for index in 1..honest.chunk_count() {
        machine
            .accept_chunk_bytes(
                index,
                chunk_slice(&honest, index, &bytes),
                &Sha256DomainHasher,
            )
            .unwrap();
    }
    assert!(matches!(
        machine.phase(),
        Phase::SnapshotVerified { slot: 100, .. }
    ));
    assert!(machine.high_water().is_some());

    // Tamper variants keeping honest content_hash => same identity,
    // so resume claims merge; bytes must still be refused.
    for tamper in ["root", "account_count"] {
        let mut forged = honest.clone();
        match tamper {
            "root" => forged.state_root = hash(0x99),
            _ => forged.account_count = 4,
        }
        retamper_chunk_hashes(&mut forged, &bytes);
        assert_eq!(
            forged.identity(),
            honest.identity(),
            "{tamper}: identity preserved"
        );
        assert_ne!(forged.chunk_hashes, honest.chunk_hashes);

        // Ledger level.
        let mut ledger = ChunkLedger::resume(forged.clone(), resume.clone()).unwrap();
        assert_eq!(ledger.claimed_count(), 1);
        assert_eq!(
            ledger.accept_bytes(0, chunk_slice(&forged, 0, &bytes), &Sha256DomainHasher),
            Err(BootstrapError::ContentHashMismatch),
            "{tamper}: bytes against non-deriving content hash refused"
        );
        assert_eq!(ledger.verified_count(), 0);
        assert_eq!(ledger.held_count(), 0);
        assert!(!ledger.is_content_complete());

        // Machine level: never SnapshotVerified, high-water never set.
        let mut machine = machine_at_genesis(150);
        machine.begin_snapshot(vec![forged.clone()]).unwrap();
        machine.resume_current_stage(resume.clone()).unwrap();
        for index in 0..forged.chunk_count() {
            assert_eq!(
                machine.accept_chunk_bytes(
                    index,
                    chunk_slice(&forged, index, &bytes),
                    &Sha256DomainHasher
                ),
                Err(BootstrapError::ContentHashMismatch),
                "{tamper} chunk {index}"
            );
        }
        assert!(matches!(machine.phase(), Phase::SnapshotSyncing { .. }));
        assert!(!machine.is_observer_ready());
        assert!(machine.high_water().is_none());
        assert!(machine.begin_replay(100, forged.state_root).is_err());
    }
}

// --- sync ---
#[test]
fn sync_forged_empty_and_assignment_pinned_resume() {
    // Honest empty: complete and assembles empty.
    let empty = SnapshotSource::new(Vec::new(), 256).unwrap();
    let receiver = SnapshotReceiver::new(empty.manifest()).unwrap();
    assert!(receiver.is_complete());
    assert_eq!(receiver.assemble().unwrap(), Vec::<u8>::new());
    // Forged empty root/content: refused before a receiver exists,
    // so it can never report complete/snapshot_complete.
    for forge in ["root", "content"] {
        let mut forged = empty.manifest();
        match forge {
            "root" => forged.root_hash = hash(0x78),
            _ => forged.content_hash = hash(0x77),
        }
        assert!(forged.validate().is_err(), "{forge}");
        assert!(SnapshotReceiver::new(forged).is_err(), "{forge}");
        assert!(
            SnapshotReceiver::resume(shc_core::snapshot_sync::PartialState {
                manifest: forged,
                assignment: None,
                chunks: Vec::new(),
                accounting: Default::default(),
            })
            .is_err()
        );
    }

    // Assignment-pinned resume.
    let bytes = payload(10_000, 31);
    let source = SnapshotSource::new(bytes.clone(), 100).unwrap();
    let manifest = source.manifest();
    let assignment = ShardAssignment::new(1, 4).unwrap();
    let mut receiver = SnapshotReceiver::for_shard(manifest, assignment).unwrap();
    for chunk in source.chunks_for_shard(assignment).into_iter().take(10) {
        receiver.accept(chunk).unwrap();
    }
    let partial = receiver.export_partial();

    // Tampered assignment (full-sync or another shard) refused.
    for wrong in [None, Some(ShardAssignment::new(2, 4).unwrap())] {
        let mut tampered = partial.clone();
        tampered.assignment = wrong;
        assert_eq!(
            SnapshotReceiver::resume_with_expected(tampered, manifest, Some(assignment))
                .unwrap_err(),
            SyncError::InvalidPartialState("partial assignment does not match pinned assignment")
        );
    }
    // Correct pin resumes exactly; coverage bytes exact from held chunks.
    let (mut resumed, report) =
        SnapshotReceiver::resume_with_expected(partial, manifest, Some(assignment)).unwrap();
    assert_eq!(report.restored_chunks, 10);
    assert!(report.rejected_indices.is_empty());
    assert_eq!(resumed.coverage().received_bytes, 1_000);
    assert_eq!(resumed.coverage().received_chunks, 10);

    // Finish the shard: assembly root-matches held bytes exactly.
    let mut transport = InMemoryTransport::new(source.clone());
    let reports = sync_until_complete(&mut resumed, &mut transport, 2).unwrap();
    assert!(reports[0].complete);
    let shard = resumed.assemble_shard().unwrap();
    assert_eq!(shard.len(), 25);
    for (index, data) in &shard {
        assert!(assignment.contains(&manifest, *index));
        assert_eq!(
            data.as_slice(),
            &bytes[*index as usize * 100..(*index as usize + 1) * 100]
        );
    }
    assert_eq!(resumed.coverage().received_bytes, 2_500);
    assert!(!resumed.coverage().snapshot_complete);
}
