//! Regression tests.
use shc_core::auth::sign_message;
use shc_core::contribution::{
    BoundAssignment, EpochConfig, RootEvidence, SignedWorkReceipt, WorkReceipt,
    aggregate_epoch_bound, aggregate_epoch_bound_signed, aggregate_epoch_checked,
};
use shc_core::identity_workflow::{ChecklistItem, Cluster, Economics, IdentityWorkflow, KeySet};
use shc_core::key_isolation::{
    GuardConfig, GuardedSigner, IsolationLevel, KeyMetadata, KeyPurpose, SignError, Signer,
};
use shc_core::persist::{
    Checkpoint, GENESIS_HASH, PinnedSigner, load_snapshot, sign_checkpoint, verify_checkpoint_chain,
};
use shc_core::small_operator::Role;
use shc_core::stake_workflow::{
    Authorized, Lockup, StakeAccount, StakeConfig, StakeError, StakeHistory,
};
use std::collections::BTreeMap;

fn key(n: u8) -> [u8; 32] {
    [n; 32]
}
fn cfg() -> StakeConfig {
    StakeConfig {
        min_delegation_lamports: 1_000,
        warmup_cooldown_rate_bps: 2_500,
    }
}
fn stake(id: u8, funding: u64) -> StakeAccount {
    let mut a = StakeAccount::new(key(id), cfg()).unwrap();
    a.initialize(
        10,
        Authorized {
            staker: key(2),
            withdrawer: key(3),
        },
        Lockup::NONE,
        100,
        funding,
    )
    .unwrap();
    a
}

#[test]
fn h1_split_zero_reserve_and_merge_overflow_do_not_mutate() {
    let history = StakeHistory::new();
    let mut a = stake(1, 10_100);
    let mut dest = StakeAccount::new(key(8), cfg()).unwrap();
    let before = a.balance_lamports();
    assert!(
        a.split(10, 0, &key(2), 5_000, &mut dest, 0, &history)
            .is_err()
    );
    assert_eq!(a.balance_lamports(), before, "split error must not debit");
    assert_eq!(dest.balance_lamports(), 0);

    // Merge overflow: balance must not duplicate.
    let mut big = stake(1, u64::MAX - 50);
    let mut src = stake(9, 10_100);
    assert!(matches!(
        big.merge(10, 0, &key(2), &mut src, &history),
        Err(StakeError::Overflow(_))
    ));
    assert_eq!(big.balance_lamports(), u64::MAX - 50);
    assert_eq!(src.balance_lamports(), 10_100, "source intact on error");
}

#[test]
fn h1_event_log_full_and_credit_overflow_do_not_mutate() {
    let mut a = stake(1, 10_100);
    for _ in 0..1023 {
        a.fund(10, 1).unwrap();
    }
    // Ring buffer never bricks the account.
    a.fund(10, 1).unwrap();
    assert!(a.events_dropped() > 0);

    let history = StakeHistory::new();
    let mut b = stake(1, u64::MAX - 50);
    b.delegate(10, &key(2), key(9), &history).unwrap();
    let delegated = b.delegation().unwrap().stake_lamports;
    assert!(b.credit_rewards(10, &key(3), 1_000).is_err());
    assert_eq!(b.delegation().unwrap().stake_lamports, delegated);
    assert_eq!(b.balance_lamports(), u64::MAX - 50);
    // Deactivating delegation cannot take rewards (L9).
    let mut c = stake(1, 10_100);
    c.delegate(10, &key(2), key(9), &history).unwrap();
    c.deactivate(10, &key(2)).unwrap();
    assert!(c.credit_rewards(10, &key(3), 10).is_err());
}

#[test]
fn h2_warm_staker_cannot_be_cold_withdraw_key() {
    let economics = Economics {
        vote_account_rent_lamports: 2_000_000,
        stake_account_rent_lamports: 2_300_000,
        min_delegation_lamports: 1_000_000_000,
        identity_fee_buffer_lamports: 500_000_000,
        commission_percent: 5,
        identity_balance_lamports: 600_000_000,
        delegation_lamports: 2_000_000_000,
        stake_funding_balance_lamports: 3_000_000_000,
    };
    let base = KeySet {
        identity: key(1),
        vote_account: key(2),
        authorized_voter: key(3),
        withdraw_authority: key(4),
        stake_account: key(5),
        stake_staker: key(6),
        stake_withdrawer: key(7),
        voter_equals_identity_acknowledged: false,
    };
    assert!(IdentityWorkflow::new(Cluster::Devnet, base, economics).is_ok());
    for mutate in [
        |k: &mut KeySet| k.stake_staker = k.withdraw_authority,
        |k: &mut KeySet| k.stake_staker = k.stake_withdrawer,
        |k: &mut KeySet| k.authorized_voter = k.stake_account,
        |k: &mut KeySet| k.withdraw_authority = k.stake_withdrawer,
        |k: &mut KeySet| k.stake_staker = k.identity,
    ] {
        let mut ks = base;
        mutate(&mut ks);
        assert!(
            IdentityWorkflow::new(Cluster::Devnet, ks, economics).is_err(),
            "key reuse must be refused"
        );
    }
    // L10: overflowing economics refused, not saturated.
    let mut bad = economics;
    bad.vote_account_rent_lamports = u64::MAX;
    assert!(IdentityWorkflow::new(Cluster::Devnet, base, bad).is_err());
}

#[test]
fn m6_gate_owned_checklist_items_cannot_be_attested() {
    let economics = Economics {
        vote_account_rent_lamports: 2_000_000,
        stake_account_rent_lamports: 2_300_000,
        min_delegation_lamports: 1_000_000_000,
        identity_fee_buffer_lamports: 500_000_000,
        commission_percent: 5,
        identity_balance_lamports: 600_000_000,
        delegation_lamports: 2_000_000_000,
        stake_funding_balance_lamports: 3_000_000_000,
    };
    let ks = KeySet {
        identity: key(1),
        vote_account: key(2),
        authorized_voter: key(3),
        withdraw_authority: key(4),
        stake_account: key(5),
        stake_staker: key(6),
        stake_withdrawer: key(7),
        voter_equals_identity_acknowledged: false,
    };
    let mut wf = IdentityWorkflow::new(Cluster::Devnet, ks, economics).unwrap();
    assert!(
        wf.record_checklist_attestation(ChecklistItem::StakeEffectiveOnChain)
            .is_err()
    );
    assert!(
        wf.record_checklist_attestation(ChecklistItem::OwnerApprovalDevnetJoin)
            .is_err()
    );
    assert!(
        wf.record_checklist_attestation(ChecklistItem::LevelAPeerObserver)
            .is_ok()
    );
}

#[test]
fn m3_symlink_and_fifo_snapshot_refused_without_hanging() {
    let dir = std::env::temp_dir().join(format!("shc-audit3d-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let real = dir.join("real.bin");
    std::fs::write(&real, b"not a snapshot").unwrap();
    let link = dir.join("link.bin");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let err = load_snapshot(&link).unwrap_err();
    assert!(err.contains("not a regular file"), "{err}");
    let fifo = dir.join("fifo.bin");
    let _ = std::fs::remove_file(&fifo);
    std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    let err = load_snapshot(&fifo).unwrap_err();
    assert!(err.contains("not a regular file"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn checkpoint(slot: u64, seen: u8, prev: [u8; 32]) -> Checkpoint {
    Checkpoint {
        genesis_hash: key(0xA1),
        slot,
        state_root: key(0xB1),
        snapshot_hash: key(seen),
        config_hash: key(0xC1),
        seen_hash: key(seen),
        next_seq: 42,
        journal_head: key(0xD1),
        journal_records: 3,
        prev_checkpoint_hash: prev,
    }
}

#[test]
fn m4_chain_seen_prune_at_next_slot_refused_and_zero_seed_refused() {
    let seed = *b"audit3-seed-fixture-0123456789ab";
    let (_, pubkey) = sign_message(&seed, b"anchor");
    let anchor = PinnedSigner::new(pubkey).unwrap();
    let first = sign_checkpoint(&seed, checkpoint(100, 0xE1, GENESIS_HASH)).unwrap();
    // slot+1, same next_seq/root, pruned seen-set: fork/prune.
    let pruned = sign_checkpoint(
        &seed,
        checkpoint(101, 0xE2, first.checkpoint.checkpoint_hash()),
    )
    .unwrap();
    assert!(verify_checkpoint_chain(&anchor, &[first, pruned]).is_err());
    assert!(sign_checkpoint(&[0u8; 32], checkpoint(100, 0xE1, GENESIS_HASH)).is_err());
}

fn receipt(receipt_id: u64, operator_id: u64, work: u8) -> WorkReceipt {
    WorkReceipt {
        receipt_id,
        operator_id,
        epoch: 1,
        role: Role::ReplayVerifier,
        coverage_permille: 50,
        txs_verified: 1_000,
        txs_relayed: 0,
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 3_600,
        work_key: [work; 32],
        root_evidence: Some(RootEvidence {
            hash: [7u8; 32],
            checked_against_canonical_root: true,
        }),
    }
}

#[test]
fn m7_receipt_id_griefing_scoped_per_operator() {
    let config = EpochConfig::new(1, 100, 3);
    // Attacker (op 20) reuses victim's (op 10) receipt_id 1.
    let receipts = [receipt(1, 10, 1), receipt(1, 20, 2)];
    let canonical: BTreeMap<[u8; 32], [u8; 32]> = [([1u8; 32], [7u8; 32]), ([2u8; 32], [7u8; 32])]
        .into_iter()
        .collect();
    let agg = aggregate_epoch_checked(&config, &receipts, &canonical).unwrap();
    assert_eq!(agg.receipts_skipped_invalid, 0);
    assert_eq!(agg.allocated_credit_units, 100);
    let bound = aggregate_epoch_bound(
        &config,
        &receipts,
        &[(10, [1u8; 32], [7u8; 32]), (20, [2u8; 32], [7u8; 32])],
        &[(10, 1_000), (20, 1_000)],
    )
    .unwrap();
    assert_eq!(bound.aggregation.allocated_credit_units, 100);
}

#[test]
fn m7_shared_work_pubkey_fails_closed() {
    let config = EpochConfig::new(1, 100, 3);
    let shared_seed = [42u8; 32];
    let (_, shared_pubkey) = sign_message(&shared_seed, b"x");
    let mk = |operator_id: u64, work: u8| {
        let r = receipt(operator_id, operator_id, work);
        let (signature, _) = sign_message(&shared_seed, &r.signing_bytes());
        SignedWorkReceipt {
            receipt: r,
            signature,
        }
    };
    let assignment = |operator_id: u64, work: u8| BoundAssignment {
        operator_id,
        work_key: [work; 32],
        assigned_root: [7u8; 32],
        role: Role::ReplayVerifier,
        max_coverage_permille: 100,
        max_txs_verified: 10_000,
        max_txs_relayed: 0,
        max_txs_archived: 0,
        max_bytes_served: 0,
        max_duration_secs: 7_200,
    };
    let agg = aggregate_epoch_bound_signed(
        &config,
        &[mk(10, 1), mk(20, 2)],
        &[assignment(10, 1), assignment(20, 2)],
        &[(10, 1_000), (20, 1_000)],
        &[(10, shared_pubkey), (20, shared_pubkey)],
        &shc_core::auth::verify_signature,
    )
    .unwrap();
    assert_eq!(agg.aggregation.allocated_credit_units, 0);
}

struct GarbageSigner {
    metadata: KeyMetadata,
}
impl Signer for GarbageSigner {
    fn metadata(&self) -> &KeyMetadata {
        &self.metadata
    }
    fn sign_digest(
        &mut self,
        _purpose: KeyPurpose,
        _digest: &[u8; 32],
    ) -> Result<[u8; 64], SignError> {
        Ok([0xAB; 64])
    }
}

#[test]
fn m8_guarded_signer_rejects_unverifiable_signature() {
    let (_, pubkey) = sign_message(&[7u8; 32], b"x");
    let mut guarded = GuardedSigner::new(
        GarbageSigner {
            metadata: KeyMetadata {
                public_key: pubkey,
                purpose: KeyPurpose::Vote,
                isolation: IsolationLevel::IsolatedExternal,
            },
        },
        GuardConfig {
            max_signatures_per_window: 3,
            window_ms: 1_000,
            max_total_signatures: Some(1),
            audit_capacity: 16,
            allow_unbound_signing: true,
            authorized_validator: None,
        },
    )
    .unwrap();
    assert_eq!(
        guarded.sign_digest_at(KeyPurpose::Vote, &[9u8; 32], 0),
        Err(SignError::InvalidSignatureReturned)
    );
    assert_eq!(guarded.counts().approved, 0, "garbage consumes no quota");
}
