#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet identity/vote/stake workflow tests.
//!
//! The module under test is not wired into `lib.rs` yet (that file is
//! owned elsewhere), so it is included by path, mirroring
//! `vote_observe.rs`. Nothing here generates or stores real keys,
//! touches funds, or contacts a cluster: pubkeys are dummy patterns,
//! keypair "files" are temp files with non-key placeholder contents
//! whose contents the module must never read, and all on-chain facts
//! are synthetic evidence values.

// Public API surface is exercised selectively here; dead-code
// warnings would disappear once wired as a public module in lib.rs.
#[allow(dead_code)]
#[path = "../src/identity_workflow.rs"]
mod identity_workflow;

use identity_workflow::*;
use std::path::PathBuf;

fn key(n: u8) -> Pubkey {
    [n; 32]
}

fn key_set() -> KeySet {
    KeySet {
        identity: key(1),
        vote_account: key(2),
        authorized_voter: key(3),
        withdraw_authority: key(4),
        stake_account: key(5),
        stake_staker: key(6),
        stake_withdrawer: key(7),
        voter_equals_identity_acknowledged: false,
    }
}

fn economics() -> Economics {
    Economics {
        vote_account_rent_lamports: 2_000_000,
        stake_account_rent_lamports: 2_300_000,
        min_delegation_lamports: 1_000_000_000,
        identity_fee_buffer_lamports: 500_000_000,
        commission_percent: 5,
        identity_balance_lamports: 600_000_000,
        delegation_lamports: 2_000_000_000,
        stake_funding_balance_lamports: 3_000_000_000,
    }
}

fn evidence() -> TxEvidence {
    evidence_n(9, 123_456)
}

fn evidence_n(n: u8, slot: u64) -> TxEvidence {
    TxEvidence {
        signature: [n; 64],
        slot,
        finalized: true,
    }
}

/// Temp dir outside any git worktree, with a placeholder file at the
/// given mode. Contents are deliberately not a key.
struct TempKeyFile {
    dir: PathBuf,
    path: PathBuf,
}

impl TempKeyFile {
    fn new(name: &str, mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "shc-devnet-identity-test-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join(format!("{name}.json"));
        std::fs::write(&path, b"placeholder-not-a-key").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        Self { dir, path }
    }
}

impl Drop for TempKeyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn workflow() -> IdentityWorkflow {
    IdentityWorkflow::new(Cluster::Devnet, key_set(), economics()).unwrap()
}

#[test]
fn only_devnet_is_accepted() {
    for cluster in [Cluster::Testnet, Cluster::MainnetBeta] {
        assert_eq!(
            IdentityWorkflow::new(cluster, key_set(), economics()).unwrap_err(),
            WorkflowError::ClusterNotDevnet { cluster }
        );
    }
}

#[test]
fn key_separation_is_enforced() {
    // Cold withdraw key reused as hot identity.
    let mut ks = key_set();
    ks.withdraw_authority = ks.identity;
    assert!(matches!(
        IdentityWorkflow::new(Cluster::Devnet, ks, economics()),
        Err(WorkflowError::KeyReuse { .. })
    ));
    // Stake withdrawer reused as authorized voter.
    let mut ks = key_set();
    ks.stake_withdrawer = ks.authorized_voter;
    assert!(matches!(
        IdentityWorkflow::new(Cluster::Devnet, ks, economics()),
        Err(WorkflowError::KeyReuse { .. })
    ));
    // Zero pubkey.
    let mut ks = key_set();
    ks.identity = ZERO_PUBKEY;
    assert_eq!(
        IdentityWorkflow::new(Cluster::Devnet, ks, economics()).unwrap_err(),
        WorkflowError::ZeroPubkey {
            role: KeyRole::Identity
        }
    );
    // Voter == identity needs explicit acknowledgement.
    let mut ks = key_set();
    ks.authorized_voter = ks.identity;
    assert_eq!(
        IdentityWorkflow::new(Cluster::Devnet, ks, economics()).unwrap_err(),
        WorkflowError::VoterEqualsIdentityUnacknowledged
    );
    ks.voter_equals_identity_acknowledged = true;
    assert!(IdentityWorkflow::new(Cluster::Devnet, ks, economics()).is_ok());
}

#[test]
fn economics_gates_are_exact() {
    let mut e = economics();
    e.commission_percent = 101;
    assert_eq!(
        IdentityWorkflow::new(Cluster::Devnet, key_set(), e).unwrap_err(),
        WorkflowError::CommissionOutOfRange {
            commission_percent: 101
        }
    );
    let mut e = economics();
    e.delegation_lamports = e.min_delegation_lamports - 1;
    assert!(matches!(
        IdentityWorkflow::new(Cluster::Devnet, key_set(), e),
        Err(WorkflowError::AmountTooSmall { .. })
    ));
    let mut e = economics();
    e.identity_balance_lamports = e.vote_account_rent_lamports + e.identity_fee_buffer_lamports - 1;
    assert!(matches!(
        IdentityWorkflow::new(Cluster::Devnet, key_set(), e),
        Err(WorkflowError::FundingShortfall { .. })
    ));
    // Zero rent/minimum values are refused: they must be queried,
    // never assumed.
    let mut e = economics();
    e.vote_account_rent_lamports = 0;
    assert!(IdentityWorkflow::new(Cluster::Devnet, key_set(), e).is_err());
}

#[test]
fn mode_verdict_table() {
    assert!(mode_verdict(0o600).passed());
    assert!(mode_verdict(0o400).passed());
    for bad in [
        0o644, 0o664, 0o660, 0o604, 0o640, 0o700, 0o777, 0o000, 0o200, 0o4600,
    ] {
        assert!(!mode_verdict(bad).passed(), "mode {bad:04o} must fail");
    }
    assert_eq!(
        mode_verdict(0o644),
        FileVerdict::PermissionsTooOpen { mode: 0o644 }
    );
}

#[test]
fn keypair_file_checks_use_metadata_only() {
    let good = TempKeyFile::new("identity-good", 0o600);
    assert_eq!(
        check_keypair_file(&good.path),
        FileVerdict::Pass { mode: 0o600 }
    );
    let readonly = TempKeyFile::new("identity-ro", 0o400);
    assert!(check_keypair_file(&readonly.path).passed());

    // World-readable is refused with the exact mode.
    let open = TempKeyFile::new("identity-open", 0o644);
    assert_eq!(
        check_keypair_file(&open.path),
        FileVerdict::PermissionsTooOpen { mode: 0o644 }
    );
    // Group-readable is refused too.
    let group = TempKeyFile::new("identity-group", 0o640);
    assert!(!check_keypair_file(&group.path).passed());

    assert_eq!(
        check_keypair_file(&good.dir.join("nope.json")),
        FileVerdict::Missing
    );
    assert_eq!(check_keypair_file(&good.dir), FileVerdict::NotRegularFile);

    // Symlink to a perfectly-permissioned file is still refused.
    let link = good.dir.join("link.json");
    std::os::unix::fs::symlink(&good.path, &link).unwrap();
    assert_eq!(check_keypair_file(&link), FileVerdict::SymlinkRefused);

    // Inside a git worktree is refused even at 0600.
    let repo = TempKeyFile::new("identity-repo", 0o600);
    std::fs::create_dir_all(repo.dir.join(".git")).unwrap();
    assert_eq!(
        check_keypair_file(&repo.path),
        FileVerdict::InsideGitWorktree
    );

    // Group/world-writable parent dir is refused.
    use std::os::unix::fs::PermissionsExt;
    let loose = TempKeyFile::new("identity-loose-parent", 0o600);
    std::fs::set_permissions(&loose.dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        check_keypair_file(&loose.path),
        FileVerdict::ParentDirWritableByOthers { .. }
    ));

    // Log line carries basename + verdict, never contents or full path.
    let line = keypair_check_log_line(
        KeyRole::Identity,
        &good.path,
        &FileVerdict::Pass { mode: 0o600 },
    );
    assert!(line.contains("identity-good.json"));
    assert!(!line.contains("placeholder"));
    assert!(!line.contains(&good.dir.to_string_lossy().into_owned()));
}

#[test]
fn full_workflow_reaches_join_review_only_through_every_gate() {
    let identity = TempKeyFile::new("wf-identity", 0o600);
    let voter = TempKeyFile::new("wf-voter", 0o600);
    let mut wf = workflow();
    assert_eq!(wf.phase(), Phase::NotStarted);

    // Out-of-order transitions refuse.
    assert!(matches!(
        wf.record_vote_account_created(evidence(), key(4), 5),
        Err(WorkflowError::WrongPhase { .. })
    ));

    wf.record_identity_ready(&identity.path, Some(&voter.path))
        .unwrap();
    assert_eq!(wf.phase(), Phase::IdentityReady);

    // Owner approval gate before vote-account creation is recorded.
    assert_eq!(
        wf.record_vote_account_created(evidence(), key(4), 5)
            .unwrap_err(),
        WorkflowError::OwnerApprovalMissing {
            action: "vote-account creation"
        }
    );
    wf.record_owner_approval();

    // On-chain mismatch refuses (wrong withdraw authority / commission).
    assert!(
        wf.record_vote_account_created(evidence(), key(99), 5)
            .is_err()
    );
    assert!(
        wf.record_vote_account_created(evidence(), key(4), 100)
            .is_err()
    );
    // Unfinalized evidence refuses.
    let mut unfinalized = evidence();
    unfinalized.finalized = false;
    assert!(matches!(
        wf.record_vote_account_created(unfinalized, key(4), 5),
        Err(WorkflowError::EvidenceNotFinalized { .. })
    ));

    wf.record_vote_account_created(evidence(), key(4), 5)
        .unwrap();
    assert!(wf.record_authorized_voter_set(key(99)).is_err());
    wf.record_authorized_voter_set(key(3)).unwrap();

    // Stake funding must cover rent + delegation exactly.
    let required = economics().stake_account_total_lamports();
    assert!(matches!(
        wf.record_stake_funded(evidence_n(10, 123_457), required - 1),
        Err(WorkflowError::FundingShortfall { .. })
    ));
    wf.record_stake_funded(evidence_n(10, 123_457), required)
        .unwrap();

    wf.record_stake_delegated(evidence_n(11, 123_458), 700)
        .unwrap();
    // Warmup: same-epoch effectiveness and over-claims refuse.
    assert!(matches!(
        wf.record_stake_effective(700, 1_000_000_000),
        Err(WorkflowError::StakeEffectiveTooEarly { .. })
    ));
    assert!(matches!(
        wf.record_stake_effective(701, economics().delegation_lamports + 1),
        Err(WorkflowError::EffectiveExceedsDelegated { .. })
    ));
    wf.record_stake_effective(701, 1_500_000_000).unwrap();
    assert_eq!(wf.phase(), Phase::StakeEffective);

    // Checklist still incomplete: exact missing items are named.
    let err = wf.record_ready_for_join_review().unwrap_err();
    match err {
        WorkflowError::ChecklistIncomplete { missing } => {
            assert!(missing.contains(&ChecklistItem::LevelAPeerObserver));
            assert!(missing.contains(&ChecklistItem::PrivateMixedClientCluster));
            assert!(missing.contains(&ChecklistItem::DuplicateIdentityAbsent));
            assert!(!missing.contains(&ChecklistItem::StakeEffectiveOnChain));
            assert!(!missing.contains(&ChecklistItem::OwnerApprovalDevnetJoin));
        }
        other => panic!("expected ChecklistIncomplete, got {other:?}"),
    }

    for item in wf.checklist().missing() {
        wf.record_checklist_attestation(item).unwrap();
    }
    assert!(wf.checklist().is_complete());
    wf.record_ready_for_join_review().unwrap();
    assert_eq!(wf.phase(), Phase::ReadyForDevnetJoinReview);

    // Audit log is secret-free and path-free.
    let log = wf.audit_log_text();
    assert!(!log.contains("placeholder"));
    assert!(!log.contains(&identity.dir.to_string_lossy().into_owned()));
    assert!(log.contains("ready-for-devnet-join-review"));
}

#[test]
fn world_readable_identity_file_blocks_workflow() {
    let identity = TempKeyFile::new("wf-open-identity", 0o644);
    let voter = TempKeyFile::new("wf-open-voter", 0o600);
    let mut wf = workflow();
    assert_eq!(
        wf.record_identity_ready(&identity.path, Some(&voter.path))
            .unwrap_err(),
        WorkflowError::KeypairFileRejected {
            role: KeyRole::Identity,
            verdict: FileVerdict::PermissionsTooOpen { mode: 0o644 },
        }
    );
    assert_eq!(wf.phase(), Phase::NotStarted);
}

#[test]
fn shared_voter_identity_needs_only_one_file() {
    let identity = TempKeyFile::new("wf-shared-identity", 0o600);
    let mut ks = key_set();
    ks.authorized_voter = ks.identity;
    ks.voter_equals_identity_acknowledged = true;
    let mut wf = IdentityWorkflow::new(Cluster::Devnet, ks, economics()).unwrap();
    wf.record_identity_ready(&identity.path, None).unwrap();
    assert!(
        wf.checklist()
            .is_passed(ChecklistItem::AuthorizedVoterKeyFileChecked)
    );
}

#[test]
fn abort_is_terminal() {
    let mut wf = workflow();
    wf.abort("operator decision");
    assert_eq!(wf.phase(), Phase::Aborted);
    let identity = TempKeyFile::new("wf-abort-identity", 0o600);
    assert_eq!(
        wf.record_identity_ready(&identity.path, None).unwrap_err(),
        WorkflowError::Aborted
    );
}

#[test]
fn rotation_plan_and_state_machine_gates() {
    // Invalid plans refuse up front.
    assert!(RotationPlan::new(key(2), key(3), key(3), key(4), 700, 701).is_err());
    assert!(RotationPlan::new(key(2), key(3), key(8), key(3), 700, 701).is_err());
    assert!(RotationPlan::new(key(2), key(3), key(8), key(4), 701, 700).is_err());

    let plan = RotationPlan::new(key(2), key(3), key(8), key(4), 700, 701).unwrap();
    let steps = plan.steps();
    assert_eq!(steps.len(), 5);
    assert_eq!(steps[1].signer, Some(KeyRole::WithdrawAuthority));

    let new_key = TempKeyFile::new("rotation-new-voter", 0o600);
    let open_key = TempKeyFile::new("rotation-open-voter", 0o644);
    let mut rotation = Rotation::new(plan);

    // Cannot authorize before the new key file passes.
    assert!(rotation.record_authorize_tx(evidence()).is_err());
    assert!(rotation.record_new_key_file(&open_key.path).is_err());
    rotation.record_new_key_file(&new_key.path).unwrap();

    // Cannot activate before authorize tx; cannot retire early.
    assert!(rotation.record_new_voter_active(key(8), true).is_err());
    rotation.record_authorize_tx(evidence()).unwrap();
    // On-chain mismatch and old-voter-still-running both refuse.
    assert!(rotation.record_new_voter_active(key(99), true).is_err());
    assert!(rotation.record_new_voter_active(key(8), false).is_err());
    rotation.record_new_voter_active(key(8), true).unwrap();
    assert!(rotation.record_old_key_retired(false).is_err());
    rotation.record_old_key_retired(true).unwrap();
    assert_eq!(rotation.phase(), RotationPhase::OldKeyRetired);
}

#[test]
fn stake_steps_cover_delegation_and_exit_with_gates() {
    let steps = stake_delegation_steps();
    assert_eq!(steps.len(), 8);
    for step in &steps {
        assert!(!step.action.is_empty());
        assert!(!step.gate.is_empty());
        assert!(!step.evidence.is_empty());
    }
    // Delegation signed by staker, withdrawal by cold withdrawer.
    assert_eq!(steps[2].signer, Some(KeyRole::StakeStaker));
    assert_eq!(steps[7].signer, Some(KeyRole::StakeWithdrawer));
    assert!(KeyRole::StakeWithdrawer.is_cold());
    assert!(KeyRole::AuthorizedVoter.is_hot());
}

#[test]
fn checklist_and_blockers_are_honest() {
    let mut checklist = MembershipChecklist::new();
    assert_eq!(checklist.missing().len(), ALL_CHECKLIST_ITEMS.len());
    checklist.mark_passed(ChecklistItem::LevelAPeerObserver);
    checklist.mark_passed(ChecklistItem::LevelAPeerObserver);
    assert_eq!(checklist.missing().len(), ALL_CHECKLIST_ITEMS.len() - 1);
    assert!(!checklist.is_complete());

    let blockers = blockers();
    assert!(blockers.iter().any(|b| b.contains("no key generation")));
    assert!(blockers.iter().any(|b| b.contains("not joining")));
    assert!(blockers.iter().any(|b| b.contains("BLS")));
}
