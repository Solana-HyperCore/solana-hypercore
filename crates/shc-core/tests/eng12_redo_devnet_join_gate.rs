//! Integrated devnet join-review gate.
//!
//! Simple words: observer evidence, identity workflow, signer key
//! isolation, and stake model must all describe the same keys,
//! same stake account, and same delegation before anyone may call
//! this ready for a human devnet join review. Passing never means
//! joined, voting, or validator-ready.
//!
//! No real keys: pubkeys are derived in-test from synthetic seed
//! patterns and only the public halves are used; keypair "files"
//! are temp placeholders whose contents are never read; signer
//! isolation is declared metadata, exactly as the gate treats it.

use shc_core::auth::sign_message;
use shc_core::devnet_join_gate::*;
use shc_core::identity_workflow::*;
use shc_core::key_isolation::*;
use shc_core::stake_workflow::{
    Authorized, ClusterStakeHistory, Lockup, StakeAccount, StakeConfig, StakeHistory,
};
use shc_core::validator_runtime::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const SOL: u64 = 1_000_000_000;
const STAKE_RENT: u64 = 2_300_000;
const DELEGATION: u64 = 2 * SOL;
const DELEGATION_EPOCH: u64 = 700;
const EFFECTIVE_EPOCH: u64 = 701;
const CLAIMED_EFFECTIVE: u64 = 1_500_000_000;

/// Synthetic public key from a test-only seed pattern. The seed is
/// never stored, signed with, or treated as a real key.
fn pubkey(n: u8) -> [u8; 32] {
    sign_message(&[n; 32], b"eng12-synthetic-pubkey-only").1
}

fn key_set() -> KeySet {
    KeySet {
        identity: pubkey(1),
        vote_account: pubkey(2),
        authorized_voter: pubkey(3),
        withdraw_authority: pubkey(4),
        stake_account: pubkey(5),
        stake_staker: pubkey(6),
        stake_withdrawer: pubkey(7),
        voter_equals_identity_acknowledged: false,
    }
}

fn economics() -> Economics {
    Economics {
        vote_account_rent_lamports: 2_000_000,
        stake_account_rent_lamports: STAKE_RENT,
        min_delegation_lamports: SOL,
        identity_fee_buffer_lamports: 500_000_000,
        commission_percent: 5,
        identity_balance_lamports: 600_000_000,
        delegation_lamports: DELEGATION,
        stake_funding_balance_lamports: 3 * SOL,
    }
}

fn evidence(n: u8, slot: u64) -> TxEvidence {
    TxEvidence {
        signature: [n; 64],
        slot,
        finalized: true,
    }
}

struct TempKeyFile {
    dir: PathBuf,
    path: PathBuf,
}

impl TempKeyFile {
    fn new(name: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("shc-eng12-{}-{unique}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join(format!("{name}.json"));
        std::fs::write(&path, b"placeholder-not-a-key").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self { dir, path }
    }

    fn chmod(&self, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

impl Drop for TempKeyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Drive the identity workflow to its terminal phase. Returns the
/// workflow plus the temp-file guards that must outlive it (the
/// workflow rechecks bound key files at later gates).
fn terminal_identity(keys: KeySet) -> (IdentityWorkflow, TempKeyFile, TempKeyFile) {
    let identity_file = TempKeyFile::new("identity");
    let voter_file = TempKeyFile::new("voter");
    let mut wf = IdentityWorkflow::new(Cluster::Devnet, keys, economics()).unwrap();
    if keys.authorized_voter == keys.identity {
        wf.record_identity_ready(&identity_file.path, None).unwrap();
    } else {
        wf.record_identity_ready(&identity_file.path, Some(&voter_file.path))
            .unwrap();
    }
    wf.record_owner_approval();
    wf.record_vote_account_created(evidence(9, 123_456), keys.withdraw_authority, 5)
        .unwrap();
    wf.record_authorized_voter_set(keys.authorized_voter)
        .unwrap();
    wf.record_stake_funded(
        evidence(10, 123_457),
        economics().stake_account_total_lamports(),
    )
    .unwrap();
    wf.record_stake_delegated(evidence(11, 123_458), DELEGATION_EPOCH)
        .unwrap();
    wf.record_stake_effective(EFFECTIVE_EPOCH, CLAIMED_EFFECTIVE)
        .unwrap();
    for item in wf.checklist().missing() {
        wf.record_checklist_attestation(item).unwrap();
    }
    wf.record_ready_for_join_review().unwrap();
    assert_eq!(wf.phase(), Phase::ReadyForDevnetJoinReview);
    (wf, identity_file, voter_file)
}

fn signer_keys(keys: &KeySet) -> Vec<KeyMetadata> {
    [
        (KeyPurpose::Identity, keys.identity),
        (KeyPurpose::Vote, keys.authorized_voter),
        (KeyPurpose::Withdraw, keys.withdraw_authority),
        (KeyPurpose::StakeStaker, keys.stake_staker),
        (KeyPurpose::StakeWithdrawer, keys.stake_withdrawer),
    ]
    .into_iter()
    .map(|(purpose, public_key)| KeyMetadata {
        public_key,
        purpose,
        isolation: IsolationLevel::IsolatedExternal,
    })
    .collect()
}

/// Roomy cluster history: warmup completes in one epoch step.
fn roomy_history() -> StakeHistory {
    (690..=710)
        .map(|epoch| {
            (
                epoch,
                ClusterStakeHistory {
                    effective_lamports: 400_000_000 * SOL,
                    activating_lamports: 4 * SOL,
                    deactivating_lamports: 4 * SOL,
                },
            )
        })
        .collect()
}

/// Quarter history: 25% of remaining stake activates per epoch.
fn quarter_history() -> StakeHistory {
    (690..=710)
        .map(|epoch| {
            (
                epoch,
                ClusterStakeHistory {
                    effective_lamports: 100 * SOL,
                    activating_lamports: 100 * SOL,
                    deactivating_lamports: 100 * SOL,
                },
            )
        })
        .collect()
}

fn stake_account(keys: &KeySet, history: &StakeHistory) -> StakeAccount {
    stake_account_variant(keys, history, keys.vote_account, DELEGATION_EPOCH, false)
}

fn stake_account_variant(
    keys: &KeySet,
    history: &StakeHistory,
    target: [u8; 32],
    delegate_epoch: u64,
    deactivate: bool,
) -> StakeAccount {
    let mut account = StakeAccount::new(
        keys.stake_account,
        StakeConfig {
            min_delegation_lamports: SOL,
            warmup_cooldown_rate_bps: 2_500,
        },
    )
    .unwrap();
    account
        .initialize(
            delegate_epoch - 1,
            Authorized {
                staker: keys.stake_staker,
                withdrawer: keys.stake_withdrawer,
            },
            Lockup::NONE,
            STAKE_RENT,
            STAKE_RENT + DELEGATION,
        )
        .unwrap();
    account
        .delegate(delegate_epoch, &keys.stake_staker, target, history)
        .unwrap();
    if deactivate {
        account
            .deactivate(EFFECTIVE_EPOCH, &keys.stake_staker)
            .unwrap();
    }
    account
}

fn hash(n: u8) -> Hash32 {
    let mut digest = [0u8; 32];
    digest[0] = n;
    digest[1] = 0xC0;
    digest
}

fn devnet_config() -> ValidatorNodeConfig {
    parse_validator_config(
        r#"
[node]
mode = "observer"
cluster = "devnet"
hardware_profile = "small"
rpc_url = "https://api.devnet.solana.com"
[hardware]
cores = 4
ram_gib = 8
nvme_capacity_gb = 1000
nvme_write_mb_per_sec = 500
bandwidth_mbit_per_sec = 100
disk_free_gb = 200
[limits]
min_shreds_per_sec = 100
min_replay_tps = 1000
observer_ready_max_slot_lag = 64
max_health_sample_age_ms = 30000
shutdown_deadline_ms = 120000
[paths]
data_dir = "/var/lib/hypercore"
[safety]
join_cluster = false
enable_voting = false
enable_leader_production = false
"#,
    )
    .unwrap()
}

fn observer_runtime(config: &ValidatorNodeConfig) -> ValidatorRuntime {
    let mut rt = ValidatorRuntime::new(config.runtime_config()).unwrap();
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: 100,
        snapshot_root: hash(2),
        epoch: 7,
        at_ms: 0,
    })
    .unwrap();
    rt.complete_gossip_observe(GossipObserveEvidence {
        observed_tip_slot: 110,
        peer_count: 50,
        gossip_records: 500,
        at_ms: 1_000,
    })
    .unwrap();
    rt.record_shred_batch(ShredBatch {
        first_slot: 101,
        last_slot: 110,
        shreds_received: 1_000,
        duplicate_shreds: 10,
        coding_shreds: 200,
        window_ms: 1_000,
        at_ms: 2_000,
    })
    .unwrap();
    rt.complete_shred_ingest(3_000).unwrap();
    rt.complete_reconstruct(ReconstructEvidence {
        first_slot: 101,
        last_slot: 110,
        blocks_reconstructed: 10,
        entries_reconstructed: 500,
        missing_shreds_recovered: 5,
        at_ms: 4_000,
    })
    .unwrap();
    rt.record_replay_batch(ReplayBatch {
        first_slot: 101,
        last_slot: 110,
        txs_executed: 5_000,
        txs_failed: 25,
        window_ms: 1_000,
        local_root: hash(3),
        expected_root: hash(3),
        at_ms: 5_000,
    })
    .unwrap();
    rt.record_resource_sample(ResourceSample {
        observed_tip_slot: 110,
        cpu_permille: 2_500,
        ram_used_bytes: 2 * 1024 * 1024 * 1024,
        ram_total_bytes: 8 * 1024 * 1024 * 1024,
        at_ms: 5_500,
    })
    .unwrap();
    rt.complete_replay(6_000).unwrap();
    rt.complete_vote_observe(VoteObserveEvidence {
        observed_votes: 300,
        distinct_validators: 100,
        highest_voted_slot: 110,
        finalized_slot_observed: Some(105),
        at_ms: 7_000,
    })
    .unwrap();
    rt
}

struct Fixture {
    config: ValidatorNodeConfig,
    runtime: ValidatorRuntime,
    identity: IdentityWorkflow,
    _identity_file: TempKeyFile,
    _voter_file: TempKeyFile,
    signers: Vec<KeyMetadata>,
    stake: StakeAccount,
    history: StakeHistory,
}

impl Fixture {
    fn new() -> Self {
        let keys = key_set();
        let config = devnet_config();
        let runtime = observer_runtime(&config);
        let (identity, identity_file, voter_file) = terminal_identity(keys);
        let history = roomy_history();
        let stake = stake_account(&keys, &history);
        Self {
            config,
            runtime,
            identity,
            _identity_file: identity_file,
            _voter_file: voter_file,
            signers: signer_keys(&keys),
            stake,
            history,
        }
    }

    fn evaluate(&self) -> DevnetJoinGateReport {
        self.evaluate_at(EFFECTIVE_EPOCH, hash(1))
    }

    fn evaluate_at(&self, current_epoch: u64, genesis: Hash32) -> DevnetJoinGateReport {
        evaluate_devnet_join_gate(&DevnetJoinGateInputs {
            runtime: &self.runtime,
            config: &self.config,
            expected_genesis_hash: genesis,
            now_ms: 7_500,
            identity: &self.identity,
            signer_keys: &self.signers,
            stake: &self.stake,
            stake_history: &self.history,
            current_epoch,
            now_unix: 0,
        })
    }
}

#[test]
fn integrated_gate_passes_exactly_and_never_joins() {
    let fixture = Fixture::new();
    let report = fixture.evaluate();
    assert!(report.ready_for_devnet_join_review, "{:?}", report.blockers);
    assert!(report.devnet_observer_ready);
    assert!(report.blockers.is_empty());
    assert_eq!(
        report
            .checks
            .iter()
            .map(|check| check.name)
            .collect::<Vec<_>>(),
        vec![
            "devnet_observer_gate",
            "identity_workflow_terminal",
            "identity_checklist_complete",
            "signer_key_set_exact",
            "stake_account_matches_plan",
            "stake_delegation_matches_plan",
            "stake_effective_consistent",
            "participation_refused",
        ]
    );
    assert!(report.checks.iter().all(|c| c.status == CheckStatus::Pass));
    // Ready for review is not joined, voting, or validator-ready.
    assert!(!report.validator_ready);
    assert!(!report.joined_cluster);
    assert!(!report.casts_votes);
    assert_eq!(
        report.participation_blockers.len(),
        VALIDATOR_GATE_BLOCKERS.len()
    );
    assert!(report.label.contains("not joined"));
    assert!(fixture.runtime.request_join_cluster().is_err());
    assert!(fixture.runtime.request_voting().is_err());
    assert!(fixture.runtime.request_leader_production().is_err());
    // Deterministic: same inputs, same report.
    assert_eq!(report, fixture.evaluate());
}

#[test]
fn signer_set_must_be_exactly_the_planned_isolated_keys() {
    let keys = key_set();

    // Wrong key for a purpose.
    let mut fixture = Fixture::new();
    fixture.signers[1].public_key = pubkey(42);
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert_eq!(report.failed_checks(), vec!["signer_key_set_exact"]);
    assert!(report.blockers[0].contains("authorized voter"));

    // In-process test key and stub both fail closed.
    for isolation in [
        IsolationLevel::InProcessTestOnly,
        IsolationLevel::StubNonFunctional,
    ] {
        let mut fixture = Fixture::new();
        fixture.signers[0].isolation = isolation;
        let report = fixture.evaluate();
        assert!(!report.ready_for_devnet_join_review, "{isolation:?}");
        assert_eq!(report.failed_checks(), vec!["signer_key_set_exact"]);
    }

    // Missing stake-withdrawer signer (the old three-purpose set).
    let mut fixture = Fixture::new();
    fixture
        .signers
        .retain(|key| key.purpose != KeyPurpose::StakeWithdrawer);
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert!(report.blockers[0].contains("stake withdrawer"));

    // Vote-account address presented as a signer.
    let mut fixture = Fixture::new();
    fixture.signers.push(KeyMetadata {
        public_key: keys.vote_account,
        purpose: KeyPurpose::StakeStaker,
        isolation: IsolationLevel::IsolatedExternal,
    });
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert!(report.blockers[0].contains("account address"));

    // Cold keys collapsed: stake withdrawer == vote withdrawer.
    let mut fixture = Fixture::new();
    fixture.signers[4].public_key = keys.withdraw_authority;
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert_eq!(report.failed_checks(), vec!["signer_key_set_exact"]);
}

#[test]
fn voter_equals_identity_passes_workflow_but_fails_isolation_gate() {
    let mut keys = key_set();
    keys.authorized_voter = keys.identity;
    keys.voter_equals_identity_acknowledged = true;
    let config = devnet_config();
    let runtime = observer_runtime(&config);
    let (identity, _id_file, _voter_file) = terminal_identity(keys);
    let history = roomy_history();
    let stake = stake_account(&keys, &history);
    let report = evaluate_devnet_join_gate(&DevnetJoinGateInputs {
        runtime: &runtime,
        config: &config,
        expected_genesis_hash: hash(1),
        now_ms: 7_500,
        identity: &identity,
        signer_keys: &signer_keys(&keys),
        stake: &stake,
        stake_history: &history,
        current_epoch: EFFECTIVE_EPOCH,
        now_unix: 0,
    });
    assert!(!report.ready_for_devnet_join_review);
    assert_eq!(report.failed_checks(), vec!["signer_key_set_exact"]);
    assert!(report.blockers[0].contains("authorized voter == identity"));
}

#[test]
fn stake_must_match_plan_target_epoch_and_effective_claim() {
    let keys = key_set();

    // Delegated to a different vote account.
    let mut fixture = Fixture::new();
    fixture.stake = stake_account_variant(
        &keys,
        &fixture.history.clone(),
        pubkey(43),
        DELEGATION_EPOCH,
        false,
    );
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert_eq!(
        report.failed_checks(),
        vec!["stake_delegation_matches_plan"]
    );

    // Delegated in a different epoch than the workflow recorded.
    let mut fixture = Fixture::new();
    let history = fixture.history.clone();
    fixture.stake = stake_account_variant(
        &keys,
        &history,
        keys.vote_account,
        DELEGATION_EPOCH - 5,
        false,
    );
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert!(report.blockers[0].contains("activation epoch"));

    // Deactivating stake is not join-review stake.
    let mut fixture = Fixture::new();
    let history = fixture.history.clone();
    fixture.stake =
        stake_account_variant(&keys, &history, keys.vote_account, DELEGATION_EPOCH, true);
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert!(
        report
            .failed_checks()
            .contains(&"stake_delegation_matches_plan")
    );

    // Slow ramp: model effective (25% of 2 SOL) is below the
    // recorded cluster-evidence claim (1.5 SOL) — records disagree.
    let mut fixture = Fixture::new();
    fixture.history = quarter_history();
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert_eq!(report.failed_checks(), vec!["stake_effective_consistent"]);
    assert!(report.blockers[0].contains("below recorded"));

    // Missing stake history is Unknown, never assumed effective.
    let mut fixture = Fixture::new();
    fixture.history = StakeHistory::new();
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    let check = report
        .checks
        .iter()
        .find(|check| check.name == "stake_effective_consistent")
        .unwrap();
    assert_eq!(check.status, CheckStatus::Unknown);

    // Evaluating before the recorded effective epoch refuses.
    let fixture = Fixture::new();
    let report = fixture.evaluate_at(DELEGATION_EPOCH, hash(1));
    assert!(!report.ready_for_devnet_join_review);
    assert!(
        report
            .failed_checks()
            .contains(&"stake_effective_consistent")
    );
}

#[test]
fn observer_and_identity_gates_are_not_bypassed_by_good_stake() {
    // Wrong genesis pin: only the observer check fails.
    let fixture = Fixture::new();
    let report = fixture.evaluate_at(EFFECTIVE_EPOCH, hash(9));
    assert!(!report.ready_for_devnet_join_review);
    assert!(!report.devnet_observer_ready);
    assert_eq!(report.failed_checks(), vec!["devnet_observer_gate"]);

    // Identity workflow not terminal: named, not ready.
    let keys = key_set();
    let config = devnet_config();
    let runtime = observer_runtime(&config);
    let identity = IdentityWorkflow::new(Cluster::Devnet, keys, economics()).unwrap();
    let history = roomy_history();
    let stake = stake_account(&keys, &history);
    let report = evaluate_devnet_join_gate(&DevnetJoinGateInputs {
        runtime: &runtime,
        config: &config,
        expected_genesis_hash: hash(1),
        now_ms: 7_500,
        identity: &identity,
        signer_keys: &signer_keys(&keys),
        stake: &stake,
        stake_history: &history,
        current_epoch: EFFECTIVE_EPOCH,
        now_unix: 0,
    });
    assert!(!report.ready_for_devnet_join_review);
    assert!(
        report
            .failed_checks()
            .contains(&"identity_workflow_terminal")
    );
    assert!(
        report
            .failed_checks()
            .contains(&"identity_checklist_complete")
    );
    assert!(!report.validator_ready && !report.joined_cluster && !report.casts_votes);
}

#[test]
fn key_file_changed_after_identity_ready_blocks_every_later_gate() {
    // Fix: recheck used to run only at vote-account creation
    // and the final gate; a chmod in between carried through.
    let keys = key_set();
    let identity_file = TempKeyFile::new("recheck-identity");
    let voter_file = TempKeyFile::new("recheck-voter");
    let mut wf = IdentityWorkflow::new(Cluster::Devnet, keys, economics()).unwrap();
    wf.record_identity_ready(&identity_file.path, Some(&voter_file.path))
        .unwrap();
    wf.record_owner_approval();
    wf.record_vote_account_created(evidence(9, 1), keys.withdraw_authority, 5)
        .unwrap();
    identity_file.chmod(0o644);
    assert!(matches!(
        wf.record_authorized_voter_set(keys.authorized_voter),
        Err(WorkflowError::KeypairFileRejected {
            role: KeyRole::Identity,
            ..
        })
    ));
    assert_eq!(wf.phase(), Phase::VoteAccountCreated);
    // Restoring the mode does not restore trust: the bound file
    // changed since its check, so the gate keeps refusing.
    identity_file.chmod(0o600);
    assert!(matches!(
        wf.record_authorized_voter_set(keys.authorized_voter),
        Err(WorkflowError::KeypairFileRejected {
            role: KeyRole::Identity,
            verdict: FileVerdict::ChangedSinceCheck,
        })
    ));
    assert_eq!(wf.phase(), Phase::VoteAccountCreated);

    // Same recheck on the voter file at the stake-funding gate.
    let identity_file2 = TempKeyFile::new("recheck2-identity");
    let voter_file2 = TempKeyFile::new("recheck2-voter");
    let mut wf2 = IdentityWorkflow::new(Cluster::Devnet, keys, economics()).unwrap();
    wf2.record_identity_ready(&identity_file2.path, Some(&voter_file2.path))
        .unwrap();
    wf2.record_owner_approval();
    wf2.record_vote_account_created(evidence(9, 1), keys.withdraw_authority, 5)
        .unwrap();
    wf2.record_authorized_voter_set(keys.authorized_voter)
        .unwrap();
    voter_file2.chmod(0o640);
    assert!(matches!(
        wf2.record_stake_funded(evidence(10, 2), economics().stake_account_total_lamports()),
        Err(WorkflowError::KeypairFileRejected {
            role: KeyRole::AuthorizedVoter,
            ..
        })
    ));
    assert_eq!(wf2.phase(), Phase::AuthorizedVoterSet);

    // Getters expose exactly what the gates recorded.
    assert_eq!(wf.keys(), keys);
    assert_eq!(wf.economics(), economics());
    assert!(wf.owner_approval_recorded());
    assert_eq!(wf.delegation_epoch(), None);
    assert_eq!(wf.effective_stake_lamports(), None);
    assert_eq!(wf.effective_epoch(), None);
}

#[test]
fn stake_purposes_are_separated_and_domain_bound() {
    let keys = key_set();
    let signers = signer_keys(&keys);
    assert!(validate_production_key_set(&signers).is_ok());
    assert!(validate_purpose_separation(&signers).is_ok());

    // Stake withdrawer reusing the vote withdraw key is refused.
    let mut collapsed = signers.clone();
    collapsed[4].public_key = keys.withdraw_authority;
    assert!(matches!(
        validate_purpose_separation(&collapsed),
        Err(SignError::KeyReusedAcrossPurposes { .. })
    ));

    // A signature framed for stake-staker does not verify as
    // stake-withdrawer (synthetic seed, test signer only).
    let mut signer = InProcessTestSigner::new([6u8; 32], KeyPurpose::StakeStaker);
    let digest = [0xA5u8; 32];
    let signature = signer
        .sign_digest(KeyPurpose::StakeStaker, &digest)
        .unwrap();
    let public_key = signer.metadata().public_key;
    assert!(verify_purpose_signature(
        &public_key,
        KeyPurpose::StakeStaker,
        &digest,
        &signature
    ));
    assert!(!verify_purpose_signature(
        &public_key,
        KeyPurpose::StakeWithdrawer,
        &digest,
        &signature
    ));
    assert!(matches!(
        signer.sign_digest(KeyPurpose::StakeWithdrawer, &digest),
        Err(SignError::PurposeMismatch { .. })
    ));
    assert_eq!(KeyPurpose::StakeStaker.to_string(), "stake-staker");
    assert_eq!(KeyPurpose::StakeWithdrawer.to_string(), "stake-withdrawer");
}
