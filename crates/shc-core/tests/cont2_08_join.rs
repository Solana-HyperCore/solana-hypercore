//! Fail-closed devnet join gate exact blockers.
//!
//! Simple words: a perfect review fixture may be ready for a
//! human to *review* joining devnet, but it must never be ready
//! to join. Hardware below the validator tier, unproven key
//! custody, a caller-supplied stake model, unsatisfied live
//! proofs, and unimplemented canonical participation each refuse
//! by exact code. No test here claims joined/voting/validator.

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

fn pubkey(n: u8) -> [u8; 32] {
    sign_message(&[n; 32], b"cont2-08-synthetic-pubkey-only").1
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
        let dir = std::env::temp_dir().join(format!(
            "shc-cont2-08-{}-{unique}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join(format!("{name}.json"));
        std::fs::write(&path, b"placeholder-not-a-key").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self { dir, path }
    }
}

impl Drop for TempKeyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn terminal_identity(keys: KeySet) -> (IdentityWorkflow, TempKeyFile, TempKeyFile) {
    let identity_file = TempKeyFile::new("identity");
    let voter_file = TempKeyFile::new("voter");
    let mut wf = IdentityWorkflow::new(Cluster::Devnet, keys, economics()).unwrap();
    wf.record_identity_ready(&identity_file.path, Some(&voter_file.path))
        .unwrap();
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
    wf.record_stake_effective(EFFECTIVE_EPOCH, 1_500_000_000)
        .unwrap();
    for item in wf.checklist().missing() {
        wf.record_checklist_attestation(item).unwrap();
    }
    wf.record_ready_for_join_review().unwrap();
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

fn stake_account(keys: &KeySet, history: &StakeHistory, lockup: Lockup) -> StakeAccount {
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
            DELEGATION_EPOCH - 1,
            Authorized {
                staker: keys.stake_staker,
                withdrawer: keys.stake_withdrawer,
            },
            lockup,
            STAKE_RENT,
            STAKE_RENT + DELEGATION,
        )
        .unwrap();
    account
        .delegate(
            DELEGATION_EPOCH,
            &keys.stake_staker,
            keys.vote_account,
            history,
        )
        .unwrap();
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
        let stake = stake_account(&keys, &history, Lockup::NONE);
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
        self.evaluate_at(EFFECTIVE_EPOCH, 7_500)
    }

    fn evaluate_at(&self, current_epoch: u64, now_ms: u64) -> DevnetJoinGateReport {
        evaluate_devnet_join_gate(&DevnetJoinGateInputs {
            runtime: &self.runtime,
            config: &self.config,
            expected_genesis_hash: hash(1),
            now_ms,
            identity: &self.identity,
            signer_keys: &self.signers,
            stake: &self.stake,
            stake_history: &self.history,
            current_epoch,
            now_unix: 0,
        })
    }
}

fn codes(report: &DevnetJoinGateReport) -> Vec<&'static str> {
    report.join_blockers.iter().map(|b| b.code).collect()
}

fn assert_never_joined(report: &DevnetJoinGateReport) {
    assert!(!report.join_ready);
    assert!(!report.validator_ready);
    assert!(!report.joined_cluster);
    assert!(!report.casts_votes);
    assert!(!report.join_blockers.is_empty());
    assert!(report.has_join_blocker("participation.canonical_not_implemented"));
    assert!(report.has_join_blocker("key.custody_unproven"));
    assert!(report.has_join_blocker("stake.live_account_unproven"));
    assert!(report.has_join_blocker("live_proof.no_live_cluster_evidence"));
}

#[test]
fn perfect_review_still_refuses_join_with_exact_blockers() {
    let fixture = Fixture::new();
    let report = fixture.evaluate();
    assert!(report.ready_for_devnet_join_review, "{:?}", report.blockers);
    assert!(report.blockers.is_empty());
    assert_never_joined(&report);
    // Small-tier observer hardware passes review; every validator
    // floor it misses is named exactly for a join.
    assert_eq!(
        codes(&report),
        vec![
            "hardware.profile_not_validator",
            "hardware.cores_below_validator_floor",
            "hardware.ram_gib_below_validator_floor",
            "hardware.nvme_capacity_gb_below_validator_floor",
            "hardware.nvme_write_mb_per_sec_below_validator_floor",
            "hardware.bandwidth_mbit_per_sec_below_validator_floor",
            "hardware.disk_free_gb_below_validator_floor",
            "hardware.declared_not_measured",
            "key.custody_unproven",
            "stake.live_account_unproven",
            "live_proof.canonical_networking_unsatisfied",
            "live_proof.canonical_consensus_unsatisfied",
            "live_proof.agave_differential_unsatisfied",
            "live_proof.stake_unsatisfied",
            "live_proof.key_custody_unsatisfied",
            "live_proof.epoch_binding_unproven",
            "live_proof.no_live_cluster_evidence",
            "participation.canonical_not_implemented",
        ]
    );
    let cores = &report.join_blockers_in(JoinBlockerCategory::Hardware)[1];
    assert!(
        cores.detail.contains("declared 4 cores"),
        "{}",
        cores.detail
    );
    assert!(cores.detail.contains("floor 64 cores"), "{}", cores.detail);
    let epoch = report
        .join_blockers
        .iter()
        .find(|b| b.code == "live_proof.epoch_binding_unproven")
        .unwrap();
    assert!(epoch.detail.contains("epoch 7"), "{}", epoch.detail);
    assert!(epoch.detail.contains("epoch 701"), "{}", epoch.detail);
}

#[test]
fn validator_tier_declaration_clears_floors_but_not_join() {
    let mut fixture = Fixture::new();
    let floors = HardwareProfileKind::Validator.minimums();
    fixture.config.hardware_profile = HardwareProfileKind::Validator;
    fixture.config.hardware = DeclaredHardware {
        cores: floors.cores,
        ram_gib: floors.ram_gib,
        nvme_capacity_gb: floors.nvme_capacity_gb,
        nvme_write_mb_per_sec: floors.nvme_write_mb_per_sec,
        bandwidth_mbit_per_sec: floors.bandwidth_mbit_per_sec,
        disk_free_gb: floors.disk_free_gb,
    };
    assert!(fixture.config.validator_hardware_blockers().is_empty());
    let report = fixture.evaluate();
    assert!(report.ready_for_devnet_join_review, "{:?}", report.blockers);
    assert_never_joined(&report);
    // Declared is not measured: that blocker survives exact floors.
    assert_eq!(
        report
            .join_blockers_in(JoinBlockerCategory::Hardware)
            .iter()
            .map(|b| b.code)
            .collect::<Vec<_>>(),
        vec!["hardware.declared_not_measured"]
    );
}

#[test]
fn hardware_unknown_absurd_and_inconsistent_block_exactly() {
    let mut config = devnet_config();
    config.hardware_profile = HardwareProfileKind::Validator;
    config.hardware = DeclaredHardware::default();
    let blockers = config.validator_hardware_blockers();
    assert_eq!(blockers.len(), 6);
    assert!(
        blockers
            .iter()
            .all(|b| b.detail.contains("unknown (0 declared)"))
    );

    config.hardware.cores = MAX_DECLARED_CORES + 1;
    config.hardware.nvme_capacity_gb = 8_000;
    config.hardware.disk_free_gb = 9_000;
    let blockers = config.validator_hardware_blockers();
    assert!(
        blockers[0].detail.contains("plausibility cap"),
        "{blockers:?}"
    );
    assert_eq!(
        blockers.last().unwrap().code,
        "hardware.disk_free_exceeds_nvme_capacity"
    );
}

#[test]
fn key_and_stake_problems_mirror_into_exact_join_blockers() {
    // Wrong signer + duplicate purpose + invalid key.
    let mut fixture = Fixture::new();
    fixture.signers[1].public_key = pubkey(42);
    fixture.signers.push(fixture.signers[0]);
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert_never_joined(&report);
    let key_details: Vec<&str> = report
        .join_blockers_in(JoinBlockerCategory::Key)
        .iter()
        .map(|b| b.detail.as_str())
        .collect();
    assert!(key_details.iter().any(|d| d.contains("authorized voter")));
    assert!(
        key_details
            .iter()
            .any(|d| d.contains("2 signers presented"))
    );

    let mut fixture = Fixture::new();
    fixture.signers[0].public_key = [0u8; 32];
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert!(
        report
            .join_blockers_in(JoinBlockerCategory::Key)
            .iter()
            .any(|b| b.detail.contains("valid non-weak Ed25519"))
    );

    // Lockup custodian inside the plan defeats the lockup.
    let keys = key_set();
    let mut fixture = Fixture::new();
    fixture.stake = stake_account(
        &keys,
        &fixture.history.clone(),
        Lockup {
            unix_timestamp: 0,
            epoch: 800,
            custodian: Some(keys.stake_staker),
        },
    );
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert_eq!(report.failed_checks(), vec!["stake_account_matches_plan"]);
    assert!(
        report
            .join_blockers_in(JoinBlockerCategory::Stake)
            .iter()
            .any(|b| b.code == "stake.account_not_matching_plan"
                && b.detail
                    .contains("lockup custodian is the planned stake staker"))
    );
    assert_never_joined(&report);
}

#[test]
fn stake_unknown_and_future_delegation_block_exactly() {
    let mut fixture = Fixture::new();
    fixture.history = StakeHistory::new();
    let report = fixture.evaluate();
    assert!(!report.ready_for_devnet_join_review);
    assert!(report.has_join_blocker("stake.effective_unknown"));
    assert_never_joined(&report);

    // Evaluating before the delegation epoch: future stake.
    let fixture = Fixture::new();
    let report = fixture.evaluate_at(DELEGATION_EPOCH - 1, 7_500);
    assert!(!report.ready_for_devnet_join_review);
    assert!(
        report
            .join_blockers_in(JoinBlockerCategory::Stake)
            .iter()
            .any(|b| b.code == "stake.delegation_not_matching_plan"
                && b.detail.contains("in the future"))
    );
    assert_never_joined(&report);
}

#[test]
fn gate_proof_records_do_not_empty_live_proof_blockers() {
    let mut fixture = Fixture::new();
    assert_eq!(
        fixture.runtime.unsatisfied_gate_proofs(),
        ProofKind::ALL.to_vec()
    );
    let proof = |kind: ProofKind, n: u8| {
        Some(GateProof {
            kind,
            evidence_digest: hash(n),
            epoch: 7,
            valid_from_slot: 100,
            valid_until_slot: 110,
        })
    };
    let evidence = GateEvidence {
        canonical_networking: proof(ProofKind::CanonicalNetworking, 11),
        canonical_consensus: proof(ProofKind::CanonicalConsensus, 12),
        agave_differential: proof(ProofKind::AgaveDifferential, 13),
        stake: proof(ProofKind::Stake, 14),
        key_custody: proof(ProofKind::KeyCustody, 15),
    };
    fixture
        .runtime
        .request_validator_ready(&evidence, 7, 110, 7_100)
        .unwrap();
    assert!(fixture.runtime.unsatisfied_gate_proofs().is_empty());
    // Evidence-present is still not joined/voting.
    assert!(fixture.runtime.request_join_cluster().is_err());
    assert!(fixture.runtime.request_voting().is_err());

    let report = fixture.evaluate_at(EFFECTIVE_EPOCH, 7_500);
    assert!(report.ready_for_devnet_join_review, "{:?}", report.blockers);
    assert_never_joined(&report);
    assert!(!codes(&report).iter().any(|c| c.ends_with("_unsatisfied")));
    assert!(report.has_join_blocker("live_proof.gate_records_unverified"));
    assert!(report.has_join_blocker("live_proof.epoch_binding_unproven"));

    // Tip past proof expiry demotes the gate; every proof kind is
    // named unsatisfied again.
    fixture
        .runtime
        .record_resource_sample(ResourceSample {
            observed_tip_slot: 111,
            cpu_permille: 2_500,
            ram_used_bytes: 2 * 1024 * 1024 * 1024,
            ram_total_bytes: 8 * 1024 * 1024 * 1024,
            at_ms: 7_600,
        })
        .unwrap();
    assert_eq!(
        fixture.runtime.unsatisfied_gate_proofs(),
        ProofKind::ALL.to_vec()
    );
    let report = fixture.evaluate_at(EFFECTIVE_EPOCH, 7_700);
    assert_never_joined(&report);
    assert!(report.has_join_blocker("live_proof.canonical_networking_unsatisfied"));
    assert!(report.has_join_blocker("live_proof.key_custody_unsatisfied"));
}
