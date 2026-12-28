//! (track 20/20): validator runtime integration + honest status.
//!
//! Simple words: one local command
//! (`hypercore validator pipeline-local --config PATH [--json]`)
//! runs the observer pipeline end to end over synthetic evidence.
//! Its status lines separate live (measured/executed here), model
//! (state machine over synthetic evidence), and blocked (absent or
//! unproven). UDP egress, validator hardware, real-cluster replay
//! coverage, BLS consensus, Devnet join, voting, and leader
//! production stay blocked under every fact set, the overall class
//! is model at best, and the devnet join gate stays fail-closed
//! (join_ready/validator_ready/joined/casts_votes always false)
//! until live proofs exist. No test here claims a Devnet join.

use shc_core::auth::sign_message;
use shc_core::devnet_join_gate::*;
use shc_core::identity_workflow::{Cluster, Economics, IdentityWorkflow, KeySet};
use shc_core::stake_workflow::{StakeAccount, StakeConfig, StakeHistory};
use shc_core::validator_runtime::*;

fn observer_config() -> ValidatorNodeConfig {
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

fn class_of(statuses: &[ClassifiedStatus], name: &str) -> StatusClass {
    statuses
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("missing status {name}"))
        .class
}

fn maximal_facts() -> LocalPipelineFacts {
    LocalPipelineFacts {
        probed_cores: Some(64),
        config_observer_ready: true,
        observer_ready_model: true,
        shutdown_graceful_model: true,
        double_vote_refused: true,
        validator_hardware_blocker_codes: Vec::new(),
    }
}

#[test]
fn always_blocked_lines_blocked_under_maximal_and_minimal_facts() {
    for facts in [
        maximal_facts(),
        LocalPipelineFacts {
            probed_cores: None,
            config_observer_ready: false,
            observer_ready_model: false,
            shutdown_graceful_model: false,
            double_vote_refused: false,
            validator_hardware_blocker_codes: vec!["hardware.cores_below_validator_floor"],
        },
    ] {
        let statuses = classify_local_pipeline(&facts);
        for name in LOCAL_PIPELINE_ALWAYS_BLOCKED {
            assert_eq!(
                class_of(&statuses, name),
                StatusClass::Blocked,
                "{name} must stay blocked"
            );
        }
        // The four named honesty lines are all present by name.
        for name in [
            "udp_egress",
            "validator_hardware",
            "replay_coverage",
            "bls_consensus",
        ] {
            assert!(LOCAL_PIPELINE_ALWAYS_BLOCKED.contains(&name), "{name}");
        }
        assert_ne!(local_pipeline_overall_class(&facts), StatusClass::Live);
    }
    // Coverage/BLS details say why, not just "blocked".
    let statuses = classify_local_pipeline(&maximal_facts());
    let coverage = statuses
        .iter()
        .find(|s| s.name == "replay_coverage")
        .unwrap();
    assert!(
        coverage.detail.contains("not real-cluster coverage"),
        "{}",
        coverage.detail
    );
    assert!(coverage.detail.contains("uncovered"), "{}", coverage.detail);
    let bls = statuses.iter().find(|s| s.name == "bls_consensus").unwrap();
    assert!(bls.detail.contains("BLS12-381"), "{}", bls.detail);
    assert!(bls.detail.contains("not proven"), "{}", bls.detail);
}

#[test]
fn pipeline_end_to_end_overall_model_never_live_or_joined() {
    let report = run_local_observer_pipeline(&observer_config(), Some(4)).unwrap();
    assert_eq!(report.overall_class, StatusClass::Model);
    assert!(report.observer_ready_model);
    assert!(!report.validator_ready);
    assert!(!report.joined_cluster);
    assert!(!report.casts_votes);
    for name in LOCAL_PIPELINE_ALWAYS_BLOCKED {
        assert_eq!(
            class_of(&report.statuses, name),
            StatusClass::Blocked,
            "{name}"
        );
    }
    // Live is only for what was measured/executed in-process.
    for status in &report.statuses {
        if status.class == StatusClass::Live {
            assert!(
                matches!(status.name, "probed_cores" | "config_validation"),
                "unexpected live line {}",
                status.name
            );
        }
    }
    assert!(
        report.label.contains("blocked, not live"),
        "{}",
        report.label
    );
    assert!(report.label.contains("not joined"), "{}", report.label);
}

#[test]
fn join_gate_fail_closed_and_names_udp_coverage_bls() {
    // Deliberately unready inputs: fresh identity workflow (not
    // terminal), no signers, uninitialized stake. The gate must
    // refuse review and join, naming every unproven area.
    let pubkey = |n: u8| sign_message(&[n; 32], b"nr20-synthetic-pubkey-only").1;
    let keys = KeySet {
        identity: pubkey(1),
        vote_account: pubkey(2),
        authorized_voter: pubkey(3),
        withdraw_authority: pubkey(4),
        stake_account: pubkey(5),
        stake_staker: pubkey(6),
        stake_withdrawer: pubkey(7),
        voter_equals_identity_acknowledged: false,
    };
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
    let identity = IdentityWorkflow::new(Cluster::Devnet, keys, economics).unwrap();
    let config = observer_config();
    let runtime = ValidatorRuntime::new(config.runtime_config()).unwrap();
    let stake = StakeAccount::new(
        keys.stake_account,
        StakeConfig {
            min_delegation_lamports: 1_000_000_000,
            warmup_cooldown_rate_bps: 2_500,
        },
    )
    .unwrap();
    let history = StakeHistory::new();
    let mut genesis = [0u8; 32];
    genesis[0] = 1;
    let report = evaluate_devnet_join_gate(&DevnetJoinGateInputs {
        runtime: &runtime,
        config: &config,
        expected_genesis_hash: genesis,
        now_ms: 0,
        identity: &identity,
        signer_keys: &[],
        stake: &stake,
        stake_history: &history,
        current_epoch: 701,
        now_unix: 0,
    });
    assert!(!report.ready_for_devnet_join_review);
    assert!(!report.join_ready);
    assert!(!report.validator_ready);
    assert!(!report.joined_cluster);
    assert!(!report.casts_votes);
    assert!(!report.join_blockers.is_empty());
    for category in [
        JoinBlockerCategory::Hardware,
        JoinBlockerCategory::Key,
        JoinBlockerCategory::Stake,
        JoinBlockerCategory::LiveProof,
        JoinBlockerCategory::Participation,
    ] {
        assert!(
            !report.join_blockers_in(category).is_empty(),
            "missing {category} blockers"
        );
    }
    let live = report
        .join_blockers
        .iter()
        .find(|b| b.code == "live_proof.no_live_cluster_evidence")
        .expect("live-cluster blocker present");
    for needle in ["UDP egress is unproven", "replay coverage", "BLS"] {
        assert!(
            live.detail.contains(needle),
            "missing {needle}: {}",
            live.detail
        );
    }
    assert!(report.has_join_blocker("participation.canonical_not_implemented"));
    assert!(report.label.contains("not joined"), "{}", report.label);
    // Participation requests refuse on the same runtime.
    assert!(runtime.request_join_cluster().is_err());
    assert!(runtime.request_voting().is_err());
    assert!(runtime.request_leader_production().is_err());
}
