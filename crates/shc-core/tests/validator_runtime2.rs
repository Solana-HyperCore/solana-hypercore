#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Operator config / hardware gates / health / shutdown tests.
//!
//! Nothing here joins a cluster, casts votes, holds keys, stakes, or
//! touches mainnet: every assertion is about config validation,
//! declared-hardware floors, readiness over synthetic evidence, and
//! the deterministic shutdown model. Validator mode and mainnet must
//! refuse with exact blockers; unknown hardware/health never passes.

use shc_core::validator_runtime::*;

fn hash(n: u8) -> Hash32 {
    let mut digest = [0u8; 32];
    digest[0] = n;
    digest[1] = 0xC0;
    digest
}

const EXAMPLE: &str = r#"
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
"#;

fn observer_config() -> ValidatorNodeConfig {
    parse_validator_config(EXAMPLE).unwrap()
}

fn to_observer_ready(rt: &mut ValidatorRuntime) {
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
}

#[test]
fn example_config_parses_and_passes_observer_dry_run_only() {
    let config = observer_config();
    assert_eq!(config.mode, NodeMode::Observer);
    assert_eq!(config.cluster, ClusterTarget::Devnet);
    let report = config.validate();
    assert!(
        report.observer_dry_run_ready,
        "{:?}",
        report.failed_checks()
    );
    assert!(!report.validator_ready);
    assert!(report.blockers.is_empty());
}

#[test]
fn validator_mode_refused_with_exact_blockers_even_on_validator_hardware() {
    let mut config = observer_config();
    config.mode = NodeMode::Validator;
    config.hardware_profile = HardwareProfileKind::Validator;
    config.hardware = DeclaredHardware {
        cores: 64,
        ram_gib: 256,
        nvme_capacity_gb: 8_000,
        nvme_write_mb_per_sec: 6_000,
        bandwidth_mbit_per_sec: 25_000,
        disk_free_gb: 2_000,
    };
    let report = config.validate();
    assert!(!report.observer_dry_run_ready);
    assert!(!report.validator_ready);
    assert_eq!(report.blockers.len(), VALIDATOR_GATE_BLOCKERS.len());
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "mode" && c.status == CheckStatus::Blocked)
    );
}

#[test]
fn mainnet_and_participation_switches_refuse_by_name() {
    let mut config = observer_config();
    config.cluster = ClusterTarget::MainnetBeta;
    let report = config.validate();
    assert!(!report.observer_dry_run_ready);
    assert!(report.blockers.iter().any(|b| b.contains("Mainnet")));

    for flip in 0..3 {
        let mut config = observer_config();
        match flip {
            0 => config.join_cluster = true,
            1 => config.enable_voting = true,
            _ => config.enable_leader_production = true,
        }
        let report = config.validate();
        assert!(!report.observer_dry_run_ready);
        assert_eq!(report.failed_checks().len(), 1);
    }
}

#[test]
fn hardware_floors_unknown_and_below_floor_never_pass() {
    // Defaults declare no hardware: unknown, not ready.
    let report = ValidatorNodeConfig::default_observer_dry_run().validate();
    assert!(!report.observer_dry_run_ready);
    assert!(
        report
            .checks
            .iter()
            .filter(|c| c.name.starts_with("hardware."))
            .all(|c| c.status == CheckStatus::Unknown)
    );

    // One core short of the small floor fails exactly that check.
    let mut config = observer_config();
    config.hardware.cores = 3;
    let report = config.validate();
    assert!(!report.observer_dry_run_ready);
    let failed = report.failed_checks();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].name, "hardware.cores");

    // Full profile demands full floors even in observer mode.
    let mut config = observer_config();
    config.hardware_profile = HardwareProfileKind::Full;
    assert!(!config.validate().observer_dry_run_ready);

    // Tier floors match docs/BENCHMARKS.md shapes.
    assert_eq!(HardwareProfileKind::Small.minimums().cores, 4);
    assert_eq!(HardwareProfileKind::Full.minimums().ram_gib, 128);
    assert_eq!(
        HardwareProfileKind::Validator
            .minimums()
            .bandwidth_mbit_per_sec,
        25_000
    );
    assert_eq!(
        HardwareProfileKind::minimum_for_mode(NodeMode::Validator),
        HardwareProfileKind::Validator
    );
}

#[test]
fn parser_refuses_secrets_unknowns_duplicates_and_bad_values() {
    for text in [
        "[node]\nidentity_keypair = \"/keys/id.json\"\n",
        "[node]\nvote_account = \"abc\"\n",
        "[safety]\nstake_lamports = 100\n",
        "[node]\nmode = \"observer\"\nmode = \"observer\"\n",
        "[node]\nunknown_key = 1\n",
        "[bogus]\nmode = \"observer\"\n",
        "mode = \"observer\"\n",
        "[node]\nmode = observer\n",
        "[hardware]\ncores = -4\n",
        "[node]\nmode = \"super-validator\"\n",
        "[safety]\nenable_voting = yes\n",
    ] {
        assert!(parse_validator_config(text).is_err(), "must refuse: {text}");
    }
    let err = parse_validator_config("[node]\nidentity_keypair = \"x\"\n").unwrap_err();
    assert_eq!(err.line, 2);
    assert!(err.detail.contains("no keys"));
}

#[test]
fn rpc_and_data_dir_rules() {
    let mut config = observer_config();
    config.rpc_url = Some("https://user:pass@example.com".to_string());
    assert!(!config.validate().observer_dry_run_ready);
    config.rpc_url = Some("http://api.devnet.solana.com".to_string());
    assert!(!config.validate().observer_dry_run_ready);
    config.rpc_url = None; // devnet requires an endpoint label
    let report = config.validate();
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "rpc_url" && c.status == CheckStatus::Unknown)
    );
    config.cluster = ClusterTarget::Local; // local dry-run needs none
    assert!(config.validate().observer_dry_run_ready);

    let mut config = observer_config();
    config.data_dir = "relative/path".to_string();
    assert!(!config.validate().observer_dry_run_ready);
    config.data_dir = "/var/lib/../etc".to_string();
    assert!(!config.validate().observer_dry_run_ready);
    config.data_dir = "/".to_string();
    assert!(!config.validate().observer_dry_run_ready);
}

#[test]
fn readiness_healthy_only_with_fresh_matched_evidence() {
    let config = observer_config();
    let mut rt = ValidatorRuntime::new(config.runtime_config()).unwrap();
    // Fresh runtime: live, not ready, validator never ready.
    let report = rt.readiness(&config, 0);
    assert!(report.live);
    assert!(!report.observer_ready);
    assert!(!report.validator_ready);
    assert_eq!(report.status, HealthStatus::NotReady);

    to_observer_ready(&mut rt);
    let report = rt.readiness(&config, 7_500);
    assert_eq!(report.status, HealthStatus::Healthy, "{:?}", report.checks);
    assert!(report.observer_ready);
    assert!(!report.validator_ready);
    assert_eq!(rt.last_resource_sample_ms(), Some(5_500));

    // Stale sample: observer state alone is not readiness.
    let report = rt.readiness(&config, 5_500 + 30_001);
    assert!(!report.observer_ready);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "resource_sample_age" && c.status == CheckStatus::Fail)
    );

    // Sample clock ahead of now: unknown freshness, never fresh.
    let report = rt.readiness(&config, 1_000);
    assert!(!report.observer_ready);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "resource_sample_age" && c.status == CheckStatus::Unknown)
    );
}

#[test]
fn readiness_degraded_on_ram_pressure_and_halted_not_live() {
    let config = observer_config();
    let mut rt = ValidatorRuntime::new(config.runtime_config()).unwrap();
    to_observer_ready(&mut rt);
    rt.record_resource_sample(ResourceSample {
        observed_tip_slot: 110,
        cpu_permille: 2_500,
        ram_used_bytes: 79 * 1024 * 1024 * 100, // ~95% of 8 GiB
        ram_total_bytes: 8 * 1024 * 1024 * 1024,
        at_ms: 7_100,
    })
    .unwrap();
    let report = rt.readiness(&config, 7_200);
    assert!(report.observer_ready);
    assert_eq!(report.status, HealthStatus::Degraded);

    rt.halt(HaltReason::OperatorRequested, 7_300).unwrap();
    let report = rt.readiness(&config, 7_400);
    assert!(!report.live);
    assert!(!report.observer_ready);
    assert_eq!(report.status, HealthStatus::Halted);
}

#[test]
fn shutdown_ordered_idempotent_and_deadline_enforced() {
    assert!(ShutdownCoordinator::new(0).is_err());
    assert!(ShutdownCoordinator::new(MAX_SHUTDOWN_DEADLINE_MS + 1).is_err());

    let mut shutdown = ShutdownCoordinator::new(120_000).unwrap();
    assert!(shutdown.accepts_new_work());
    assert_eq!(
        shutdown.complete_step(ShutdownStep::StopIngest, 0),
        Err(ShutdownError::NotRequested)
    );
    let report = shutdown.request(1_000).unwrap();
    assert_eq!(report.phase, ShutdownPhase::Draining);
    assert!(!report.accepts_new_work);
    assert_eq!(report.deadline_at_ms, Some(121_000));
    // Second signal keeps the original deadline.
    let report = shutdown.request(60_000).unwrap();
    assert_eq!(report.deadline_at_ms, Some(121_000));
    // Out-of-order step refuses without progress.
    assert!(matches!(
        shutdown.complete_step(ShutdownStep::FlushJournal, 61_000),
        Err(ShutdownError::OutOfOrderStep { .. })
    ));
    assert_eq!(shutdown.report().completed_steps.len(), 0);
    for (index, step) in ShutdownStep::ALL.into_iter().enumerate() {
        shutdown
            .complete_step(step, 62_000 + index as u64 * 100)
            .unwrap();
    }
    let report = shutdown.report();
    assert_eq!(report.phase, ShutdownPhase::Stopped);
    assert!(report.graceful);
    assert!(report.incomplete_steps.is_empty());
    assert_eq!(
        shutdown.complete_step(ShutdownStep::StopIngest, 63_000),
        Err(ShutdownError::AlreadyStopped)
    );

    // Deadline exceeded mid-shutdown: forced stop, never graceful,
    // incomplete steps named.
    let mut shutdown = ShutdownCoordinator::new(1_000).unwrap();
    shutdown.request(0).unwrap();
    shutdown
        .complete_step(ShutdownStep::StopIngest, 100)
        .unwrap();
    let report = shutdown.check_deadline(1_001).unwrap();
    assert_eq!(report.phase, ShutdownPhase::ForcedStop);
    assert!(!report.graceful);
    assert_eq!(report.incomplete_steps.len(), 4);

    let mut shutdown = ShutdownCoordinator::new(1_000).unwrap();
    shutdown.request(0).unwrap();
    assert!(matches!(
        shutdown.complete_step(ShutdownStep::StopIngest, 1_001),
        Err(ShutdownError::DeadlineExceeded { .. })
    ));
    assert_eq!(shutdown.phase(), ShutdownPhase::ForcedStop);
    assert!(shutdown.report().completed_steps.is_empty());

    // Timestamp regression refuses.
    let mut shutdown = ShutdownCoordinator::new(1_000).unwrap();
    shutdown.request(500).unwrap();
    assert!(matches!(
        shutdown.request(499),
        Err(ShutdownError::TimestampRegression { .. })
    ));
}

#[test]
fn missing_operations_inventory_is_exact_and_nonempty() {
    assert!(MISSING_VALIDATOR_OPERATIONS.len() >= 10);
    let joined = MISSING_VALIDATOR_OPERATIONS.join("\n");
    for needle in [
        "key custody",
        "Stake",
        "gossip",
        "Turbine",
        "QUIC",
        "Consensus",
        "Leader",
        "snapshot",
        "RPC",
        "failover",
    ] {
        assert!(joined.contains(needle), "missing inventory entry: {needle}");
    }
}

#[test]
fn rpc_loopback_lookalikes_and_empty_host_refused() {
    for url in [
        "https://",
        "https:///path",
        "http://127.0.0.1.evil.example",
        "http://localhost.evil.example",
        "https://exa_mple.com",
        "https://example.com:0",
        "https://example.com:99999",
        "https://example.com:abc",
        "https://-bad.example.com",
    ] {
        let mut config = observer_config();
        config.rpc_url = Some(url.to_string());
        assert!(
            !config.validate().observer_dry_run_ready,
            "must refuse {url}"
        );
    }
    for url in [
        "https://api.devnet.solana.com",
        "https://example.com:8899/path",
        "http://127.0.0.1:8899",
        "http://localhost:8899",
        "http://[::1]:8899",
    ] {
        let mut config = observer_config();
        config.rpc_url = Some(url.to_string());
        assert!(
            config.validate().observer_dry_run_ready,
            "must accept {url}"
        );
    }
}

#[test]
fn hardware_absurd_and_inconsistent_declarations_refused() {
    let mut config = observer_config();
    config.hardware.cores = MAX_DECLARED_CORES + 1;
    assert!(!config.validate().observer_dry_run_ready);
    let mut config = observer_config();
    config.hardware.disk_free_gb = config.hardware.nvme_capacity_gb + 1;
    let report = config.validate();
    assert!(!report.observer_dry_run_ready);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "hardware.consistency" && c.status == CheckStatus::Fail)
    );
}

#[test]
fn data_dir_system_and_dot_components_refused() {
    for dir in [
        "/etc/hypercore",
        "/usr/lib/hypercore",
        "/root/data",
        "/var/lib/./hypercore",
        "/var/lib//hypercore",
        "/var/lib/hypercore/",
    ] {
        let mut config = observer_config();
        config.data_dir = dir.to_string();
        assert!(
            !config.validate().observer_dry_run_ready,
            "must refuse {dir}"
        );
    }
}

#[test]
fn parser_refuses_duplicate_sections_and_more_secret_keys() {
    for text in [
        "[node]\nmode = \"observer\"\n[node]\ncluster = \"local\"\n",
        "[node]\napi_key = \"x\"\n",
        "[node]\nwallet = \"x\"\n",
        "[safety]\nauth_token = \"x\"\n",
    ] {
        assert!(parse_validator_config(text).is_err(), "must refuse: {text}");
    }
}

#[test]
fn readiness_refuses_unsafe_config_and_unknown_cpu_capacity() {
    // Good metrics cannot bless validator/mainnet/participation config.
    for mutate in 0..3 {
        let mut config = observer_config();
        match mutate {
            0 => config.mode = NodeMode::Validator,
            1 => config.cluster = ClusterTarget::MainnetBeta,
            _ => config.enable_voting = true,
        }
        let mut rt = ValidatorRuntime::new(config.runtime_config()).unwrap();
        to_observer_ready(&mut rt);
        let report = rt.readiness(&config, 7_500);
        assert!(!report.observer_ready, "mutate {mutate}");
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "config_safety" && c.status == CheckStatus::Fail)
        );
    }
    // Unknown declared cores: CPU headroom unknown, never Healthy.
    let mut config = observer_config();
    config.hardware.cores = 0;
    let mut rt = ValidatorRuntime::new(config.runtime_config()).unwrap();
    to_observer_ready(&mut rt);
    let report = rt.readiness(&config, 7_500);
    assert_ne!(report.status, HealthStatus::Healthy);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "cpu_headroom" && c.status == CheckStatus::Unknown)
    );
}

#[test]
fn shutdown_request_after_stop_or_deadline_refuses() {
    let mut shutdown = ShutdownCoordinator::new(1_000).unwrap();
    shutdown.request(0).unwrap();
    // Repeat request after deadline forces stop, not idempotent success.
    assert!(matches!(
        shutdown.request(1_001),
        Err(ShutdownError::DeadlineExceeded { .. })
    ));
    assert_eq!(shutdown.phase(), ShutdownPhase::ForcedStop);
    assert_eq!(shutdown.request(1_002), Err(ShutdownError::AlreadyStopped));

    let mut shutdown = ShutdownCoordinator::new(120_000).unwrap();
    shutdown.request(0).unwrap();
    for (index, step) in ShutdownStep::ALL.into_iter().enumerate() {
        shutdown
            .complete_step(step, 100 + index as u64 * 100)
            .unwrap();
    }
    assert_eq!(shutdown.request(1_000), Err(ShutdownError::AlreadyStopped));
}
