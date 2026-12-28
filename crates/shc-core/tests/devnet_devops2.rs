#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! DevOps model tests: systemd contract, health probes/alerts,
//! upgrade/rollback, and the reference systemd unit.
//!
//! In simple words: the files an operator would install are parsed
//! and checked together here, and every unsafe mutation of them
//! (root user, auto-restart, network access, boot enablement,
//! environment secrets, short stop timeout, unverified upgrade)
//! must be refused by name. Nothing here installs anything, starts
//! a service, joins a cluster, votes, holds keys, or touches
//! mainnet/devnet: devnet appears only as the example config's
//! observer target label.

use shc_core::validator_runtime::*;

// Reference systemd unit kept inline for contract validation; the
// deploy/ tree was removed 2026-12-28, operators adapt this unit.
const SHIPPED_UNIT: &str = r#"# Solana Hypercore observer dry-run unit.
#
# HONEST SCOPE: this runs ONE synthetic observer dry-run and exits.
# It does not join a cluster, vote, produce blocks, hold keys, or
# touch mainnet/devnet state, because canonical participation does
# not exist in this runtime yet. Type=oneshot is deliberate: do not
# change this into a long-running "validator" service until the
# ready gates in docs/VALIDATOR-RUNBOOK.md all pass with evidence.
#
# Install (see runbook): create the hypercore user and data dir,
# install the binary and /etc/hypercore/validator.toml (mode 0640),
# then: systemctl daemon-reload && systemctl start hypercore-validator
# Check: systemctl status hypercore-validator; journalctl -u hypercore-validator
# Full install/health/upgrade/rollback runbook: docs/VALIDATOR-RUNBOOK.md.
# This unit's shape is enforced by validator_runtime::validate_systemd_unit
# (tests/devnet_devops2.rs): root user, Restart!=no, short TimeoutStopSec,
# network access, [Install], extra Exec* hooks, or Environment secrets fail.

[Unit]
Description=Solana Hypercore observer dry-run (not a joined validator)
Documentation=file:///usr/share/doc/hypercore/VALIDATOR-RUNBOOK.md
# No network: the dry-run is synthetic/local and the binary's RPC
# code paths must not be reachable from this unit (E-19).
After=local-fs.target

[Service]
Type=oneshot
User=hypercore
Group=hypercore
ExecStart=/usr/local/bin/hypercore validator dry-run observer --config /etc/hypercore/validator.toml
# Graceful-stop budget. MUST exceed limits.shutdown_deadline_ms in
# validator.toml (example: 120000 ms = 120 s, hence 130 s here).
# If you raise shutdown_deadline_ms, raise this to match +10 s;
# config check cannot edit the unit for you.
TimeoutStopSec=130
# E4-07: explicit start budget. Worst case is a dry-run that uses
# its full shutdown deadline (120 s example; config cap 600 s), so
# 660 s covers every valid config. Without this, the manager
# default (~90 s) kills a slow-but-healthy oneshot.
TimeoutStartSec=660
KillSignal=SIGTERM
Restart=no
StateDirectory=hypercore
StateDirectoryMode=0750
NoNewPrivileges=true
CapabilityBoundingSet=
PrivateDevices=true
PrivateTmp=true
ProtectHostname=true
ProtectClock=true
ProtectKernelModules=true
ProtectKernelLogs=true
RestrictNamespaces=true
# data_dir in validator.toml must be /var/lib/hypercore (StateDirectory
# below) or added here; ProtectSystem=strict makes the rest read-only.
ReadWritePaths=/var/lib/hypercore
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
# No key material, stake, or funds may ever be placed in the
# environment or config of this unit.
PrivateNetwork=true
IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service
UMask=0027
LimitNOFILE=1024
# E4-31: these caps bound the synthetic dry-run only; they are not
# the declared hardware tier (example: 4 cores/8 GiB). Doctor run
# outside the unit compares declared vs probed cores, so in-unit
# and out-of-unit readiness can differ by design: the unit proves
# the dry-run fits in 2G/2 cores, doctor proves the host shape.
MemoryMax=2G
CPUQuota=200%
TasksMax=128
PrivateUsers=true
ProtectProc=invisible
ProcSubset=pid
RemoveIPC=true
SystemCallErrorNumber=EPERM
# No RUST_BACKTRACE: journal logs must not embed builder paths.

# No [Install] section on purpose: this synthetic dry-run must NOT
# run at every boot. Start it manually (systemctl start
# hypercore-validator) after config check + doctor pass.
"#;
const SHIPPED_CONFIG: &str = include_str!("../../../docs/validator.toml.example");

fn shipped_config() -> ValidatorNodeConfig {
    // The shipped example carries 0 sentinel thresholds and
    // must NOT pass config check as copied; tests that need a ready
    // config set measured thresholds explicitly, as an operator must.
    let mut config = parse_validator_config(SHIPPED_CONFIG).unwrap();
    config.min_shreds_per_sec = 100;
    config.min_replay_tps = 1_000;
    config
}

fn failed_names(report: &DevopsReport) -> Vec<&'static str> {
    report
        .failed_checks()
        .iter()
        .map(|check| check.name)
        .collect()
}

fn validate_mutated(unit_text: &str) -> DevopsReport {
    let unit = parse_systemd_unit(unit_text).unwrap();
    validate_systemd_unit(&unit, &shipped_config())
}

// --- Shipped artifacts -----------------------------------------------------

#[test]
fn shipped_unit_and_example_config_pass_deploy_contract_together() {
    // Example as copied: sentinel thresholds, not ready.
    let example = parse_validator_config(SHIPPED_CONFIG).unwrap();
    assert!(!example.validate().observer_dry_run_ready);
    let config = shipped_config();
    assert_eq!(config.cluster, ClusterTarget::Devnet);
    assert!(config.validate().observer_dry_run_ready);

    let report = evaluate_deploy_readiness(&config, SHIPPED_UNIT, &ProbePolicy::default_observer());
    assert!(
        report.observer_deploy_ready,
        "systemd failures: {:?}; probe failures: {:?}",
        failed_names(&report.systemd),
        failed_names(&report.probe_policy)
    );
    assert!(!report.validator_ready);
    assert_eq!(report.label, DEVOPS_LABEL);
    // Example deadline 120000ms + 10s margin == shipped 130s.
    assert_eq!(required_timeout_stop_sec(&config), 130);
}

// --- Systemd parser --------------------------------------------------------

#[test]
fn systemd_parser_refuses_ambiguous_or_oversized_units() {
    // Duplicate singleton: later value would silently win.
    let dup = format!("{SHIPPED_UNIT}\nUser=root\n");
    // (appended under the last section, still Service)
    assert!(parse_systemd_unit(&dup).is_err());
    // Empty-value reset of ExecStart.
    let reset = SHIPPED_UNIT.replace(
        "ExecStart=/usr/local/bin/hypercore",
        "ExecStart=\nExecStart=/usr/local/bin/hypercore",
    );
    assert!(parse_systemd_unit(&reset).is_err());
    // Line continuation, unknown section, key before section, size.
    assert!(parse_systemd_unit("[Service]\nExecStart=/bin/true \\\n  --flag\n").is_err());
    assert!(parse_systemd_unit("[Socket]\nListenStream=1234\n").is_err());
    assert!(parse_systemd_unit("Type=oneshot\n").is_err());
    assert!(parse_systemd_unit(&"x".repeat(MAX_UNIT_TEXT_BYTES + 1)).is_err());
    assert!(parse_systemd_unit("").is_err());
    assert!(parse_systemd_unit("[Service]\nNotAKeyValue\n").is_err());
}

// --- Systemd validation mutations ------------------------------------------

#[test]
fn systemd_validation_refuses_unsafe_mutations_by_name() {
    let cases: Vec<(String, &str)> = vec![
        (
            SHIPPED_UNIT.replace("User=hypercore", "User=root"),
            "systemd.user",
        ),
        (
            SHIPPED_UNIT.replace("Type=oneshot", "Type=simple"),
            "systemd.type",
        ),
        (
            SHIPPED_UNIT.replace("Restart=no", "Restart=always"),
            "systemd.restart",
        ),
        (
            SHIPPED_UNIT.replace("TimeoutStopSec=130", "TimeoutStopSec=5"),
            "systemd.timeout_stop",
        ),
        (
            SHIPPED_UNIT.replace("TimeoutStopSec=130", "TimeoutStopSec=infinity"),
            "systemd.timeout_stop",
        ),
        (
            SHIPPED_UNIT.replace("KillSignal=SIGTERM", "KillSignal=SIGKILL"),
            "systemd.kill_signal",
        ),
        (
            SHIPPED_UNIT.replace("PrivateNetwork=true", "PrivateNetwork=false"),
            "systemd.network_isolation",
        ),
        (
            SHIPPED_UNIT.replace(
                "RestrictAddressFamilies=AF_UNIX",
                "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            ),
            "systemd.network_isolation",
        ),
        (
            SHIPPED_UNIT.replace("IPAddressDeny=any", "IPAddressAllow=10.0.0.0/8"),
            "systemd.network_isolation",
        ),
        (
            SHIPPED_UNIT.replace("ProtectSystem=strict", "ProtectSystem=full"),
            "systemd.hardening",
        ),
        (
            SHIPPED_UNIT.replace("NoNewPrivileges=true", "NoNewPrivileges=false"),
            "systemd.hardening",
        ),
        (
            SHIPPED_UNIT.replace(
                "CapabilityBoundingSet=",
                "CapabilityBoundingSet=CAP_NET_ADMIN",
            ),
            "systemd.hardening",
        ),
        (
            SHIPPED_UNIT.replace("ReadWritePaths=/var/lib/hypercore", "ReadWritePaths=/etc"),
            "systemd.read_write_paths",
        ),
        (
            SHIPPED_UNIT.replace("validator dry-run observer", "validator run"),
            "systemd.exec_start",
        ),
        (
            format!("{SHIPPED_UNIT}\n[Install]\nWantedBy=multi-user.target\n"),
            "systemd.no_install",
        ),
        (
            SHIPPED_UNIT.replace(
                "After=local-fs.target",
                "After=network-online.target\nWants=network-online.target",
            ),
            "systemd.no_network_deps",
        ),
    ];
    for (unit_text, expected_check) in cases {
        let report = validate_mutated(&unit_text);
        assert!(!report.ready, "mutation for {expected_check} passed");
        assert!(
            failed_names(&report).contains(&expected_check),
            "expected {expected_check} in {:?}",
            failed_names(&report)
        );
        assert!(!report.validator_ready);
    }
}

#[test]
fn systemd_validation_refuses_hooks_environment_and_unknown_keys() {
    // Insert into [Service] by appending: shipped unit ends in Service.
    for (extra, expected) in [
        ("ExecStartPre=/bin/sh -c id\n", "systemd.no_extra_exec"),
        ("Environment=API_TOKEN=secret\n", "systemd.no_environment"),
        (
            "EnvironmentFile=/etc/hypercore/env\n",
            "systemd.no_environment",
        ),
        (
            "AmbientCapabilities=CAP_NET_BIND_SERVICE\n",
            "systemd.hardening",
        ),
        ("TotallyMadeUpDirective=true\n", "systemd.unknown_keys"),
        ("SupplementaryGroups=sudo\n", "systemd.user"),
    ] {
        let report = validate_mutated(&format!("{SHIPPED_UNIT}\n{extra}"));
        assert!(!report.ready, "{extra} passed validation");
        assert!(
            failed_names(&report).contains(&expected),
            "{extra}: expected {expected} in {:?}",
            failed_names(&report)
        );
    }
}

#[test]
fn systemd_timeout_must_track_config_deadline() {
    let mut config = shipped_config();
    config.shutdown_deadline_ms = 121_500;
    assert_eq!(required_timeout_stop_sec(&config), 132);
    let unit = parse_systemd_unit(SHIPPED_UNIT).unwrap();
    let report = validate_systemd_unit(&unit, &config);
    assert!(failed_names(&report).contains(&"systemd.timeout_stop"));
    // And a validator-mode config fails even with the shipped unit.
    config.shutdown_deadline_ms = 120_000;
    config.mode = NodeMode::Validator;
    let report = validate_systemd_unit(&unit, &config);
    assert!(failed_names(&report).contains(&"systemd.config"));
    assert!(!report.ready && !report.validator_ready);
}

// --- Probes and alerts -----------------------------------------------------

#[test]
fn probe_policy_bounds_are_enforced() {
    assert!(ProbePolicy::default_observer().validate().ready);
    for policy in [
        ProbePolicy {
            period_ms: 10,
            ..ProbePolicy::default_observer()
        },
        ProbePolicy {
            timeout_ms: 30_000,
            ..ProbePolicy::default_observer()
        },
        ProbePolicy {
            failure_threshold: 0,
            ..ProbePolicy::default_observer()
        },
        ProbePolicy {
            success_threshold: 21,
            ..ProbePolicy::default_observer()
        },
        ProbePolicy {
            initial_delay_ms: 3_600_001,
            ..ProbePolicy::default_observer()
        },
        // 10-minute period x 20 failures pages after >30 minutes.
        ProbePolicy {
            period_ms: 600_000,
            timeout_ms: 5_000,
            failure_threshold: 20,
            success_threshold: 2,
            initial_delay_ms: 0,
        },
    ] {
        assert!(!policy.validate().ready, "{policy:?} passed");
        assert!(ProbeTracker::new(ProbeKind::Readiness, policy, 0).is_err());
    }
}

#[test]
fn probe_tracker_hysteresis_unknown_and_initial_delay() {
    let policy = ProbePolicy {
        initial_delay_ms: 10_000,
        ..ProbePolicy::default_observer()
    };
    let mut tracker = ProbeTracker::new(ProbeKind::Readiness, policy, 0).unwrap();
    // Boot grace: samples ignored, still unknown, never up.
    let report = tracker.record(ProbeOutcome::Pass, 5_000).unwrap();
    assert_eq!(report.state, ProbeState::Unknown);
    assert_eq!(report.total_samples, 0);
    assert!(!report.should_page);
    // One pass is not up (success threshold 2); second pass is.
    assert_eq!(
        tracker.record(ProbeOutcome::Pass, 10_000).unwrap().state,
        ProbeState::Unknown
    );
    let report = tracker.record(ProbeOutcome::Pass, 40_000).unwrap();
    assert_eq!(report.state, ProbeState::Up);
    assert!(!report.remove_from_service);
    // Two failures do not page yet; unknown is the third failure.
    tracker.record(ProbeOutcome::Fail, 70_000).unwrap();
    let report = tracker.record(ProbeOutcome::Fail, 100_000).unwrap();
    assert_eq!(report.state, ProbeState::Up);
    let report = tracker.record(ProbeOutcome::Unknown, 130_000).unwrap();
    assert_eq!(report.state, ProbeState::Down);
    assert!(report.should_page);
    assert!(report.remove_from_service);
    // One pass does not clear a page; two do.
    assert_eq!(
        tracker.record(ProbeOutcome::Pass, 160_000).unwrap().state,
        ProbeState::Down
    );
    assert_eq!(
        tracker.record(ProbeOutcome::Pass, 190_000).unwrap().state,
        ProbeState::Up
    );
    // Timestamp regression refused, state unchanged.
    assert!(matches!(
        tracker.record(ProbeOutcome::Pass, 100_000),
        Err(ProbeError::TimestampRegression { .. })
    ));
    assert_eq!(tracker.report().state, ProbeState::Up);
}

fn readiness(state: RuntimeState, root_checks: u64, root_matches: u64) -> ReadinessReport {
    let metrics = RuntimeMetrics {
        state,
        local_slot: Some(110),
        observed_tip_slot: Some(110),
        slot_lag: Some(0),
        total_shreds: 1_000,
        duplicate_shreds: 0,
        coding_shreds: 0,
        shred_batches: 1,
        shred_window_ms: 1_000,
        shreds_per_sec: Some(1_000),
        total_blocks_reconstructed: 10,
        total_entries_reconstructed: 500,
        replay_batches: 1,
        total_txs_executed: 5_000,
        total_txs_failed: 0,
        replay_window_ms: 1_000,
        replay_tps: Some(5_000),
        root_checks,
        root_matches,
        root_match_permille: None,
        last_root_matched: None,
        cpu_permille_latest: Some(2_500),
        cpu_permille_peak: Some(2_500),
        ram_used_bytes_latest: None,
        ram_used_bytes_peak: None,
        ram_total_bytes_latest: None,
        ram_used_permille: Some(250),
        observed_votes: 0,
        resets: 0,
        total_transitions: 0,
        joined_cluster: false,
        casts_votes: false,
        label: RUNTIME_LABEL,
    };
    evaluate_readiness(&metrics, &shipped_config(), Some(1_000))
}

#[test]
fn probe_outcomes_and_alerts_follow_readiness_evidence() {
    let healthy = readiness(RuntimeState::ObserverReady, 1, 1);
    assert_eq!(healthy.status, HealthStatus::Healthy);
    assert_eq!(
        probe_outcome_from_readiness(ProbeKind::Liveness, &healthy),
        ProbeOutcome::Pass
    );
    assert_eq!(
        probe_outcome_from_readiness(ProbeKind::Readiness, &healthy),
        ProbeOutcome::Pass
    );
    // Healthy + known disk with headroom: no alerts.
    assert!(evaluate_alerts(&healthy, &shipped_config(), Some(500)).is_empty());
    // Unknown disk warns; disk below the small-tier floor (100 GB)
    // is critical; within 2x warns.
    let alerts = evaluate_alerts(&healthy, &shipped_config(), None);
    assert_eq!(alerts[0].name, "disk_unknown");
    assert_eq!(alerts[0].severity, AlertSeverity::Warning);
    let alerts = evaluate_alerts(&healthy, &shipped_config(), Some(50));
    assert_eq!(alerts[0].name, "disk_below_floor");
    assert_eq!(alerts[0].severity, AlertSeverity::Critical);
    let alerts = evaluate_alerts(&healthy, &shipped_config(), Some(150));
    assert_eq!(alerts[0].name, "disk_approaching_floor");

    // Root mismatch: readiness fails, critical alert first.
    let mismatch = readiness(RuntimeState::ObserverReady, 2, 1);
    assert_eq!(
        probe_outcome_from_readiness(ProbeKind::Readiness, &mismatch),
        ProbeOutcome::Fail
    );
    let alerts = evaluate_alerts(&mismatch, &shipped_config(), Some(500));
    assert_eq!(alerts[0].name, "root_mismatch");
    assert_eq!(alerts[0].severity, AlertSeverity::Critical);
    assert!(alerts[0].action.contains("before any reset"));

    // Halted: liveness fails too, halted alert is critical.
    let halted = readiness(RuntimeState::Halted, 1, 1);
    assert_eq!(
        probe_outcome_from_readiness(ProbeKind::Liveness, &halted),
        ProbeOutcome::Fail
    );
    let alerts = evaluate_alerts(&halted, &shipped_config(), Some(500));
    assert!(
        alerts
            .iter()
            .any(|alert| alert.name == "halted" && alert.severity == AlertSeverity::Critical)
    );
}

// --- Upgrade / rollback ----------------------------------------------------

fn hash(n: u8) -> Hash32 {
    let mut digest = [0u8; 32];
    digest[0] = n;
    digest[1] = 0xD0;
    digest
}

fn upgrade_request() -> UpgradeRequest {
    UpgradeRequest {
        current: ReleaseManifest {
            version: parse_release_version("0.1.0").unwrap(),
            binary_sha256: hash(1),
            config_format_version: SUPPORTED_CONFIG_FORMAT_VERSION,
        },
        candidate: ReleaseManifest {
            version: parse_release_version("0.2.0").unwrap(),
            binary_sha256: hash(2),
            config_format_version: SUPPORTED_CONFIG_FORMAT_VERSION,
        },
        staged_binary_sha256: hash(2),
        config_change_in_same_step: false,
        previous_binary_retained: true,
        disk_free_gb: 200,
        required_disk_free_gb: 10,
        health_success_threshold: 2,
        health_failure_threshold: 2,
        health_window_ms: 600_000,
    }
}

fn drive_to_health_checking(coordinator: &mut UpgradeCoordinator) {
    for (index, step) in UpgradeStep::ALL.into_iter().enumerate() {
        coordinator
            .complete_step(step, (index as u64 + 1) * 1_000)
            .unwrap();
    }
    assert_eq!(coordinator.phase(), UpgradePhase::HealthChecking);
}

#[test]
fn release_version_parsing_and_ordering() {
    assert!(parse_release_version("0.2.0").unwrap() > parse_release_version("0.1.9").unwrap());
    assert!(parse_release_version("1.0.0").unwrap() > parse_release_version("0.99.99").unwrap());
    assert_eq!(parse_release_version("0.2.0").unwrap().to_string(), "0.2.0");
    for bad in [
        "v0.2.0",
        "0.2",
        "0.2.0-rc1",
        "01.2.0",
        "0.2.0.1",
        "",
        "a.b.c",
    ] {
        assert!(parse_release_version(bad).is_err(), "{bad} parsed");
    }
}

#[test]
fn upgrade_request_refuses_unsafe_plans_by_name() {
    assert!(validate_upgrade_request(&upgrade_request()).ready);
    let mut cases: Vec<(UpgradeRequest, &str)> = Vec::new();
    let mut request = upgrade_request();
    request.candidate.version = request.current.version;
    cases.push((request, "upgrade.version_increases"));
    let mut request = upgrade_request();
    request.staged_binary_sha256 = hash(9);
    cases.push((request, "upgrade.candidate_hash"));
    let mut request = upgrade_request();
    request.candidate.binary_sha256 = request.current.binary_sha256;
    request.staged_binary_sha256 = request.current.binary_sha256;
    cases.push((request, "upgrade.candidate_hash"));
    let mut request = upgrade_request();
    request.candidate.config_format_version = SUPPORTED_CONFIG_FORMAT_VERSION + 1;
    cases.push((request, "upgrade.config_format"));
    let mut request = upgrade_request();
    request.config_change_in_same_step = true;
    cases.push((request, "upgrade.config_unchanged"));
    let mut request = upgrade_request();
    request.previous_binary_retained = false;
    cases.push((request, "upgrade.rollback_retained"));
    let mut request = upgrade_request();
    request.disk_free_gb = 5;
    cases.push((request, "upgrade.disk_headroom"));
    let mut request = upgrade_request();
    request.health_success_threshold = 0;
    cases.push((request, "upgrade.health_gate"));
    for (request, expected) in cases {
        let report = validate_upgrade_request(&request);
        assert!(!report.ready, "{expected} plan passed");
        assert!(failed_names(&report).contains(&expected));
        assert!(!report.validator_ready);
        assert!(UpgradeCoordinator::new(request).is_err());
    }
}

#[test]
fn upgrade_happy_path_requires_ordered_steps_and_health_gate() {
    let mut coordinator = UpgradeCoordinator::new(upgrade_request()).unwrap();
    // Out-of-order step refused, nothing recorded.
    assert!(matches!(
        coordinator.complete_step(UpgradeStep::AtomicSwap, 1_000),
        Err(UpgradeError::OutOfOrderStep { .. })
    ));
    assert!(coordinator.report().completed_steps.is_empty());
    // Health/commit/rollback before the swap are wrong-phase.
    assert!(
        coordinator
            .record_health(ProbeOutcome::Pass, 1_000)
            .is_err()
    );
    assert!(coordinator.begin_rollback(1_000).is_err());

    drive_to_health_checking(&mut coordinator);
    // One pass is not enough to commit.
    coordinator
        .record_health(ProbeOutcome::Pass, 10_000)
        .unwrap();
    assert!(matches!(
        coordinator.commit(11_000),
        Err(UpgradeError::HealthGateNotPassed { .. })
    ));
    let report = coordinator
        .record_health(ProbeOutcome::Pass, 12_000)
        .unwrap();
    assert_eq!(report.phase, UpgradePhase::ReadyToCommit);
    let report = coordinator.commit(13_000).unwrap();
    assert!(report.committed);
    assert_eq!(report.from_version.to_string(), "0.1.0");
    assert_eq!(report.to_version.to_string(), "0.2.0");
    assert_eq!(report.label, DEVOPS_LABEL);
    // After commit, rollback is a downgrade plan, not an undo.
    assert!(matches!(
        coordinator.begin_rollback(14_000),
        Err(UpgradeError::AlreadyCommitted)
    ));
}

#[test]
fn upgrade_health_failure_and_window_expiry_require_rollback() {
    // Repeated failures (unknown counts) require rollback.
    let mut coordinator = UpgradeCoordinator::new(upgrade_request()).unwrap();
    drive_to_health_checking(&mut coordinator);
    coordinator
        .record_health(ProbeOutcome::Fail, 10_000)
        .unwrap();
    // A pass resets the failure streak.
    coordinator
        .record_health(ProbeOutcome::Pass, 11_000)
        .unwrap();
    coordinator
        .record_health(ProbeOutcome::Unknown, 12_000)
        .unwrap();
    let report = coordinator
        .record_health(ProbeOutcome::Fail, 13_000)
        .unwrap();
    assert_eq!(report.phase, UpgradePhase::RollbackRequired);
    assert!(report.rollback_required);
    assert!(coordinator.commit(14_000).is_err());

    coordinator.begin_rollback(15_000).unwrap();
    // Rollback steps are ordered too.
    assert!(matches!(
        coordinator.complete_rollback_step(RollbackStep::RestoredDryRun, 16_000),
        Err(UpgradeError::OutOfOrderRollbackStep { .. })
    ));
    for (index, step) in RollbackStep::ALL.into_iter().enumerate() {
        coordinator
            .complete_rollback_step(step, 16_000 + index as u64 * 1_000)
            .unwrap();
    }
    let report = coordinator.report();
    assert_eq!(report.phase, UpgradePhase::RolledBack);
    assert!(!report.committed);
    assert_eq!(
        report.rollback_completed_steps.len(),
        RollbackStep::ALL.len()
    );

    // Health window expiry (swap at 6000ms, window 600000ms)
    // requires rollback even with no failure samples.
    let mut coordinator = UpgradeCoordinator::new(upgrade_request()).unwrap();
    drive_to_health_checking(&mut coordinator);
    let report = coordinator
        .record_health(ProbeOutcome::Pass, 700_000)
        .unwrap();
    assert_eq!(report.phase, UpgradePhase::RollbackRequired);
}

#[test]
fn upgrade_abort_before_swap_and_timestamp_regression() {
    let mut coordinator = UpgradeCoordinator::new(upgrade_request()).unwrap();
    coordinator
        .complete_step(UpgradeStep::VerifyStagedHash, 5_000)
        .unwrap();
    assert!(matches!(
        coordinator.complete_step(UpgradeStep::CandidateConfigCheck, 4_000),
        Err(UpgradeError::TimestampRegression { .. })
    ));
    let report = coordinator.abort(6_000).unwrap();
    assert_eq!(report.phase, UpgradePhase::Aborted);
    // Terminal: no further steps.
    assert!(
        coordinator
            .complete_step(UpgradeStep::CandidateConfigCheck, 7_000)
            .is_err()
    );
    // Abort after the swap is refused: rollback is the path.
    let mut coordinator = UpgradeCoordinator::new(upgrade_request()).unwrap();
    drive_to_health_checking(&mut coordinator);
    assert!(coordinator.abort(10_000).is_err());
}

#[test]
fn runbook_models_are_ordered_and_honest() {
    let upgrade = UPGRADE_RUNBOOK.join("\n");
    let hash_at = upgrade.find("sha256").unwrap();
    let swap_at = upgrade.find("Swap atomically").unwrap();
    let commit_at = upgrade.find("commit only").unwrap();
    assert!(hash_at < swap_at && swap_at < commit_at);
    assert!(upgrade.contains("never change") || upgrade.contains("without changing config"));
    let rollback = ROLLBACK_RUNBOOK.join("\n");
    assert!(rollback.contains("downgrade plan"));
    let install = INSTALL_RUNBOOK.join("\n");
    assert!(install.contains("Do not enable it at boot"));
    assert!(install.contains("never put keys"));
    for step in INSTALL_RUNBOOK
        .iter()
        .chain(UPGRADE_RUNBOOK)
        .chain(ROLLBACK_RUNBOOK)
    {
        assert!(
            !step.contains("validator-ready") && !step.contains("mainnet"),
            "runbook step overclaims: {step}"
        );
    }
}
