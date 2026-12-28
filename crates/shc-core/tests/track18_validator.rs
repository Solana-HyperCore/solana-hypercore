//! Validator runtime lifecycle, config validation, health,
//! shutdown safety, and the exact devnet observer gate.
//!
//! Simple words: a node may be called a devnet observer only when
//! config, pinned genesis, fresh healthy evidence, and shutdown
//! state all pass together. It is never joined, voting, or a
//! validator here; every participation request must refuse.

use shc_core::validator_runtime::*;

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

/// Drive to observer-ready; resource sample at 5_500, ready at 7_000.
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

fn ready_runtime(config: &ValidatorNodeConfig) -> ValidatorRuntime {
    let mut rt = ValidatorRuntime::new(config.runtime_config()).unwrap();
    to_observer_ready(&mut rt);
    rt
}

fn failed_gate_names(report: &DevnetObserverGateReport) -> Vec<&'static str> {
    report
        .checks
        .iter()
        .filter(|check| check.status != CheckStatus::Pass)
        .map(|check| check.name)
        .collect()
}

#[test]
fn devnet_observer_gate_passes_exactly_and_never_joins() {
    let config = devnet_config();
    let rt = ready_runtime(&config);
    let report = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_500);
    assert!(report.devnet_observer_ready, "{:?}", report.blockers);
    assert!(report.blockers.is_empty());
    assert!(!report.validator_ready);
    assert!(!report.joined_cluster);
    assert!(!report.casts_votes);
    assert_eq!(
        report.participation_blockers.len(),
        VALIDATOR_GATE_BLOCKERS.len()
    );
    assert!(report.label.contains("not joined"));
    // Participation still refuses, naming all five proof kinds.
    for refusal in [
        rt.request_join_cluster().unwrap_err(),
        rt.request_voting().unwrap_err(),
        rt.request_leader_production().unwrap_err(),
    ] {
        assert_eq!(refusal.reason, ParticipationRefusalReason::GateNotPassed);
        assert_eq!(refusal.unsatisfied_proofs, ProofKind::ALL.to_vec());
    }
}

#[test]
fn devnet_gate_refuses_every_inexact_input_by_name() {
    let config = devnet_config();
    let rt = ready_runtime(&config);

    // Wrong cluster labels, including mainnet and validator mode.
    for cluster in [
        ClusterTarget::Local,
        ClusterTarget::Testnet,
        ClusterTarget::MainnetBeta,
    ] {
        let mut bad = config.clone();
        bad.cluster = cluster;
        let report = evaluate_devnet_observer_gate(&rt, &bad, &hash(1), 7_500);
        assert!(!report.devnet_observer_ready, "{cluster}");
        assert!(failed_gate_names(&report).contains(&"cluster_devnet"));
        assert!(!report.validator_ready && !report.joined_cluster);
    }
    let mut bad = config.clone();
    bad.mode = NodeMode::Validator;
    let report = evaluate_devnet_observer_gate(&rt, &bad, &hash(1), 7_500);
    assert!(!report.devnet_observer_ready);
    assert!(failed_gate_names(&report).contains(&"config_observer_dry_run"));
    assert!(!report.config.blockers.is_empty());

    // Genesis pin: zero, mismatched, and not-yet-bootstrapped.
    for pin in [[0u8; 32], hash(9)] {
        let report = evaluate_devnet_observer_gate(&rt, &config, &pin, 7_500);
        assert!(!report.devnet_observer_ready);
        assert!(failed_gate_names(&report).contains(&"genesis_pinned"));
    }
    let fresh = ValidatorRuntime::new(config.runtime_config()).unwrap();
    let report = evaluate_devnet_observer_gate(&fresh, &config, &hash(1), 0);
    assert!(!report.devnet_observer_ready);
    assert!(failed_gate_names(&report).contains(&"genesis_pinned"));
    assert!(failed_gate_names(&report).contains(&"readiness_healthy"));

    // Runtime thresholds differ from config thresholds.
    let mut other = config.clone();
    other.min_replay_tps = 2_000;
    let report = evaluate_devnet_observer_gate(&rt, &other, &hash(1), 7_500);
    assert!(!report.devnet_observer_ready);
    assert!(failed_gate_names(&report).contains(&"runtime_config_matches"));

    // Stale health sample.
    let report = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 5_500 + 30_001);
    assert!(!report.devnet_observer_ready);
    assert!(failed_gate_names(&report).contains(&"readiness_healthy"));

    // Unknown hardware never passes.
    let mut bad = config.clone();
    bad.hardware.cores = 0;
    assert!(!evaluate_devnet_observer_gate(&rt, &bad, &hash(1), 7_500).devnet_observer_ready);
}

#[test]
fn config_refuses_reserved_rpc_ips_and_whitespace_data_dir() {
    let mut config = devnet_config();
    for url in [
        "https://192.0.2.10",
        "https://198.18.0.10",
        "https://240.0.0.10",
        "https://[2001:db8::1]",
        "https://[fe80::1]",
    ] {
        config.rpc_url = Some(url.to_string());
        assert!(!config.validate().observer_dry_run_ready, "{url}");
    }
    config.rpc_url = Some("https://api.devnet.solana.com".to_string());
    assert!(config.validate().observer_dry_run_ready);
    config.data_dir = "/var/lib/hyper core".to_string();
    assert!(!config.validate().observer_dry_run_ready);
    config.data_dir = "/var/lib/hypercore ".to_string();
    assert!(!config.validate().observer_dry_run_ready);
}

#[test]
fn shutdown_through_runtime_blocks_work_readiness_and_reset() {
    let config = devnet_config();
    let mut rt = ready_runtime(&config);
    assert!(rt.accepts_new_work());
    assert_eq!(rt.shutdown_report(), None);
    assert_eq!(
        rt.complete_shutdown_step(ShutdownStep::StopIngest, 7_100),
        Err(ShutdownError::NotRequested)
    );

    let report = rt.request_shutdown(120_000, 7_100).unwrap();
    assert_eq!(report.phase, ShutdownPhase::Draining);
    assert!(!report.accepts_new_work);
    assert!(!rt.accepts_new_work());

    // New work, samples, next cycle, and reset are all refused;
    // reset must not bypass journal flush / checkpoint.
    assert!(matches!(
        rt.begin_next_cycle(7_200),
        Err(RuntimeError::ShutdownInProgress { .. })
    ));
    assert!(matches!(
        rt.record_resource_sample(ResourceSample {
            observed_tip_slot: 110,
            cpu_permille: 100,
            ram_used_bytes: 1,
            ram_total_bytes: 8 * 1024 * 1024 * 1024,
            at_ms: 7_200,
        }),
        Err(RuntimeError::ShutdownInProgress { .. })
    ));
    assert!(matches!(
        rt.reset(7_200),
        Err(RuntimeError::ShutdownInProgress { .. })
    ));
    assert_eq!(rt.state(), RuntimeState::ObserverReady);

    // Readiness fails immediately; devnet gate fails by name.
    let readiness = rt.readiness(&config, 7_200);
    assert!(readiness.live);
    assert!(!readiness.observer_ready);
    assert_eq!(readiness.status, HealthStatus::Degraded);
    let gate = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_200);
    assert!(!gate.devnet_observer_ready);
    assert!(failed_gate_names(&gate).contains(&"shutdown_not_requested"));

    // Repeat signal: same deadline idempotent, different refused.
    assert!(rt.request_shutdown(120_000, 7_300).is_ok());
    assert_eq!(
        rt.request_shutdown(60_000, 7_400),
        Err(ShutdownError::InvalidDeadline {
            deadline_ms: 60_000
        })
    );

    // Ordered steps to stopped; then not live, reset starts fresh.
    for (index, step) in ShutdownStep::ALL.into_iter().enumerate() {
        let report = rt
            .complete_shutdown_step(step, 7_500 + index as u64 * 100)
            .unwrap();
        if step == ShutdownStep::ReleaseResources {
            assert_eq!(report.phase, ShutdownPhase::Stopped);
            assert!(report.graceful);
        }
    }
    let readiness = rt.readiness(&config, 8_500);
    assert!(!readiness.live);
    assert!(!readiness.observer_ready);
    rt.reset(8_600).unwrap();
    assert_eq!(rt.state(), RuntimeState::Bootstrap);
    assert!(rt.accepts_new_work());
    assert_eq!(rt.shutdown_report(), None);
}

#[test]
fn shutdown_deadline_forces_stop_and_late_step_not_counted() {
    let config = devnet_config();
    let mut rt = ready_runtime(&config);
    rt.request_shutdown(1_000, 7_100).unwrap();
    rt.complete_shutdown_step(ShutdownStep::StopIngest, 7_200)
        .unwrap();
    assert!(matches!(
        rt.complete_shutdown_step(ShutdownStep::FinishInFlightReplay, 8_101),
        Err(ShutdownError::DeadlineExceeded { .. })
    ));
    let report = rt.shutdown_report().unwrap();
    assert_eq!(report.phase, ShutdownPhase::ForcedStop);
    assert!(!report.graceful);
    assert_eq!(report.completed_steps, vec![ShutdownStep::StopIngest]);
    assert_eq!(report.incomplete_steps.len(), 4);
    // Timestamp before the runtime clock is refused on request.
    let mut rt = ready_runtime(&config);
    assert!(matches!(
        rt.request_shutdown(1_000, 6_999),
        Err(ShutdownError::TimestampRegression { .. })
    ));
    assert!(rt.accepts_new_work());
}

#[test]
fn health_rate_excludes_duplicates_and_cpu_saturation_degrades() {
    // 1_000 shreds in 1s with 900 duplicates: total rate 1_000/s,
    // effective rate 100/s. A 500/s minimum must fail readiness.
    let mut config = devnet_config();
    config.min_shreds_per_sec = 500;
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
        duplicate_shreds: 900,
        coding_shreds: 0,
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
        missing_shreds_recovered: 0,
        at_ms: 4_000,
    })
    .unwrap();
    rt.record_replay_batch(ReplayBatch {
        first_slot: 101,
        last_slot: 110,
        txs_executed: 5_000,
        txs_failed: 0,
        window_ms: 1_000,
        local_root: hash(3),
        expected_root: hash(3),
        at_ms: 5_000,
    })
    .unwrap();
    // Observer-ready gate itself uses the effective rate: refused.
    rt.complete_replay(6_000).unwrap();
    assert!(matches!(
        rt.complete_vote_observe(VoteObserveEvidence {
            observed_votes: 300,
            distinct_validators: 100,
            highest_voted_slot: 110,
            finalized_slot_observed: Some(105),
            at_ms: 7_000,
        }),
        Err(RuntimeError::RateTooLow {
            metric: "shreds_per_sec",
            rate: 100,
            minimum: 500
        })
    ));

    // CPU at 95% of declared capacity: degraded, not healthy.
    let config = devnet_config();
    let mut rt = ready_runtime(&config);
    rt.record_resource_sample(ResourceSample {
        observed_tip_slot: 110,
        cpu_permille: 3_800, // 4 cores => capacity 4_000 permille
        ram_used_bytes: 2 * 1024 * 1024 * 1024,
        ram_total_bytes: 8 * 1024 * 1024 * 1024,
        at_ms: 7_100,
    })
    .unwrap();
    let report = rt.readiness(&config, 7_200);
    assert!(report.observer_ready);
    assert_eq!(report.status, HealthStatus::Degraded);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "cpu_headroom" && c.status == CheckStatus::Fail)
    );
}

#[test]
fn recovered_root_mismatch_can_be_healthy_again() {
    let config = devnet_config();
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
    // Recovery with no mismatch is refused and changes nothing.
    let before = rt.metrics();
    assert!(rt.recover_replay_mismatch(4_500).is_err());
    assert_eq!(rt.metrics(), before);
    // Mismatched replay, then bounded re-replay with matched root.
    rt.record_replay_batch(ReplayBatch {
        first_slot: 101,
        last_slot: 110,
        txs_executed: 5_000,
        txs_failed: 25,
        window_ms: 1_000,
        local_root: hash(4),
        expected_root: hash(3),
        at_ms: 5_000,
    })
    .unwrap();
    assert!(rt.complete_replay(5_100).is_err());
    rt.recover_replay_mismatch(5_200).unwrap();
    rt.record_replay_batch(ReplayBatch {
        first_slot: 101,
        last_slot: 110,
        txs_executed: 5_000,
        txs_failed: 25,
        window_ms: 1_000,
        local_root: hash(3),
        expected_root: hash(3),
        at_ms: 5_300,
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
    // Cumulative history keeps the mismatch (1 of 2 matched)...
    let metrics = rt.metrics();
    assert_eq!((metrics.root_checks, metrics.root_matches), (2, 1));
    // ...but current-cycle agreement is healthy, not degraded forever.
    let report = rt.readiness(&config, 7_500);
    assert_eq!(report.status, HealthStatus::Healthy, "{:?}", report.checks);
    assert!(evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_500).devnet_observer_ready);
}

#[test]
fn inconsistent_or_participation_claiming_metrics_never_ready() {
    let config = devnet_config();
    let rt = ready_runtime(&config);
    let good = rt.metrics();
    assert!(evaluate_readiness(&good, &config, Some(1_000)).observer_ready);
    for bad in [
        RuntimeMetrics {
            joined_cluster: true,
            ..good
        },
        RuntimeMetrics {
            casts_votes: true,
            ..good
        },
        RuntimeMetrics {
            slot_lag: Some(0),
            observed_tip_slot: Some(200),
            ..good
        },
        RuntimeMetrics {
            root_matches: good.root_checks + 1,
            ..good
        },
        RuntimeMetrics {
            shreds_per_sec: Some(999_999),
            ..good
        },
        RuntimeMetrics {
            duplicate_shreds: good.total_shreds + 1,
            ..good
        },
        RuntimeMetrics {
            ram_used_permille: Some(1_001),
            ..good
        },
    ] {
        let report = evaluate_readiness(&bad, &config, Some(1_000));
        assert!(!report.observer_ready, "{bad:?}");
        assert_ne!(report.status, HealthStatus::Healthy);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "metrics_consistency" && c.status == CheckStatus::Fail)
        );
        assert!(!report.validator_ready);
    }
}

#[test]
fn halt_clears_gate_pass_and_refusals_name_all_proofs() {
    let config = devnet_config();
    let mut rt = ready_runtime(&config);
    let proof = |kind: ProofKind, n: u8| GateProof {
        kind,
        evidence_digest: hash(n),
        epoch: 7,
        valid_from_slot: 100,
        valid_until_slot: 1_000,
    };
    let evidence = GateEvidence {
        canonical_networking: Some(proof(ProofKind::CanonicalNetworking, 9)),
        canonical_consensus: Some(proof(ProofKind::CanonicalConsensus, 10)),
        agave_differential: Some(proof(ProofKind::AgaveDifferential, 11)),
        stake: Some(proof(ProofKind::Stake, 12)),
        key_custody: Some(proof(ProofKind::KeyCustody, 13)),
    };
    rt.request_validator_ready(&evidence, 7, 110, 7_100)
        .unwrap();
    assert!(rt.gate_pass_record().is_some());
    // Even gate-passed, participation refuses as not implemented.
    assert_eq!(
        rt.request_join_cluster().unwrap_err().reason,
        ParticipationRefusalReason::CanonicalParticipationNotImplemented
    );
    rt.halt(HaltReason::EvidenceInvalidated, 7_200).unwrap();
    assert_eq!(rt.gate_pass_record(), None);
    let refusal = rt.request_voting().unwrap_err();
    assert_eq!(refusal.reason, ParticipationRefusalReason::GateNotPassed);
    assert_eq!(refusal.unsatisfied_proofs, ProofKind::ALL.to_vec());
    assert!(!rt.joined_cluster() && !rt.casts_votes());
}
