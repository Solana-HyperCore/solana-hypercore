//! Track val19: validator-runtime safety gates, exact devnet
//! observer gate, and the no-join invariant.
//!
//! Simple words: a node may be called a devnet observer only when
//! every gate passes together — devnet config, remote https devnet
//! endpoint, pinned genesis, fresh healthy evidence evaluated at a
//! sane time. Passing still never joins, votes, or leads; expired
//! gate evidence demotes; forged metrics and other-cluster RPC
//! labels refuse by name.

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

fn assert_never_joined(rt: &ValidatorRuntime) {
    assert!(!rt.joined_cluster());
    assert!(!rt.casts_votes());
    let metrics = rt.metrics();
    assert!(!metrics.joined_cluster && !metrics.casts_votes);
    assert!(rt.request_join_cluster().is_err());
    assert!(rt.request_voting().is_err());
    assert!(rt.request_leader_production().is_err());
}

#[test]
fn devnet_gate_passes_and_still_never_joins() {
    let config = devnet_config();
    let rt = ready_runtime(&config);
    let report = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_500);
    assert!(report.devnet_observer_ready, "{:?}", report.blockers);
    assert!(!report.validator_ready && !report.joined_cluster && !report.casts_votes);
    assert!(!report.participation_blockers.is_empty());
    assert_never_joined(&rt);
}

#[test]
fn other_cluster_and_loopback_rpc_never_pass_devnet_gate() {
    let config = devnet_config();
    let rt = ready_runtime(&config);
    for url in [
        "https://api.mainnet-beta.solana.com",
        "https://api.testnet.solana.com",
        "https://mainnet.example-rpc.com",
        "https://testnet.example-rpc.com",
        // Loopback/local endpoints: config may tolerate a local
        // proxy, but they are not devnet evidence.
        "http://127.0.0.1:8899",
        "http://localhost:8899",
        "https://127.0.0.1:8899",
        "https://[::1]:8899",
        "https://node.localhost",
        "https://node.local",
    ] {
        let mut bad = config.clone();
        bad.rpc_url = Some(url.to_string());
        let report = evaluate_devnet_observer_gate(&rt, &bad, &hash(1), 7_500);
        assert!(!report.devnet_observer_ready, "{url}");
        assert!(
            failed_gate_names(&report).contains(&"rpc_endpoint_devnet"),
            "{url}: {:?}",
            failed_gate_names(&report)
        );
        assert!(!report.validator_ready && !report.joined_cluster);
    }
    // Other-cluster labels also fail plain config validation.
    for url in [
        "https://api.mainnet-beta.solana.com",
        "https://api.testnet.solana.com",
    ] {
        let mut bad = config.clone();
        bad.rpc_url = Some(url.to_string());
        assert!(!bad.validate().observer_dry_run_ready, "{url}");
    }
    // A generic remote https provider host (no cluster label) with
    // the pinned genesis still passes: hostname is not identity.
    let mut ok = config.clone();
    ok.rpc_url = Some("https://rpc.example-provider.com".to_string());
    assert!(evaluate_devnet_observer_gate(&rt, &ok, &hash(1), 7_500).devnet_observer_ready);
}

#[test]
fn rpc_ip_literal_bypasses_refused() {
    let config = devnet_config();
    for url in [
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:10.0.0.1]",
        "https://[::127.0.0.1]",
        "https://[64:ff9b::a00:1]",
        "https://[2001::1]",
        "https://[2002:7f00:1::1]",
        "https://127.1",
        "https://0177.0.0.1",
        "https://0x7f.0.0.1",
        "https://999.1.1.1",
        "https://1.2.3.4.5",
        "https://foo.localhost",
        "https://foo.local",
    ] {
        let mut bad = config.clone();
        bad.rpc_url = Some(url.to_string());
        assert!(!bad.validate().observer_dry_run_ready, "must refuse {url}");
    }
}

#[test]
fn rpc_url_path_never_echoed_in_reports() {
    let mut config = devnet_config();
    config.rpc_url = Some("https://rpc.example-provider.com/v2/SECRETKEY123".to_string());
    let report = config.validate();
    assert!(report.observer_dry_run_ready, "{:?}", report.checks);
    for check in &report.checks {
        assert!(!check.detail.contains("SECRETKEY123"), "{}", check.detail);
    }
    let rt = ready_runtime(&config);
    let gate = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_500);
    assert!(gate.devnet_observer_ready, "{:?}", gate.blockers);
    for check in &gate.checks {
        assert!(!check.detail.contains("SECRETKEY123"), "{}", check.detail);
    }
}

#[test]
fn evaluation_before_newest_evidence_never_ready() {
    let config = devnet_config();
    let rt = ready_runtime(&config);
    // Sample at 5_500, observer-ready at 7_000. Evaluating at 6_000
    // gives a fresh-looking sample age for a state that had not
    // happened yet; both readiness and the devnet gate refuse.
    let readiness = rt.readiness(&config, 6_000);
    assert!(!readiness.observer_ready);
    assert_ne!(readiness.status, HealthStatus::Healthy);
    assert!(
        readiness
            .checks
            .iter()
            .any(|c| c.name == "evaluation_time" && c.status == CheckStatus::Fail)
    );
    let gate = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 6_000);
    assert!(!gate.devnet_observer_ready);
    assert!(failed_gate_names(&gate).contains(&"evaluation_time"));
    // At/after the newest evidence it is healthy again.
    assert_eq!(rt.readiness(&config, 7_000).status, HealthStatus::Healthy);
}

#[test]
fn forged_or_out_of_bound_metrics_never_ready() {
    let config = devnet_config();
    let rt = ready_runtime(&config);
    let good = rt.metrics();
    assert!(evaluate_readiness(&good, &config, Some(1_000)).observer_ready);
    for bad in [
        // Totals beyond the runtime's hard bounds.
        RuntimeMetrics {
            total_shreds: MAX_TOTAL_SHREDS + 1,
            shreds_per_sec: Some((MAX_TOTAL_SHREDS + 1) * 1_000 / good.shred_window_ms),
            ..good
        },
        RuntimeMetrics {
            total_txs_executed: MAX_TOTAL_TXS + 1,
            replay_tps: None,
            ..good
        },
        // More root checks than replay batches that could produce them.
        RuntimeMetrics {
            root_checks: good.replay_batches + 1,
            root_matches: good.replay_batches + 1,
            root_match_permille: Some(1_000),
            ..good
        },
        // Last root check contradicts the counts.
        RuntimeMetrics {
            last_root_matched: Some(false),
            ..good
        },
        // RAM permille smaller than the stated bytes imply.
        RuntimeMetrics {
            ram_used_bytes_latest: Some(good.ram_total_bytes_latest.unwrap()),
            ram_used_bytes_peak: Some(good.ram_total_bytes_latest.unwrap()),
            ram_used_permille: Some(1),
            ..good
        },
        // Missing rate despite nonzero total/window.
        RuntimeMetrics {
            shreds_per_sec: None,
            ..good
        },
        // Observer-ready claim with no local/tip/lag.
        RuntimeMetrics {
            local_slot: None,
            observed_tip_slot: None,
            slot_lag: None,
            ..good
        },
    ] {
        let report = evaluate_readiness(&bad, &config, Some(1_000));
        assert!(!report.observer_ready, "{bad:?}");
        assert_ne!(report.status, HealthStatus::Healthy);
        assert!(!report.validator_ready);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "metrics_consistency" && c.status == CheckStatus::Fail),
            "{bad:?}"
        );
    }
}

#[test]
fn expired_gate_evidence_demotes_and_refusals_name_all_proofs() {
    let config = devnet_config();
    let mut rt = ready_runtime(&config);
    let proof = |kind: ProofKind, n: u8, until: u64| GateProof {
        kind,
        evidence_digest: hash(n),
        epoch: 7,
        valid_from_slot: 100,
        valid_until_slot: until,
    };
    let evidence = GateEvidence {
        canonical_networking: Some(proof(ProofKind::CanonicalNetworking, 9, 200)),
        canonical_consensus: Some(proof(ProofKind::CanonicalConsensus, 10, 500)),
        agave_differential: Some(proof(ProofKind::AgaveDifferential, 11, 500)),
        stake: Some(proof(ProofKind::Stake, 12, 500)),
        key_custody: Some(proof(ProofKind::KeyCustody, 13, 500)),
    };
    rt.request_validator_ready(&evidence, 7, 110, 7_100)
        .unwrap();
    assert_eq!(rt.state(), RuntimeState::ValidatorReadyGatePassed);
    assert_eq!(rt.gate_valid_until_slot(), Some(200));
    assert_never_joined(&rt);
    assert_eq!(
        rt.request_join_cluster().unwrap_err().reason,
        ParticipationRefusalReason::CanonicalParticipationNotImplemented
    );

    // Tip at the expiry slot: still gate-passed. Past it: demoted.
    let sample = |tip: u64, at_ms: u64| ResourceSample {
        observed_tip_slot: tip,
        cpu_permille: 100,
        ram_used_bytes: 1024 * 1024 * 1024,
        ram_total_bytes: 8 * 1024 * 1024 * 1024,
        at_ms,
    };
    rt.record_resource_sample(sample(200, 7_200)).unwrap();
    assert_eq!(rt.state(), RuntimeState::ValidatorReadyGatePassed);
    let metrics = rt.record_resource_sample(sample(201, 7_300)).unwrap();
    assert_eq!(metrics.state, RuntimeState::ObserverReady);
    assert_eq!(rt.state(), RuntimeState::ObserverReady);
    assert_eq!(rt.gate_pass_record(), None);
    assert_eq!(rt.gate_valid_until_slot(), None);
    let refusal = rt.request_voting().unwrap_err();
    assert_eq!(refusal.reason, ParticipationRefusalReason::GateNotPassed);
    assert_eq!(refusal.unsatisfied_proofs, ProofKind::ALL.to_vec());
    assert_never_joined(&rt);
}

#[test]
fn sensitive_or_shared_data_dir_refused() {
    let config = devnet_config();
    for dir in [
        "/tmp/hypercore",
        "/var/tmp/hypercore",
        "/home/operator/.ssh/hypercore",
        "/var/lib/hypercore/.gnupg",
        "/srv/.aws/hypercore",
    ] {
        let mut bad = config.clone();
        bad.data_dir = dir.to_string();
        assert!(!bad.validate().observer_dry_run_ready, "must refuse {dir}");
    }
    assert!(config.validate().observer_dry_run_ready);
}
