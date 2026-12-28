//! Validator-runtime safety and the
//! devnet observer gate.
//!
//! Simple words: a devnet observer claim must fail closed when the
//! RPC endpoint names another cluster in a provider spelling, when
//! no finalized slot was observed in the current cycle, or when
//! the watching evidence is old and only the CPU/RAM sample is
//! new. Passing still never means joined, voting, or leading.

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

/// Drive bootstrap..vote-observe over slots snapshot+1..=snapshot+10,
/// completing vote-observe at t0+7_000 with the given finalized slot.
fn drive_to_vote_observe(rt: &mut ValidatorRuntime, snapshot: u64, t0: u64) {
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: snapshot,
        snapshot_root: hash(2),
        epoch: 7,
        at_ms: t0,
    })
    .unwrap();
    rt.complete_gossip_observe(GossipObserveEvidence {
        observed_tip_slot: snapshot + 10,
        peer_count: 50,
        gossip_records: 500,
        at_ms: t0 + 1_000,
    })
    .unwrap();
    drive_cycle(rt, snapshot + 1, t0 + 2_000);
}

fn drive_cycle(rt: &mut ValidatorRuntime, first: u64, t0: u64) {
    let last = first + 9;
    rt.record_shred_batch(ShredBatch {
        first_slot: first,
        last_slot: last,
        shreds_received: 1_000,
        duplicate_shreds: 10,
        coding_shreds: 200,
        window_ms: 1_000,
        at_ms: t0,
    })
    .unwrap();
    rt.complete_shred_ingest(t0 + 1_000).unwrap();
    rt.complete_reconstruct(ReconstructEvidence {
        first_slot: first,
        last_slot: last,
        blocks_reconstructed: 10,
        entries_reconstructed: 500,
        missing_shreds_recovered: 5,
        at_ms: t0 + 2_000,
    })
    .unwrap();
    rt.record_replay_batch(ReplayBatch {
        first_slot: first,
        last_slot: last,
        txs_executed: 5_000,
        txs_failed: 25,
        window_ms: 1_000,
        local_root: hash(3),
        expected_root: hash(3),
        at_ms: t0 + 3_000,
    })
    .unwrap();
    rt.record_resource_sample(ResourceSample {
        observed_tip_slot: last,
        cpu_permille: 2_500,
        ram_used_bytes: 2 * 1024 * 1024 * 1024,
        ram_total_bytes: 8 * 1024 * 1024 * 1024,
        at_ms: t0 + 3_500,
    })
    .unwrap();
    rt.complete_replay(t0 + 4_000).unwrap();
}

fn complete_votes(
    rt: &mut ValidatorRuntime,
    local: u64,
    finalized: Option<u64>,
    at_ms: u64,
) -> Result<Transition, RuntimeError> {
    rt.complete_vote_observe(VoteObserveEvidence {
        observed_votes: 300,
        distinct_validators: 100,
        highest_voted_slot: local,
        finalized_slot_observed: finalized,
        at_ms,
    })
}

fn ready_runtime(config: &ValidatorNodeConfig, finalized: Option<u64>) -> ValidatorRuntime {
    let mut rt = ValidatorRuntime::new(config.runtime_config()).unwrap();
    drive_to_vote_observe(&mut rt, 100, 0);
    complete_votes(&mut rt, 110, finalized, 7_000).unwrap();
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
fn rpc_other_cluster_provider_spellings_never_pass_devnet() {
    let config = devnet_config();
    let rt = ready_runtime(&config, Some(105));
    assert!(evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_500).devnet_observer_ready);

    // Each of these names mainnet/testnet (or spoofs the official
    // suffix) in a spelling exact host-label matching used to miss.
    for url in [
        "https://solana-mainnet.example-provider.com",
        "https://mainnetbeta.example-provider.com",
        "https://testnet-rpc.example-provider.com",
        "https://rpc.example-provider.com/solana_mainnet",
        "https://rpc.example-provider.com/mainnet-beta/v2/key",
        "https://rpc.example-provider.com/solana-testnet",
        "https://api.devnet.solana.com.evil.example",
        "https://devnet.solana.com.evil.example",
    ] {
        let mut bad = config.clone();
        bad.rpc_url = Some(url.to_string());
        assert!(
            !bad.validate().observer_dry_run_ready,
            "config must refuse {url}"
        );
        let gate = evaluate_devnet_observer_gate(&rt, &bad, &hash(1), 7_500);
        assert!(!gate.devnet_observer_ready, "gate must refuse {url}");
        assert!(
            failed_gate_names(&gate).contains(&"rpc_endpoint_devnet"),
            "{url}: {:?}",
            gate.blockers
        );
        assert!(!gate.validator_ready && !gate.joined_cluster && !gate.casts_votes);
    }

    // A generic provider endpoint that names devnet (host or path)
    // still passes: the genesis pin, not the hostname, is identity.
    for url in [
        "https://api.devnet.solana.com",
        "https://rpc.example-provider.com/devnet",
        "https://solana-devnet.example-provider.com",
    ] {
        let mut ok = config.clone();
        ok.rpc_url = Some(url.to_string());
        assert!(ok.validate().observer_dry_run_ready, "{url}");
        assert!(
            evaluate_devnet_observer_gate(&rt, &ok, &hash(1), 7_500).devnet_observer_ready,
            "{url}"
        );
    }
}

#[test]
fn absent_or_stale_finality_never_passes_devnet_gate() {
    let config = devnet_config();

    // No finalized slot observed: observer-ready pipeline state and
    // healthy readiness are not enough for the devnet claim.
    let rt = ready_runtime(&config, None);
    assert_eq!(rt.state(), RuntimeState::ObserverReady);
    assert_eq!(rt.last_finalized_slot_observed(), None);
    assert_eq!(rt.readiness(&config, 7_500).status, HealthStatus::Healthy);
    let gate = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_500);
    assert!(!gate.devnet_observer_ready);
    assert!(failed_gate_names(&gate).contains(&"finalized_observed"));
    assert!(
        gate.checks
            .iter()
            .any(|c| c.name == "finalized_observed" && c.status == CheckStatus::Unknown)
    );
    assert!(rt.request_join_cluster().is_err());
    assert!(rt.request_voting().is_err());
    assert!(rt.request_leader_production().is_err());

    // Finalized far behind local is inconsistent vote evidence:
    // refused at vote-observe, state and stored finality unchanged.
    let mut rt = ValidatorRuntime::new(config.runtime_config()).unwrap();
    drive_to_vote_observe(&mut rt, 1_000, 0);
    let err = complete_votes(&mut rt, 1_010, Some(700), 7_000).unwrap_err();
    assert!(matches!(err, RuntimeError::VoteObservationInvalid { .. }));
    assert_eq!(rt.state(), RuntimeState::VoteObserve);
    assert_eq!(rt.last_finalized_slot_observed(), None);
    // A current finalized slot then completes and is retained.
    complete_votes(&mut rt, 1_010, Some(1_005), 7_100).unwrap();
    assert_eq!(rt.last_finalized_slot_observed(), Some(1_005));
    assert!(evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_500).devnet_observer_ready);

    // Beginning the next cycle clears finality/evidence: the old
    // cycle cannot bless the new one.
    rt.begin_next_cycle(7_600).unwrap();
    assert_eq!(rt.last_finalized_slot_observed(), None);
    assert_eq!(rt.observer_evidence_at_ms(), None);
    let gate = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_700);
    assert!(!gate.devnet_observer_ready);
    assert!(failed_gate_names(&gate).contains(&"finalized_observed"));
}

#[test]
fn fresh_resource_sample_cannot_freshen_stale_observer_evidence() {
    let config = devnet_config();
    let mut rt = ready_runtime(&config, Some(105));
    assert_eq!(rt.observer_evidence_at_ms(), Some(7_000));
    assert!(evaluate_devnet_observer_gate(&rt, &config, &hash(1), 7_500).devnet_observer_ready);

    // 33s later a fresh resource sample (tip unchanged) keeps
    // readiness Healthy, but the watching evidence itself is older
    // than the configured 30s health age: devnet gate refuses.
    rt.record_resource_sample(ResourceSample {
        observed_tip_slot: 110,
        cpu_permille: 2_500,
        ram_used_bytes: 2 * 1024 * 1024 * 1024,
        ram_total_bytes: 8 * 1024 * 1024 * 1024,
        at_ms: 40_000,
    })
    .unwrap();
    assert_eq!(rt.readiness(&config, 40_000).status, HealthStatus::Healthy);
    let gate = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 40_000);
    assert!(!gate.devnet_observer_ready);
    assert!(failed_gate_names(&gate).contains(&"observer_evidence_fresh"));
    assert!(!gate.validator_ready && !gate.joined_cluster && !gate.casts_votes);

    // A fresh pipeline cycle refreshes the evidence and the gate
    // passes again; participation still refuses.
    rt.begin_next_cycle(40_100).unwrap();
    drive_cycle(&mut rt, 111, 41_000);
    complete_votes(&mut rt, 120, Some(115), 46_000).unwrap();
    assert_eq!(rt.observer_evidence_at_ms(), Some(46_000));
    let gate = evaluate_devnet_observer_gate(&rt, &config, &hash(1), 46_500);
    assert!(gate.devnet_observer_ready, "{:?}", gate.blockers);
    assert!(rt.request_join_cluster().is_err());
    assert!(rt.request_voting().is_err());
    assert!(rt.request_leader_production().is_err());
}
