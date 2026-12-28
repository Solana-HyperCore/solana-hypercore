//! (track 18/20): local validator pipeline status
//! classification, single-vote guard, graceful shutdown.
//!
//! Simple words: the local pipeline may call probed cores and
//! config validation `live`, the synthetic observer pipeline
//! `model`, and UDP egress / validator hardware / Devnet join /
//! voting / leader production must stay `blocked` even under the
//! most favourable facts. A second vote intent for one slot is
//! refused by construction, and shutdown closes the guard.

use shc_core::validator_runtime::*;

fn hash(n: u8) -> Hash32 {
    let mut digest = [0u8; 32];
    digest[0] = n;
    digest[1] = 0xC0;
    digest
}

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
        .find(|status| status.name == name)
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
        // Even a declaration meeting validator floors (no codes)
        // must not flip hardware to live: it is unmeasured.
        validator_hardware_blocker_codes: Vec::new(),
    }
}

#[test]
fn classification_maximal_facts_participation_still_blocked() {
    let facts = maximal_facts();
    let statuses = classify_local_pipeline(&facts);
    assert_eq!(class_of(&statuses, "probed_cores"), StatusClass::Live);
    assert_eq!(class_of(&statuses, "config_validation"), StatusClass::Live);
    assert_eq!(class_of(&statuses, "observer_pipeline"), StatusClass::Model);
    assert_eq!(class_of(&statuses, "single_vote_guard"), StatusClass::Model);
    assert_eq!(class_of(&statuses, "graceful_shutdown"), StatusClass::Model);
    for blocked in [
        "udp_egress",
        "validator_hardware",
        "devnet_join",
        "voting",
        "leader_production",
    ] {
        assert_eq!(
            class_of(&statuses, blocked),
            StatusClass::Blocked,
            "{blocked} must stay blocked under maximal facts"
        );
    }
    // Overall is model at best, never live.
    assert_eq!(local_pipeline_overall_class(&facts), StatusClass::Model);
}

#[test]
fn classification_unknown_cores_and_failed_model_are_blocked() {
    for probed in [None, Some(0)] {
        let mut facts = maximal_facts();
        facts.probed_cores = probed;
        let statuses = classify_local_pipeline(&facts);
        assert_eq!(class_of(&statuses, "probed_cores"), StatusClass::Blocked);
    }
    let mut facts = maximal_facts();
    facts.observer_ready_model = false;
    facts.shutdown_graceful_model = false;
    facts.double_vote_refused = false;
    facts.validator_hardware_blocker_codes = vec!["hardware.cores_below_validator_floor"];
    let statuses = classify_local_pipeline(&facts);
    for blocked in [
        "observer_pipeline",
        "graceful_shutdown",
        "single_vote_guard",
        "validator_hardware",
    ] {
        assert_eq!(class_of(&statuses, blocked), StatusClass::Blocked);
    }
    assert_eq!(local_pipeline_overall_class(&facts), StatusClass::Blocked);
    // Hardware detail names the declared blocker code.
    let hardware = statuses
        .iter()
        .find(|status| status.name == "validator_hardware")
        .unwrap();
    assert!(
        hardware
            .detail
            .contains("hardware.cores_below_validator_floor")
    );
}

#[test]
fn single_vote_guard_refuses_double_backfill_zero_and_closed() {
    let mut guard = SingleVoteGuard::new();
    guard.try_record(110, hash(1)).unwrap();
    // Same slot, same hash and different fork hash: both refused,
    // and the recorded intent is unchanged.
    assert_eq!(
        guard.try_record(110, hash(1)),
        Err(VoteGuardError::DoubleVote { slot: 110 })
    );
    assert_eq!(
        guard.try_record(110, hash(2)),
        Err(VoteGuardError::DoubleVote { slot: 110 })
    );
    assert_eq!(guard.recorded_hash(110), Some(hash(1)));
    assert_eq!(guard.recorded_count(), 1);
    // Backfill below the highest slot and zero hash refuse.
    assert_eq!(
        guard.try_record(109, hash(3)),
        Err(VoteGuardError::NonMonotonicSlot {
            slot: 109,
            highest: 110
        })
    );
    assert_eq!(
        guard.try_record(111, [0u8; 32]),
        Err(VoteGuardError::ZeroHash { slot: 111 })
    );
    // A later slot still records exactly once.
    guard.try_record(111, hash(3)).unwrap();
    assert_eq!(guard.highest_slot(), Some(111));
    // Shutdown closes the guard; nothing records after that.
    guard.close();
    assert!(guard.is_closed());
    assert_eq!(
        guard.try_record(112, hash(4)),
        Err(VoteGuardError::Closed { slot: 112 })
    );
    assert_eq!(guard.recorded_count(), 2);
}

#[test]
fn local_pipeline_end_to_end_model_with_graceful_shutdown() {
    let config = observer_config();
    let report = run_local_observer_pipeline(&config, Some(4)).unwrap();
    assert_eq!(report.overall_class, StatusClass::Model);
    assert_eq!(report.state, RuntimeState::ObserverReady);
    assert!(report.observer_ready_model);
    assert_eq!(report.slot_lag, Some(0));
    assert_eq!(report.root_matches, report.root_checks);
    assert!(report.root_checks > 0);
    // Transitions walk the pipeline in order.
    let visited: Vec<RuntimeState> = report.transitions.iter().map(|t| t.to).collect();
    assert_eq!(
        visited,
        vec![
            RuntimeState::GossipObserve,
            RuntimeState::ShredIngest,
            RuntimeState::Reconstruct,
            RuntimeState::Replay,
            RuntimeState::VoteObserve,
            RuntimeState::ObserverReady,
        ]
    );
    // No double vote, nothing after shutdown, no participation.
    assert_eq!(report.vote_intents_recorded, 1);
    assert!(report.double_vote_refused);
    assert!(report.vote_after_shutdown_refused);
    assert!(!report.validator_ready);
    assert!(!report.joined_cluster);
    assert!(!report.casts_votes);
    // Graceful shutdown: all ordered steps, no new work.
    assert!(report.shutdown.graceful);
    assert_eq!(report.shutdown.phase, ShutdownPhase::Stopped);
    assert_eq!(report.shutdown.completed_steps, ShutdownStep::ALL.to_vec());
    assert!(report.shutdown.incomplete_steps.is_empty());
    assert!(!report.accepts_new_work_after_shutdown);
    // Classification inside the real report matches the facts.
    assert_eq!(
        class_of(&report.statuses, "probed_cores"),
        StatusClass::Live
    );
    assert_eq!(
        class_of(&report.statuses, "observer_pipeline"),
        StatusClass::Model
    );
    for blocked in ["udp_egress", "validator_hardware", "devnet_join", "voting"] {
        assert_eq!(class_of(&report.statuses, blocked), StatusClass::Blocked);
    }
    // Small declared hardware names its validator-tier blockers.
    let hardware = report
        .statuses
        .iter()
        .find(|status| status.name == "validator_hardware")
        .unwrap();
    assert!(hardware.detail.contains("hardware."));
}

#[test]
fn local_pipeline_unprobed_cores_still_model_never_live() {
    let report = run_local_observer_pipeline(&observer_config(), None).unwrap();
    assert_eq!(report.overall_class, StatusClass::Model);
    assert_eq!(
        class_of(&report.statuses, "probed_cores"),
        StatusClass::Blocked
    );
    assert!(
        report
            .statuses
            .iter()
            .all(|status| status.class != StatusClass::Live || status.name == "config_validation")
    );
}

#[test]
fn local_pipeline_refuses_validator_and_participation_configs() {
    let mut config = observer_config();
    config.mode = NodeMode::Validator;
    match run_local_observer_pipeline(&config, Some(4)) {
        Err(LocalPipelineError::ConfigNotObserverReady { failed }) => {
            assert!(failed.contains(&"mode"));
        }
        other => panic!("validator mode must refuse, got {other:?}"),
    }
    let mut config = observer_config();
    config.enable_voting = true;
    assert!(matches!(
        run_local_observer_pipeline(&config, Some(4)),
        Err(LocalPipelineError::ConfigNotObserverReady { .. })
    ));
    let mut config = observer_config();
    config.cluster = ClusterTarget::MainnetBeta;
    assert!(matches!(
        run_local_observer_pipeline(&config, Some(4)),
        Err(LocalPipelineError::ConfigNotObserverReady { .. })
    ));
}

#[test]
fn local_pipeline_scales_to_configured_rates_and_refuses_absurd_ones() {
    // Configured minimums above the fixed synthetic sizes are met
    // by scaling the synthetic batches, not by lowering thresholds.
    let mut config = observer_config();
    config.min_shreds_per_sec = 2_500;
    config.min_replay_tps = 9_000;
    let report = run_local_observer_pipeline(&config, Some(4)).unwrap();
    // Gross rate includes the 10 duplicates; effective (non-duplicate)
    // rate is exactly the configured 2_500 minimum.
    assert_eq!(report.shreds_per_sec, Some(2_510));
    assert_eq!(report.replay_tps, Some(9_000));
    assert!(report.observer_ready_model);
    // Beyond one synthetic batch the model refuses by name.
    let mut config = observer_config();
    config.min_shreds_per_sec = MAX_SHREDS_PER_BATCH + 1;
    assert!(matches!(
        run_local_observer_pipeline(&config, Some(4)),
        Err(LocalPipelineError::ThresholdTooLarge {
            field: "min_shreds_per_sec",
            ..
        })
    ));
}

#[test]
fn local_pipeline_tiny_shutdown_deadline_still_graceful() {
    let mut config = observer_config();
    config.shutdown_deadline_ms = 1;
    let report = run_local_observer_pipeline(&config, Some(4)).unwrap();
    assert!(report.shutdown.graceful);
    assert_eq!(report.overall_class, StatusClass::Model);
}
