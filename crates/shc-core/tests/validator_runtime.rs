#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Validator runtime state-machine tests.
//!
//! The module under test is not wired into `lib.rs` yet (that file
//! is owned elsewhere), so it is included by path, mirroring how
//! `vote_observe.rs` was verified standalone. Nothing here joins a
//! cluster, casts votes, holds keys, or claims canonical/mainnet
//! behaviour: every assertion is about the deterministic observer
//! pipeline, the proof gate, typed refusals, and integer metrics
//! over synthetic caller-supplied inputs.

// `allow(dead_code)`: public API surface not exercised by every
// test looks dead while the module is included by path instead of
// through `lib.rs`.
#[allow(dead_code)]
#[path = "../src/validator_runtime.rs"]
mod validator_runtime;

use validator_runtime::*;

fn hash(n: u8) -> Hash32 {
    let mut digest = [0u8; 32];
    digest[0] = n;
    digest[1] = 0xC0;
    digest
}

fn runtime() -> ValidatorRuntime {
    ValidatorRuntime::new(RuntimeConfig::default_observer()).unwrap()
}

/// Drive snapshot slot 100 -> slots 101..=110 -> observer-ready.
/// Timestamps are `base + fixed offsets` so a reset runtime can be
/// re-driven with a later base. Rates: 1_000 shreds/sec, 5_000 TPS.
fn to_observer_ready(rt: &mut ValidatorRuntime, base: u64) {
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: 100,
        snapshot_root: hash(2),
        epoch: 7,
        at_ms: base,
    })
    .unwrap();
    rt.complete_gossip_observe(GossipObserveEvidence {
        observed_tip_slot: 110,
        peer_count: 50,
        gossip_records: 500,
        at_ms: base + 1_000,
    })
    .unwrap();
    rt.record_shred_batch(ShredBatch {
        first_slot: 101,
        last_slot: 110,
        shreds_received: 1_000,
        duplicate_shreds: 10,
        coding_shreds: 200,
        window_ms: 1_000,
        at_ms: base + 2_000,
    })
    .unwrap();
    rt.complete_shred_ingest(base + 3_000).unwrap();
    rt.complete_reconstruct(ReconstructEvidence {
        first_slot: 101,
        last_slot: 110,
        blocks_reconstructed: 10,
        entries_reconstructed: 500,
        missing_shreds_recovered: 5,
        at_ms: base + 4_000,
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
        at_ms: base + 5_000,
    })
    .unwrap();
    rt.record_resource_sample(ResourceSample {
        observed_tip_slot: 110,
        cpu_permille: 2_500,
        ram_used_bytes: 4 * 1024 * 1024 * 1024,
        ram_total_bytes: 16 * 1024 * 1024 * 1024,
        at_ms: base + 5_500,
    })
    .unwrap();
    rt.complete_replay(base + 6_000).unwrap();
    rt.complete_vote_observe(VoteObserveEvidence {
        observed_votes: 300,
        distinct_validators: 100,
        highest_voted_slot: 110,
        finalized_slot_observed: Some(105),
        at_ms: base + 7_000,
    })
    .unwrap();
}

fn proof(kind: ProofKind) -> GateProof {
    GateProof {
        kind,
        evidence_digest: hash(match kind {
            ProofKind::CanonicalNetworking => 9,
            ProofKind::CanonicalConsensus => 10,
            ProofKind::AgaveDifferential => 11,
            ProofKind::Stake => 12,
            ProofKind::KeyCustody => 13,
        }),
        epoch: 7,
        valid_from_slot: 100,
        valid_until_slot: 1_000,
    }
}

fn full_gate_evidence() -> GateEvidence {
    GateEvidence {
        canonical_networking: Some(proof(ProofKind::CanonicalNetworking)),
        canonical_consensus: Some(proof(ProofKind::CanonicalConsensus)),
        agave_differential: Some(proof(ProofKind::AgaveDifferential)),
        stake: Some(proof(ProofKind::Stake)),
        key_custody: Some(proof(ProofKind::KeyCustody)),
    }
}

#[test]
fn happy_path_observer_ready_metrics_and_history() {
    let mut rt = runtime();
    let initial = rt.metrics();
    assert_eq!(initial.state, RuntimeState::Bootstrap);
    assert_eq!(initial.local_slot, None);
    assert_eq!(initial.slot_lag, None);
    assert_eq!(initial.shreds_per_sec, None);
    assert_eq!(initial.replay_tps, None);
    assert_eq!(initial.root_match_permille, None);
    assert_eq!(initial.cpu_permille_latest, None);
    assert!(!initial.joined_cluster);
    assert!(!initial.casts_votes);

    to_observer_ready(&mut rt, 1_000);
    assert_eq!(rt.state(), RuntimeState::ObserverReady);
    assert!(rt.is_observer_ready());
    assert!(!rt.joined_cluster());
    assert!(!rt.casts_votes());
    assert_eq!(rt.gate_pass_record(), None);

    let m = rt.metrics();
    assert_eq!(m.local_slot, Some(110));
    assert_eq!(m.observed_tip_slot, Some(110));
    assert_eq!(m.slot_lag, Some(0));
    assert_eq!(m.total_shreds, 1_000);
    assert_eq!(m.duplicate_shreds, 10);
    assert_eq!(m.coding_shreds, 200);
    assert_eq!(m.shreds_per_sec, Some(1_000));
    assert_eq!(m.total_blocks_reconstructed, 10);
    assert_eq!(m.total_entries_reconstructed, 500);
    assert_eq!(m.total_txs_executed, 5_000);
    assert_eq!(m.total_txs_failed, 25);
    assert_eq!(m.replay_tps, Some(5_000));
    assert_eq!(m.root_checks, 1);
    assert_eq!(m.root_matches, 1);
    assert_eq!(m.root_match_permille, Some(1_000));
    assert_eq!(m.last_root_matched, Some(true));
    assert_eq!(m.cpu_permille_latest, Some(2_500));
    assert_eq!(m.cpu_permille_peak, Some(2_500));
    assert_eq!(m.ram_used_permille, Some(250));
    assert_eq!(m.observed_votes, 300);
    assert!(!m.joined_cluster);
    assert!(!m.casts_votes);
    assert!(m.label.contains("not joined"));
    assert!(m.label.contains("not voting"));

    let states: Vec<&str> = rt.transitions().iter().map(|t| t.to.as_str()).collect();
    assert_eq!(
        states,
        [
            "gossip-observe",
            "shred-ingest",
            "reconstruct",
            "replay",
            "vote-observe",
            "observer-ready"
        ]
    );
    assert_eq!(m.total_transitions, 6);
}

#[test]
fn state_and_proof_names_match_spec() {
    assert_eq!(RuntimeState::Bootstrap.as_str(), "bootstrap");
    assert_eq!(RuntimeState::GossipObserve.as_str(), "gossip-observe");
    assert_eq!(RuntimeState::ShredIngest.as_str(), "shred-ingest");
    assert_eq!(RuntimeState::Reconstruct.as_str(), "reconstruct");
    assert_eq!(RuntimeState::Replay.as_str(), "replay");
    assert_eq!(RuntimeState::VoteObserve.as_str(), "vote-observe");
    assert_eq!(RuntimeState::ObserverReady.as_str(), "observer-ready");
    assert_eq!(RuntimeState::ObserverReady.pipeline_index(), Some(6));
    assert_eq!(RuntimeState::Halted.pipeline_index(), None);
    let kinds: Vec<&str> = ProofKind::ALL.iter().map(|k| k.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "canonical-networking",
            "canonical-consensus",
            "agave-differential",
            "stake",
            "key-custody"
        ]
    );
    assert_eq!(VALIDATOR_GATE_BLOCKERS.len(), 6);
    assert!(OBSERVER_READY_LABEL.contains("not a validator"));
    assert!(VALIDATOR_GATE_LABEL.contains("not joined"));
}

#[test]
fn out_of_order_calls_refuse_and_change_nothing() {
    let mut rt = runtime();
    let before = rt.metrics();
    // Skipping ahead from bootstrap: every later step refuses.
    assert!(matches!(
        rt.complete_gossip_observe(GossipObserveEvidence {
            observed_tip_slot: 110,
            peer_count: 1,
            gossip_records: 1,
            at_ms: 10,
        }),
        Err(RuntimeError::WrongState {
            actual: RuntimeState::Bootstrap,
            ..
        })
    ));
    assert!(matches!(
        rt.complete_shred_ingest(10),
        Err(RuntimeError::WrongState { .. })
    ));
    assert!(matches!(
        rt.complete_replay(10),
        Err(RuntimeError::WrongState { .. })
    ));
    assert!(matches!(
        rt.request_validator_ready(&full_gate_evidence(), 7, 110, 10),
        Err(RuntimeError::WrongState { .. })
    ));
    assert!(matches!(
        rt.begin_next_cycle(10),
        Err(RuntimeError::WrongState { .. })
    ));
    assert_eq!(rt.metrics(), before);
    assert_eq!(rt.state(), RuntimeState::Bootstrap);

    // Mid-pipeline skip also refuses atomically.
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: 100,
        snapshot_root: hash(2),
        epoch: 7,
        at_ms: 1_000,
    })
    .unwrap();
    let mid = rt.metrics();
    assert!(matches!(
        rt.record_shred_batch(ShredBatch {
            first_slot: 101,
            last_slot: 101,
            shreds_received: 1,
            duplicate_shreds: 0,
            coding_shreds: 0,
            window_ms: 1,
            at_ms: 2_000,
        }),
        Err(RuntimeError::WrongState {
            actual: RuntimeState::GossipObserve,
            ..
        })
    ));
    assert_eq!(rt.metrics(), mid);
}

#[test]
fn config_bounds_are_typed_errors() {
    for config in [
        RuntimeConfig {
            observer_ready_max_slot_lag: MAX_CONFIG_SLOT_LAG + 1,
            ..RuntimeConfig::default_observer()
        },
        RuntimeConfig {
            min_shreds_per_sec: MAX_CONFIG_RATE + 1,
            ..RuntimeConfig::default_observer()
        },
        RuntimeConfig {
            min_replay_tps: u64::MAX,
            ..RuntimeConfig::default_observer()
        },
    ] {
        assert!(matches!(
            ValidatorRuntime::new(config),
            Err(RuntimeError::BoundExceeded { .. })
        ));
    }
    assert!(
        ValidatorRuntime::new(RuntimeConfig {
            observer_ready_max_slot_lag: MAX_CONFIG_SLOT_LAG,
            min_shreds_per_sec: MAX_CONFIG_RATE,
            min_replay_tps: MAX_CONFIG_RATE,
        })
        .is_ok()
    );
}

#[test]
fn bootstrap_and_gossip_validation() {
    let mut rt = runtime();
    let base = BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: 100,
        snapshot_root: hash(2),
        epoch: 7,
        at_ms: 1_000,
    };
    assert!(matches!(
        rt.complete_bootstrap(BootstrapEvidence {
            genesis_hash: [0; 32],
            ..base
        }),
        Err(RuntimeError::ZeroDigest {
            field: "genesis_hash"
        })
    ));
    assert!(matches!(
        rt.complete_bootstrap(BootstrapEvidence {
            snapshot_root: [0; 32],
            ..base
        }),
        Err(RuntimeError::ZeroDigest {
            field: "snapshot_root"
        })
    ));
    assert!(matches!(
        rt.complete_bootstrap(BootstrapEvidence {
            snapshot_slot: u64::MAX,
            ..base
        }),
        Err(RuntimeError::BoundExceeded { .. })
    ));
    assert!(matches!(
        rt.complete_bootstrap(BootstrapEvidence {
            epoch: MAX_EPOCH + 1,
            ..base
        }),
        Err(RuntimeError::BoundExceeded { field: "epoch", .. })
    ));
    assert_eq!(rt.state(), RuntimeState::Bootstrap);
    rt.complete_bootstrap(base).unwrap();

    // Timestamp regression, zero peers/records, bounds, tip behind
    // snapshot: all typed, state unchanged.
    let gossip = GossipObserveEvidence {
        observed_tip_slot: 110,
        peer_count: 50,
        gossip_records: 500,
        at_ms: 2_000,
    };
    assert!(matches!(
        rt.complete_gossip_observe(GossipObserveEvidence {
            at_ms: 999,
            ..gossip
        }),
        Err(RuntimeError::TimestampRegression {
            previous_ms: 1_000,
            got_ms: 999
        })
    ));
    assert!(matches!(
        rt.complete_gossip_observe(GossipObserveEvidence {
            peer_count: 0,
            ..gossip
        }),
        Err(RuntimeError::ZeroValue {
            field: "peer_count"
        })
    ));
    assert!(matches!(
        rt.complete_gossip_observe(GossipObserveEvidence {
            peer_count: MAX_PEERS_OBSERVED + 1,
            ..gossip
        }),
        Err(RuntimeError::BoundExceeded { .. })
    ));
    assert!(matches!(
        rt.complete_gossip_observe(GossipObserveEvidence {
            observed_tip_slot: 99,
            ..gossip
        }),
        Err(RuntimeError::TipBehindLocal {
            tip_slot: 99,
            local_slot: 100
        })
    ));
    assert_eq!(rt.state(), RuntimeState::GossipObserve);
    rt.complete_gossip_observe(gossip).unwrap();
    assert_eq!(rt.metrics().slot_lag, Some(10));
}

#[test]
fn shred_batch_validation_is_atomic() {
    let mut rt = runtime();
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: 100,
        snapshot_root: hash(2),
        epoch: 7,
        at_ms: 1_000,
    })
    .unwrap();
    rt.complete_gossip_observe(GossipObserveEvidence {
        observed_tip_slot: 110,
        peer_count: 50,
        gossip_records: 500,
        at_ms: 2_000,
    })
    .unwrap();
    // Completing with no batch refuses.
    assert!(matches!(
        rt.complete_shred_ingest(2_500),
        Err(RuntimeError::ZeroValue {
            field: "shred_batches_in_cycle"
        })
    ));
    let batch = ShredBatch {
        first_slot: 101,
        last_slot: 105,
        shreds_received: 500,
        duplicate_shreds: 5,
        coding_shreds: 100,
        window_ms: 500,
        at_ms: 3_000,
    };
    let before = rt.metrics();
    for bad in [
        ShredBatch {
            first_slot: 102, // gap: must start at snapshot + 1
            ..batch
        },
        ShredBatch {
            first_slot: 100, // overlap with snapshot
            ..batch
        },
        ShredBatch {
            last_slot: 100, // inverted
            ..batch
        },
        ShredBatch {
            shreds_received: 0,
            ..batch
        },
        ShredBatch {
            shreds_received: MAX_SHREDS_PER_BATCH + 1,
            ..batch
        },
        ShredBatch {
            duplicate_shreds: 501,
            ..batch
        },
        ShredBatch {
            coding_shreds: u64::MAX,
            ..batch
        },
        ShredBatch {
            window_ms: 0,
            ..batch
        },
        ShredBatch {
            window_ms: MAX_WINDOW_MS + 1,
            ..batch
        },
    ] {
        assert!(rt.record_shred_batch(bad).is_err(), "accepted {bad:?}");
        assert_eq!(rt.metrics(), before);
    }
    // Two contiguous batches accumulate; rate is over summed windows.
    rt.record_shred_batch(batch).unwrap();
    let m = rt
        .record_shred_batch(ShredBatch {
            first_slot: 106,
            last_slot: 110,
            shreds_received: 500,
            duplicate_shreds: 5,
            coding_shreds: 100,
            window_ms: 500,
            at_ms: 3_500,
        })
        .unwrap();
    assert_eq!(m.total_shreds, 1_000);
    assert_eq!(m.shred_batches, 2);
    assert_eq!(m.shreds_per_sec, Some(1_000));
    rt.complete_shred_ingest(4_000).unwrap();
}

#[test]
fn reconstruct_must_match_ingested_range() {
    let mut rt = runtime();
    // Drive to reconstruct manually (helper goes all the way).
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: 100,
        snapshot_root: hash(2),
        epoch: 7,
        at_ms: 1_000,
    })
    .unwrap();
    rt.complete_gossip_observe(GossipObserveEvidence {
        observed_tip_slot: 110,
        peer_count: 50,
        gossip_records: 500,
        at_ms: 2_000,
    })
    .unwrap();
    rt.record_shred_batch(ShredBatch {
        first_slot: 101,
        last_slot: 110,
        shreds_received: 1_000,
        duplicate_shreds: 0,
        coding_shreds: 0,
        window_ms: 1_000,
        at_ms: 3_000,
    })
    .unwrap();
    rt.complete_shred_ingest(4_000).unwrap();
    let good = ReconstructEvidence {
        first_slot: 101,
        last_slot: 110,
        blocks_reconstructed: 10,
        entries_reconstructed: 500,
        missing_shreds_recovered: 5,
        at_ms: 5_000,
    };
    for bad in [
        ReconstructEvidence {
            last_slot: 109,
            blocks_reconstructed: 9,
            ..good
        },
        ReconstructEvidence {
            blocks_reconstructed: 9,
            ..good
        },
        ReconstructEvidence {
            entries_reconstructed: MAX_ENTRIES_PER_RECONSTRUCT + 1,
            ..good
        },
    ] {
        assert!(rt.complete_reconstruct(bad).is_err(), "accepted {bad:?}");
        assert_eq!(rt.state(), RuntimeState::Reconstruct);
    }
    rt.complete_reconstruct(good).unwrap();
    assert_eq!(rt.state(), RuntimeState::Replay);
}

/// Drive to `replay` with range 101..=110 reconstructed.
fn to_replay(rt: &mut ValidatorRuntime, base: u64) {
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: 100,
        snapshot_root: hash(2),
        epoch: 7,
        at_ms: base,
    })
    .unwrap();
    rt.complete_gossip_observe(GossipObserveEvidence {
        observed_tip_slot: 110,
        peer_count: 50,
        gossip_records: 500,
        at_ms: base + 1_000,
    })
    .unwrap();
    rt.record_shred_batch(ShredBatch {
        first_slot: 101,
        last_slot: 110,
        shreds_received: 1_000,
        duplicate_shreds: 0,
        coding_shreds: 0,
        window_ms: 1_000,
        at_ms: base + 2_000,
    })
    .unwrap();
    rt.complete_shred_ingest(base + 3_000).unwrap();
    rt.complete_reconstruct(ReconstructEvidence {
        first_slot: 101,
        last_slot: 110,
        blocks_reconstructed: 10,
        entries_reconstructed: 500,
        missing_shreds_recovered: 0,
        at_ms: base + 4_000,
    })
    .unwrap();
}

#[test]
fn replay_validation_incomplete_and_root_mismatch() {
    let mut rt = runtime();
    to_replay(&mut rt, 1_000);
    // No coverage yet.
    assert!(matches!(
        rt.complete_replay(5_500),
        Err(RuntimeError::ReplayIncomplete {
            expected_last_slot: 110,
            replayed_last_slot: None
        })
    ));
    let batch = ReplayBatch {
        first_slot: 101,
        last_slot: 105,
        txs_executed: 2_500,
        txs_failed: 10,
        window_ms: 500,
        local_root: hash(3),
        expected_root: hash(3),
        at_ms: 6_000,
    };
    let before = rt.metrics();
    for bad in [
        ReplayBatch {
            first_slot: 102,
            ..batch
        },
        ReplayBatch {
            last_slot: 111, // beyond reconstructed range
            ..batch
        },
        ReplayBatch {
            txs_failed: 2_501,
            ..batch
        },
        ReplayBatch {
            txs_executed: MAX_TXS_PER_BATCH + 1,
            txs_failed: 0,
            ..batch
        },
        ReplayBatch {
            window_ms: 0,
            ..batch
        },
        ReplayBatch {
            local_root: [0; 32],
            ..batch
        },
        ReplayBatch {
            expected_root: [0; 32],
            ..batch
        },
    ] {
        assert!(rt.record_replay_batch(bad).is_err(), "accepted {bad:?}");
        assert_eq!(rt.metrics(), before);
    }
    rt.record_replay_batch(batch).unwrap();
    // Partial coverage still incomplete.
    assert!(matches!(
        rt.complete_replay(6_500),
        Err(RuntimeError::ReplayIncomplete {
            replayed_last_slot: Some(105),
            ..
        })
    ));
    // Second batch root mismatches: counted, completion blocked.
    let m = rt
        .record_replay_batch(ReplayBatch {
            first_slot: 106,
            last_slot: 110,
            txs_executed: 2_500,
            txs_failed: 0,
            window_ms: 500,
            local_root: hash(4),
            expected_root: hash(3),
            at_ms: 7_000,
        })
        .unwrap();
    assert_eq!(m.root_checks, 2);
    assert_eq!(m.root_matches, 1);
    assert_eq!(m.root_match_permille, Some(500));
    assert_eq!(m.last_root_matched, Some(false));
    assert_eq!(m.replay_tps, Some(5_000));
    assert!(matches!(
        rt.complete_replay(8_000),
        Err(RuntimeError::RootMismatch {
            root_checks: 2,
            root_matches: 1
        })
    ));
    assert_eq!(rt.state(), RuntimeState::Replay);
    assert!(!rt.is_observer_ready());

    // Reset clears the mismatch; a clean re-drive reaches ready.
    rt.reset(9_000).unwrap();
    assert_eq!(rt.state(), RuntimeState::Bootstrap);
    assert_eq!(rt.metrics().root_checks, 0);
    assert_eq!(rt.metrics().resets, 1);
    to_observer_ready(&mut rt, 10_000);
    assert_eq!(rt.state(), RuntimeState::ObserverReady);
    assert_eq!(rt.metrics().root_match_permille, Some(1_000));
}

#[test]
fn vote_observe_validation_and_lag_catchup_cycle() {
    let mut rt = runtime();
    to_replay(&mut rt, 1_000);
    rt.record_replay_batch(ReplayBatch {
        first_slot: 101,
        last_slot: 110,
        txs_executed: 5_000,
        txs_failed: 0,
        window_ms: 1_000,
        local_root: hash(3),
        expected_root: hash(3),
        at_ms: 6_000,
    })
    .unwrap();
    rt.complete_replay(7_000).unwrap();
    let vote = VoteObserveEvidence {
        observed_votes: 300,
        distinct_validators: 100,
        highest_voted_slot: 110,
        finalized_slot_observed: Some(105),
        at_ms: 8_000,
    };
    for bad in [
        VoteObserveEvidence {
            distinct_validators: 301,
            ..vote
        },
        VoteObserveEvidence {
            observed_votes: MAX_OBSERVED_VOTES + 1,
            ..vote
        },
        VoteObserveEvidence {
            finalized_slot_observed: Some(111),
            ..vote
        },
        VoteObserveEvidence {
            highest_voted_slot: u64::MAX,
            finalized_slot_observed: None,
            ..vote
        },
    ] {
        assert!(rt.complete_vote_observe(bad).is_err(), "accepted {bad:?}");
        assert_eq!(rt.state(), RuntimeState::VoteObserve);
    }
    // Tip jumps far ahead: lag gate refuses observer-ready.
    rt.record_resource_sample(ResourceSample {
        observed_tip_slot: 1_000,
        cpu_permille: 1_000,
        ram_used_bytes: 1,
        ram_total_bytes: 2,
        at_ms: 7_500,
    })
    .unwrap();
    assert!(matches!(
        rt.complete_vote_observe(vote),
        Err(RuntimeError::SlotLagTooHigh {
            slot_lag: 890,
            max_slot_lag: 64
        })
    ));
    assert_eq!(rt.state(), RuntimeState::VoteObserve);
    // Catch up through a new cycle instead of being trapped.
    rt.begin_next_cycle(8_100).unwrap();
    assert_eq!(rt.state(), RuntimeState::ShredIngest);
    rt.record_shred_batch(ShredBatch {
        first_slot: 111,
        last_slot: 1_000,
        shreds_received: 8_900,
        duplicate_shreds: 0,
        coding_shreds: 0,
        window_ms: 1_000,
        at_ms: 8_200,
    })
    .unwrap();
    rt.complete_shred_ingest(8_300).unwrap();
    rt.complete_reconstruct(ReconstructEvidence {
        first_slot: 111,
        last_slot: 1_000,
        blocks_reconstructed: 890,
        entries_reconstructed: 1_000,
        missing_shreds_recovered: 0,
        at_ms: 8_400,
    })
    .unwrap();
    rt.record_replay_batch(ReplayBatch {
        first_slot: 111,
        last_slot: 1_000,
        txs_executed: 5_000,
        txs_failed: 0,
        window_ms: 1_000,
        local_root: hash(5),
        expected_root: hash(5),
        at_ms: 8_500,
    })
    .unwrap();
    rt.complete_replay(8_600).unwrap();
    rt.complete_vote_observe(VoteObserveEvidence {
        highest_voted_slot: 1_000,
        finalized_slot_observed: Some(990),
        at_ms: 8_700,
        ..vote
    })
    .unwrap();
    assert_eq!(rt.state(), RuntimeState::ObserverReady);
    let m = rt.metrics();
    assert_eq!(m.slot_lag, Some(0));
    // Cumulative metrics span both cycles.
    assert_eq!(m.total_shreds, 9_900);
    assert_eq!(m.total_txs_executed, 10_000);
    assert_eq!(m.root_checks, 2);
    assert_eq!(m.root_matches, 2);
}

#[test]
fn configured_rate_thresholds_gate_observer_ready() {
    for (config, metric) in [
        (
            RuntimeConfig {
                min_shreds_per_sec: 1_001,
                ..RuntimeConfig::default_observer()
            },
            "shreds_per_sec",
        ),
        (
            RuntimeConfig {
                min_replay_tps: 5_001,
                ..RuntimeConfig::default_observer()
            },
            "replay_tps",
        ),
    ] {
        let mut rt = ValidatorRuntime::new(config).unwrap();
        to_replay(&mut rt, 1_000);
        rt.record_replay_batch(ReplayBatch {
            first_slot: 101,
            last_slot: 110,
            txs_executed: 5_000,
            txs_failed: 0,
            window_ms: 1_000,
            local_root: hash(3),
            expected_root: hash(3),
            at_ms: 6_000,
        })
        .unwrap();
        rt.complete_replay(7_000).unwrap();
        assert!(matches!(
            rt.complete_vote_observe(VoteObserveEvidence {
                observed_votes: 1,
                distinct_validators: 1,
                highest_voted_slot: 110,
                finalized_slot_observed: None,
                at_ms: 8_000,
            }),
            Err(RuntimeError::RateTooLow { metric: got, .. }) if got == metric
        ));
        assert_eq!(rt.state(), RuntimeState::VoteObserve);
    }
}

#[test]
fn resource_samples_validate_and_track_peaks() {
    let mut rt = runtime();
    to_observer_ready(&mut rt, 1_000);
    let sample = ResourceSample {
        observed_tip_slot: 120,
        cpu_permille: 4_000,
        ram_used_bytes: 8 * 1024 * 1024 * 1024,
        ram_total_bytes: 16 * 1024 * 1024 * 1024,
        at_ms: 9_000,
    };
    for bad in [
        ResourceSample {
            cpu_permille: MAX_CPU_PERMILLE + 1,
            ..sample
        },
        ResourceSample {
            ram_total_bytes: 0,
            ram_used_bytes: 0,
            ..sample
        },
        ResourceSample {
            ram_used_bytes: sample.ram_total_bytes + 1,
            ..sample
        },
        ResourceSample {
            ram_total_bytes: MAX_RAM_BYTES + 1,
            ..sample
        },
        ResourceSample {
            observed_tip_slot: 109, // tip regression
            ..sample
        },
        ResourceSample {
            at_ms: 100, // timestamp regression
            ..sample
        },
    ] {
        assert!(rt.record_resource_sample(bad).is_err(), "accepted {bad:?}");
    }
    let m = rt.record_resource_sample(sample).unwrap();
    assert_eq!(m.slot_lag, Some(10));
    assert_eq!(m.cpu_permille_latest, Some(4_000));
    assert_eq!(m.cpu_permille_peak, Some(4_000));
    assert_eq!(m.ram_used_permille, Some(500));
    // Latest drops, peaks stay.
    let m = rt
        .record_resource_sample(ResourceSample {
            cpu_permille: 500,
            ram_used_bytes: 1024 * 1024 * 1024,
            at_ms: 10_000,
            ..sample
        })
        .unwrap();
    assert_eq!(m.cpu_permille_latest, Some(500));
    assert_eq!(m.cpu_permille_peak, Some(4_000));
    assert_eq!(m.ram_used_bytes_peak, Some(8 * 1024 * 1024 * 1024));
    assert_eq!(m.ram_used_permille, Some(62));
}

#[test]
fn gate_refuses_each_missing_proof_kind() {
    // Pure evaluation: nothing present -> all five missing, in order.
    let report = evaluate_validator_gate(&GateEvidence::none(), 7, 110);
    assert!(!report.ready);
    assert_eq!(report.missing, ProofKind::ALL.to_vec());
    assert!(report.invalid.is_empty());

    // Removing any single kind refuses the gate naming exactly it.
    for kind in ProofKind::ALL {
        let mut evidence = full_gate_evidence();
        match kind {
            ProofKind::CanonicalNetworking => evidence.canonical_networking = None,
            ProofKind::CanonicalConsensus => evidence.canonical_consensus = None,
            ProofKind::AgaveDifferential => evidence.agave_differential = None,
            ProofKind::Stake => evidence.stake = None,
            ProofKind::KeyCustody => evidence.key_custody = None,
        }
        let mut rt = runtime();
        to_observer_ready(&mut rt, 1_000);
        match rt.request_validator_ready(&evidence, 7, 110, 9_000) {
            Err(RuntimeError::ValidatorGateRefused { report }) => {
                assert_eq!(report.missing, vec![kind]);
                assert_eq!(report.unsatisfied(), vec![kind]);
            }
            other => panic!("expected gate refusal for {kind}, got {other:?}"),
        }
        assert_eq!(rt.state(), RuntimeState::ObserverReady);
        assert_eq!(rt.gate_pass_record(), None);
        // Voting refusal now names only the still-missing kind.
        let refusal = rt.request_voting().unwrap_err();
        assert_eq!(refusal.reason, ParticipationRefusalReason::GateNotPassed);
        assert_eq!(refusal.unsatisfied_proofs, vec![kind]);
    }
}

#[test]
fn gate_refuses_invalid_proof_records() {
    let cases: Vec<(GateProof, ProofInvalidReason)> = vec![
        (
            GateProof {
                evidence_digest: [0; 32],
                ..proof(ProofKind::Stake)
            },
            ProofInvalidReason::ZeroDigest,
        ),
        (
            GateProof {
                epoch: 6,
                ..proof(ProofKind::Stake)
            },
            ProofInvalidReason::WrongEpoch {
                expected: 7,
                got: 6,
            },
        ),
        (
            GateProof {
                valid_from_slot: 200,
                ..proof(ProofKind::Stake)
            },
            ProofInvalidReason::NotYetValid {
                valid_from_slot: 200,
                current_slot: 110,
            },
        ),
        (
            GateProof {
                valid_until_slot: 109,
                ..proof(ProofKind::Stake)
            },
            ProofInvalidReason::Expired {
                valid_until_slot: 109,
                current_slot: 110,
            },
        ),
        (
            GateProof {
                valid_from_slot: 500,
                valid_until_slot: 400,
                ..proof(ProofKind::Stake)
            },
            ProofInvalidReason::InvertedWindow {
                valid_from_slot: 500,
                valid_until_slot: 400,
            },
        ),
        (
            GateProof {
                valid_from_slot: 0,
                valid_until_slot: MAX_PROOF_VALIDITY_SLOTS + 1,
                ..proof(ProofKind::Stake)
            },
            ProofInvalidReason::WindowTooLong {
                window_slots: MAX_PROOF_VALIDITY_SLOTS + 1,
                limit: MAX_PROOF_VALIDITY_SLOTS,
            },
        ),
        (
            proof(ProofKind::KeyCustody), // wrong kind in stake slot
            ProofInvalidReason::KindMismatch {
                expected: ProofKind::Stake,
                got: ProofKind::KeyCustody,
            },
        ),
    ];
    for (bad_proof, reason) in cases {
        let mut evidence = full_gate_evidence();
        evidence.stake = Some(bad_proof);
        let report = evaluate_validator_gate(&evidence, 7, 110);
        assert!(!report.ready);
        assert!(report.missing.is_empty());
        assert_eq!(
            report.invalid,
            vec![InvalidProof {
                kind: ProofKind::Stake,
                reason
            }]
        );
    }
    // Extreme evaluation inputs refuse, never panic.
    let report = evaluate_validator_gate(&full_gate_evidence(), u64::MAX, u64::MAX);
    assert!(!report.ready);
    assert_eq!(report.invalid.len(), 5);
}

#[test]
fn gate_pass_is_evidence_only_and_participation_still_refuses() {
    let mut rt = runtime();
    to_observer_ready(&mut rt, 1_000);
    let transition = rt
        .request_validator_ready(&full_gate_evidence(), 7, 110, 9_000)
        .unwrap();
    assert_eq!(transition.to, RuntimeState::ValidatorReadyGatePassed);
    assert!(rt.is_observer_ready());
    assert!(!rt.joined_cluster());
    assert!(!rt.casts_votes());
    let record = rt.gate_pass_record().unwrap();
    assert_eq!(record.epoch, 7);
    assert_eq!(record.slot, 110);
    assert!(record.label.contains("not voting"));

    for refusal in [
        rt.request_join_cluster().unwrap_err(),
        rt.request_voting().unwrap_err(),
        rt.request_leader_production().unwrap_err(),
    ] {
        assert_eq!(
            refusal.reason,
            ParticipationRefusalReason::CanonicalParticipationNotImplemented
        );
        assert!(refusal.unsatisfied_proofs.is_empty());
        assert_eq!(refusal.state, RuntimeState::ValidatorReadyGatePassed);
    }
    assert_eq!(
        rt.request_voting().unwrap_err().requested,
        ParticipationKind::Voting
    );
    assert_eq!(
        rt.request_leader_production().unwrap_err().requested,
        ParticipationKind::LeaderProduction
    );

    // Next cycle demotes the gate: evidence may be stale.
    rt.begin_next_cycle(10_000).unwrap();
    assert_eq!(rt.state(), RuntimeState::ShredIngest);
    assert_eq!(rt.gate_pass_record(), None);
    let refusal = rt.request_voting().unwrap_err();
    assert_eq!(refusal.reason, ParticipationRefusalReason::GateNotPassed);
    assert_eq!(refusal.unsatisfied_proofs, ProofKind::ALL.to_vec());
}

#[test]
fn participation_refuses_before_gate_with_all_proofs_named() {
    let rt = runtime();
    for refusal in [
        rt.request_join_cluster().unwrap_err(),
        rt.request_voting().unwrap_err(),
        rt.request_leader_production().unwrap_err(),
    ] {
        assert_eq!(refusal.reason, ParticipationRefusalReason::GateNotPassed);
        assert_eq!(refusal.unsatisfied_proofs, ProofKind::ALL.to_vec());
        assert_eq!(refusal.state, RuntimeState::Bootstrap);
    }
    assert!(
        rt.request_voting()
            .unwrap_err()
            .to_string()
            .contains("voting refused")
    );
}

#[test]
fn gate_position_and_lag_checks() {
    let mut rt = runtime();
    to_observer_ready(&mut rt, 1_000);
    let evidence = full_gate_evidence();
    assert!(matches!(
        rt.request_validator_ready(&evidence, 6, 110, 9_000),
        Err(RuntimeError::GatePositionInvalid { .. })
    ));
    assert!(matches!(
        rt.request_validator_ready(&evidence, 7, 109, 9_000),
        Err(RuntimeError::GatePositionInvalid { .. })
    ));
    assert!(matches!(
        rt.request_validator_ready(&evidence, 7, 111, 9_000),
        Err(RuntimeError::GatePositionInvalid { .. })
    ));
    assert!(matches!(
        rt.request_validator_ready(&evidence, u64::MAX, 110, 9_000),
        Err(RuntimeError::BoundExceeded { .. })
    ));
    assert_eq!(rt.state(), RuntimeState::ObserverReady);
    // Tip runs away after observer-ready: gate refuses on lag even
    // with complete proof records.
    rt.record_resource_sample(ResourceSample {
        observed_tip_slot: 500,
        cpu_permille: 1_000,
        ram_used_bytes: 1,
        ram_total_bytes: 2,
        at_ms: 9_500,
    })
    .unwrap();
    assert!(matches!(
        rt.request_validator_ready(&evidence, 7, 110, 10_000),
        Err(RuntimeError::SlotLagTooHigh {
            slot_lag: 390,
            max_slot_lag: 64
        })
    ));
    assert_eq!(rt.state(), RuntimeState::ObserverReady);
}

#[test]
fn halt_and_reset() {
    let mut rt = runtime();
    to_observer_ready(&mut rt, 1_000);
    rt.halt(HaltReason::OperatorRequested, 9_000).unwrap();
    assert_eq!(rt.state(), RuntimeState::Halted);
    assert_eq!(rt.halt_reason(), Some(HaltReason::OperatorRequested));
    assert!(!rt.is_observer_ready());
    assert!(matches!(
        rt.halt(HaltReason::OperatorRequested, 9_100),
        Err(RuntimeError::WrongState { .. })
    ));
    assert!(matches!(
        rt.record_resource_sample(ResourceSample {
            observed_tip_slot: 110,
            cpu_permille: 1,
            ram_used_bytes: 1,
            ram_total_bytes: 2,
            at_ms: 9_200,
        }),
        Err(RuntimeError::WrongState { .. })
    ));
    // Metrics remain readable while halted; participation refuses.
    assert_eq!(rt.metrics().local_slot, Some(110));
    assert!(rt.request_voting().is_err());
    rt.reset(10_000).unwrap();
    assert_eq!(rt.state(), RuntimeState::Bootstrap);
    assert_eq!(rt.halt_reason(), None);
    assert_eq!(rt.metrics().total_shreds, 0);
    assert_eq!(rt.metrics().cpu_permille_latest, None);
    assert_eq!(rt.metrics().resets, 1);
    // Audit trail survives reset.
    assert!(rt.metrics().total_transitions >= 8);
    to_observer_ready(&mut rt, 20_000);
    assert_eq!(rt.state(), RuntimeState::ObserverReady);
}

#[test]
fn cumulative_bounds_refuse_without_wraparound() {
    // Total-shreds bound: 100 max batches reach it, the next refuses.
    let mut rt = runtime();
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: 0,
        snapshot_root: hash(2),
        epoch: 0,
        at_ms: 0,
    })
    .unwrap();
    rt.complete_gossip_observe(GossipObserveEvidence {
        observed_tip_slot: 1_000,
        peer_count: 1,
        gossip_records: 1,
        at_ms: 1,
    })
    .unwrap();
    for i in 0..100u64 {
        rt.record_shred_batch(ShredBatch {
            first_slot: i + 1,
            last_slot: i + 1,
            shreds_received: MAX_SHREDS_PER_BATCH,
            duplicate_shreds: 0,
            coding_shreds: 0,
            window_ms: 1,
            at_ms: 2 + i,
        })
        .unwrap();
    }
    assert_eq!(rt.metrics().total_shreds, MAX_TOTAL_SHREDS);
    assert!(matches!(
        rt.record_shred_batch(ShredBatch {
            first_slot: 101,
            last_slot: 101,
            shreds_received: 1,
            duplicate_shreds: 0,
            coding_shreds: 0,
            window_ms: 1,
            at_ms: 200,
        }),
        Err(RuntimeError::BoundExceeded {
            field: "total_shreds",
            ..
        })
    ));
    assert_eq!(rt.metrics().total_shreds, MAX_TOTAL_SHREDS);

    // Batch-count bound.
    let mut rt = runtime();
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: 0,
        snapshot_root: hash(2),
        epoch: 0,
        at_ms: 0,
    })
    .unwrap();
    rt.complete_gossip_observe(GossipObserveEvidence {
        observed_tip_slot: 10_000,
        peer_count: 1,
        gossip_records: 1,
        at_ms: 1,
    })
    .unwrap();
    for i in 0..MAX_BATCHES {
        rt.record_shred_batch(ShredBatch {
            first_slot: i + 1,
            last_slot: i + 1,
            shreds_received: 1,
            duplicate_shreds: 0,
            coding_shreds: 0,
            window_ms: 1,
            at_ms: 2 + i,
        })
        .unwrap();
    }
    assert!(matches!(
        rt.record_shred_batch(ShredBatch {
            first_slot: MAX_BATCHES + 1,
            last_slot: MAX_BATCHES + 1,
            shreds_received: 1,
            duplicate_shreds: 0,
            coding_shreds: 0,
            window_ms: 1,
            at_ms: 2 + MAX_BATCHES,
        }),
        Err(RuntimeError::BoundExceeded {
            field: "shred_batches",
            ..
        })
    ));
}

#[test]
fn extreme_inputs_never_panic() {
    let mut rt = runtime();
    // Every field at u64::MAX, in several states.
    let _ = rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: hash(1),
        snapshot_slot: u64::MAX,
        snapshot_root: hash(2),
        epoch: u64::MAX,
        at_ms: u64::MAX,
    });
    let _ = rt.record_resource_sample(ResourceSample {
        observed_tip_slot: u64::MAX,
        cpu_permille: u64::MAX,
        ram_used_bytes: u64::MAX,
        ram_total_bytes: u64::MAX,
        at_ms: u64::MAX,
    });
    assert_eq!(rt.state(), RuntimeState::Bootstrap);
    to_observer_ready(&mut rt, 1_000);
    let _ = rt.request_validator_ready(&full_gate_evidence(), u64::MAX, u64::MAX, u64::MAX);
    let _ = evaluate_validator_gate(&GateEvidence::none(), u64::MAX, u64::MAX);
    assert_eq!(rt.state(), RuntimeState::ObserverReady);
    assert!(!rt.metrics().joined_cluster);
}

#[test]
fn deterministic_same_script_same_result() {
    let mut a = runtime();
    let mut b = runtime();
    to_observer_ready(&mut a, 1_000);
    to_observer_ready(&mut b, 1_000);
    a.request_validator_ready(&full_gate_evidence(), 7, 110, 9_000)
        .unwrap();
    b.request_validator_ready(&full_gate_evidence(), 7, 110, 9_000)
        .unwrap();
    assert_eq!(a.metrics(), b.metrics());
    assert_eq!(a.transitions(), b.transitions());
    assert_eq!(a.gate_pass_record(), b.gate_pass_record());
    assert_eq!(
        a.request_voting().unwrap_err(),
        b.request_voting().unwrap_err()
    );
}
