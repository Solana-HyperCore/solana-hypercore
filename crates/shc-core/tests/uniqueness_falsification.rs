#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Uniqueness falsification tests (see `docs/STATUS.md`).
//!
//! Each test pins one *current* measured-model or structural claim and
//! fails loudly if it regresses, so the claim must be re-measured and the
//! doc updated instead of silently quoted. Public APIs only.
//!
//! Honesty rules enforced here:
//! - The greedy baseline is this crate's local account-lock simulation
//!   (`shc_core::greedy`), executed wave-by-wave sequentially and capped
//!   at `workers` per batch. It is **not** Agave and **not** Firedancer,
//!   and no test here measures either external client.
//! - Timing deltas are never asserted: on a shared VM in a debug build a
//!   percent-win assertion would be flaky, not evidence. Scheduler
//!   claims asserted here are deterministic plan shape (waves/batches)
//!   plus identical roots/outcomes. The timed >=20% kill threshold for
//!   realistic replayed workload lives in the doc as a bench gate.
//! - Model arithmetic (linear division of recorded local rates) is
//!   asserted exactly, so changing a recorded rate without updating the
//!   doc breaks this file. That is a regression gate, not new evidence.

use std::collections::BTreeMap;

use shc_core::auth::sign_message;
use shc_core::greedy::compare_plans;
use shc_core::hash::to_hex;
use shc_core::metadata::derive_metadata;
use shc_core::operator_cost::{
    ED25519_SIGNATURE_BYTES, FALCON_512_SIGNATURE_BYTES, MEASURED_LOCAL_SYNTHETIC,
    ML_DSA_44_SIGNATURE_BYTES, MODEL_BASE_TX_BYTES, authorize_workers_needed, bandwidth,
    cpu_micros_per_tx, signed_pipeline_vcpu_equivalents, verify_cores, wire_bytes_per_tx,
};
use shc_core::pipeline::Pipeline;
use shc_core::replay_cost::{measure_replay_cost, replay_cost_human};
use shc_core::sched_compare::{
    SchedulerComparison, compare_schedulers, comparison_human, workload_hot, workload_independent,
    workload_mixed,
};
use shc_core::scheduler::plan_implicit;
use shc_core::small_operator::{
    FULL_COVERAGE_PERMILLE, MEASURED_AUTHORIZE_PER_SEC, MEASURED_SIGNED_COMMITTED_TPS,
    MEASURED_SIGNED_VCPUS, MEASURED_STRICT_VERIFY_PER_SEC_PER_CORE, Role,
    aggregate_coverage_permille, collective_operators_needed, max_full_pipeline_tps,
    max_replay_coverage_permille, role_profile,
};
use shc_core::state::{AccountState, State};
use shc_core::types::{TxMetadata, account_id, tx_id};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction, system_transfer_data,
};

// ---------------------------------------------------------------------------
// F1. Scheduler: structural win where head-of-line blocking is the cause,
//     no win where contention serialises everything, identical results.
// ---------------------------------------------------------------------------

fn meta(seq: usize, write_account: u64) -> TxMetadata {
    TxMetadata {
        tx_index: seq,
        id: tx_id(9_000 + seq as u64),
        seq: seq as u64,
        reads: Vec::new(),
        writes: vec![account_id(write_account)],
        compute_units: 1_000,
    }
}

/// Kill threshold (doc F1a): with the worker cap removed as a cause
/// (workers >= txs), the implicit plan must need at most half the greedy
/// batches on the head-of-line pattern A A B B C C ... (each account
/// written twice, pairs in canonical order). Greedy has no look-ahead, so
/// it strands one transaction per batch boundary; the dependency plan
/// puts every first writer in wave 0 and every second writer in wave 1.
/// If this regresses, the scheduler-shape uniqueness claim is dead.
#[test]
fn f1a_head_of_line_structural_win_without_worker_cap() {
    let accounts = 8u64;
    let mut txs = Vec::new();
    for account in 0..accounts {
        txs.push(meta(txs.len(), 100 + account));
        txs.push(meta(txs.len(), 100 + account));
    }
    let workers = txs.len(); // cap cannot explain any batch difference
    let (implicit, greedy) = compare_plans(&txs, workers);
    assert_eq!(implicit.lock_conflicts, greedy.lock_conflicts);
    assert_eq!(implicit.lock_conflicts, accounts as usize);
    assert_eq!(implicit.batches, 2, "implicit plan: {implicit:?}");
    assert_eq!(implicit.max_batch, accounts as usize);
    assert_eq!(greedy.batches, 9, "greedy plan: {greedy:?}");
    assert!(
        implicit.batches * 2 <= greedy.batches,
        "F1a KILLED: implicit {} batches vs greedy {} (kill: implicit > greedy/2)",
        implicit.batches,
        greedy.batches
    );
    // Determinism: same metadata, byte-identical plan, every time.
    assert_eq!(plan_implicit(&txs), plan_implicit(&txs));
}

/// The independent-workload wave gap is mostly the greedy worker cap, not
/// scheduler cleverness. Pin that fact so nobody quotes it as a win:
/// greedy batches are capped at `workers`, implicit waves are not.
#[test]
fn f1b_independent_wave_gap_is_worker_cap_driven() {
    let (_state, txs) = workload_independent(512, 512, 42);
    let meta = derive_metadata(&txs);
    let (implicit, greedy) = compare_plans(&meta, 4);
    assert_eq!(implicit.batches, 1);
    assert_eq!(greedy.max_batch, 4, "greedy cap is the cause: {greedy:?}");
    assert_eq!(greedy.batches, 128);
    assert_eq!(implicit.lock_conflicts, 0);
}

/// Correctness gate under every profile, and the published negative:
/// on the hot-account workload both schedulers fully serialise, so any
/// scheduler-win claim there is falsified by construction.
#[test]
fn f1c_roots_match_all_profiles_and_hot_account_has_no_win() {
    for (label, state, txs) in [
        (
            "independent",
            workload_independent(512, 512, 7).0,
            workload_independent(512, 512, 7).1,
        ),
        (
            "mixed",
            workload_mixed(512, 128, 7).0,
            workload_mixed(512, 128, 7).1,
        ),
        (
            "hot-account",
            workload_hot(128, 7).0,
            workload_hot(128, 7).1,
        ),
    ] {
        let c = compare_schedulers(label, state, &txs, 4, 1);
        assert!(c.roots_match, "F1 KILLED ({label}): roots diverge: {c:?}");
        assert!(
            c.outcomes_match,
            "F1 KILLED ({label}): outcomes diverge: {c:?}"
        );
        assert!(
            c.adaptive_waves <= c.greedy_waves,
            "F1 KILLED ({label}): adaptive waves {} > greedy {}",
            c.adaptive_waves,
            c.greedy_waves
        );
        assert!(c.delta_percent.is_finite());
        if label == "hot-account" {
            assert_eq!(c.adaptive_waves, 128, "hot account must serialise: {c:?}");
            assert_eq!(c.greedy_waves, 128, "hot account must serialise: {c:?}");
            assert_eq!(c.adaptive_max_wave, 1);
        }
    }
}

/// Reporting honesty is part of the claim: a negative delta must print
/// as no win, a root mismatch as NO CLAIM, and every report must label
/// itself synthetic/local and not an external-client benchmark.
#[test]
fn f1d_comparison_human_never_spins_a_loss_or_mismatch() {
    let base = SchedulerComparison {
        workload: "falsification-fixture".to_string(),
        txs: 100,
        workers: 4,
        adaptive_waves: 10,
        greedy_waves: 10,
        adaptive_max_wave: 10,
        greedy_max_wave: 10,
        adaptive_secs: 1.0,
        greedy_secs: 0.9,
        adaptive_tps: 100.0,
        greedy_tps: 111.1,
        delta_percent: -10.0,
        roots_match: true,
        outcomes_match: true,
        state_root: "00".repeat(32),
    };
    let loss = comparison_human(&base);
    assert!(loss.contains("no win"), "negative delta spun: {loss}");
    assert!(loss.contains("synthetic local"), "unlabelled: {loss}");
    assert!(loss.contains("not an external-client benchmark"), "{loss}");

    let mismatch = comparison_human(&SchedulerComparison {
        roots_match: false,
        delta_percent: 500.0,
        ..base
    });
    assert!(mismatch.contains("NO CLAIM"), "mismatch spun: {mismatch}");
}

// ---------------------------------------------------------------------------
// F2. Replay cost: accounting identities on real signed wire bytes, plus
//     the recorded-rate model pinned exactly.
// ---------------------------------------------------------------------------

fn independent_signed_transfers(n: u8) -> (State, Vec<Vec<u8>>) {
    let mut state = State::new();
    let mut wire_txs = Vec::new();
    for i in 0..n {
        let secret = [i + 1; 32];
        let payer = sign_message(&secret, b"").1;
        let destination = account_id(5_000 + i as u64);
        state.insert(
            payer,
            AccountState {
                lamports: 1_000_000,
                owner: SYSTEM_PROGRAM_ID,
                data: Vec::new(),
                nonce: 0,
                version: 0,
            },
        );
        let header = MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        };
        let instructions = [CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(1_000),
        }];
        let message = encode_legacy_message(
            &header,
            &[payer, destination, SYSTEM_PROGRAM_ID],
            &[i + 1; 32],
            &instructions,
        );
        let signature = sign_message(&secret, &message).0;
        wire_txs.push(encode_transaction(&[signature], &message));
    }
    (state, wire_txs)
}

/// Kill thresholds (doc F2): replay must commit exactly what a direct
/// pipeline run commits, at the identical root, with the residual
/// identity holding and labelled as an estimate. A cheaper-replay claim
/// that skips checks or diverges on roots is killed here; the timed
/// stage-share claim (authorization dominates) is a bench gate in the
/// doc, not asserted from debug-build timings.
#[test]
fn f2_replay_cost_accounting_and_root_identity() {
    let (state, wire_txs) = independent_signed_transfers(64);
    let mut direct = Pipeline::with_lookup_tables(state.clone(), BTreeMap::new());
    let report = direct.process_batch(&wire_txs, 4);

    let cost = measure_replay_cost(
        "synthetic independent signed transfers (falsification)",
        state,
        BTreeMap::new(),
        &wire_txs,
        4,
    );
    assert_eq!(cost.txs, 64);
    assert_eq!(cost.committed, 64, "replay dropped valid txs: {cost:?}");
    assert_eq!(cost.rejected, 0);
    assert_eq!(cost.committed + cost.rejected, cost.txs);
    assert_eq!(cost.committed, report.metrics.committed);
    assert_eq!(
        cost.state_root,
        to_hex(&report.state_root),
        "F2 KILLED: replay root != direct pipeline root"
    );
    for secs in [
        cost.sanitize_secs,
        cost.authorize_secs,
        cost.access_schedule_secs,
        cost.execute_commit_secs,
        cost.total_secs,
    ] {
        assert!(secs >= 0.0 && secs.is_finite(), "stage secs {secs}");
    }
    let residual =
        (cost.total_secs - cost.sanitize_secs - cost.authorize_secs - cost.access_schedule_secs)
            .max(0.0);
    assert_eq!(cost.execute_commit_secs, residual);
    let human = replay_cost_human(&cost);
    assert!(human.contains("residual estimate, not measured"), "{human}");
    assert!(human.contains("local measurement"), "{human}");
}

/// Recorded local rates (docs/STATUS.md section 6: signed 12,923
/// committed TPS on 4 vCPUs, authorize 18,076/s across 4 workers, strict
/// verify 12,816/s/core; synthetic, generation excluded) and the model
/// they imply at 100,000 TPS. Kill threshold (doc F2): if a re-measure
/// moves any rate, this test fails until the doc's numbers are updated;
/// quoting the old model after a worse re-measure is the falsified act.
#[test]
fn f2b_recorded_rates_and_100k_replay_model_are_pinned() {
    let rates = MEASURED_LOCAL_SYNTHETIC;
    assert_eq!(rates.signed_committed_tps, 12_923);
    assert_eq!(rates.signed_vcpus, 4);
    assert_eq!(rates.authorize_per_sec, 18_076);
    assert_eq!(rates.authorize_workers, 4);
    assert_eq!(rates.strict_verify_per_sec_per_core, 12_816);
    // The duplicated small-operator constants must not drift apart.
    assert_eq!(MEASURED_SIGNED_COMMITTED_TPS, rates.signed_committed_tps);
    assert_eq!(MEASURED_SIGNED_VCPUS, rates.signed_vcpus);
    assert_eq!(MEASURED_AUTHORIZE_PER_SEC, rates.authorize_per_sec);
    assert_eq!(
        MEASURED_STRICT_VERIFY_PER_SEC_PER_CORE,
        rates.strict_verify_per_sec_per_core
    );

    let pipeline =
        signed_pipeline_vcpu_equivalents(100_000, rates.signed_committed_tps, rates.signed_vcpus)
            .unwrap();
    assert_eq!(pipeline.provisioned_cores, 31, "model: {pipeline:?}");
    assert!((pipeline.exact_cores - 30.95).abs() < 0.01, "{pipeline:?}");

    let authorize =
        authorize_workers_needed(100_000, rates.authorize_per_sec, rates.authorize_workers)
            .unwrap();
    assert_eq!(authorize.provisioned_cores, 23, "model: {authorize:?}");
    assert!(
        (authorize.exact_cores - 22.13).abs() < 0.01,
        "{authorize:?}"
    );

    let micros = cpu_micros_per_tx(rates.signed_vcpus, rates.signed_committed_tps).unwrap();
    assert!((micros - 309.5).abs() < 0.1, "cpu micros/tx {micros}");
}

// ---------------------------------------------------------------------------
// F3. Small-operator coverage: a small machine covers a stated fraction,
//     never the full stream at 100,000 TPS, and is never an equal
//     validator. Model = linear division of the F2 recorded rates.
// ---------------------------------------------------------------------------

#[test]
fn f3_small_operator_coverage_ceiling_and_role_honesty() {
    // 2 cores at 100,000 TPS: 64 permille (6.4%) by CPU model.
    assert_eq!(max_replay_coverage_permille(2, 100_000).unwrap(), 64);
    // 4 cores at 100,000 TPS: 129 permille (12.9%).
    assert_eq!(max_replay_coverage_permille(4, 100_000).unwrap(), 129);
    // Kill threshold: any "small machine replays the full 100k stream"
    // claim needs 1000 permille; the model ceiling must stay far below.
    assert!(
        max_replay_coverage_permille(4, 100_000).unwrap() < FULL_COVERAGE_PERMILLE / 4,
        "F3 KILLED: small-operator ceiling no longer small; re-measure and update doc"
    );
    assert_eq!(max_full_pipeline_tps(2).unwrap(), 6_461);
    assert_eq!(max_full_pipeline_tps(4).unwrap(), 12_923);

    // Collective counting: 64-permille operators, 3x replication -> 47.
    assert_eq!(collective_operators_needed(64, 3).unwrap(), 47);
    assert_eq!(collective_operators_needed(50, 1).unwrap(), 20);
    assert_eq!(aggregate_coverage_permille(47, 64, 3).unwrap(), 1_000);

    // Only the staked full validator is an equal validator / votes;
    // relay, archive, and light roles may never claim execution truth.
    for role in [
        Role::ReplayVerifier,
        Role::StateDiffRelay,
        Role::ArchiveIndexContributor,
        Role::LightClientWatcher,
    ] {
        let profile = role_profile(role);
        assert!(
            !profile.is_equal_validator,
            "{role:?} marketed as validator"
        );
        assert!(!profile.casts_consensus_vote, "{role:?} votes");
    }
    for role in [
        Role::StateDiffRelay,
        Role::ArchiveIndexContributor,
        Role::LightClientWatcher,
    ] {
        assert!(
            !role_profile(role).may_claim_execution_correctness,
            "{role:?} claims execution correctness without re-executing"
        );
    }
    assert!(role_profile(Role::FullValidator).is_equal_validator);
}

// ---------------------------------------------------------------------------
// F4. PQ cost at 100,000 TPS: the evidence currently falsifies PQ
//     readiness on small links / legacy size caps. Sizes are verified
//     encoded sizes; verify rates are the recorded local single-thread
//     measurements from docs/STATUS.md section 6 (optimistic bounds:
//     decoded keys reused, networking/execution excluded). PQ admission
//     authorization itself lives in shc-oracle (`pq.rs`, always false
//     for PQ rows) and cannot be imported from shc-core tests.
// ---------------------------------------------------------------------------

#[test]
fn f4_pq_wire_and_verify_cost_at_100k_tps() {
    assert_eq!(MODEL_BASE_TX_BYTES, 150);
    assert_eq!(ED25519_SIGNATURE_BYTES, 64);
    assert_eq!(ML_DSA_44_SIGNATURE_BYTES, 2_420);
    assert_eq!(FALCON_512_SIGNATURE_BYTES, 666);

    // One signature per tx, no public-key carriage (format assumption
    // stated in operator_cost docs), 150-byte base: wire Mbit/s at 100k.
    let cases = [
        (
            "Ed25519",
            ED25519_SIGNATURE_BYTES,
            214u64,
            171.2f64,
            12_816u64,
            8u64,
        ),
        (
            "ML-DSA-44",
            ML_DSA_44_SIGNATURE_BYTES,
            2_570,
            2_056.0,
            13_033,
            8,
        ),
        (
            "Falcon-512",
            FALCON_512_SIGNATURE_BYTES,
            816,
            652.8,
            47_992,
            3,
        ),
    ];
    for (name, sig_bytes, expect_wire, expect_mbit, verify_per_sec, expect_cores) in cases {
        let wire = wire_bytes_per_tx(MODEL_BASE_TX_BYTES, 1, sig_bytes, 0).unwrap();
        assert_eq!(wire, expect_wire, "{name} wire bytes/tx");
        let bw = bandwidth(100_000, wire, 1).unwrap();
        assert!(
            (bw.mbit_per_sec - expect_mbit).abs() < 0.01,
            "{name} wire {} Mbit/s != {expect_mbit}",
            bw.mbit_per_sec
        );
        let cores = verify_cores(100_000, 1, verify_per_sec).unwrap();
        assert_eq!(cores.provisioned_cores, expect_cores, "{name}: {cores:?}");
    }

    // Kill thresholds for any "PQ-ready at 100k on modest hardware"
    // claim: ML-DSA-44 signature alone exceeds the legacy/v0 1,232-byte
    // transaction cap quoted in docs/STATUS.md section 6, and its
    // modelled wire rate alone exceeds a 1 Gbit/s link before fanout,
    // votes, or retransmission. Falcon-512 fits the cap but still needs
    // ~653 Mbit/s ingress floor at 100k TPS. If a future scheme/format
    // beats these, this test fails and the doc must be rewritten with
    // the new measured evidence — that is the intended falsification.
    const { assert!(ML_DSA_44_SIGNATURE_BYTES > 1_232) };
    let mldsa_bw = bandwidth(
        100_000,
        wire_bytes_per_tx(MODEL_BASE_TX_BYTES, 1, ML_DSA_44_SIGNATURE_BYTES, 0).unwrap(),
        1,
    )
    .unwrap();
    assert!(mldsa_bw.mbit_per_sec > 1_000.0, "{}", mldsa_bw.mbit_per_sec);
    let falcon_bw = bandwidth(
        100_000,
        wire_bytes_per_tx(MODEL_BASE_TX_BYTES, 1, FALCON_512_SIGNATURE_BYTES, 0).unwrap(),
        1,
    )
    .unwrap();
    assert!(falcon_bw.mbit_per_sec > 600.0, "{}", falcon_bw.mbit_per_sec);
    // PQ wire cost is an order of magnitude over the Ed25519 baseline.
    let ed_bw = bandwidth(
        100_000,
        wire_bytes_per_tx(MODEL_BASE_TX_BYTES, 1, ED25519_SIGNATURE_BYTES, 0).unwrap(),
        1,
    )
    .unwrap();
    assert!(mldsa_bw.mbit_per_sec > 10.0 * ed_bw.mbit_per_sec);
}
