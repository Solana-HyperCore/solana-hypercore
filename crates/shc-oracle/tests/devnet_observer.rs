#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet observer harness tests (pure, offline, no network).
//!
//! These pin the honesty rules of `devnet_observer`: unknown roots
//! are never matches, a mismatch outranks healthy throughput,
//! resets/regressions withhold rates instead of fabricating them,
//! every verdict is labelled observer-only, and adversarial inputs
//! (huge counters, malformed `/proc` text, capacity floods) fail
//! with typed errors instead of panicking.

use shc_oracle::devnet_observer::{
    CpuTimes, MAX_BYTE_DELTA, MAX_PROC_TEXT_BYTES, MAX_SAMPLES, MAX_SLOT, MAX_WINDOW_MS,
    MemorySample, NetCounters, OBSERVER_ONLY_LABEL, ObserverConfig, ObserverError, ObserverHarness,
    ObserverSample, ObserverVerdict, RootAccounting, bandwidth_milli_bytes_per_sec,
    cpu_basis_points_between, parse_proc_meminfo, parse_proc_net_dev, parse_proc_stat,
    parse_proc_status, percentile_nearest_rank, summarize_distribution,
};

fn harness() -> ObserverHarness {
    ObserverHarness::new(ObserverConfig::default()).expect("default config is valid")
}

/// A healthy two-sample window: 4s, tip 1000->1010, local
/// 990->1008 (lag 10 -> 2), 8000/8200 shreds received/expected,
/// 4MB rx, 1MB tx, 2000 tx replayed in 1000ms busy, 9 roots
/// matched, 1 unknown.
fn healthy_pair() -> (ObserverSample, ObserverSample) {
    let mut a = ObserverSample::new(0);
    a.tip_slot = Some(1_000);
    a.local_slot = Some(990);
    a.shreds_expected_total = Some(0);
    let mut b = ObserverSample::new(4_000);
    b.tip_slot = Some(1_010);
    b.local_slot = Some(1_008);
    b.shreds_received_total = 8_000;
    b.shreds_expected_total = Some(8_200);
    b.bytes_received_total = 4_000_000;
    b.bytes_sent_total = 1_000_000;
    b.tx_replayed_total = 2_000;
    b.replay_busy_ms_total = 1_000;
    b.roots_matched_total = 9;
    b.roots_unknown_total = 1;
    (a, b)
}

#[test]
fn healthy_window_reports_exact_rates_and_observer_only_verdict() {
    let (a, b) = healthy_pair();
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let r = h.summarize();
    assert_eq!(r.sample_count, 2);
    assert_eq!(r.duration_ms, 4_000);
    assert_eq!(r.latest_slot_lag, Some(2));
    let lag = r.slot_lag.expect("lag distribution");
    assert_eq!((lag.count, lag.min, lag.max), (2, 2, 10));
    assert_eq!(lag.mean_milli, 6_000);
    // 10 tip slots / 4s = 2.5 slots/sec; 18 local / 4s = 4.5.
    assert_eq!(r.tip_slots_per_sec_milli, Some(2_500));
    assert_eq!(r.local_slots_per_sec_milli, Some(4_500));
    assert_eq!(r.shreds_received, 8_000);
    assert_eq!(r.shreds_per_sec_milli, Some(2_000_000));
    assert_eq!(r.shreds_expected, Some(8_200));
    assert_eq!(r.shreds_missing, Some(200));
    assert_eq!(r.shred_completeness_basis_points, Some(9_756));
    assert!(!r.shreds_excess);
    assert_eq!(r.rx_milli_bytes_per_sec, Some(1_000_000_000));
    assert_eq!(r.tx_milli_bytes_per_sec, Some(250_000_000));
    // 2000 tx over 4s wall = 500 TPS; over 1s busy = 2000 TPS.
    assert_eq!(r.replay_tps_wall_milli, Some(500_000));
    assert_eq!(r.replay_tps_busy_milli, Some(2_000_000));
    assert_eq!(
        r.roots,
        RootAccounting {
            matched: 9,
            mismatched: 0,
            unknown: 1
        }
    );
    assert_eq!(r.roots.match_basis_points_of_known(), Some(10_000));
    assert_eq!(r.roots.unknown_basis_points_of_total(), Some(1_000));
    assert_eq!(r.verdict, ObserverVerdict::KeepingUpObserverOnly);
    let label = r.verdict_label();
    assert!(label.contains(OBSERVER_ONLY_LABEL), "{label}");
    assert!(label.contains("not a validator"), "{label}");
}

#[test]
fn empty_and_single_sample_are_insufficient_not_zero_rates() {
    let h = harness();
    let r = h.summarize();
    assert_eq!(r.verdict, ObserverVerdict::InsufficientData);
    assert_eq!(r.shreds_per_sec_milli, None);
    assert_eq!(r.latest_slot_lag, None);

    let mut h = harness();
    let (a, _) = healthy_pair();
    h.push(a).unwrap();
    let r = h.summarize();
    assert_eq!(r.verdict, ObserverVerdict::InsufficientData);
    assert_eq!(r.duration_ms, 0);
    assert_eq!(r.tip_slots_per_sec_milli, None);
    assert_eq!(r.replay_tps_wall_milli, None);
}

#[test]
fn zero_duration_window_withholds_rates() {
    let (a, mut b) = healthy_pair();
    b.monotonic_ms = a.monotonic_ms;
    b.replay_busy_ms_total = 0;
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let r = h.summarize();
    assert_eq!(r.duration_ms, 0);
    assert_eq!(r.shreds_per_sec_milli, None);
    assert_eq!(r.rx_milli_bytes_per_sec, None);
    assert_eq!(r.verdict, ObserverVerdict::InsufficientData);
}

#[test]
fn root_mismatch_outranks_healthy_throughput_and_short_windows() {
    let (a, mut b) = healthy_pair();
    b.roots_mismatched_total = 1;
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    assert_eq!(h.summarize().verdict, ObserverVerdict::RootMismatchObserved);

    // Even a single sample carrying a mismatch is reported as a
    // mismatch, never downgraded to insufficient data. (Counters
    // are cumulative, so a first sample can carry history; the
    // window delta is what summarize uses, hence two samples with
    // the mismatch arriving in a zero-duration window.)
    let (a, mut b) = healthy_pair();
    b.monotonic_ms = a.monotonic_ms;
    b.replay_busy_ms_total = 0;
    b.roots_mismatched_total = 1;
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    assert_eq!(h.summarize().verdict, ObserverVerdict::RootMismatchObserved);
}

#[test]
fn unknown_roots_are_never_matches() {
    let (a, mut b) = healthy_pair();
    b.roots_matched_total = 0;
    b.roots_unknown_total = 10;
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let r = h.summarize();
    assert_eq!(r.roots.known(), 0);
    assert_eq!(r.roots.match_basis_points_of_known(), None);
    assert_eq!(r.roots.unknown_basis_points_of_total(), Some(10_000));
    assert_eq!(r.verdict, ObserverVerdict::RootsUnverified);
}

#[test]
fn no_roots_at_all_is_unverified_not_keeping_up() {
    let (a, mut b) = healthy_pair();
    b.roots_matched_total = 0;
    b.roots_unknown_total = 0;
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    assert_eq!(h.summarize().verdict, ObserverVerdict::RootsUnverified);
}

#[test]
fn lagging_beyond_ceiling_is_flagged_and_ceiling_is_configurable() {
    let (mut a, mut b) = healthy_pair();
    a.local_slot = Some(890);
    b.local_slot = Some(900); // lag 110 > default ceiling 64, no regression
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let r = h.summarize();
    assert_eq!(r.latest_slot_lag, Some(110));
    assert_eq!(r.verdict, ObserverVerdict::LaggingOrInconsistent);

    let mut h = ObserverHarness::new(ObserverConfig {
        max_healthy_lag_slots: 200,
        min_samples: 2,
    })
    .unwrap();
    h.push(a).unwrap();
    h.push(b).unwrap();
    assert_eq!(
        h.summarize().verdict,
        ObserverVerdict::KeepingUpObserverOnly
    );
}

#[test]
fn local_ahead_of_tip_is_inconsistent_and_excluded_from_lag() {
    let (a, mut b) = healthy_pair();
    b.local_slot = Some(1_020); // ahead of tip 1010
    assert!(b.local_ahead_of_tip());
    assert_eq!(b.slot_lag(), None);
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let r = h.summarize();
    assert_eq!(r.local_ahead_samples, 1);
    assert_eq!(r.slot_lag.map(|d| d.count), Some(1));
    assert_eq!(r.latest_slot_lag, Some(10)); // last honest lag
    assert_eq!(r.verdict, ObserverVerdict::LaggingOrInconsistent);
}

#[test]
fn slot_regressions_withhold_rates_and_flag_verdict() {
    let (a, mut b) = healthy_pair();
    b.tip_slot = Some(999); // tip went backwards
    b.local_slot = Some(995);
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let r = h.summarize();
    assert_eq!(r.tip_regressions, 1);
    assert_eq!(r.tip_slots_per_sec_milli, None);
    assert_eq!(r.local_slots_per_sec_milli, Some(1_250)); // 5/4s
    assert_eq!(r.verdict, ObserverVerdict::LaggingOrInconsistent);
}

#[test]
fn unknown_slots_skip_lag_and_rate_without_fabrication() {
    let mut h = harness();
    h.push(ObserverSample::new(0)).unwrap();
    let mut b = ObserverSample::new(2_000);
    b.roots_matched_total = 3;
    h.push(b).unwrap();
    let r = h.summarize();
    assert_eq!(r.latest_slot_lag, None);
    assert_eq!(r.slot_lag, None);
    assert_eq!(r.tip_slots_per_sec_milli, None);
    assert_eq!(r.local_slots_per_sec_milli, None);
    // Matched roots without any lag measurement do not earn a
    // keeping-up verdict.
    assert_eq!(r.verdict, ObserverVerdict::SlotDataUnknown);
}

#[test]
fn shred_excess_and_unaccounted_expectation() {
    let (a, mut b) = healthy_pair();
    b.shreds_expected_total = Some(7_000); // received 8000 > expected
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let r = h.summarize();
    assert!(r.shreds_excess);
    assert_eq!(r.shreds_missing, Some(0));
    assert_eq!(r.shred_completeness_basis_points, Some(10_000));

    let (mut a, mut b) = healthy_pair();
    a.shreds_expected_total = None;
    b.shreds_expected_total = None;
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let r = h.summarize();
    assert_eq!(r.shreds_expected, None);
    assert_eq!(r.shreds_missing, None);
    assert_eq!(r.shred_completeness_basis_points, None);
    assert!(!r.shreds_excess);
}

#[test]
fn counter_resets_are_rejected_and_state_is_unchanged() {
    let (a, b) = healthy_pair();
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let mut bad = b;
    bad.monotonic_ms += 1_000;
    bad.shreds_received_total = 1; // reset
    assert_eq!(
        h.push(bad),
        Err(ObserverError::CounterReset {
            counter: "shreds_received",
            previous: 8_000,
            received: 1,
        })
    );
    assert_eq!(h.len(), 2);
    // Every counter is guarded, not just shreds.
    for mutate in [
        (|s: &mut ObserverSample| s.bytes_received_total = 0) as fn(&mut ObserverSample),
        |s| s.bytes_sent_total = 0,
        |s| s.tx_replayed_total = 0,
        |s| s.replay_busy_ms_total = 0,
        |s| s.roots_matched_total = 0,
        |s| s.roots_unknown_total = 0,
        |s| s.shreds_expected_total = Some(0),
    ] {
        let mut bad = b;
        bad.monotonic_ms += 1_000;
        mutate(&mut bad);
        assert!(
            matches!(h.push(bad), Err(ObserverError::CounterReset { .. })),
            "reset must be rejected"
        );
        assert_eq!(h.len(), 2);
    }
}

#[test]
fn adversarial_deltas_slots_time_and_busy_are_rejected() {
    let (a, b) = healthy_pair();
    let mut h = harness();
    h.push(a).unwrap();

    let mut bad = b;
    bad.bytes_received_total = MAX_BYTE_DELTA + 1;
    assert!(matches!(
        h.push(bad),
        Err(ObserverError::CounterDeltaTooLarge {
            counter: "bytes_received",
            ..
        })
    ));

    let mut bad = b;
    bad.tip_slot = Some(MAX_SLOT + 1);
    assert_eq!(
        h.push(bad),
        Err(ObserverError::SlotTooLarge { slot: MAX_SLOT + 1 })
    );

    let mut bad = b;
    bad.monotonic_ms = MAX_WINDOW_MS + 1;
    bad.replay_busy_ms_total = 0;
    assert!(matches!(
        h.push(bad),
        Err(ObserverError::WindowTooLong { .. })
    ));

    let mut bad = b;
    bad.replay_busy_ms_total = 4_001; // wall interval is 4000ms
    assert_eq!(
        h.push(bad),
        Err(ObserverError::ReplayBusyExceedsWall {
            busy_ms: 4_001,
            wall_ms: 4_000,
        })
    );
    assert_eq!(h.len(), 1);

    // Time going backwards.
    h.push(b).unwrap();
    let mut bad = b;
    bad.monotonic_ms = 3_999;
    assert_eq!(
        h.push(bad),
        Err(ObserverError::NonMonotonicTime {
            previous_ms: 4_000,
            received_ms: 3_999,
        })
    );
}

#[test]
fn capacity_is_bounded() {
    let mut h = harness();
    for i in 0..MAX_SAMPLES {
        h.push(ObserverSample::new(i as u64)).unwrap();
    }
    assert_eq!(
        h.push(ObserverSample::new(MAX_SAMPLES as u64)),
        Err(ObserverError::SampleCapacityExceeded)
    );
    assert_eq!(h.len(), MAX_SAMPLES);
    // Summarizing a full harness is still total and honest.
    let r = h.summarize();
    assert_eq!(r.sample_count, MAX_SAMPLES);
    assert_eq!(r.verdict, ObserverVerdict::SlotDataUnknown);
}

#[test]
fn invalid_configs_are_rejected() {
    assert!(
        ObserverHarness::new(ObserverConfig {
            max_healthy_lag_slots: MAX_SLOT + 1,
            min_samples: 2,
        })
        .is_err()
    );
    assert!(
        ObserverHarness::new(ObserverConfig {
            max_healthy_lag_slots: 64,
            min_samples: 0,
        })
        .is_err()
    );
    assert!(
        ObserverHarness::new(ObserverConfig {
            max_healthy_lag_slots: 64,
            min_samples: MAX_SAMPLES + 1,
        })
        .is_err()
    );
}

#[test]
fn cpu_and_rss_flow_into_report() {
    let (mut a, mut b) = healthy_pair();
    a.cpu = Some(CpuTimes {
        user: 100,
        system: 100,
        idle: 800,
        ..CpuTimes::default()
    });
    b.cpu = Some(CpuTimes {
        user: 300,
        system: 200,
        idle: 1_500,
        ..CpuTimes::default()
    });
    a.memory = Some(MemorySample {
        vm_rss_kib: Some(50_000),
        ..MemorySample::default()
    });
    b.memory = Some(MemorySample {
        vm_rss_kib: Some(80_000),
        ..MemorySample::default()
    });
    let mut h = harness();
    h.push(a).unwrap();
    h.push(b).unwrap();
    let r = h.summarize();
    // busy 200->500 (+300), total 1000->2000 (+1000): 30%.
    assert_eq!(r.cpu_basis_points, Some(3_000));
    assert_eq!(r.latest_rss_kib, Some(80_000));
    assert_eq!(r.max_rss_kib, Some(80_000));
}

#[test]
fn percentiles_are_nearest_rank_and_bounded() {
    let values: Vec<u64> = (1..=100).collect();
    assert_eq!(percentile_nearest_rank(&values, 0), Some(1));
    assert_eq!(percentile_nearest_rank(&values, 50), Some(50));
    assert_eq!(percentile_nearest_rank(&values, 95), Some(95));
    assert_eq!(percentile_nearest_rank(&values, 99), Some(99));
    assert_eq!(percentile_nearest_rank(&values, 100), Some(100));
    assert_eq!(percentile_nearest_rank(&values, 101), None);
    assert_eq!(percentile_nearest_rank(&[], 50), None);
    assert_eq!(percentile_nearest_rank(&[7], 50), Some(7));
    // Unsorted input is not mutated.
    let shuffled = [9u64, 1, 5];
    assert_eq!(percentile_nearest_rank(&shuffled, 50), Some(5));
    assert_eq!(shuffled, [9, 1, 5]);

    let d = summarize_distribution(&values).unwrap();
    assert_eq!(
        (d.count, d.min, d.p50, d.p95, d.p99, d.max),
        (100, 1, 50, 95, 99, 100)
    );
    assert_eq!(d.mean_milli, 50_500);
    assert_eq!(summarize_distribution(&[]), None);
    // Extreme values saturate the mean instead of overflowing.
    let d = summarize_distribution(&[u64::MAX, u64::MAX]).unwrap();
    assert_eq!(d.max, u64::MAX);
    assert_eq!(d.mean_milli, u64::MAX);
}

#[test]
fn root_accounting_ratios() {
    let roots = RootAccounting {
        matched: 3,
        mismatched: 1,
        unknown: 6,
    };
    assert_eq!(roots.total(), 10);
    assert_eq!(roots.known(), 4);
    assert_eq!(roots.match_basis_points_of_known(), Some(7_500));
    assert_eq!(roots.unknown_basis_points_of_total(), Some(6_000));
    let none = RootAccounting::default();
    assert_eq!(none.match_basis_points_of_known(), None);
    assert_eq!(none.unknown_basis_points_of_total(), None);
}

const PROC_STAT: &str = "\
cpu  1000 10 500 8000 200 30 40 20 300 5
cpu0 500 5 250 4000 100 15 20 10 150 2
cpu1 500 5 250 4000 100 15 20 10 150 3
intr 12345
ctxt 67890
";

#[test]
fn proc_stat_parses_aggregate_and_counts_cores() {
    let cpu = parse_proc_stat(PROC_STAT).unwrap();
    assert_eq!(cpu.user, 1_000);
    assert_eq!(cpu.steal, 20);
    assert_eq!(cpu.cpu_count, 2);
    // busy excludes idle+iowait and guest (already in user/nice).
    assert_eq!(cpu.busy_ticks(), 1_000 + 10 + 500 + 30 + 40 + 20);
    assert_eq!(cpu.total_ticks(), cpu.busy_ticks() + 8_000 + 200);
}

#[test]
fn cpu_basis_points_handles_reset_and_no_advance() {
    let a = parse_proc_stat(PROC_STAT).unwrap();
    let b = parse_proc_stat("cpu  2000 10 1000 16000 200 30 40 20\n").unwrap();
    // busy +1500, total +9500.
    assert_eq!(cpu_basis_points_between(&a, &b), Some(1_578));
    assert_eq!(cpu_basis_points_between(&b, &a), None); // reset/backwards
    assert_eq!(cpu_basis_points_between(&a, &a), None); // no advance
}

#[test]
fn proc_stat_rejects_malformed_input() {
    for bad in [
        "",
        "cpu0 1 2 3 4 5 6 7 8\n",                      // no aggregate
        "cpu 1 2 3\n",                                 // too few fields
        "cpu a b c d e f g h\n",                       // non-numeric
        "cpu -1 2 3 4 5 6 7 8\n",                      // negative
        "cpu 99999999999999999999999 2 3 4 5 6 7 8\n", // overflow
        "cpu 1 2 3 4 5 6 7 8\ncpu 1 2 3 4 5 6 7 8\n",  // duplicate
        "cpu +1 2 3 4 5 6 7 8\n",                      // sign not allowed
    ] {
        assert!(parse_proc_stat(bad).is_err(), "must reject: {bad:?}");
    }
    let huge = "x".repeat(MAX_PROC_TEXT_BYTES + 1);
    assert_eq!(parse_proc_stat(&huge), Err(ObserverError::ProcTextTooLarge));
}

const PROC_STATUS: &str = "\
Name:\tobserver
VmPeak:\t  200000 kB
VmSize:\t  180000 kB
VmHWM:\t   90000 kB
VmRSS:\t   85000 kB
Threads:\t12
";

#[test]
fn proc_status_parses_memory_and_threads() {
    let m = parse_proc_status(PROC_STATUS).unwrap();
    assert_eq!(m.vm_rss_kib, Some(85_000));
    assert_eq!(m.vm_size_kib, Some(180_000));
    assert_eq!(m.vm_hwm_kib, Some(90_000));
    assert_eq!(m.threads, Some(12));
    // Missing fields stay None, never zero.
    let m = parse_proc_status("Name:\tx\n").unwrap();
    assert_eq!(m, MemorySample::default());
}

#[test]
fn proc_status_rejects_malformed_fields() {
    for bad in [
        "VmRSS:\t85 MB\n",                  // wrong unit
        "VmRSS:\t85000\n",                  // missing unit
        "VmRSS:\t-5 kB\n",                  // negative
        "VmRSS:\t1 kB\nVmRSS:\t2 kB\n",     // duplicate
        "Threads:\tmany\n",                 // non-numeric
        "Threads:\t99999999\n",             // implausible
        "VmRSS:\t9999999999999999999 kB\n", // over memory cap
    ] {
        assert!(parse_proc_status(bad).is_err(), "must reject: {bad:?}");
    }
}

#[test]
fn proc_meminfo_parses_and_computes_used_share() {
    let text =
        "MemTotal:       16000000 kB\nMemFree:         1000000 kB\nMemAvailable:    4000000 kB\n";
    let info = parse_proc_meminfo(text).unwrap();
    assert_eq!(info.mem_total_kib, Some(16_000_000));
    assert_eq!(info.used_basis_points(), Some(7_500));
    // Inconsistent or partial data yields None, not a guess.
    let bad = parse_proc_meminfo("MemTotal: 100 kB\nMemAvailable: 200 kB\n").unwrap();
    assert_eq!(bad.used_basis_points(), None);
    let partial = parse_proc_meminfo("MemTotal: 100 kB\n").unwrap();
    assert_eq!(partial.used_basis_points(), None);
    assert!(parse_proc_meminfo("MemTotal: lots kB\n").is_err());
}

const PROC_NET_DEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000000    1000    0    0    0     0          0         0  1000000    1000    0    0    0     0       0          0
  eth0: 5000000    5000    0    0    0     0          0         0  2000000    2000    0    0    0     0       0          0
";

#[test]
fn proc_net_dev_parses_interface_counters_and_bandwidth() {
    let eth = parse_proc_net_dev(PROC_NET_DEV, "eth0").unwrap();
    assert_eq!(
        eth,
        NetCounters {
            rx_bytes: 5_000_000,
            tx_bytes: 2_000_000
        }
    );
    let later = NetCounters {
        rx_bytes: 9_000_000,
        tx_bytes: 3_000_000,
    };
    // 4MB rx / 2s = 2,000,000 B/s; 1MB tx / 2s = 500,000 B/s.
    assert_eq!(
        bandwidth_milli_bytes_per_sec(&eth, &later, 2_000),
        Some((2_000_000_000, 500_000_000))
    );
    // Reset, zero window: unknown, not zero.
    assert_eq!(bandwidth_milli_bytes_per_sec(&later, &eth, 2_000), None);
    assert_eq!(bandwidth_milli_bytes_per_sec(&eth, &later, 0), None);
}

#[test]
fn proc_net_dev_rejects_bad_interfaces_and_rows() {
    assert_eq!(
        parse_proc_net_dev(PROC_NET_DEV, "wlan0"),
        Err(ObserverError::ProcFieldMissing { field: "net_dev" })
    );
    for bad_iface in ["", "eth 0", "eth0:", "a".repeat(16).as_str(), "eth/0"] {
        assert_eq!(
            parse_proc_net_dev(PROC_NET_DEV, bad_iface),
            Err(ObserverError::InvalidInterfaceName),
            "iface {bad_iface:?}"
        );
    }
    assert!(parse_proc_net_dev("eth0: 1 2 3\n", "eth0").is_err());
    assert!(parse_proc_net_dev("eth0: a b c d e f g h i j k l m n o p\n", "eth0").is_err());
}

#[test]
fn every_verdict_label_carries_observer_only_disclaimer() {
    for verdict in [
        ObserverVerdict::InsufficientData,
        ObserverVerdict::RootMismatchObserved,
        ObserverVerdict::LaggingOrInconsistent,
        ObserverVerdict::RootsUnverified,
        ObserverVerdict::SlotDataUnknown,
        ObserverVerdict::KeepingUpObserverOnly,
    ] {
        let label = verdict.label();
        assert!(label.contains("observer"), "{label}");
        assert!(label.contains("not a validator"), "{label}");
        assert!(!label.to_lowercase().contains("joined"), "{label}");
        assert!(!label.to_lowercase().contains("voting power"), "{label}");
    }
}

#[test]
fn errors_display_without_panicking() {
    let errors = [
        ObserverError::SampleCapacityExceeded,
        ObserverError::NonMonotonicTime {
            previous_ms: 5,
            received_ms: 4,
        },
        ObserverError::CounterReset {
            counter: "shreds_received",
            previous: 9,
            received: 1,
        },
        ObserverError::ProcTextTooLarge,
        ObserverError::InvalidInterfaceName,
    ];
    for e in errors {
        assert!(!e.to_string().is_empty());
        let _: &dyn std::error::Error = &e;
    }
}
