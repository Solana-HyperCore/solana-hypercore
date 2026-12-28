//! Admission/DoS forged-pass work bounds.
//!
//! Rejections and cancels are never charged, so a forged source id
//! or sequence number must not buy linear controller work for free:
//!
//! 1. A forged new-source flood against a full source table used
//!    to force a prune scan (up to `PRUNE_SCAN_LIMIT` buckets) per
//!    rejected attempt. Now one full rotation of scans proves no
//!    bucket can be full before a known time (or ever), and
//!    further attempts are rejected in O(1) until then — with
//!    identical decisions. Any membership change invalidates the
//!    proof, and draining a bucket during the block only pushes
//!    its full time later, never earlier.
//! 2. `cancel` of a forged/missing sequence number used to scan
//!    the whole queue. Queues are keyed by sequence number, so
//!    cancel/pop are O(log queue) and FIFO/starvation order is
//!    unchanged.
//!
//! Standard request (100 bytes, 1 signature, 0 CU) costs exactly
//! 7,000 milli-tokens; a 70-token bucket refilling at 7 tokens/s
//! is full again exactly 1,000 ms after one such admission.

use shc_core::admission_control::{
    AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionRequest, BucketConfig,
    CostWeights, PRUNE_SCAN_LIMIT, PriorityClass, RejectionReason,
};

fn config(max_tracked_sources: usize) -> AdmissionConfig {
    AdmissionConfig {
        per_source: BucketConfig {
            capacity_tokens: 70,
            refill_tokens_per_sec: 7,
        },
        global: BucketConfig {
            capacity_tokens: 10_000_000,
            refill_tokens_per_sec: 0,
        },
        weights: CostWeights::default(),
        max_queue_count: 10_000,
        max_queue_bytes: 64 * 1024 * 1024,
        max_request_bytes: 1_232,
        max_tracked_sources,
        unknown_reserve_count: 10,
        unknown_reserve_bytes: 1024 * 1024,
        max_consecutive_priority: 4,
    }
}

fn req(source: u64, payload_id: u64) -> AdmissionRequest {
    AdmissionRequest {
        source,
        class: PriorityClass::Unknown,
        bytes: 100,
        signatures: 1,
        cu_estimate: 0,
        payload_id,
    }
}

fn admitted(decision: AdmissionDecision) -> u64 {
    match decision {
        AdmissionDecision::Admitted { seq, .. } => seq,
        other => panic!("expected admission, got {other:?}"),
    }
}

fn assert_source_table_full(decision: AdmissionDecision) {
    assert_eq!(
        decision,
        AdmissionDecision::Rejected(RejectionReason::SourceTableFull)
    );
}

#[test]
fn forged_source_flood_scans_once_until_earliest_full() {
    let mut c = AdmissionController::new(config(4)).unwrap();
    for source in 1..=4 {
        admitted(c.admit(req(source, source), 0));
    }
    assert_eq!(c.tracked_sources(), 4);

    // First new source: one scan of all 4 buckets, none full
    // (63,000 of 70,000 milli), earliest full at t=1,000.
    assert_source_table_full(c.admit(req(99, 99), 0));
    assert_eq!(c.metrics().prune_scans_total, 1);
    assert_eq!(c.metrics().prune_entries_scanned_total, 4);
    let charged = c.metrics().charged_milli_total;

    // A forged-source flood before t=1,000 buys no further scans,
    // charges nothing, inserts nothing, and moves no clock (the
    // t=500 attempt is a rejection; a later t=0 admission below
    // would count a regression if it had committed).
    for i in 0..1_000u64 {
        assert_source_table_full(c.admit(req(1_000 + i, i), 500));
    }
    assert_source_table_full(c.admit(req(99, 99), 999));
    assert_eq!(c.metrics().prune_scans_total, 1);
    assert_eq!(c.metrics().prune_entries_scanned_total, 4);
    assert_eq!(c.metrics().charged_milli_total, charged);
    assert_eq!(c.tracked_sources(), 4);
    assert_eq!(c.metrics().source_buckets_pruned, 0);

    // Draining an existing bucket during the block is still
    // admitted and only pushes that bucket's full time later
    // (source 1: 69,993 - 7,000 at t=999, full again at t=2,000);
    // it must not extend or break the cached proof for the rest.
    admitted(c.admit(req(1, 100), 999));
    assert_eq!(c.metrics().clock_regressions, 0);

    // At t=1,000 the block expires: sources 2, 3, 4 are exactly
    // full and prune, source 1 is not, and the new source enters.
    admitted(c.admit(req(99, 99), 1_000));
    assert_eq!(c.metrics().prune_scans_total, 2);
    assert_eq!(c.metrics().prune_entries_scanned_total, 8);
    assert_eq!(c.metrics().source_buckets_pruned, 3);
    assert_eq!(c.tracked_sources(), 2);
    assert_eq!(c.source_available_milli(1, 1_000), Some(62_993 + 7));
    assert_eq!(c.source_available_milli(99, 1_000), Some(63_000));
}

#[test]
fn blocked_decisions_match_scanning_decisions() {
    // Two identical controllers; only one receives the forged
    // flood during the block. Every observable decision and state
    // afterwards must match — the cache skips work, not checks.
    let build = || {
        let mut c = AdmissionController::new(config(2)).unwrap();
        admitted(c.admit(req(1, 1), 0));
        admitted(c.admit(req(2, 2), 0));
        assert_source_table_full(c.admit(req(3, 3), 0));
        c
    };
    let mut flooded = build();
    for i in 0..500u64 {
        assert_source_table_full(flooded.admit(req(100 + i, i), 0));
    }
    let mut quiet = build();

    assert_eq!(
        flooded.admit(req(3, 3), 1_000),
        quiet.admit(req(3, 3), 1_000)
    );
    assert_eq!(flooded.queue_count(), quiet.queue_count());
    assert_eq!(flooded.queue_bytes(), quiet.queue_bytes());
    assert_eq!(flooded.tracked_sources(), quiet.tracked_sources());
    assert_eq!(
        flooded.metrics().charged_milli_total,
        quiet.metrics().charged_milli_total
    );
    assert_eq!(
        flooded.metrics().source_buckets_pruned,
        quiet.metrics().source_buckets_pruned
    );
    assert_eq!(
        flooded.metrics().admitted_total,
        quiet.metrics().admitted_total
    );
    // The only difference is work not done.
    assert_eq!(flooded.metrics().prune_scans_total, 2);
    assert_eq!(quiet.metrics().prune_scans_total, 2);
}

#[test]
fn multi_window_rotation_then_blocked() {
    // Table larger than one scan window: two windows complete the
    // rotation proof, then the flood is O(1) per attempt.
    let sources = PRUNE_SCAN_LIMIT + 10;
    let mut c = AdmissionController::new(config(sources)).unwrap();
    for source in 0..sources as u64 {
        admitted(c.admit(req(source, source), 0));
    }
    assert_eq!(c.tracked_sources(), sources);

    assert_source_table_full(c.admit(req(999_999, 0), 0));
    assert_eq!(c.metrics().prune_scans_total, 1);
    assert_eq!(
        c.metrics().prune_entries_scanned_total,
        PRUNE_SCAN_LIMIT as u64
    );
    // Second window wraps and completes coverage of the table.
    assert_source_table_full(c.admit(req(999_998, 0), 0));
    assert_eq!(c.metrics().prune_scans_total, 2);
    assert_eq!(
        c.metrics().prune_entries_scanned_total,
        2 * PRUNE_SCAN_LIMIT as u64
    );

    for i in 0..1_000u64 {
        assert_source_table_full(c.admit(req(2_000_000 + i, i), 999));
    }
    assert_eq!(c.metrics().prune_scans_total, 2, "flood forced a rescan");
    assert_eq!(
        c.metrics().prune_entries_scanned_total,
        2 * PRUNE_SCAN_LIMIT as u64
    );

    // At the earliest full time a scan runs again and admits.
    admitted(c.admit(req(999_999, 0), 1_000));
    assert_eq!(c.metrics().prune_scans_total, 3);
    assert!(c.metrics().source_buckets_pruned > 0);
}

#[test]
fn never_refilling_table_blocks_forever_without_rescan() {
    let mut cfg = config(2);
    cfg.per_source.refill_tokens_per_sec = 0;
    let mut c = AdmissionController::new(cfg).unwrap();
    admitted(c.admit(req(1, 1), 0));
    admitted(c.admit(req(2, 2), 0));

    // Neither bucket can ever refill to full: one scan proves it.
    assert_source_table_full(c.admit(req(3, 3), 0));
    assert_eq!(c.metrics().prune_scans_total, 1);
    assert_eq!(c.metrics().prune_entries_scanned_total, 2);

    // Forged attempts at any claimed time — including u64::MAX —
    // are rejected with no rescan and no clock commit.
    for now in [0, 1_000_000, u64::MAX, 0] {
        assert_source_table_full(c.admit(req(3, 3), now));
    }
    assert_eq!(c.metrics().prune_scans_total, 1);
    assert_eq!(c.metrics().prune_entries_scanned_total, 2);
    assert_eq!(c.metrics().clock_regressions, 0);

    // Existing sources are unaffected by the block.
    admitted(c.admit(req(1, 100), 0));
    assert_eq!(c.source_available_milli(1, 0), Some(56_000));
    assert_source_table_full(c.admit(req(3, 3), 0));
    assert_eq!(c.metrics().prune_scans_total, 1);
}

#[test]
fn membership_change_invalidates_negative_proof() {
    let mut c = AdmissionController::new(config(2)).unwrap();
    admitted(c.admit(req(1, 1), 0));
    admitted(c.admit(req(2, 2), 0));
    assert_source_table_full(c.admit(req(3, 3), 0));
    assert_eq!(c.metrics().prune_scans_total, 1);

    // Block expires at t=1,000; source 3 prunes both full buckets
    // and enters (membership change), source 4 refills the table.
    admitted(c.admit(req(3, 3), 1_000));
    admitted(c.admit(req(4, 4), 1_000));
    assert_eq!(c.tracked_sources(), 2);
    assert_eq!(c.metrics().prune_scans_total, 2);

    // The stale proof (blocked until t=1,000) must not serve this
    // attempt: a fresh scan runs, finds nothing full (both buckets
    // full again at t=2,000), and installs a fresh block.
    assert_source_table_full(c.admit(req(5, 5), 1_000));
    assert_eq!(c.metrics().prune_scans_total, 3);
    for i in 0..100u64 {
        assert_source_table_full(c.admit(req(100 + i, i), 1_999));
    }
    assert_eq!(c.metrics().prune_scans_total, 3);

    admitted(c.admit(req(5, 5), 2_000));
    assert_eq!(c.metrics().prune_scans_total, 4);
    assert_eq!(c.metrics().source_buckets_pruned, 4);
    assert_eq!(c.tracked_sources(), 1);
}

#[test]
fn forged_cancel_on_large_queue_is_exact_and_uncharged() {
    let mut cfg = config(16);
    cfg.per_source.capacity_tokens = 10_000_000;
    let mut c = AdmissionController::new(cfg).unwrap();
    let seqs: Vec<u64> = (0..5_000u64)
        .map(|i| admitted(c.admit(req(1, i), 0)))
        .collect();
    assert_eq!(c.queue_count(), 5_000);
    let charged = c.metrics().charged_milli_total;

    // Forged / missing / future sequence numbers remove nothing,
    // charge nothing, and count no cancellation.
    for forged in [u64::MAX, 999_999, 5_000, u64::MAX - 1] {
        assert!(c.cancel(forged).is_none(), "seq {forged}");
    }
    assert_eq!(c.queue_count(), 5_000);
    assert_eq!(c.queue_bytes(), 500_000);
    assert_eq!(c.metrics().cancelled_total, 0);
    assert_eq!(c.metrics().charged_milli_total, charged);

    // Middle, front, and back cancels are exact; repeats miss.
    assert_eq!(c.cancel(seqs[2_500]).unwrap().payload_id, 2_500);
    assert!(c.cancel(seqs[2_500]).is_none());
    assert_eq!(c.cancel(seqs[0]).unwrap().payload_id, 0);
    assert_eq!(c.cancel(seqs[4_999]).unwrap().payload_id, 4_999);
    assert_eq!(c.queue_count(), 4_997);
    assert_eq!(c.queue_bytes(), 499_700);
    assert_eq!(c.queued_for_source(1), (4_997, 499_700));
    assert_eq!(c.metrics().cancelled_total, 3);
    assert_eq!(c.metrics().charged_milli_total, charged, "no refund");

    // FIFO order survives keyed storage and the cancels.
    assert_eq!(c.pop_next(0).unwrap().payload_id, 1);
    assert_eq!(c.pop_next(0).unwrap().payload_id, 2);
}

#[test]
fn keyed_queue_preserves_starvation_order_and_expiry() {
    let mut cfg = config(16);
    cfg.per_source.capacity_tokens = 10_000_000;
    let mut c = AdmissionController::new(cfg).unwrap();
    let fee = |source: u64, payload_id: u64| AdmissionRequest {
        class: PriorityClass::FeePaying,
        ..req(source, payload_id)
    };
    let mut fee_seqs = Vec::new();
    for i in 0..8u64 {
        fee_seqs.push(admitted(c.admit(fee(1, i), 0)));
    }
    admitted(c.admit(req(2, 100), 0));
    admitted(c.admit(req(2, 101), 100));

    // Cancel one fee entry from the middle; the starvation guard
    // still serves exactly 4 fee, 1 unknown, then the rest.
    assert_eq!(c.cancel(fee_seqs[2]).unwrap().payload_id, 2);
    let order: Vec<u64> = (0..9)
        .map(|_| c.pop_next(100).unwrap().payload_id)
        .collect();
    assert_eq!(order, vec![0, 1, 3, 4, 100, 5, 6, 7, 101]);
    assert_eq!(c.queue_count(), 0);

    // Expiry remains an exact front prefix after a cancel.
    let a = admitted(c.admit(req(1, 200), 100));
    admitted(c.admit(req(1, 201), 100));
    admitted(c.admit(req(1, 202), 500));
    assert_eq!(c.cancel(a).unwrap().payload_id, 200);
    assert_eq!(c.expire_older_than(500, 100), 1);
    assert_eq!(c.queue_count(), 1);
    assert_eq!(c.pop_next(500).unwrap().payload_id, 202);
    assert_eq!(c.queued_for_source(1), (0, 0));
}
