//! Continuous-following hardening: crash-safe follower state,
//! restart/resync without double-apply, pending parent-hash fork
//! detection, and measured slot-follow lag/skip behaviour.
//!
//! Evidence classes, labelled as such:
//! - RECORDED: 24 consecutive finalized devnet blocks fetched
//!   2026-12-25 via read-only RPC from api.devnet.solana.com
//!   (`getSlot` finalized = 536781809, then `getBlock` walking
//!   `parentSlot`, signatures only), replayed offline here.
//!   Historical, NOT live following; source is `RecordedRpc`.
//! - RECORDED POLLS: 9 finalized/confirmed `getSlot` poll pairs
//!   from the same bounded session (45 read-only requests total,
//!   sequential, 0.4s spacing, no retries, no keys, nothing sent):
//!   confirmed was 2..=6 slots ahead of finalized (p50 4), and
//!   `getBlocks` over the 123-slot finalized span between the
//!   first and last poll returned 123 produced blocks, 0 skipped.
//!   Fetching the 24-block chain sequentially took long enough
//!   that finalized had advanced 112 slots past the chain head by
//!   the first poll: at public-RPC latency the fetch rate, not
//!   the follower state machine, is the lag bottleneck.
//! - SIMULATED: hand-built forks/skips and mutated recorded
//!   hashes for the fail-closed rules. No network in this file.
//!
//! All of this is read-only observation, not participation: no
//! validator, no voting, no stake, no keys, no funds.

use shc_oracle::devnet_observer::{
    Distribution, FollowConfig, FollowEvent, FollowSnapshot, FollowSource, FollowState,
    ResyncReason, SlotFollower, SlotObservation, summarize_distribution,
};

fn follower() -> SlotFollower {
    SlotFollower::new(FollowConfig::default()).expect("default config valid")
}

fn hash(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn sim(slot: u64, parent: u64, tag: u8) -> SlotObservation {
    let mut obs = SlotObservation::simulated(slot, Some(parent));
    obs.blockhash = Some(hash(tag));
    obs.parent_blockhash = Some(hash(tag.wrapping_sub(1)));
    obs
}

fn hex32(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    out
}

fn assert_tx_partition(f: &SlotFollower) {
    let r = f.report();
    let c = r.counters;
    assert_eq!(
        c.tx_observed,
        c.tx_anchored
            + c.tx_advanced
            + r.pending_tx
            + c.tx_duplicate_ignored
            + c.tx_stale_ignored
            + c.tx_ignored_until_resync
            + c.tx_discarded_pending
            + c.tx_not_adopted,
        "tx partition broken: {c:?} pending_tx={}",
        r.pending_tx
    );
}

/// (slot, parent_slot, blockhash hex, previous_blockhash hex,
/// signature count) recorded 2026-12-25, finalized commitment.
/// Parent-hash linkage and 0 skipped slots were verified at fetch
/// time and are re-verified by the follower in the tests below.
const RECORDED: [(u64, u64, &str, &str, u64); 24] = [
    (
        536781786,
        536781785,
        "b8ea6c43cefdada4229ccd9be3eb6ddabf5da12238da2091a8accb1c4b2a580f",
        "63e3e395385199a2f2f5fe5243b0d753dac2693604ebad715bc9b3bfb4e57f69",
        15,
    ),
    (
        536781787,
        536781786,
        "a5bce3e99a2fa0afdeaa753a435405b7d63e0e9e910520e6a75c993e98c71eff",
        "b8ea6c43cefdada4229ccd9be3eb6ddabf5da12238da2091a8accb1c4b2a580f",
        10,
    ),
    (
        536781788,
        536781787,
        "5a6ad8f74aa11d1162674041fe9e41f6453ec20512a0c463bc3f9722ec5dfe9c",
        "a5bce3e99a2fa0afdeaa753a435405b7d63e0e9e910520e6a75c993e98c71eff",
        23,
    ),
    (
        536781789,
        536781788,
        "697c3b2426805049484572bf76e71d44e395487df1b130e709e90b45c751f3de",
        "5a6ad8f74aa11d1162674041fe9e41f6453ec20512a0c463bc3f9722ec5dfe9c",
        13,
    ),
    (
        536781790,
        536781789,
        "0e5f9f22fd5deb0caf3e924a32002ff387ff12b3988c70f66288462c98b52a65",
        "697c3b2426805049484572bf76e71d44e395487df1b130e709e90b45c751f3de",
        15,
    ),
    (
        536781791,
        536781790,
        "c21cfb6adf441bb6266eb4cc8502448f91db576307871013ee47e9d4eca224d7",
        "0e5f9f22fd5deb0caf3e924a32002ff387ff12b3988c70f66288462c98b52a65",
        12,
    ),
    (
        536781792,
        536781791,
        "603fab436b80141f7376afb453f26dc91d1d011e5de4381cca03ecad70f0db82",
        "c21cfb6adf441bb6266eb4cc8502448f91db576307871013ee47e9d4eca224d7",
        23,
    ),
    (
        536781793,
        536781792,
        "579df0eb40d3f6f77c9a3e813ae9f9333a39fb0a1f7ea593ceeb41c44b8a13a7",
        "603fab436b80141f7376afb453f26dc91d1d011e5de4381cca03ecad70f0db82",
        7,
    ),
    (
        536781794,
        536781793,
        "f119cc810867f72490168b1ac6f86d37ed3e673d2df4d9c31a303320c70c161b",
        "579df0eb40d3f6f77c9a3e813ae9f9333a39fb0a1f7ea593ceeb41c44b8a13a7",
        8,
    ),
    (
        536781795,
        536781794,
        "7e7eb51d5779354dd5eee6196a5319cd65020f8091291064fe7895eedad5eb34",
        "f119cc810867f72490168b1ac6f86d37ed3e673d2df4d9c31a303320c70c161b",
        5,
    ),
    (
        536781796,
        536781795,
        "bb3768a5543cc4d00ca8b3cb08aebb18076eadf4ba2c07cb57b59823abc2a626",
        "7e7eb51d5779354dd5eee6196a5319cd65020f8091291064fe7895eedad5eb34",
        11,
    ),
    (
        536781797,
        536781796,
        "caca01bac554a51dd80c86cbdcb8892bf2a8dae8b991f0930b2301e5be874dce",
        "bb3768a5543cc4d00ca8b3cb08aebb18076eadf4ba2c07cb57b59823abc2a626",
        6,
    ),
    (
        536781798,
        536781797,
        "5cd9161b2a728862ab626e1be9fde21ac1f02c893df33a950b7d4b45bd2a48cd",
        "caca01bac554a51dd80c86cbdcb8892bf2a8dae8b991f0930b2301e5be874dce",
        9,
    ),
    (
        536781799,
        536781798,
        "527d348d960fa19b325941d4218812c7d177e5608f365bd535a5be00a4e01fdf",
        "5cd9161b2a728862ab626e1be9fde21ac1f02c893df33a950b7d4b45bd2a48cd",
        7,
    ),
    (
        536781800,
        536781799,
        "07ee5cc3aa0b8267fc984bed2f41d88fa11db2a8dfb5856bfdac5da09db81427",
        "527d348d960fa19b325941d4218812c7d177e5608f365bd535a5be00a4e01fdf",
        26,
    ),
    (
        536781801,
        536781800,
        "170bdda74d865d539ef79e4de7d4479a47a60fd6c3bf41cef546bc158c216c91",
        "07ee5cc3aa0b8267fc984bed2f41d88fa11db2a8dfb5856bfdac5da09db81427",
        8,
    ),
    (
        536781802,
        536781801,
        "cf58f77d4b54d115da096214dbb06d27275ffbf1f778a93ea8b3e9a82d9e5771",
        "170bdda74d865d539ef79e4de7d4479a47a60fd6c3bf41cef546bc158c216c91",
        9,
    ),
    (
        536781803,
        536781802,
        "78b7664a0fc156f3ba05fdfc69826a519e87e669572fa575f5a691e484370301",
        "cf58f77d4b54d115da096214dbb06d27275ffbf1f778a93ea8b3e9a82d9e5771",
        10,
    ),
    (
        536781804,
        536781803,
        "f8b3e8b51d1b65feb3605cf904059ba8e7b76daefdfd6508bc0185289618bce6",
        "78b7664a0fc156f3ba05fdfc69826a519e87e669572fa575f5a691e484370301",
        16,
    ),
    (
        536781805,
        536781804,
        "c5aa299321febb718016ecc58cf34d70cce710bde142eebaa2a11d6f7f738d48",
        "f8b3e8b51d1b65feb3605cf904059ba8e7b76daefdfd6508bc0185289618bce6",
        5,
    ),
    (
        536781806,
        536781805,
        "da10bae76c821cca8eb5a471dcf9bca19f11901836c20cc611b9e29520b732eb",
        "c5aa299321febb718016ecc58cf34d70cce710bde142eebaa2a11d6f7f738d48",
        10,
    ),
    (
        536781807,
        536781806,
        "99e44c75dd637eba2a94bee209ed8e016fe575f9ad8fa87a4e9db226b92769ee",
        "da10bae76c821cca8eb5a471dcf9bca19f11901836c20cc611b9e29520b732eb",
        7,
    ),
    (
        536781808,
        536781807,
        "f1f8ad145ac0008a94e499e3786b9c231dce400832c7403bbe98604c4061c910",
        "99e44c75dd637eba2a94bee209ed8e016fe575f9ad8fa87a4e9db226b92769ee",
        15,
    ),
    (
        536781809,
        536781808,
        "0dda952d7b8c99effce2f91ecbf6563397fa003f3200d0e4979b20b188d062a9",
        "f1f8ad145ac0008a94e499e3786b9c231dce400832c7403bbe98604c4061c910",
        12,
    ),
];

const FINALIZED_AT_FETCH: u64 = 536_781_809;

fn recorded(index: usize) -> SlotObservation {
    let (slot, parent, blockhash, prev, tx_count) = RECORDED[index];
    SlotObservation {
        slot,
        parent_slot: Some(parent),
        blockhash: Some(hex32(blockhash)),
        parent_blockhash: Some(hex32(prev)),
        finalized_slot: Some(FINALIZED_AT_FETCH),
        source: FollowSource::RecordedRpc,
        tx_count,
    }
}

// RECORDED chain: slot follow, lag distribution, zero skips/forks

#[test]
fn recorded_24_block_chain_follows_with_exact_lag_distribution() {
    let mut f = follower();
    assert_eq!(
        f.observe(recorded(0)).unwrap(),
        FollowEvent::Anchored { slot: 536_781_786 }
    );
    for (index, entry) in RECORDED.iter().enumerate().skip(1) {
        assert_eq!(
            f.observe(recorded(index)).unwrap(),
            FollowEvent::Advanced {
                slot: entry.0,
                skipped_slots: 0,
                drained_pending: 0,
            }
        );
    }
    let r = f.report();
    assert_eq!(r.state, FollowState::Following);
    assert_eq!(r.head_slot, Some(FINALIZED_AT_FETCH));
    assert_eq!(r.lag_behind_finalized, Some(0));
    assert_eq!(r.counters.advanced, 23);
    assert_eq!(r.counters.skipped_slots, 0);
    assert_eq!(r.counters.forks, 0);
    // Every parent hash was recorded and checked: nothing unverified.
    assert_eq!(r.counters.unverified_hash, 0);
    assert_eq!(r.counters.unverified_parent, 0);
    assert_eq!(r.counters.tx_anchored + r.counters.tx_advanced, 282);
    assert_tx_partition(&f);
    // Lag samples are 23, 22, ..., 0 against the fixed finalized
    // slot at fetch time (catch-up replay, not live lag).
    assert_eq!(r.lag_samples, 24);
    assert_eq!(
        r.lag_distribution,
        Some(Distribution {
            count: 24,
            min: 0,
            p50: 11,
            p95: 22,
            p99: 23,
            max: 23,
            mean_milli: 11_500,
        })
    );
    assert!(!FollowSource::RecordedRpc.is_live());
    assert!(
        r.label()
            .contains("recorded read-only RPC (historical, not live)")
    );
    assert!(r.label().contains("not a validator"));

    // Sequential-fetch reality check from the same session: by the
    // first poll after fetching this chain, finalized had moved
    // 112 slots past its head. The follower reports that honestly
    // as catching-up, not as following.
    f.observe_finalized(536_781_921, FollowSource::RecordedRpc)
        .unwrap();
    assert_eq!(f.report().lag_behind_finalized, Some(112));
    assert_eq!(
        f.report().state,
        FollowState::CatchingUp {
            lag_behind_finalized: 112
        }
    );
}

#[test]
fn recorded_poll_ahead_distribution_and_zero_skips() {
    // Confirmed-minus-finalized per recorded poll pair.
    let ahead = [4u64, 4, 5, 4, 4, 2, 4, 6, 3];
    assert_eq!(
        summarize_distribution(&ahead),
        Some(Distribution {
            count: 9,
            min: 2,
            p50: 4,
            p95: 6,
            p99: 6,
            max: 6,
            mean_milli: 4_000,
        })
    );
    // getBlocks over (536781921, 536782044] returned 123 produced
    // blocks for a 123-slot span: 0 skipped slots in that window.
    // (One bounded window, not a claim about devnet generally.)
    let span = 536_782_044u64 - 536_781_921;
    assert_eq!(span, 123);
    assert_eq!(span - 123, 0);
}

// RECORDED restart: snapshot mid-chain, re-feed, no double-apply

#[test]
fn recorded_restart_mid_chain_never_double_applies() {
    let mut f = follower();
    for index in 0..12 {
        f.observe(recorded(index)).unwrap();
    }
    let text = f.snapshot().to_text();
    let mut g = SlotFollower::restore(
        FollowConfig::default(),
        FollowSnapshot::from_text(&text).unwrap(),
    )
    .unwrap();
    assert_eq!(g.report().head_slot, Some(536_781_797));
    let before = g.report().counters;

    // Re-feeding the head and an older block after restart (the
    // classic at-least-once re-delivery) is duplicate/stale,
    // hash-verified, and advances nothing.
    assert_eq!(
        g.observe(recorded(11)).unwrap(),
        FollowEvent::DuplicateIgnored {
            slot: 536_781_797,
            hash_verified: true,
        }
    );
    assert_eq!(
        g.observe(recorded(0)).unwrap(),
        FollowEvent::StaleIgnored {
            slot: 536_781_786,
            hash_verified: true,
        }
    );
    let after_refeed = g.report().counters;
    assert_eq!(after_refeed.advanced, before.advanced);
    assert_eq!(after_refeed.tx_advanced, before.tx_advanced);
    assert_eq!(after_refeed.tx_anchored, before.tx_anchored);

    for index in 12..RECORDED.len() {
        assert!(matches!(
            g.observe(recorded(index)).unwrap(),
            FollowEvent::Advanced { .. }
        ));
    }
    let r = g.report();
    assert_eq!(r.head_slot, Some(FINALIZED_AT_FETCH));
    assert_eq!(r.counters.advanced, 23, "each block advanced once");
    assert_eq!(r.counters.tx_anchored + r.counters.tx_advanced, 282);
    assert_eq!(r.counters.duplicates, 1);
    assert_eq!(r.counters.stale, 1);
    assert_tx_partition(&g);
}

// Crash-safe snapshot text: torn/corrupted writes never restore

#[test]
fn crash_torn_snapshot_text_is_always_rejected() {
    // Forked follower: the state a torn write must never lose,
    // because losing it would silently unfreeze the head.
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    f.observe(sim(101, 100, 11)).unwrap();
    assert!(matches!(
        f.observe(sim(101, 100, 99)).unwrap(),
        FollowEvent::ForkDetected { fork_slot: 101, .. }
    ));
    let snap = f.snapshot();
    let text = snap.to_text();
    assert!(text.contains("fork_slot=101\n"));
    assert!(
        text.trim_end()
            .lines()
            .last()
            .unwrap()
            .starts_with("checksum=")
    );
    // Intact snapshot restores, still forked.
    let g = SlotFollower::restore(
        FollowConfig::default(),
        FollowSnapshot::from_text(&text).unwrap(),
    )
    .unwrap();
    assert_eq!(g.report().state, FollowState::Forked { fork_slot: 101 });

    // Every truncation (crash at any byte offset) is rejected,
    // including line-boundary truncations that the previous parser
    // accepted with defaulted mode/counters.
    for cut in 0..text.len() {
        assert!(
            FollowSnapshot::from_text(&text[..cut]).is_err(),
            "truncation at byte {cut} must reject"
        );
    }
    // Every single-byte corruption is rejected (checksum).
    let bytes = text.as_bytes();
    for pos in 0..bytes.len() {
        let mut corrupted = bytes.to_vec();
        corrupted[pos] = if corrupted[pos] == b'0' { b'1' } else { b'0' };
        let corrupted = String::from_utf8(corrupted).unwrap();
        assert!(
            FollowSnapshot::from_text(&corrupted).is_err(),
            "corruption at byte {pos} must reject"
        );
    }
    // Removing any single line, appending anything, or stripping
    // the checksum trailer (legacy format) all reject.
    let lines: Vec<&str> = text.lines().collect();
    for drop in 0..lines.len() {
        let mut kept: Vec<&str> = lines.clone();
        kept.remove(drop);
        let mut joined = kept.join("\n");
        joined.push('\n');
        assert!(
            FollowSnapshot::from_text(&joined).is_err(),
            "dropping line {drop} ({}) must reject",
            lines[drop]
        );
    }
    assert!(FollowSnapshot::from_text(&format!("{text}lag_sample=1\n")).is_err());
    let legacy = text.rsplit_once("checksum=").unwrap().0;
    assert!(FollowSnapshot::from_text(legacy).is_err());
}

#[test]
fn snapshot_counter_invariants_reject_corrupt_structs() {
    let mut f = follower();
    for index in 0..4 {
        f.observe(recorded(index)).unwrap();
    }
    let snap = f.snapshot();
    // Baseline restores.
    SlotFollower::restore(FollowConfig::default(), snap.clone()).unwrap();

    let mut bad = snap.clone();
    bad.counters.tx_observed += 1; // tx partition broken
    assert!(SlotFollower::restore(FollowConfig::default(), bad).is_err());

    let mut bad = snap.clone();
    bad.counters.finalized_conflicts = bad.counters.forks + 1;
    assert!(SlotFollower::restore(FollowConfig::default(), bad).is_err());

    let mut bad = snap.clone();
    bad.counters.gap_filled = bad.counters.buffered + 1;
    assert!(SlotFollower::restore(FollowConfig::default(), bad).is_err());

    let mut bad = snap.clone();
    bad.counters.anchored = 0; // head without an anchor
    assert!(SlotFollower::restore(FollowConfig::default(), bad).is_err());

    let mut bad = snap;
    bad.finalized_slot = None; // lag samples without finalized
    assert!(SlotFollower::restore(FollowConfig::default(), bad).is_err());
}

// SIMULATED pending parent-hash forks (detected before drain)

#[test]
fn simulated_pending_parent_hash_conflicts_fork_early() {
    // Same buffered slot re-observed with a different parent hash.
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    assert!(matches!(
        f.observe(sim(102, 101, 12)).unwrap(),
        FollowEvent::BufferedGap { .. }
    ));
    let mut conflicting = sim(102, 101, 12);
    conflicting.parent_blockhash = Some(hash(99));
    conflicting.tx_count = 5;
    assert_eq!(
        f.observe(conflicting).unwrap(),
        FollowEvent::ForkDetected {
            fork_slot: 102,
            incoming_slot: 102,
        }
    );
    assert_eq!(f.report().head_slot, Some(100), "head frozen");
    assert_eq!(f.report().counters.tx_not_adopted, 5);
    assert_tx_partition(&f);

    // Child of a buffered parent that does not hash-link to it:
    // fork now, before the head ever advances onto the parent.
    let mut g = follower();
    g.observe(sim(100, 99, 10)).unwrap();
    g.observe(sim(102, 101, 12)).unwrap(); // buffered, hash tag 12
    let mut child = sim(103, 102, 13);
    child.parent_blockhash = Some(hash(77)); // not tag 12
    child.tx_count = 7;
    assert_eq!(
        g.observe(child).unwrap(),
        FollowEvent::ForkDetected {
            fork_slot: 102,
            incoming_slot: 103,
        }
    );
    assert_eq!(g.report().head_slot, Some(100));
    assert_eq!(g.report().pending_slots, 1, "buffered parent retained");
    assert_eq!(g.report().counters.tx_not_adopted, 7);
    assert_tx_partition(&g);

    // Control: a correctly hash-linked child buffers and drains.
    let mut h = follower();
    h.observe(sim(100, 99, 10)).unwrap();
    h.observe(sim(102, 101, 12)).unwrap();
    assert!(matches!(
        h.observe(sim(103, 102, 13)).unwrap(),
        FollowEvent::BufferedGap { .. }
    ));
    assert_eq!(
        h.observe(sim(101, 100, 11)).unwrap(),
        FollowEvent::Advanced {
            slot: 103,
            skipped_slots: 0,
            drained_pending: 2,
        }
    );
    assert_eq!(h.report().counters.forks, 0);
    assert_tx_partition(&h);
}

// RECORDED out-of-order + SIMULATED finalized fork + resync

#[test]
fn recorded_gap_fill_then_mutated_finalized_fork_and_resync() {
    let mut f = follower();
    f.observe(recorded(0)).unwrap();
    assert!(matches!(
        f.observe(recorded(2)).unwrap(),
        FollowEvent::BufferedGap {
            slot: 536_781_788,
            missing_from: 536_781_787,
            missing_to: 536_781_787,
        }
    ));
    assert_eq!(
        f.observe(recorded(1)).unwrap(),
        FollowEvent::Advanced {
            slot: 536_781_788,
            skipped_slots: 0,
            drained_pending: 1,
        }
    );

    // Simulated mutation: same head slot, different hash, at/below
    // the known finalized slot -> resync-required, never rollback.
    let mut mutated = recorded(2);
    mutated.blockhash = Some(hash(0xEE));
    assert_eq!(
        f.observe(mutated).unwrap(),
        FollowEvent::ResyncRequired {
            reason: ResyncReason::FinalizedConflict,
            incoming_slot: Some(536_781_788),
        }
    );
    assert_eq!(f.report().head_slot, Some(536_781_788), "head frozen");
    // Even the genuine next block is ignored until explicit resync,
    // and its transactions are counted, not silently dropped.
    assert_eq!(
        f.observe(recorded(3)).unwrap(),
        FollowEvent::IgnoredUntilResync { slot: 536_781_789 }
    );
    assert_eq!(f.report().counters.tx_ignored_until_resync, 13);
    assert_eq!(f.report().counters.tx_not_adopted, 23);

    // Explicit resync from the recorded finalized head recovers.
    assert_eq!(
        f.resync_from(recorded(23), ResyncReason::Manual).unwrap(),
        FollowEvent::ResyncCompleted {
            slot: FINALIZED_AT_FETCH,
            discarded_pending: 0,
            reason: ResyncReason::Manual,
        }
    );
    let r = f.report();
    assert_eq!(r.state, FollowState::Following);
    assert_eq!(r.counters.forks, 1);
    assert_eq!(r.counters.finalized_conflicts, 1);
    assert_eq!(r.counters.resyncs, 1);
    assert_tx_partition(&f);
}

#[test]
fn simulated_skipped_slots_are_counted_not_gaps() {
    // Live window above measured 0 skips; skip handling itself is
    // simulated: parent == head with slot jump means the in-between
    // slots produced no block on this chain.
    let mut f = follower();
    f.observe(sim(100, 99, 10)).unwrap();
    let mut after_skip = sim(104, 100, 14);
    after_skip.parent_blockhash = Some(hash(10)); // links to head
    assert_eq!(
        f.observe(after_skip).unwrap(),
        FollowEvent::Advanced {
            slot: 104,
            skipped_slots: 3,
            drained_pending: 0,
        }
    );
    assert_eq!(f.report().counters.skipped_slots, 3);
    assert_eq!(f.report().state, FollowState::Following);
    assert_tx_partition(&f);
}
