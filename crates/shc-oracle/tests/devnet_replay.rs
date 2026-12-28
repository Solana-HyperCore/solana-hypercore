#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Offline replay of the cached devnet fixtures (no network).
//!
//! The fixtures under `fixtures/devnet/` are real finalized devnet
//! blocks exported read-only from `https://api.devnet.solana.com` on
//! 2026-12-16 (see `docs/ARCHITECTURE.md` for provenance and the full
//! report). These tests replay the cached bundles locally and pin
//! the exact covered/matched/diverged/uncovered counts, so the
//! recorded devnet result stays reproducible without further RPC
//! traffic. A count change here means replay behaviour changed and
//! `docs/ARCHITECTURE.md` must be re-measured, not silently edited.

use shc_oracle::block_bundle::parse_block_bundle;
use shc_oracle::block_replay::{BlockReplayVerdict, ReplayOptions, replay_block};

const FIXTURES: [(&str, &str, u64, usize, usize, usize); 3] = [
    // (file label, bundle text, slot, total, covered, matched)
    // Every covered tx in these fixtures executes
    // after an uncovered tx, so matched/compared are now 0
    // (incomplete-state, not comparable). docs/ARCHITECTURE.md counts
    // need re-measurement under this semantics.
    (
        "devnet-block-533729155.bundle",
        include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
        533_729_155,
        18,
        5,
        0,
    ),
    (
        "devnet-block-533729156.bundle",
        include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
        533_729_156,
        94,
        13,
        0,
    ),
    (
        "devnet-block-533729157.bundle",
        include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
        533_729_157,
        15,
        1,
        0,
    ),
];

#[test]
fn cached_devnet_fixtures_replay_with_recorded_counts() {
    let (mut total, mut covered, mut matched, mut diverged, mut uncovered) = (0, 0, 0, 0, 0);
    for (label, text, slot, want_total, want_covered, want_matched) in FIXTURES {
        // Bundle text carries `#` provenance comments; the parser
        // ignores them (same handling as `hypercore block-replay`).
        let bundle = parse_block_bundle(text)
            .unwrap_or_else(|err| panic!("{label}: cached fixture must parse: {err}"));
        assert_eq!(bundle.cluster, "devnet", "{label}");
        assert_eq!(bundle.slot, slot, "{label}");
        assert_eq!(bundle.name, format!("devnet-block-{slot}"), "{label}");
        let report = replay_block(&bundle, &ReplayOptions::default());
        assert_eq!(report.total, want_total, "{label}");
        assert_eq!(report.covered, want_covered, "{label}");
        assert_eq!(report.matched_txs, want_matched, "{label}");
        assert_eq!(report.diverged_txs, 0, "{label}");
        assert_eq!(report.uncovered, want_total - want_covered, "{label}");
        assert_eq!(report.compared, want_matched, "{label}");
        // Synthetic labelled pre-state: never a devnet-state claim.
        assert!(report.state_source.is_synthetic(), "{label}");
        match report.verdict {
            BlockReplayVerdict::NothingCompared => {
                assert_eq!(
                    report.not_compared_incomplete_state, want_covered,
                    "{label}"
                )
            }
            BlockReplayVerdict::ComparedSubsetMatched {
                fully_covered,
                synthetic_state,
            } => {
                assert!(!fully_covered, "{label}: uncovered txs remain");
                assert!(synthetic_state, "{label}");
            }
            BlockReplayVerdict::DivergencesFound => {
                panic!("{label}: recorded run had no divergences")
            }
        }
        total += report.total;
        covered += report.covered;
        matched += report.matched_txs;
        diverged += report.diverged_txs;
        uncovered += report.uncovered;
    }
    // Recorded run totals, re-measured after SPL Token coverage
    // (533729155 tx4 TransferChecked+CloseAccount now covered;
    // synthetic state invents no token accounts, so it is
    // covered-after-uncovered and never matched).
    assert_eq!(
        (total, covered, matched, diverged, uncovered),
        (127, 19, 0, 0, 108)
    );
}
