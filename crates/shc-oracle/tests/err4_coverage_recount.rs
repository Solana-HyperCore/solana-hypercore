//! Coverage recount: the nine saved Devnet bundles recounted
//! from the fixtures through the existing replay and Must-Match
//! Ledger APIs, with every headline number pinned exactly.
//!
//! Honest scope, in simple words: of 289 saved transactions, 30 are
//! inside the covered replay subset, only 2 of those could be
//! compared against the recorded outcome (both matched, 0
//! diverged), and 259 are uncovered — classified with a named
//! reason, not executed and not compared. The other 28 covered
//! transactions ran after an uncovered one against incomplete
//! state, so they are covered-but-not-compared, never matched.
//!
//! Replay uses `ReplayOptions::default()`: synthetic labelled
//! pre-state, status+fee comparison only. This is a recount of
//! local replay accounting on saved samples. It is not Devnet
//! participation, not bank-hash parity, and not Agave/Firedancer
//! equivalence. `289/289 classified` (ledger) must never be quoted
//! as coverage: covered is 30/289 and matched is 2/289.
//!
//! If sBPF (or any other) coverage work flips a saved transaction,
//! this test is supposed to fail: update the pinned numbers, the
//! per-bundle table, and the blocker ranking together, from a fresh
//! recount — never by editing one number to match a claim.

use std::collections::BTreeMap;

use shc_oracle::block_bundle::{BlockBundle, parse_block_bundle};
use shc_oracle::block_replay::{ReplayOptions, ReplayStateSource, replay_block};
use shc_oracle::must_match::build_must_match_ledger;

/// The nine saved bundles, in corpus order (three sample sets of
/// three consecutive blocks each).
fn saved_corpus() -> Vec<BlockBundle> {
    let texts = [
        include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907253.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907254.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907255.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944950.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944951.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944952.bundle"),
    ];
    texts
        .iter()
        .map(|text| parse_block_bundle(text).expect("saved fixture must parse"))
        .collect()
}

type BundleExpectation = (u64, usize, usize, usize, usize, usize, usize, usize);

fn ranked(counts: &BTreeMap<String, usize>) -> Vec<(String, usize)> {
    let mut ranked: Vec<(String, usize)> = counts
        .iter()
        .map(|(key, count)| (key.clone(), *count))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked
}

fn map_of(pairs: &[(&str, usize)]) -> BTreeMap<String, usize> {
    pairs
        .iter()
        .map(|(key, count)| (key.to_string(), *count))
        .collect()
}

#[test]
fn saved_nine_bundles_recount_exact() {
    let corpus = saved_corpus();
    assert_eq!(corpus.len(), 9);

    // (slot, total, covered, matched, diverged, uncovered,
    // compared, covered-but-not-compared-incomplete-state)
    let expected_bundles: [BundleExpectation; 9] = [
        (533_729_155, 18, 5, 0, 0, 13, 0, 5),
        (533_729_156, 94, 13, 0, 0, 81, 0, 13),
        (533_729_157, 15, 1, 0, 0, 14, 0, 1),
        (533_907_253, 18, 6, 0, 0, 12, 0, 6),
        (533_907_254, 8, 1, 0, 0, 7, 0, 1),
        (533_907_255, 9, 1, 1, 0, 8, 1, 0),
        (533_944_950, 9, 0, 0, 0, 9, 0, 0),
        (533_944_951, 8, 2, 0, 0, 6, 0, 2),
        (533_944_952, 110, 1, 1, 0, 109, 1, 0),
    ];

    let mut total = 0usize;
    let mut covered = 0usize;
    let mut matched = 0usize;
    let mut diverged = 0usize;
    let mut uncovered = 0usize;
    let mut compared = 0usize;
    let mut not_compared = 0usize;
    let mut not_compared_uncovered = 0usize;
    let mut not_compared_missing_expected = 0usize;
    let mut not_compared_incomplete_state = 0usize;
    let mut covered_after_uncovered = 0usize;
    let mut transfer_only_covered = 0usize;
    // Sample-set subtotals: (total, covered, uncovered) per set of 3.
    let mut sets = [(0usize, 0usize, 0usize); 3];
    let mut reason_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut primary_reason_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut version_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut covered_by_version: BTreeMap<String, usize> = BTreeMap::new();
    let mut uncovered_by_version: BTreeMap<String, usize> = BTreeMap::new();
    let mut uncovered_program_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut missing_lookup_table_counts: BTreeMap<String, usize> = BTreeMap::new();

    for (index, (bundle, expected)) in corpus.iter().zip(expected_bundles.iter()).enumerate() {
        let report = replay_block(bundle, &ReplayOptions::default());
        let label = format!("slot {}", expected.0);
        assert_eq!(report.slot, expected.0, "{label}");
        assert_eq!(
            (
                report.total,
                report.covered,
                report.matched_txs,
                report.diverged_txs,
                report.uncovered,
                report.compared,
                report.not_compared_incomplete_state,
            ),
            (
                expected.1, expected.2, expected.3, expected.4, expected.5, expected.6, expected.7,
            ),
            "{label}"
        );
        // Per-bundle partitions reconcile; nothing is double-counted
        // or dropped.
        assert_eq!(report.covered + report.uncovered, report.total, "{label}");
        assert_eq!(
            report.matched_txs + report.diverged_txs,
            report.compared,
            "{label}"
        );
        assert_eq!(
            report.compared + report.not_compared,
            report.total,
            "{label}"
        );
        assert_eq!(
            report.primary_reason_counts.values().sum::<usize>(),
            report.uncovered,
            "{label}: primary reasons partition the uncovered set"
        );
        assert_eq!(report.entries.len(), report.total, "{label}");
        assert!(report.divergences.is_empty(), "{label}");
        assert_eq!(report.balance_divergences, 0, "{label}");
        assert!(
            matches!(report.state_source, ReplayStateSource::SyntheticLabelled),
            "{label}: recount state must stay labelled synthetic"
        );

        total += report.total;
        covered += report.covered;
        matched += report.matched_txs;
        diverged += report.diverged_txs;
        uncovered += report.uncovered;
        compared += report.compared;
        not_compared += report.not_compared;
        not_compared_uncovered += report.not_compared_uncovered;
        not_compared_missing_expected += report.not_compared_missing_expected;
        not_compared_incomplete_state += report.not_compared_incomplete_state;
        covered_after_uncovered += report.covered_after_uncovered;
        transfer_only_covered += report.transfer_only_covered;
        let set = &mut sets[index / 3];
        set.0 += report.total;
        set.1 += report.covered;
        set.2 += report.uncovered;
        for (kind, count) in &report.reason_counts {
            *reason_counts.entry(kind.as_str().to_string()).or_insert(0) += count;
        }
        for (kind, count) in &report.primary_reason_counts {
            *primary_reason_counts
                .entry(kind.as_str().to_string())
                .or_insert(0) += count;
        }
        for (version, count) in &report.version_counts {
            *version_counts
                .entry(version.as_str().to_string())
                .or_insert(0) += count;
        }
        for (version, count) in &report.covered_by_version {
            *covered_by_version
                .entry(version.as_str().to_string())
                .or_insert(0) += count;
        }
        for (version, count) in &report.uncovered_by_version {
            *uncovered_by_version
                .entry(version.as_str().to_string())
                .or_insert(0) += count;
        }
        for (program, count) in &report.uncovered_program_counts {
            *uncovered_program_counts.entry(program.clone()).or_insert(0) += count;
        }
        for (table, count) in &report.missing_lookup_table_counts {
            *missing_lookup_table_counts
                .entry(table.clone())
                .or_insert(0) += count;
        }
    }

    // Headline recount. Covered 30, matched 2, diverged 0,
    // uncovered 259 — sBPF pipeline work has flipped none of the
    // saved transactions at this recount.
    assert_eq!(
        (total, covered, matched, diverged, uncovered),
        (289, 30, 2, 0, 259)
    );
    assert_eq!(compared, 2);
    assert_eq!(not_compared, 287);
    assert_eq!(not_compared_uncovered, 259);
    assert_eq!(not_compared_missing_expected, 0);
    // Every covered-but-not-matched transaction is explained the
    // same way: it executed after an uncovered transaction against
    // incomplete state. 30 covered = 2 matched + 28 of these.
    assert_eq!(not_compared_incomplete_state, 28);
    assert_eq!(covered_after_uncovered, 28);
    assert_eq!(matched + not_compared_incomplete_state, covered);
    // The narrower transfer-only subset, for cross-checking only.
    assert_eq!(transfer_only_covered, 3);
    // Sample sets: 19/127 + 8/35 + 3/127 covered.
    assert_eq!(sets, [(127, 19, 108), (35, 8, 27), (127, 3, 124)]);

    // Why the 259 are uncovered. `reason_counts` counts each
    // transaction once per distinct kind, so it sums to 274 > 259:
    // secondary reasons are kept visible, not hidden by the
    // partition. `primary_reason_counts` partitions exactly.
    assert_eq!(
        reason_counts,
        map_of(&[
            ("lookup-table-missing", 4),
            ("unsupported-memo-shape", 6),
            ("unsupported-native-shape", 1),
            ("unsupported-program", 258),
            ("unsupported-token-shape", 5),
        ])
    );
    assert_eq!(reason_counts.values().sum::<usize>(), 274);
    assert_eq!(
        primary_reason_counts,
        map_of(&[
            ("lookup-table-missing", 4),
            ("unsupported-memo-shape", 1),
            ("unsupported-program", 254),
        ])
    );
    assert_eq!(primary_reason_counts.values().sum::<usize>(), uncovered);

    // Wire versions: coverage is almost all legacy; 46 of 47 v1 and
    // 20 of 21 v0 transactions are uncovered.
    assert_eq!(
        version_counts,
        map_of(&[("legacy", 221), ("v0", 21), ("v1", 47)])
    );
    assert_eq!(
        covered_by_version,
        map_of(&[("legacy", 28), ("v0", 1), ("v1", 1)])
    );
    assert_eq!(
        uncovered_by_version,
        map_of(&[("legacy", 193), ("v0", 20), ("v1", 46)])
    );

    // Ranked uncovered programs (replay definition: System /
    // Compute-Budget / Memo ids and covered-shape instructions
    // never appear). Counts are transaction incidences — once per
    // transaction per distinct program — so they sum to 281, above
    // the 259 uncovered transactions: a transaction can invoke
    // several uncovered programs, and covering one program does
    // not by itself flip every transaction naming it.
    assert_eq!(uncovered_program_counts.len(), 70);
    assert_eq!(uncovered_program_counts.values().sum::<usize>(), 281);
    let ranked_programs = ranked(&uncovered_program_counts);
    let top: Vec<(&str, usize)> = ranked_programs
        .iter()
        .take(11)
        .map(|(program, count)| (program.as_str(), *count))
        .collect();
    assert_eq!(
        top,
        vec![
            // TroLg8TEhJbB633xDmaePigrjD34BYWyk49NpNoct8G
            (
                "06e168ad0ca37ebf2311fb06a9c69c1ce524a96888f5de8d66ef13b0ac3b4689",
                102
            ),
            // MktiyFj9mVdLQgj45AXvJdoaHvF9PkuU1UmA2uwPJWM
            (
                "05513eaa1518a123f4723dd48d606f905017a2f3d82692f71c2bbd61ab12521a",
                26
            ),
            // ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL
            (
                "8c97258f4e2489f1bb3d1029148e0d830b5a1399daff1084048e7bd8dbe9f859",
                15
            ),
            // 2WM58wgR3h1eyhRebp5fJcrCdwwWApvBbEhz2WfcU74c
            (
                "166039a0de0778218a663a2caca22907b3fdabb0f446090a4f97179be192dd91",
                13
            ),
            // GzQXmUPcMQpRPvWs5XzVP72bfD5Hm9jnM9ZWNs49MPJz
            (
                "ed940417edae29b42f4ffeb18828808c80425714ec591d5a3b42c63570e2fbab",
                11
            ),
            // MeL4WhEdwtp9Uf4Agi6tcHBuWMn6HZWDT43Q1RbVRZx
            (
                "0549d2e470a1520a230e2d88824405b2d14992dcc033057ea1be9341de897bd7",
                9
            ),
            // cjg3oHmg9uuPsP8D6g29NWvhySJkdYdAo9D25PRbKXJ
            (
                "09279440912c6897fc6d2562ca6578f50927f68267702e3f59fb33c56809a175",
                8
            ),
            // prediCtPZCttYMvm2W3PtxmMxLmT1dtN7riU6Cxh6tM
            (
                "0c426fa7bb84cdfb08c70214b55a77076efbec65c4b55f83f914eef72ab98da6",
                8
            ),
            // TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA (SPL Token shapes
            // outside the covered subset; cf. unsupported-token-shape = 5)
            (
                "06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9",
                5
            ),
            // 4vWMu4SeKy54tiVJ7uSsxgGXk8scg1TbUCrisa9YNgy
            (
                "01013df9e1c957e6a398710f3016f037b368cd6d2176ac8ffa5ec305b38a0bfa",
                4
            ),
            (
                "0885d545eeebb83ebb14dd7ae9d3f67b6cbe5fa94adf99c078b568523052579d",
                3
            ),
        ]
    );

    // Missing lookup tables: 2 distinct tables block 4 transactions
    // as their primary reason (fetching contents alone still leaves
    // those transactions' other reasons, if any, to clear).
    assert_eq!(
        missing_lookup_table_counts,
        map_of(&[
            (
                "07f595da59c8f4bbb29f1576b2afbafba65a8e3a407ae47d36c93af48107b0de",
                1
            ),
            (
                "b87934cfc649ff73d55f5986d08041e9bbf6c46627f53358e6a8a4c9a33f2c3d",
                3
            ),
        ])
    );

    // The Must-Match Ledger must agree with the replay recount
    // exactly. Fully classified (289/289) is accounting, not
    // coverage; the buckets keep the honest denominators visible.
    let ledger = build_must_match_ledger(&corpus, &[]);
    assert!(ledger.refusal.is_none());
    assert_eq!(ledger.bundles.len(), 9);
    assert_eq!(ledger.total(), 289);
    assert!(ledger.is_fully_classified());
    assert_eq!(ledger.matched(), 2);
    assert_eq!(ledger.unexplained_divergences(), 0);
    let ledger_covered: usize = ledger.bundles.iter().map(|b| b.covered).sum();
    let ledger_uncovered: usize = ledger.bundles.iter().map(|b| b.uncovered).sum();
    let ledger_compared: usize = ledger.bundles.iter().map(|b| b.compared).sum();
    let ledger_diverged: usize = ledger.bundles.iter().map(|b| b.diverged).sum();
    assert_eq!(
        (
            ledger_covered,
            ledger_uncovered,
            ledger_compared,
            ledger_diverged
        ),
        (30, 259, 2, 0)
    );
    assert!(
        ledger
            .bundles
            .iter()
            .all(|b| b.state_source == "synthetic-labelled" && b.report_consistent)
    );
    assert_eq!(
        ledger.bucket_counts(),
        map_of(&[
            ("covered-not-compared-incomplete-state", 28),
            ("matched", 2),
            ("uncovered-lookup-table-missing", 4),
            ("uncovered-unsupported-memo-shape", 1),
            ("uncovered-unsupported-program", 254),
        ])
    );
    // Ranked blockers (matched excluded): the work queue, by count.
    assert_eq!(
        ledger.ranked_blockers(),
        vec![
            ("uncovered-unsupported-program".to_string(), 254),
            ("covered-not-compared-incomplete-state".to_string(), 28),
            ("uncovered-lookup-table-missing".to_string(), 4),
            ("uncovered-unsupported-memo-shape".to_string(), 1),
        ]
    );
    // Ledger program ranking differs from the replay ranking by
    // exactly the Memo program: the ledger names every uncovered
    // instruction's program (MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr,
    // 6 incidences = unsupported-memo-shape), while replay
    // `uncovered_program_counts` excludes Memo ids by definition.
    // 70 + 1 distinct, 281 + 6 incidences. Pin both so the
    // difference can never silently grow.
    let ledger_programs = ledger.ranked_uncovered_programs();
    assert_eq!(ledger_programs.len(), 71);
    assert_eq!(
        ledger_programs
            .iter()
            .map(|(_, count)| count)
            .sum::<usize>(),
        287
    );
    assert_eq!(
        ledger_programs[8],
        (
            "054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d".to_string(),
            6
        ),
        "Memo program incidences in the ledger ranking"
    );
    assert_eq!(
        ledger_programs[0],
        (
            "06e168ad0ca37ebf2311fb06a9c69c1ce524a96888f5de8d66ef13b0ac3b4689".to_string(),
            102
        )
    );
}
