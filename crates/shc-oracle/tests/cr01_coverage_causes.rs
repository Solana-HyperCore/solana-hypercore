//! Coverage cause analysis: every uncovered transaction in
//! the saved samples classified by exact gating cause, with the
//! partition proven to sum to the uncovered count on the same
//! samples the headline numbers came from.
//!
//! Samples, stated plainly:
//!
//! * Devnet: the nine saved bundles (289 transactions, covered
//!   30, matched 2, diverged 0, uncovered 259), recounted here
//!   transaction by transaction through `replay_block` with
//!   `ReplayOptions::default()` (synthetic labelled pre-state).
//! * Mainnet slot 482183926: covered 6/276, uncovered 270. The
//!   full bundle is NOT saved in the repo — only the first 10 wire
//!   transactions are (`fixtures/real-block-sample.json`) plus the
//!   recorded aggregate measured on the full bundle in 2026-12-16
//!   (see `docs/ARCHITECTURE.md`: `unsupported-program` 270,
//!   `lookup-table-missing` 36, `unsupported-system-instruction` 4,
//!   `invalid-compute-budget` 3, 77 distinct unsupported programs,
//!   largest invoked by 73). So the mainnet gating partition is
//!   derived from that recorded aggregate — exact because every
//!   uncovered transaction carries `unsupported-program` — and the
//!   saved 10 are recounted individually as a consistency check.
//!   Per-program mainnet causes are unavailable and are never
//!   invented here.
//!
//! Gating cause vs primary reason: a transaction with a missing
//! lookup table AND an unsupported program cannot flip by fetching
//! the table alone, so its gating cause is the program and the
//! table stays a secondary incidence. Missing-syscall, CPI, and
//! prestate gating counts are zero because uncovered transactions
//! are classified, not executed: those needs are downstream and
//! unobserved (`downstream_unobserved == uncovered`), not absent.
//! The pre-state gap that IS observed — covered transactions not
//! compared after an uncovered one — is counted beside the
//! partition, never inside it.
//!
//! If coverage work flips a saved transaction, this test is
//! supposed to fail: re-derive the pinned tables from a fresh
//! recount, never edit one number to match a claim.

use std::collections::BTreeMap;

use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    CoverageCauseCategory, CoverageCauseSource, RecordedCoverageAggregate, ReplayOptions,
    ReplayUncoveredKind, coverage_cause_report, coverage_cause_report_from_recorded, replay_block,
};
use shc_oracle::must_match::build_must_match_ledger;

/// The nine saved Devnet bundles, same corpus and order as the
/// Recount.
fn saved_devnet_corpus() -> Vec<BlockBundle> {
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

/// The 10 saved mainnet wire transactions (block positions 0..10
/// of slot 482183926), extracted the same way as
/// `replay_coverage.rs` — the oracle crate is std-only.
fn saved_mainnet_ten() -> BlockBundle {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/real-block-sample.json"
    );
    let text = std::fs::read_to_string(path).expect("saved real-block sample fixture");
    // The fixture itself records the whole-block shape the
    // aggregate below was measured on.
    assert!(text.contains("\"original_tx_count\": 276"));
    assert!(text.contains("\"exported_tx_count\": 276"));
    assert!(text.contains("\"summary_tx_count\": 10"));
    assert!(text.contains("\"summary_truncated\": true"));
    let mut txs = Vec::new();
    for chunk in text.split("\"wire_hex\": \"").skip(1) {
        let hex = chunk.split('"').next().unwrap();
        let wire_bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let expect = chunk
            .split("\"expect\": \"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let fee: u64 = chunk
            .split("\"fee_lamports\": ")
            .nth(1)
            .unwrap()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap();
        txs.push(BlockTx {
            wire_bytes,
            expected: Some(TxOutcome {
                status: OutcomeStatus::parse(expect).unwrap(),
                fee_lamports: Some(fee),
                compute_units: None,
            }),
        });
    }
    assert_eq!(txs.len(), 10);
    BlockBundle {
        name: "real-block-sample".to_string(),
        cluster: "mainnet-beta".to_string(),
        provenance: "getblock-export".to_string(),
        slot: 482_183_926,
        parent_slot: Some(482_183_925),
        blockhash: None,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    }
}

fn categories(
    program: usize,
    alt: usize,
    syscall: usize,
    cpi: usize,
    prestate: usize,
    other: usize,
) -> BTreeMap<CoverageCauseCategory, usize> {
    BTreeMap::from([
        (CoverageCauseCategory::UnsupportedProgram, program),
        (CoverageCauseCategory::Alt, alt),
        (CoverageCauseCategory::MissingSyscall, syscall),
        (CoverageCauseCategory::Cpi, cpi),
        (CoverageCauseCategory::Prestate, prestate),
        (CoverageCauseCategory::Other, other),
    ])
}

#[test]
fn devnet_uncovered_259_partition_by_exact_gating_cause() {
    let corpus = saved_devnet_corpus();
    let reports: Vec<_> = corpus
        .iter()
        .map(|bundle| replay_block(bundle, &ReplayOptions::default()))
        .collect();
    let causes = coverage_cause_report(&reports);

    eprintln!(
        "CR01 devnet exact gating ranked: {:?}",
        causes.ranked_exact_gating()
    );
    eprintln!(
        "CR01 devnet programs ranked: {:?}",
        causes.ranked_programs()
    );

    assert_eq!(causes.source, CoverageCauseSource::ReplayReports);
    assert_eq!(
        (causes.total, causes.covered, causes.uncovered),
        (289, 30, 259)
    );
    assert!(causes.reconciles(), "{causes:?}");
    // The partition sums to exactly the 259 uncovered.
    assert_eq!(causes.gating_category_counts.values().sum::<usize>(), 259);
    assert_eq!(causes.exact_gating_counts.values().sum::<usize>(), 259);
    // 258 of 259 invoke an unsupported program; the remaining 1 is
    // an unsupported Memo shape with no other program. No
    // transaction is gated by ALT alone: all 4 lookup-table-missing
    // transactions also invoke an unsupported program, so fetching
    // table contents alone flips 0. Syscall/CPI/prestate are
    // unobserved downstream, not zero-need.
    assert_eq!(
        causes.gating_category_counts,
        categories(258, 0, 0, 0, 0, 1)
    );
    assert_eq!(causes.downstream_unobserved, 259);
    // Secondary incidences (overlap kept visible, sum 274 > 259):
    // ALT contents (4), Memo shape (6), Token shape (5), and one
    // native shape wait behind the gating programs.
    assert_eq!(
        causes.secondary_kind_counts,
        BTreeMap::from([
            (ReplayUncoveredKind::LookupTableMissing, 4),
            (ReplayUncoveredKind::UnsupportedMemoShape, 6),
            (ReplayUncoveredKind::UnsupportedNativeShape, 1),
            (ReplayUncoveredKind::UnsupportedProgram, 258),
            (ReplayUncoveredKind::UnsupportedTokenShape, 5),
        ])
    );
    // Pre-state gap beside the partition: 28 covered transactions
    // executed after an uncovered one and were not compared.
    assert_eq!(causes.covered_not_compared_incomplete_state, 28);
    // Program incidences: 70 distinct, 281 incidences (overlap:
    // covering one program does not flip every transaction naming
    // it). Ranked head pinned; full table via ranked_programs().
    assert_eq!(causes.program_incidence_counts.len(), 70);
    assert_eq!(causes.program_incidence_counts.values().sum::<usize>(), 281);
    let ranked = causes.ranked_programs();
    assert_eq!(
        ranked[0],
        (
            "06e168ad0ca37ebf2311fb06a9c69c1ce524a96888f5de8d66ef13b0ac3b4689".to_string(),
            102
        ),
        "TroLg8TEhJbB633xDmaePigrjD34BYWyk49NpNoct8G incidences"
    );
    // Exact gating causes: 64 distinct first-unsupported programs
    // (258 transactions) plus the 1 Memo-shape other. Head of the
    // ranking pinned with program ids (hex; base58 in comments) —
    // this is the fix-target order for sBPF coverage work. Note
    // gating count <= incidence: TroLg... is first program in 98
    // but invoked by 102; MeL4... is invoked by 9 but first in
    // only 2, so it is not a head target despite its incidence.
    let exact = causes.ranked_exact_gating();
    assert_eq!(exact.len(), 65);
    let exact_head: Vec<(&str, usize)> = exact
        .iter()
        .take(7)
        .map(|(cause, count)| (cause.as_str(), *count))
        .collect();
    assert_eq!(
        exact_head,
        vec![
            // TroLg8TEhJbB633xDmaePigrjD34BYWyk49NpNoct8G
            (
                "unsupported-program:06e168ad0ca37ebf2311fb06a9c69c1ce524a96888f5de8d66ef13b0ac3b4689",
                98
            ),
            // MktiyFj9mVdLQgj45AXvJdoaHvF9PkuU1UmA2uwPJWM
            (
                "unsupported-program:05513eaa1518a123f4723dd48d606f905017a2f3d82692f71c2bbd61ab12521a",
                26
            ),
            // ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL
            (
                "unsupported-program:8c97258f4e2489f1bb3d1029148e0d830b5a1399daff1084048e7bd8dbe9f859",
                15
            ),
            // 2WM58wgR3h1eyhRebp5fJcrCdwwWApvBbEhz2WfcU74c
            (
                "unsupported-program:166039a0de0778218a663a2caca22907b3fdabb0f446090a4f97179be192dd91",
                13
            ),
            // GzQXmUPcMQpRPvWs5XzVP72bfD5Hm9jnM9ZWNs49MPJz
            (
                "unsupported-program:ed940417edae29b42f4ffeb18828808c80425714ec591d5a3b42c63570e2fbab",
                11
            ),
            // cjg3oHmg9uuPsP8D6g29NWvhySJkdYdAo9D25PRbKXJ
            (
                "unsupported-program:09279440912c6897fc6d2562ca6578f50927f68267702e3f59fb33c56809a175",
                8
            ),
            // prediCtPZCttYMvm2W3PtxmMxLmT1dtN7riU6Cxh6tM
            (
                "unsupported-program:0c426fa7bb84cdfb08c70214b55a77076efbec65c4b55f83f914eef72ab98da6",
                8
            ),
        ]
    );
    let other_exact: Vec<(&String, &usize)> = exact
        .iter()
        .filter(|(cause, _)| cause.starts_with("other:"))
        .map(|(cause, count)| (cause, count))
        .collect();
    assert_eq!(other_exact.len(), 1);
    assert_eq!(*other_exact[0].1, 1);
    assert!(
        other_exact[0]
            .0
            .starts_with("other:unsupported-memo-shape:"),
        "{}",
        other_exact[0].0
    );
    // Determinism: same reports, byte-identical ranked views.
    let again = coverage_cause_report(&reports);
    assert_eq!(causes, again);
    assert_eq!(
        causes.ranked_gating_categories()[0],
        (CoverageCauseCategory::UnsupportedProgram, 258)
    );

    // Ledger cross-check on the same corpus: gating categories
    // from Must-Match entries must agree exactly, even though the
    // ledger bucket partition (primary reason, lookup first:
    // 254/4/1) differs by design.
    let ledger = build_must_match_ledger(&corpus, &[]);
    assert_eq!(
        ledger.gating_cause_category_counts(),
        causes.gating_category_counts
    );
    assert_eq!(
        ledger
            .gating_cause_category_counts()
            .values()
            .sum::<usize>(),
        259
    );
}

#[test]
fn mainnet_uncovered_270_partition_from_recorded_aggregate() {
    // Recorded on the full slot-482183926 bundle (not saved);
    // see module docs. Every uncovered transaction carries
    // unsupported-program (270/270), so the gating partition is
    // exact; ALT (36), System discriminant-3 (4), and invalid
    // compute-budget (3) are secondary incidences behind it.
    let recorded = RecordedCoverageAggregate {
        total: 276,
        covered: 6,
        uncovered: 270,
        reason_kind_counts: BTreeMap::from([
            (ReplayUncoveredKind::InvalidComputeBudget, 3),
            (ReplayUncoveredKind::LookupTableMissing, 36),
            (ReplayUncoveredKind::UnsupportedProgram, 270),
            (ReplayUncoveredKind::UnsupportedSystemInstruction, 4),
        ]),
        distinct_unsupported_programs: 77,
        largest_program_txs: 73,
        covered_not_compared_incomplete_state: 0,
    };
    let causes = coverage_cause_report_from_recorded(&recorded)
        .expect("270/270 unsupported-program makes the partition derivable");
    assert_eq!(causes.source, CoverageCauseSource::RecordedAggregate);
    assert_eq!(
        (causes.total, causes.covered, causes.uncovered),
        (276, 6, 270)
    );
    assert!(causes.reconciles(), "{causes:?}");
    assert_eq!(causes.gating_category_counts.values().sum::<usize>(), 270);
    assert_eq!(
        causes.gating_category_counts,
        categories(270, 0, 0, 0, 0, 0)
    );
    assert_eq!(causes.downstream_unobserved, 270);
    assert_eq!(
        causes.secondary_kind_counts.values().sum::<usize>(),
        270 + 36 + 4 + 3
    );
    // Exact per-program causes were not recorded and stay
    // unavailable — only the distinct count and largest incidence.
    assert!(!causes.exact_gating_available);
    assert!(causes.exact_gating_counts.is_empty());
    assert!(causes.program_incidence_counts.is_empty());
    assert_eq!(causes.recorded_distinct_programs, Some(77));
    assert_eq!(causes.recorded_largest_program_txs, Some(73));

    // Refusal, not estimation: if even one uncovered transaction
    // lacked unsupported-program, the partition could not be
    // derived from the aggregate alone.
    let mut underivable = recorded.clone();
    underivable
        .reason_kind_counts
        .insert(ReplayUncoveredKind::UnsupportedProgram, 269);
    assert!(coverage_cause_report_from_recorded(&underivable).is_none());
    let mut inconsistent = recorded;
    inconsistent.uncovered = 269;
    assert!(coverage_cause_report_from_recorded(&inconsistent).is_none());
}

#[test]
fn saved_mainnet_ten_recount_consistent_with_aggregate() {
    // The only mainnet wire bytes saved: positions 0..10, all
    // uncovered, all program-gated — consistent with (not proof
    // of) the recorded 270/270.
    let bundle = saved_mainnet_ten();
    let report = replay_block(&bundle, &ReplayOptions::default());
    let causes = coverage_cause_report(std::slice::from_ref(&report));
    eprintln!(
        "CR01 mainnet-ten exact gating: {:?}",
        causes.ranked_exact_gating()
    );
    eprintln!("CR01 mainnet-ten programs: {:?}", causes.ranked_programs());
    assert_eq!(
        (causes.total, causes.covered, causes.uncovered),
        (10, 0, 10)
    );
    assert!(causes.reconciles(), "{causes:?}");
    assert_eq!(causes.gating_category_counts, categories(10, 0, 0, 0, 0, 0));
    assert_eq!(causes.exact_gating_counts.values().sum::<usize>(), 10);
    assert_eq!(
        causes.secondary_kind_counts[&ReplayUncoveredKind::UnsupportedProgram],
        10
    );
    // Exact gating programs for the saved 10 (hex; base58 in
    // comments). Mktiy... also appears in the Devnet sample.
    assert_eq!(
        causes.ranked_exact_gating(),
        vec![
            // dijkbkCAKfFTCxQg3u1pg82gVU1jJGHBBRcteD11mBu
            ("unsupported-program:096819f64a02f757247a1e27336863988d6ca813da311c27f95995276b9051e8".to_string(), 2),
            // ojh19ojaKduoJZuaJADhcVGp4xt1TcdAvZmpVsCorch
            ("unsupported-program:0bf8fc92d4deb3145a08ee0b6bba37979146dd5266832029af215b9f1505cc9a".to_string(), 2),
            // MktiyFj9mVdLQgj45AXvJdoaHvF9PkuU1UmA2uwPJWM
            ("unsupported-program:05513eaa1518a123f4723dd48d606f905017a2f3d82692f71c2bbd61ab12521a".to_string(), 1),
            // QuaNtZsgYRe5Z9Bk4LZ4cTD9tbkVoyCNf1R2BN9bBDv
            ("unsupported-program:061fce4e7876d470f6c623a893cabdd015b0228983e05a73cf3cd28c85619f45".to_string(), 1),
            // tickUcsEQegChaAuo9VYQQztB4ZGApY6ZT4FkULWY6N
            ("unsupported-program:0d3fad52d0e9d6e9a8ab550ad5c1036db07f48cb8c8ba29dba161961c8c8cdeb".to_string(), 1),
            // 3TK9D8aoBFYjYZtKCjciPrVrRStsnvo7KmpcJqDavpaU
            ("unsupported-program:2474fcd2b335779c5b0a8f0ac74dbd8b92ba3467ac33ed63a150b935828bd589".to_string(), 1),
            // BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi
            ("unsupported-program:9f32da9c1f6c1250c09b733923ecc3670d2863e7d46a9c1cf47dfdbbd0d5fe57".to_string(), 1),
            // EtrnLzgbS7nMMy5fbD42kXiUzGg8XQzJ972Xtk1cjWih
            ("unsupported-program:ce70d6fb568e43ebfc964a90156c3be9563b0817067cab694ebc83efddb37e86".to_string(), 1),
        ]
    );
}
