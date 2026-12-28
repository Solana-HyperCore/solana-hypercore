#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Coverage-shape classification tests for the census: v1 config-mask
//! usage, Compute Budget presence, program frequency, and
//! sponsored/gasless fee shapes.
//!
//! The saved-sample test uses the one real fixture
//! (`fixtures/census-sample.json`, provenance in `docs/ARCHITECTURE.md`) with
//! counts cross-checked by an independent script. Every other fixture
//! here is SYNTHETIC, hand-built for these tests, and must never be
//! quoted as mainnet data.

use shc_oracle::census::{CensusReport, ProgramFrequency, census_offline};

const COMPUTE_BUDGET: &str = "ComputeBudget111111111111111111111111111111";
const SYSTEM: &str = "11111111111111111111111111111111";

/// Invariants that must hold for every sample, real or synthetic.
fn assert_shape_invariants(report: &CensusReport) {
    assert_eq!(
        report.legacy_txs + report.v0_txs + report.other_version_txs,
        report.txs_sampled,
        "version buckets partition the sample"
    );
    assert!(report.v1_txs <= report.other_version_txs);
    assert_eq!(
        report.v1_config_reported_txs + report.v1_config_unknown_txs,
        report.v1_txs,
        "every v1 tx has a reported or an unknown config, never both"
    );
    let classified: usize = report
        .v1_config_mask_usage
        .iter()
        .map(|(_, count)| count)
        .sum();
    assert_eq!(
        classified + report.v1_config_unclassified_txs,
        report.v1_config_reported_txs,
        "reported configs are classified into a mask or unclassified"
    );
    assert!(report.v1_priority_fee_zero_txs <= report.v1_priority_fee_txs);
    assert!(report.compute_budget_v1_txs <= report.compute_budget_txs);
    assert!(report.compute_budget_txs <= report.txs_sampled);
    let variant_total: usize = report
        .compute_budget_variant_instructions
        .iter()
        .map(|(_, count)| count)
        .sum();
    assert_eq!(variant_total, report.compute_budget_instructions);
    assert!(report.top_programs.len() <= 10);
    assert!(report.top_programs.len() <= report.distinct_programs);
    assert!(report.zero_fee_txs <= report.fee_reported_txs);
    assert!(report.fee_reported_txs <= report.txs_sampled);
    assert!(report.sponsored_shape_txs <= report.fee_payer_only_txs);
    assert!(report.fee_payer_only_txs <= report.txs_sampled);
}

fn census(txs_json: &str) -> CensusReport {
    let json = format!(r#"{{"result": {{"transactions": [{txs_json}]}}}}"#);
    let report = census_offline(&json).expect("synthetic block parses");
    assert_shape_invariants(&report);
    report
}

/// Real saved mainnet sample (slot 482170918, see docs/ARCHITECTURE.md).
/// Exact shape counts, cross-checked against an independent script
/// over the same file; they describe this one block only.
#[test]
fn saved_real_sample_shape_counts_are_exact() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/census-sample.json"
    );
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("saved census sample unreadable at {path}: {err}"));
    let report = census_offline(&text).expect("saved sample parses");
    assert_shape_invariants(&report);

    assert_eq!(report.txs_sampled, 246);
    assert_eq!(report.legacy_txs, 33);
    assert_eq!(report.v0_txs, 61);
    assert_eq!(report.v1_txs, 152);
    assert_eq!(report.other_version_txs, 152);

    // Every v1 tx reports a config; masks derived from field presence.
    assert_eq!(report.v1_config_reported_txs, 152);
    assert_eq!(report.v1_config_unknown_txs, 0);
    assert_eq!(report.v1_config_unclassified_txs, 0);
    assert_eq!(
        report.v1_config_mask_usage,
        vec![
            (0b0_1100, 12),
            (0b0_1111, 132),
            (0b1_1100, 1),
            (0b1_1111, 7)
        ],
        "mask 01100 = CU limit + loaded-data, 01111 = + priority fee, \
         bit 4 adds heap size"
    );
    assert_eq!(report.v1_priority_fee_txs, 139);
    assert_eq!(report.v1_priority_fee_zero_txs, 17);
    assert_eq!(report.v1_compute_unit_limit_txs, 152);
    assert_eq!(report.v1_loaded_accounts_data_size_txs, 152);
    assert_eq!(report.v1_heap_size_txs, 8);
    assert_eq!(report.non_v1_transaction_config_txs, 0);

    // Compute Budget: legacy/v0 only in this block, none inside v1.
    assert_eq!(report.compute_budget_txs, 77);
    assert_eq!(report.compute_budget_instructions, 135);
    assert_eq!(report.compute_budget_v1_txs, 0);
    assert_eq!(
        report.compute_budget_variant_instructions,
        vec![
            ("set-compute-unit-limit".to_string(), 75),
            ("set-compute-unit-price".to_string(), 54),
            ("set-loaded-accounts-data-size-limit".to_string(), 6),
        ]
    );

    // Program frequency, top-level instructions only.
    assert_eq!(report.distinct_programs, 73);
    assert_eq!(report.unknown_program_instructions, 0);
    assert_eq!(report.program_unknown_txs, 0);
    assert_eq!(report.txs_with_inner_instructions, 68);
    assert_eq!(
        report.top_programs[0],
        ProgramFrequency {
            program: SYSTEM.to_string(),
            tx_count: 103,
            instruction_count: 116,
        }
    );
    assert_eq!(
        report.top_programs[1],
        ProgramFrequency {
            program: COMPUTE_BUDGET.to_string(),
            tx_count: 77,
            instruction_count: 135,
        }
    );
    assert_eq!(report.top_programs[2].tx_count, 41);

    // Fee shapes: no zero-fee txs; 5 fee-payer-only, all 5 with the
    // sponsored shape; nothing unclassifiable in this block.
    assert_eq!(report.fee_reported_txs, 246);
    assert_eq!(report.zero_fee_txs, 0);
    assert_eq!(report.fee_payer_only_txs, 5);
    assert_eq!(report.sponsored_shape_txs, 5);
    assert_eq!(report.fee_shape_unknown_txs, 0);
}

/// SYNTHETIC: v1 config-mask derivation, including the honest-unknown
/// cases (missing config is not mask 0; unrecognised/non-numeric
/// fields are unclassified, not a partial mask).
#[test]
fn v1_config_mask_usage_and_unknowns() {
    // a: all-null config -> mask 0. b: priorityFee present but 0 plus
    // computeUnitLimit -> mask 0b00111, zero counted. c: no config ->
    // unknown. d: unknown field + computeUnitLimit -> unclassified,
    // known field still counted. e: heapSize only -> mask 0b10000.
    // f: legacy carrying a config -> non-v1 count, not interpreted.
    // g: non-numeric priorityFee -> unclassified, field not counted.
    let tx = |version: &str, config: &str| {
        format!(
            r#"{{"version": {version}, "meta": {{"fee": 5000,
                 "preBalances": [100000], "postBalances": [95000],
                 "loadedAddresses": {{"writable": [], "readonly": []}}}},
               "transaction": {{"message": {{
                 "accountKeys": ["Payer"],
                 "header": {{"numRequiredSignatures": 1,
                             "numReadonlySignedAccounts": 0,
                             "numReadonlyUnsignedAccounts": 0}},
                 "instructions": []{config}}}}}}}"#
        )
    };
    let report = census(
        &[
            tx(
                "1",
                r#", "transactionConfig": {"priorityFee": null,
                 "computeUnitLimit": null,
                 "loadedAccountsDataSizeLimit": null, "heapSize": null}"#,
            ),
            tx(
                "1",
                r#", "transactionConfig": {"priorityFee": 0,
                 "computeUnitLimit": 200000,
                 "loadedAccountsDataSizeLimit": null, "heapSize": null}"#,
            ),
            tx("1", ""),
            tx(
                "1",
                r#", "transactionConfig": {"computeUnitLimit": 1000,
                 "futureField": 7}"#,
            ),
            tx("1", r#", "transactionConfig": {"heapSize": 65536}"#),
            tx("\"legacy\"", r#", "transactionConfig": {"priorityFee": 5}"#),
            tx("1", r#", "transactionConfig": {"priorityFee": "soon"}"#),
        ]
        .join(","),
    );

    assert_eq!(report.v1_txs, 6);
    assert_eq!(report.v1_config_reported_txs, 5);
    assert_eq!(report.v1_config_unknown_txs, 1);
    assert_eq!(report.v1_config_unclassified_txs, 2);
    assert_eq!(
        report.v1_config_mask_usage,
        vec![(0, 1), (0b0_0111, 1), (0b1_0000, 1)]
    );
    assert_eq!(report.v1_priority_fee_txs, 1);
    assert_eq!(report.v1_priority_fee_zero_txs, 1);
    assert_eq!(report.v1_compute_unit_limit_txs, 2);
    assert_eq!(report.v1_loaded_accounts_data_size_txs, 0);
    assert_eq!(report.v1_heap_size_txs, 1);
    assert_eq!(report.non_v1_transaction_config_txs, 1);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("config mask is unknown, not mask 0")),
        "missing-config honesty note present: {:?}",
        report.notes
    );
}

/// SYNTHETIC: Compute Budget presence/variants and program frequency,
/// including a v1 transaction carrying Compute Budget instructions,
/// an unresolvable program index, parsed-encoding instructions, and
/// unknown/undecodable variant data. Base58 data strings encode
/// tag+payload: 7YXqDh=heap, Fj2Eoy=CU limit, 3tGNFMqHiozw=CU price,
/// TB9fVq=loaded-data limit, 21tnUHV=tag 9, 11111=tag 0.
#[test]
fn compute_budget_and_program_frequency() {
    let keys = format!(r#"["Payer", "{COMPUTE_BUDGET}", "ProgA", "ProgB"]"#);
    let header = r#""header": {"numRequiredSignatures": 1,
        "numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 3}"#;
    let meta = r#""meta": {"fee": 5000, "preBalances": [100000],
        "postBalances": [95000],
        "loadedAddresses": {"writable": [], "readonly": []}}"#;
    let cb = |data: &str| format!(r#"{{"programIdIndex": 1, "accounts": [], "data": "{data}"}}"#);
    let ix = |program: usize| {
        format!(r#"{{"programIdIndex": {program}, "accounts": [0], "data": "3B"}}"#)
    };
    let txs = [
        // legacy: 2 Compute Budget + ProgA, with inner instructions.
        format!(
            r#"{{"version": "legacy",
                "meta": {{"fee": 5000, "preBalances": [100000],
                  "postBalances": [95000],
                  "loadedAddresses": {{"writable": [], "readonly": []}},
                  "innerInstructions": [{{"index": 2, "instructions": []}}]}},
                "transaction": {{"message": {{"accountKeys": {keys}, {header},
                  "instructions": [{}, {}, {}]}}}}}}"#,
            cb("Fj2Eoy"),
            cb("3tGNFMqHiozw"),
            ix(2)
        ),
        // v0: 1 Compute Budget + ProgA + ProgB.
        format!(
            r#"{{"version": 0, {meta},
                "transaction": {{"message": {{"accountKeys": {keys}, {header},
                  "instructions": [{}, {}, {}]}}}}}}"#,
            cb("TB9fVq"),
            ix(2),
            ix(3)
        ),
        // v1: Compute Budget present but config-ignored shape + ProgB.
        format!(
            r#"{{"version": 1, {meta},
                "transaction": {{"message": {{"accountKeys": {keys}, {header},
                  "transactionConfig": {{"computeUnitLimit": 1000}},
                  "instructions": [{}, {}]}}}}}}"#,
            cb("7YXqDh"),
            ix(3)
        ),
        // legacy: unknown program index, undecodable + unknown-tag +
        // tag-0 Compute Budget data, and a parsed Compute Budget ix.
        format!(
            r#"{{"version": "legacy", {meta},
                "transaction": {{"message": {{"accountKeys": {keys}, {header},
                  "instructions": [
                    {{"programIdIndex": 99, "accounts": [], "data": "3B"}},
                    {},
                    {},
                    {},
                    {{"programId": "{COMPUTE_BUDGET}",
                      "program": "compute-budget",
                      "parsed": {{"type": "setComputeUnitPrice"}},
                      "accounts": []}}
                  ]}}}}}}"#,
            cb("0"),
            cb("21tnUHV"),
            cb("11111")
        ),
    ];
    let report = census(&txs.join(","));

    assert_eq!(report.compute_budget_txs, 4);
    assert_eq!(report.compute_budget_instructions, 8);
    assert_eq!(report.compute_budget_v1_txs, 1);
    assert_eq!(
        report.compute_budget_variant_instructions,
        vec![
            ("request-heap-frame".to_string(), 1),
            ("set-compute-unit-limit".to_string(), 1),
            ("set-compute-unit-price".to_string(), 2),
            ("set-loaded-accounts-data-size-limit".to_string(), 1),
            ("unknown-tag".to_string(), 2),
            ("undecodable-data".to_string(), 1),
        ]
    );
    assert_eq!(report.distinct_programs, 3);
    assert_eq!(
        report.top_programs,
        vec![
            ProgramFrequency {
                program: COMPUTE_BUDGET.to_string(),
                tx_count: 4,
                instruction_count: 8,
            },
            // Tie on tx and instruction counts: program ascending.
            ProgramFrequency {
                program: "ProgA".to_string(),
                tx_count: 2,
                instruction_count: 2,
            },
            ProgramFrequency {
                program: "ProgB".to_string(),
                tx_count: 2,
                instruction_count: 2,
            },
        ]
    );
    assert_eq!(report.unknown_program_instructions, 1);
    assert_eq!(report.program_unknown_txs, 1);
    assert_eq!(report.txs_with_inner_instructions, 1);
}

/// SYNTHETIC: sponsored/gasless fee shapes and their unknowns.
/// Sponsored shape = fee payer in no non-Compute-Budget instruction
/// accounts, positive fee, payer balance down by exactly the fee.
#[test]
fn sponsored_and_gasless_fee_shapes() {
    let keys = format!(r#"["Payer", "{COMPUTE_BUDGET}", "Prog", "Other"]"#);
    let header = r#""header": {"numRequiredSignatures": 1,
        "numReadonlySignedAccounts": 0, "numReadonlyUnsignedAccounts": 3}"#;
    let prog_ix = |accounts: &str| {
        format!(r#"{{"programIdIndex": 2, "accounts": [{accounts}], "data": "3B"}}"#)
    };
    let tx = |meta: &str, instructions: &str| {
        format!(
            r#"{{"version": 0, "meta": {meta},
                "transaction": {{"message": {{"accountKeys": {keys}, {header},
                  "instructions": [{instructions}]}}}}}}"#
        )
    };
    let paid_meta = |pre: u64, post: u64| {
        format!(
            r#"{{"fee": 5000, "preBalances": [{pre}], "postBalances": [{post}],
                "loadedAddresses": {{"writable": [], "readonly": []}}}}"#
        )
    };
    let txs = [
        // Sponsored shape: payer absent from instruction accounts,
        // balance down by exactly the fee.
        tx(&paid_meta(100_000, 95_000), &prog_ix("3")),
        // Fee-payer-only but balance fell by more than the fee:
        // payer-only, not the sponsored shape.
        tx(&paid_meta(100_000, 90_000), &prog_ix("3")),
        // Payer participates: neither shape.
        tx(&paid_meta(100_000, 95_000), &prog_ix("0, 3")),
        // Zero fee (gasless shape), payer participates.
        tx(
            r#"{"fee": 0, "preBalances": [100000], "postBalances": [100000],
                "loadedAddresses": {"writable": [], "readonly": []}}"#,
            &prog_ix("0"),
        ),
        // Fee-payer-only but no fee/balances reported: payer-only
        // known, sponsored shape unknown.
        tx(
            r#"{"loadedAddresses": {"writable": [], "readonly": []}}"#,
            &prog_ix("3"),
        ),
        // Payer listed only in a Compute Budget instruction's
        // accounts: still fee-payer-only, sponsored shape holds.
        tx(
            &paid_meta(100_000, 95_000),
            &format!(
                r#"{{"programIdIndex": 1, "accounts": [0], "data": "Fj2Eoy"}}, {}"#,
                prog_ix("3")
            ),
        ),
    ];
    // One more tx with no instructions array at all: program and fee
    // shapes unknown, never counted as absent shapes.
    let no_instructions = format!(
        r#"{{"version": 0, "meta": {},
            "transaction": {{"message": {{"accountKeys": {keys}, {header}}}}}}}"#,
        paid_meta(100_000, 95_000)
    );
    let report = census(&format!("{},{}", txs.join(","), no_instructions));

    assert_eq!(report.txs_sampled, 7);
    assert_eq!(report.fee_reported_txs, 6);
    assert_eq!(report.zero_fee_txs, 1);
    assert_eq!(report.fee_payer_only_txs, 4);
    assert_eq!(report.sponsored_shape_txs, 2);
    assert_eq!(report.fee_shape_unknown_txs, 2);
    assert_eq!(report.program_unknown_txs, 1);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("consistent with sponsored payment, not proof")),
        "sponsored-shape honesty note present: {:?}",
        report.notes
    );
}

/// SYNTHETIC: loaded addresses whose preceding segments are missing
/// must not be resolved at shifted indices. A program index into the
/// loaded range is unknown, never the wrong account.
#[test]
fn unalignable_loaded_addresses_resolve_as_unknown() {
    // Static keys [Payer, Prog]; loadedAddresses reports only the
    // readonly segment, so index 2 (first loaded account) cannot be
    // aligned: it might be a loaded-writable account we never saw.
    let report = census(
        r#"{"version": 0,
            "meta": {"fee": 5000, "preBalances": [100000],
                     "postBalances": [95000],
                     "loadedAddresses": {"readonly": ["LoadedProg"]}},
            "transaction": {"message": {
              "accountKeys": ["Payer", "Prog"],
              "header": {"numRequiredSignatures": 1,
                         "numReadonlySignedAccounts": 0,
                         "numReadonlyUnsignedAccounts": 1},
              "instructions": [
                {"programIdIndex": 2, "accounts": [], "data": "3B"},
                {"programIdIndex": 1, "accounts": [0], "data": "3B"}
              ]}}}"#,
    );
    assert_eq!(report.unknown_program_instructions, 1);
    assert_eq!(report.program_unknown_txs, 1);
    assert_eq!(report.distinct_programs, 1);
    assert_eq!(report.top_programs[0].program, "Prog");
}

/// SYNTHETIC: an empty block reports zero shapes because there is
/// nothing to measure, with the invariants still holding.
#[test]
fn empty_block_shapes_are_zero() {
    let report = census_offline(r#"{"transactions": []}"#).expect("empty block parses");
    assert_shape_invariants(&report);
    assert_eq!(report.v1_txs, 0);
    assert!(report.v1_config_mask_usage.is_empty());
    assert_eq!(report.compute_budget_txs, 0);
    assert!(report.compute_budget_variant_instructions.is_empty());
    assert_eq!(report.distinct_programs, 0);
    assert!(report.top_programs.is_empty());
    assert_eq!(report.fee_reported_txs, 0);
    assert_eq!(report.zero_fee_txs, 0);
    assert_eq!(report.sponsored_shape_txs, 0);
}
