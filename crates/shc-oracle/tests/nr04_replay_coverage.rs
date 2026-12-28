//! Block-replay coverage: custom-program transactions routed
//! toward the existing sBPF public APIs, exact seam per uncovered
//! transaction, same saved samples recounted.
//!
//! Honest interim result on the saved samples, stated plainly:
//! flip count is 0, because no program+programdata accounts were
//! fetched for them — every custom transaction fails closed
//! `program-unresolved:...:not-fetched` (or accounts-unresolved),
//! and the fetch plan names the exact gap. With a slot-proven
//! cached ELF (or fetches) plus caller pre-state, routing through
//! `sbpf_pipeline::execute_replay_tx` does flip: Committed and
//! ProgramError count covered, Uncovered/ExecutionFailed stay
//! uncovered with the named kind. Covered is never matched here:
//! nothing is compared against the recorded outcome, and
//! covered-not-compared (incomplete state) stays not-compared.
//!
//! Samples are exactly the saved ones: nine Devnet
//! bundles (289 txs: covered 30, matched 2, diverged 0, uncovered
//! 259) and mainnet slot 482183926 (recorded aggregate 276:
//! covered 6, uncovered 270; only the first 10 wire txs saved).
//! If a future commit seam flips a saved transaction, these pins
//! must fail and be re-derived from a fresh recount.

use std::collections::BTreeMap;

use shc_core::hash::sha256;
use shc_core::sbpf::encode_raw;
use shc_core::system_program::{Account, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    PreState, PreStateSource, RecordedCoverageAggregate, ReplayNotCompared, ReplayOptions,
    ReplayTxVerdict, ReplayUncoveredKind, SbpfRouteSeam, coverage_cause_report,
    coverage_cause_report_from_recorded, replay_block, route_custom_programs_through_sbpf,
};
use shc_oracle::devnet_accounts::LoaderKind;
use shc_oracle::sbpf_pipeline::{ProgramElf, ProgramElfCache, SlotBinding};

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

fn saved_mainnet_ten() -> BlockBundle {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/real-block-sample.json"
    );
    let text = std::fs::read_to_string(path).expect("saved real-block sample fixture");
    assert!(text.contains("\"original_tx_count\": 276"));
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

#[test]
fn devnet_same_sample_recount_and_route_seams_flip_zero() {
    let corpus = saved_devnet_corpus();
    let options = ReplayOptions::default();
    let mut cache = ProgramElfCache::default();
    let (mut total, mut covered, mut matched, mut diverged, mut uncovered) = (0, 0, 0, 0, 0);
    let mut covered_not_compared = 0usize;
    let mut seam_counts: BTreeMap<SbpfRouteSeam, usize> = BTreeMap::new();
    let mut exact: BTreeMap<String, usize> = BTreeMap::new();
    let mut custom = 0usize;
    let mut fetch_to_fetch_incidences = 0usize;
    let mut fetch_already_cached = 0usize;
    for bundle in &corpus {
        let report = replay_block(bundle, &options);
        total += report.total;
        covered += report.covered;
        matched += report.matched_txs;
        diverged += report.diverged_txs;
        uncovered += report.uncovered;
        covered_not_compared += report.not_compared_incomplete_state;
        // Covered-not-matched is never matched, entry by entry.
        for entry in &report.entries {
            if entry.executed_after_uncovered {
                assert_eq!(
                    entry.verdict,
                    ReplayTxVerdict::NotCompared(ReplayNotCompared::IncompleteState),
                    "slot {} tx {}",
                    report.slot,
                    entry.index
                );
            }
        }
        let route = route_custom_programs_through_sbpf(bundle, &options, &mut cache, &[]);
        assert!(route.reconciles(), "{route:?}");
        assert_eq!(
            (route.total, route.covered_before, route.uncovered_before),
            (report.total, report.covered, report.uncovered)
        );
        assert_eq!((route.flipped_txs, route.matched_txs), (0, 0));
        assert_eq!(route.attempted_txs, 0);
        custom += route.custom_program_txs;
        fetch_to_fetch_incidences += route.fetch_plan.to_fetch_program_tx_count;
        fetch_already_cached += route.fetch_plan.already_cached_program_tx_count;
        for (seam, count) in route.seam_counts {
            *seam_counts.entry(seam).or_insert(0) += count;
        }
        for (cause, count) in route.exact_seam_counts {
            *exact.entry(cause).or_insert(0) += count;
        }
    }
    eprintln!("NR04 devnet seams: {seam_counts:?}");
    let mut ranked: Vec<_> = exact.iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    eprintln!(
        "NR04 devnet exact seams head: {:?}",
        &ranked[..7.min(ranked.len())]
    );
    eprintln!("NR04 devnet exact distinct: {}", exact.len());

    assert_eq!(
        (total, covered, matched, diverged, uncovered),
        (289, 30, 2, 0, 259)
    );
    assert_eq!(covered_not_compared, 28);
    assert_eq!(custom, 258);
    // No fetched program+programdata accounts, empty cache: the
    // 4 lookup-missing txs cannot even name their accounts; the
    // other 254 custom txs fail closed program-unresolved
    // (named per program in exact seams); the 1 Memo-shape tx
    // has nothing to route. Flip = 0 on the saved samples.
    assert_eq!(
        seam_counts,
        BTreeMap::from([
            (SbpfRouteSeam::AccountsUnresolved, 4),
            (SbpfRouteSeam::ProgramUnresolved, 254),
            (SbpfRouteSeam::NotCustomProgram, 1),
        ])
    );
    assert_eq!(exact.values().sum::<usize>(), 259);
    // Exact fetch gap: nothing cached, so every uncovered-program
    // incidence (281 over 70 distinct programs) is to-fetch:
    // fetch each program account, then its programdata account.
    assert_eq!(fetch_already_cached, 0);
    assert_eq!(fetch_to_fetch_incidences, 281);
}

#[test]
fn mainnet_recorded_270_and_saved_ten_route_flip_zero() {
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
    let causes = coverage_cause_report_from_recorded(&recorded).expect("derivable");
    assert_eq!(
        (causes.total, causes.covered, causes.uncovered),
        (276, 6, 270)
    );
    assert!(causes.reconciles());

    let bundle = saved_mainnet_ten();
    let options = ReplayOptions::default();
    let report = replay_block(&bundle, &options);
    assert_eq!(
        (
            report.total,
            report.covered,
            report.matched_txs,
            report.uncovered
        ),
        (10, 0, 0, 10)
    );
    let route =
        route_custom_programs_through_sbpf(&bundle, &options, &mut ProgramElfCache::default(), &[]);
    eprintln!("NR04 mainnet-ten seams: {:?}", route.seam_counts);
    eprintln!("NR04 mainnet-ten exact: {:?}", route.ranked_exact_seams());
    assert!(route.reconciles());
    assert_eq!(route.custom_program_txs, 10);
    assert_eq!(
        (route.flipped_txs, route.matched_txs, route.attempted_txs),
        (0, 0, 0)
    );
    assert_eq!(route.seam_counts.values().sum::<usize>(), 10);
    let _ = coverage_cause_report(std::slice::from_ref(&report));
}

// Synthetic seam ladder

const PROG: [u8; 32] = [9; 32];
const ACCT: [u8; 32] = [7; 32];
const TEXT_VADDR: u64 = 0x1_0000_0000;

fn make_elf(text: &[[u8; 8]]) -> Vec<u8> {
    let phoff = 64usize;
    let text_off = phoff + 56;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&247u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    let p = phoff;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    b[p + 8..p + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
    b[p + 16..p + 24].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&(text_len as u64).to_le_bytes());
    b[p + 40..p + 48].copy_from_slice(&(text_len as u64).to_le_bytes());
    b[p + 48..p + 56].copy_from_slice(&8u64.to_le_bytes());
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    b
}

fn exit_elf(value: i64) -> Vec<u8> {
    if value == 0 {
        make_elf(&[encode_raw(0x95, 0, 0, 0, 0)])
    } else {
        make_elf(&[
            encode_raw(0xb7, 0, 0, 0, value as i32),
            encode_raw(0x95, 0, 0, 0, 0),
        ])
    }
}

fn cache_with(elf: Vec<u8>, observed_slot: u64) -> ProgramElfCache {
    let mut cache = ProgramElfCache::default();
    cache
        .insert(ProgramElf {
            program_id: PROG,
            loader: LoaderKind::Upgradeable,
            elf_sha256: sha256(&elf),
            elf,
            programdata_address: Some([11; 32]),
            deploy_slot: Some(100),
            upgrade_authority: None,
            slot_binding: SlotBinding::SameSlot(observed_slot),
            cluster: "devnet".to_string(),
        })
        .expect("insert synthetic ELF");
    cache
}

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn legacy_tx(
    payer: &([u8; 32], [u8; 32]),
    keys: &[[u8; 32]],
    readonly_unsigned: u8,
    instructions: Vec<CompiledInstruction>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: readonly_unsigned,
    };
    let message = encode_legacy_message(&header, keys, &[9; 32], &instructions);
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    encode_transaction(&[signature], &message)
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "nr04-synthetic".to_string(),
        cluster: "devnet".to_string(),
        provenance: "synthetic-example".to_string(),
        slot: 400,
        parent_slot: Some(399),
        blockhash: None,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    }
}

fn block_tx(wire_bytes: Vec<u8>) -> BlockTx {
    BlockTx {
        wire_bytes,
        expected: Some(TxOutcome {
            status: OutcomeStatus::Committed,
            fee_lamports: Some(5_000),
            compute_units: None,
        }),
    }
}

fn custom_bundle(payer: &([u8; 32], [u8; 32])) -> BlockBundle {
    bundle(vec![block_tx(legacy_tx(
        payer,
        &[payer.1, ACCT, PROG],
        1,
        vec![CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: vec![1, 2, 3],
        }],
    ))])
}

fn prestate(entries: &[([u8; 32], u64)]) -> ReplayOptions {
    ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "nr04-synthetic-prestate".to_string(),
            accounts: entries
                .iter()
                .map(|(id, lamports)| (*id, Account::system(*lamports)))
                .collect(),
        }),
        ..ReplayOptions::default()
    }
}

fn hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn synthetic_seam_ladder_flips_committed_and_program_error() {
    let payer = keypair(1);
    let bundle = custom_bundle(&payer);
    let full = prestate(&[(payer.1, 1_000_000), (ACCT, 500_000)]);

    // No fetched program+programdata, empty cache: fail closed.
    let route =
        route_custom_programs_through_sbpf(&bundle, &full, &mut ProgramElfCache::default(), &[]);
    assert!(route.reconciles());
    assert_eq!(
        route.entries[0].seam,
        Some(SbpfRouteSeam::ProgramUnresolved)
    );
    assert_eq!(
        route.entries[0].detail,
        format!("{}:not-fetched", hex(&PROG))
    );
    assert_eq!(route.fetch_plan.to_fetch_program_tx_count, 1);
    assert_eq!(route.fetch_plan.already_cached_program_tx_count, 0);

    // ELF cached but observed before the bundle slot.
    let route =
        route_custom_programs_through_sbpf(&bundle, &full, &mut cache_with(exit_elf(0), 300), &[]);
    assert_eq!(
        route.entries[0].seam,
        Some(SbpfRouteSeam::ElfUnprovenForSlot)
    );
    assert_eq!(
        route.entries[0].detail,
        format!("{}:observed-before-slot", hex(&PROG))
    );

    // Slot-proven ELF, no pre-state: synthetic funding not used.
    let mut cache = cache_with(exit_elf(0), 500);
    let route =
        route_custom_programs_through_sbpf(&bundle, &ReplayOptions::default(), &mut cache, &[]);
    assert_eq!(route.entries[0].seam, Some(SbpfRouteSeam::MissingPreState));
    assert_eq!(route.attempted_txs, 0);

    // Pre-state missing a routed account, named exactly.
    let route = route_custom_programs_through_sbpf(
        &bundle,
        &prestate(&[(payer.1, 1_000_000)]),
        &mut cache,
        &[],
    );
    assert_eq!(
        route.entries[0].seam,
        Some(SbpfRouteSeam::MissingPreStateAccount)
    );
    assert_eq!(route.entries[0].detail, hex(&ACCT));
    assert_eq!(route.flipped_txs, 0);

    // Nonzero exit = ProgramError = covered (flipped), fee kept,
    // effects rolled back. Covered, never matched.
    let route =
        route_custom_programs_through_sbpf(&bundle, &full, &mut cache_with(exit_elf(7), 500), &[]);
    assert!(route.reconciles());
    assert_eq!(route.entries[0].seam, None);
    assert_eq!(route.entries[0].outcome_kind, "program-error");
    assert!(route.entries[0].flipped);
    assert_eq!(
        (
            route.flipped_txs,
            route.program_error_txs,
            route.matched_txs
        ),
        (1, 1, 0)
    );
    assert_eq!((route.covered_after, route.uncovered_after), (1, 0));

    // Exit zero = Committed = covered. Base replay still counts
    // it uncovered; only the route report flips it, unmatched.
    let route = route_custom_programs_through_sbpf(&bundle, &full, &mut cache, &[]);
    assert!(route.reconciles());
    assert_eq!(route.entries[0].seam, None);
    assert_eq!(route.entries[0].outcome_kind, "committed");
    assert_eq!(route.entries[0].executed[0].outcome_kind, "committed");
    assert_eq!(
        (route.flipped_txs, route.committed_txs, route.matched_txs),
        (1, 1, 0)
    );
    let report = replay_block(&bundle, &full);
    assert_eq!(
        (
            report.covered,
            report.uncovered,
            report.matched_txs,
            report.not_compared
        ),
        (0, 1, 0, 1)
    );
}

#[test]
fn mixed_native_custom_routes_instruction_level_and_flips() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    // System transfer then custom program, one transaction.
    let mixed = bundle(vec![block_tx(legacy_tx(
        &payer,
        &[payer.1, destination, ACCT, SYSTEM_PROGRAM_ID, PROG],
        2,
        vec![
            CompiledInstruction {
                program_id_index: 3,
                account_indices: vec![0, 1],
                data: system_transfer_data(10_000),
            },
            CompiledInstruction {
                program_id_index: 4,
                account_indices: vec![0, 2],
                data: vec![1, 2, 3],
            },
        ],
    ))]);
    let options = prestate(&[(payer.1, 1_000_000), (ACCT, 500_000)]);
    let route = route_custom_programs_through_sbpf(
        &mixed,
        &options,
        &mut cache_with(exit_elf(0), 500),
        &[],
    );
    assert!(route.reconciles(), "{route:?}");
    assert_eq!(route.entries[0].outcome_kind, "committed");
    assert!(route.entries[0].flipped);
    assert_eq!(
        route.entries[0]
            .executed
            .iter()
            .map(|ix| ix.outcome_kind.as_str())
            .collect::<Vec<_>>(),
        vec!["native-committed", "committed"]
    );
    assert_eq!(route.matched_txs, 0);
}

#[test]
fn covered_after_unflipped_custom_stays_not_compared_never_matched() {
    let payer = keypair(1);
    let destination = keypair(2).1;
    let custom = custom_bundle(&payer).txs.into_iter().next().unwrap();
    let transfer = block_tx(legacy_tx(
        &payer,
        &[payer.1, destination, SYSTEM_PROGRAM_ID],
        1,
        vec![CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(10_000),
        }],
    ));
    let bundle = bundle(vec![custom, transfer]);
    let options = prestate(&[(payer.1, 1_000_000), (ACCT, 500_000)]);
    let report = replay_block(&bundle, &options);
    assert_eq!(
        (
            report.covered,
            report.uncovered,
            report.matched_txs,
            report.not_compared_incomplete_state
        ),
        (1, 1, 0, 1)
    );
    assert_eq!(
        report.entries[1].verdict,
        ReplayTxVerdict::NotCompared(ReplayNotCompared::IncompleteState)
    );
    // Even when the custom tx flips, routing compares nothing:
    // matched stays 0 and the flipped entry is after_uncovered
    // only if an earlier tx stayed uncovered (here it is first).
    let route = route_custom_programs_through_sbpf(
        &bundle,
        &options,
        &mut cache_with(exit_elf(0), 500),
        &[],
    );
    assert!(route.reconciles());
    assert_eq!((route.covered_before, route.uncovered_before), (1, 1));
    assert_eq!((route.flipped_txs, route.matched_txs), (1, 0));
    assert_eq!((route.covered_after, route.uncovered_after), (2, 0));
    assert!(!route.entries[0].after_uncovered);
}
