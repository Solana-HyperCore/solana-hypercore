//! CU parity against a reference sample.
//!
//! The reference is `fixtures/cu-reference/reference-cu.txt`: 822
//! saved-sample transactions with the `meta.computeUnitsConsumed`
//! their cluster recorded (provenance per source block is in the
//! fixture header: two mainnet blocks, nine saved devnet blocks
//! re-fetched read-only by `getBlock` and blockhash-matched to the
//! saved bundles, and the fresh devnet block). Previously the
//! compared reference sample was 0; these tests are the comparison.
//!
//! What they prove, and what they do not:
//! - Fixed-native charges (System/Compute Budget 150, loader-v3
//!   2,370, ed25519 precompile 0) match the reference exactly on
//!   every transaction composed only of them (49/49).
//! - The top-level accounting identity
//!   `reference = sum(top-level logged sBPF consumption)
//!              + fixed-native charges
//!              + top-level heap provisioning`
//!   holds for every committed, untruncated logged transaction
//!   (677/677). Failed transactions fall short by exactly the
//!   fixed-native charges of instructions after the failure point;
//!   truncated logs cannot reconcile and are counted, not hidden.
//! - They do **not** prove local sBPF execution parity: logged
//!   consumption is the cluster's number, not a local run's. Memo /
//!   Token / ATA consumption varies per instruction in the sample,
//!   so no fixed charge is claimed for them.

use std::collections::BTreeMap;

use shc_core::compute_budget::{
    BPF_LOADER_UPGRADEABLE_COMPUTE_UNITS, BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
    COMPUTE_BUDGET_PROGRAM_ID, ED25519_PRECOMPILE_PROGRAM_ID, PRECOMPILE_EXECUTION_COMPUTE_UNITS,
    SYSTEM_PROGRAM_ID, fixed_native_instruction_compute_units, instruction_compute_units,
    modelled_fixed_native_tx_cu, top_level_heap_provisioning_cost,
};

const REFERENCE: &str = include_str!("../../../fixtures/cu-reference/reference-cu.txt");

const SYSTEM_B58: &str = "11111111111111111111111111111111";
const COMPUTE_BUDGET_B58: &str = "ComputeBudget111111111111111111111111111111";
const LOADER_UPGRADEABLE_B58: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
const ED25519_B58: &str = "Ed25519SigVerify111111111111111111111111111";
const MEMO_B58: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const TOKEN_B58: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

struct Row {
    cluster: String,
    slot: u64,
    index: usize,
    err: bool,
    reference_cu: u64,
    heap_bytes: Option<u32>,
    top_log_consumed: Option<u64>,
    log_truncated: bool,
    programs_b58: Vec<String>,
    programs: Vec<[u8; 32]>,
}

/// Minimal base58 decode (fixture program ids only); panics on a
/// malformed fixture, which is the point of a fixture test.
fn base58_decode(text: &str) -> [u8; 32] {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = [0u8; 32];
    for ch in text.bytes() {
        let mut carry = ALPHABET
            .iter()
            .position(|&c| c == ch)
            .expect("fixture program id is base58") as u32;
        for byte in bytes.iter_mut().rev() {
            carry += 58 * u32::from(*byte);
            *byte = (carry % 256) as u8;
            carry /= 256;
        }
        assert_eq!(carry, 0, "fixture program id fits in 32 bytes");
    }
    bytes
}

fn rows() -> Vec<Row> {
    let mut out = Vec::new();
    for line in REFERENCE.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('|').collect();
        assert_eq!(f.len(), 11, "fixture row shape: {line}");
        let programs_b58: Vec<String> = f[10].split(',').map(str::to_string).collect();
        let programs = programs_b58.iter().map(|p| base58_decode(p)).collect();
        out.push(Row {
            cluster: f[0].to_string(),
            slot: f[1].parse().expect("slot"),
            index: f[2].parse().expect("tx index"),
            err: f[5] == "1",
            reference_cu: f[6].parse().expect("reference cu"),
            heap_bytes: (f[7] != "-").then(|| f[7].parse().expect("heap bytes")),
            top_log_consumed: (f[8] != "-").then(|| f[8].parse().expect("top log consumed")),
            log_truncated: f[9] == "1",
            programs_b58,
            programs,
        });
    }
    out
}

#[test]
fn reference_fixture_shape_and_provenance() {
    // Every source block is named in the header with its blockhash;
    // a fixture without provenance must not pass as reference data.
    assert_eq!(REFERENCE.matches("# source cluster=").count(), 12);
    for slot in [
        "482183926",
        "482170918",
        "533729155",
        "533729156",
        "533729157",
        "533907253",
        "533907254",
        "533907255",
        "533944950",
        "533944951",
        "533944952",
        "536787966",
    ] {
        assert!(REFERENCE.contains(&format!("slot={slot} ")), "slot {slot}");
    }
    let rows = rows();
    assert_eq!(rows.len(), 822);
    let mut per_block: BTreeMap<(String, u64), usize> = BTreeMap::new();
    for row in &rows {
        *per_block
            .entry((row.cluster.clone(), row.slot))
            .or_default() += 1;
    }
    assert_eq!(per_block[&("mainnet-beta".into(), 482_183_926)], 276);
    assert_eq!(per_block[&("mainnet-beta".into(), 482_170_918)], 246);
    assert_eq!(per_block.values().sum::<usize>(), 822);
    // 128 failed, 694 committed; every row carries a reference CU
    // (the previous state was 0 compared).
    assert_eq!(rows.iter().filter(|r| r.err).count(), 128);
    // Program-id byte constants match their base58 spellings, so the
    // byte-keyed charge table below is the table being tested.
    assert_eq!(base58_decode(SYSTEM_B58), SYSTEM_PROGRAM_ID);
    assert_eq!(base58_decode(COMPUTE_BUDGET_B58), COMPUTE_BUDGET_PROGRAM_ID);
    assert_eq!(
        base58_decode(LOADER_UPGRADEABLE_B58),
        BPF_LOADER_UPGRADEABLE_PROGRAM_ID
    );
    assert_eq!(base58_decode(ED25519_B58), ED25519_PRECOMPILE_PROGRAM_ID);
}

#[test]
fn fixed_native_subset_matches_reference_exactly() {
    let rows = rows();
    let mut fixed_txs = 0;
    let mut system_cb_txs = 0;
    let mut loader_single_txs = 0;
    for row in &rows {
        let Some(modelled) = modelled_fixed_native_tx_cu(row.programs.iter()) else {
            continue;
        };
        fixed_txs += 1;
        assert!(!row.err, "fixed-native subset is committed in sample");
        assert_eq!(
            modelled, row.reference_cu,
            "{} slot {} tx {}: modelled {modelled} != reference {}",
            row.cluster, row.slot, row.index, row.reference_cu
        );
        if row
            .programs_b58
            .iter()
            .all(|p| p == SYSTEM_B58 || p == COMPUTE_BUDGET_B58)
        {
            system_cb_txs += 1;
            assert_eq!(modelled, 150 * row.programs.len() as u64);
        }
        if row.programs_b58 == [LOADER_UPGRADEABLE_B58] {
            loader_single_txs += 1;
            assert_eq!(row.reference_cu, BPF_LOADER_UPGRADEABLE_COMPUTE_UNITS);
            assert_eq!(row.reference_cu, 2_370);
        }
    }
    // The parity table, pinned: 49 fixed-native transactions, all
    // exact; 26 of them System/Compute-Budget-only, 23 of them a
    // single loader-v3 instruction at exactly 2,370 CU. Previously
    // the loader charge existed as a constant but no model applied
    // it, so those 23 were unmodelled.
    assert_eq!(fixed_txs, 49);
    assert_eq!(system_cb_txs, 26);
    assert_eq!(loader_single_txs, 23);
    // The 150-only admission set is unchanged: widening it would
    // change existing callers' accounting (see compute_budget docs).
    assert_eq!(instruction_compute_units(&SYSTEM_PROGRAM_ID), Some(150));
    assert_eq!(
        instruction_compute_units(&BPF_LOADER_UPGRADEABLE_PROGRAM_ID),
        None
    );
    assert_eq!(
        fixed_native_instruction_compute_units(&BPF_LOADER_UPGRADEABLE_PROGRAM_ID),
        Some(2_370)
    );
    assert_eq!(
        fixed_native_instruction_compute_units(&ED25519_PRECOMPILE_PROGRAM_ID),
        Some(PRECOMPILE_EXECUTION_COMPUTE_UNITS)
    );
}

#[test]
fn top_level_accounting_identity_reconciles() {
    let rows = rows();
    let mut committed_exact = 0;
    let mut committed_heap = 0;
    let mut failed_at_identity = 0;
    let mut failed_shortfall: BTreeMap<i64, usize> = BTreeMap::new();
    let mut truncated = 0;
    let mut no_logs = 0;
    let mut ed25519_txs = 0;
    for row in &rows {
        if row.programs_b58.iter().any(|p| p == ED25519_B58) {
            ed25519_txs += 1;
        }
        let Some(top_log) = row.top_log_consumed else {
            no_logs += 1;
            continue;
        };
        // Fixed-native top-level charges; every other top-level
        // program's consumption is its logged frame consumption
        // (which already includes its CPI subtree).
        let fixed: u64 = row
            .programs
            .iter()
            .map(|p| fixed_native_instruction_compute_units(p).unwrap_or(0))
            .sum();
        let sbpf_frames = row
            .programs
            .iter()
            .filter(|p| fixed_native_instruction_compute_units(p).is_none())
            .count() as u64;
        let heap_term =
            top_level_heap_provisioning_cost(row.heap_bytes.unwrap_or(32 * 1024), sbpf_frames);
        let residual = row.reference_cu as i64 - top_log as i64 - fixed as i64;
        if row.log_truncated {
            truncated += 1;
            // Truncated logs under-report consumption; the residual
            // must be positive (missing log lines), never silently
            // absorbed into the model.
            assert!(residual > heap_term as i64, "truncated tx residual");
        } else if !row.err {
            assert_eq!(
                residual, heap_term as i64,
                "{} slot {} tx {}: residual {residual} != heap term {heap_term}",
                row.cluster, row.slot, row.index
            );
            committed_exact += 1;
            if heap_term > 0 {
                committed_heap += 1;
            }
        } else {
            // Failed: instructions after the failure point never
            // ran, so the reference is short by exactly their
            // fixed-native charges (150 each in this sample).
            let shortfall = residual - heap_term as i64;
            assert!(
                [0, -150, -300, -450].contains(&shortfall),
                "failed tx shortfall {shortfall}"
            );
            if shortfall == 0 {
                failed_at_identity += 1;
            } else {
                *failed_shortfall.entry(shortfall).or_default() += 1;
            }
        }
    }
    assert_eq!(no_logs, 11); // fresh-sample meta saved no logs
    assert_eq!(truncated, 6);
    // 677/677 committed untruncated logged transactions reconcile,
    // 8 of them only with the heap term (7 x 48 at 128 KiB x 2
    // frames, 1 x 56 at 256 KiB x 1 frame). Omitting heap
    // provisioning was the delta here.
    assert_eq!(committed_exact, 677);
    assert_eq!(committed_heap, 8);
    assert_eq!(failed_at_identity, 84);
    assert_eq!(failed_shortfall[&-150], 31);
    assert_eq!(failed_shortfall[&-300], 11);
    assert_eq!(failed_shortfall[&-450], 2);
    // Ed25519 precompile: 11 transactions reconcile above only
    // because its meter charge is 0; any positive charge breaks
    // the identity for all of them.
    assert_eq!(ed25519_txs, 11);
    assert_eq!(top_level_heap_provisioning_cost(128 * 1024, 2), 48);
    assert_eq!(top_level_heap_provisioning_cost(256 * 1024, 1), 56);
    assert_eq!(top_level_heap_provisioning_cost(32 * 1024, 5), 0);
}

#[test]
fn variable_and_absent_programs_stay_unmodelled() {
    let rows = rows();
    // Memo/Token residuals against fixed-native neighbours vary, so
    // a fixed charge would be a false claim; both stay `None`.
    for (program_b58, expected_txs) in [(MEMO_B58, 14), (TOKEN_B58, 6)] {
        let mut residuals = Vec::new();
        for row in &rows {
            let count = row
                .programs_b58
                .iter()
                .filter(|p| *p == program_b58)
                .count();
            if count == 0 {
                continue;
            }
            let others: Vec<&[u8; 32]> = row
                .programs
                .iter()
                .zip(&row.programs_b58)
                .filter(|(_, p)| *p != program_b58)
                .map(|(bytes, _)| bytes)
                .collect();
            if let Some(others_cu) = modelled_fixed_native_tx_cu(others) {
                residuals.push(row.reference_cu - others_cu);
            }
        }
        assert_eq!(residuals.len(), expected_txs, "{program_b58}");
        residuals.sort_unstable();
        residuals.dedup();
        assert!(
            residuals.len() > 1,
            "{program_b58} consumption is variable in sample: {residuals:?}"
        );
        assert_eq!(
            fixed_native_instruction_compute_units(&base58_decode(program_b58)),
            None
        );
    }
    // Vote/Stake/ALT/secp precompiles never occur in the sample:
    // their documented constants remain unproven, not promoted.
    for absent in [
        "Vote111111111111111111111111111111111111111",
        "Stake11111111111111111111111111111111111111",
        "AddressLookupTab1e1111111111111111111111111",
        "KeccakSecp256k11111111111111111111111111111",
        "Secp256r1SigVerify1111111111111111111111111",
    ] {
        assert_eq!(
            rows.iter()
                .flat_map(|r| &r.programs_b58)
                .filter(|p| *p == absent)
                .count(),
            0,
            "{absent} absent from reference sample"
        );
        assert_eq!(
            fixed_native_instruction_compute_units(&base58_decode(absent)),
            None
        );
    }
}
