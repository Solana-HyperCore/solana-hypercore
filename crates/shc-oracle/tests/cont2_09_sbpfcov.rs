//! Honest sBPF pipeline coverage/accounting.
//!
//! Covers the gaps where coverage could be over- or under-counted:
//! a stale fetch shadowing a refetch, program/programdata paired
//! across clusters, one cluster's cached ELF covering another
//! cluster's replay gap, same-ELF redeploy metadata going stale,
//! final account data/owner not being compared, execution refusals
//! vanishing from the denominator, matched-but-partially-compared
//! runs, and fetch-plan incidence counts. All synthetic, offline;
//! a matched verdict is a compared local proof for one instruction
//! under the `sbpf_devnet` model, never chain equivalence.

use std::collections::BTreeMap;

use shc_core::hash::{sha256, to_hex};
use shc_core::sbpf::encode_raw;
use shc_oracle::block_replay::{
    BlockReplayReport, BlockReplayVerdict, ReplayStateSource, RootComparison,
};
use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    BPF_LOADER_UPGRADEABLE_ID,
};
use shc_oracle::sbpf_devnet::{
    DivergenceLedger, ElfSummary, ExecutionOutcome, ExecutionReport, HarnessAccount, Invocation,
    MAX_LEDGER_ERROR_KEYS, Verdict,
};
use shc_oracle::sbpf_pipeline::{
    CacheError, ComparedExpectation, ElfResolveError, ExecuteCachedError, InsertOutcome,
    PipeCoverage, ProgramElfCache, execute_cached, execute_cached_in_cluster, extract_program_elf,
    fetch_plan_from_replay,
};

const PROG: [u8; 32] = [9; 32];
const PDATA: [u8; 32] = [11; 32];
const ALICE: [u8; 32] = [1; 32];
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

fn exit_zero_elf() -> Vec<u8> {
    make_elf(&[encode_raw(0x95, 0, 0, 0, 0)])
}

fn exit_seven_elf() -> Vec<u8> {
    make_elf(&[encode_raw(0xb7, 0, 0, 0, 7), encode_raw(0x95, 0, 0, 0, 0)])
}

/// Writes 0xAB over the first data byte of account 0 (data starts
/// at input offset 8 + 88 = 96), then exits 0.
fn write_data_elf() -> Vec<u8> {
    make_elf(&[
        encode_raw(0xb7, 0, 0, 0, 0xab), // mov r0, 0xab
        encode_raw(0x73, 1, 0, 96, 0),   // stxb [r1+96], r0
        encode_raw(0xb7, 0, 0, 0, 0),    // mov r0, 0
        encode_raw(0x95, 0, 0, 0, 0),    // exit
    ])
}

fn snapshot(executable: bool, data: Vec<u8>) -> AccountSnapshot {
    AccountSnapshot {
        lamports: 1_000_000,
        owner: BPF_LOADER_UPGRADEABLE_ID,
        executable,
        rent_epoch: None,
        space: None,
        data,
    }
}

fn fetch(cluster: &str, context_slot: Option<u64>, accounts: Vec<AccountSlot>) -> AccountFetch {
    let found = accounts.iter().filter(|s| s.exists()).count();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://example.invalid".to_string(),
            cluster: cluster.to_string(),
            fetched_at_label: "cont2-09-test".to_string(),
            method: AccountRpcMethod::GetMultipleAccounts,
            context_slot,
            api_version: None,
            requested_count: accounts.len(),
            found_count: found,
            missing_count: accounts.len() - found,
            total_data_bytes: accounts
                .iter()
                .filter_map(|s| s.account.as_ref())
                .map(|a| a.data.len())
                .sum(),
            notes: Vec::new(),
        },
        accounts,
    }
}

fn program_slot() -> AccountSlot {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&PDATA);
    AccountSlot {
        pubkey: PROG,
        account: Some(snapshot(true, data)),
    }
}

fn programdata_slot(deploy_slot: u64, elf: &[u8]) -> AccountSlot {
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(&deploy_slot.to_le_bytes());
    data.push(0);
    data.extend_from_slice(&[0u8; 32]);
    assert_eq!(data.len(), 45);
    data.extend_from_slice(elf);
    AccountSlot {
        pubkey: PDATA,
        account: Some(snapshot(false, data)),
    }
}

fn full_fetch(cluster: &str, context_slot: u64, deploy_slot: u64, elf: &[u8]) -> AccountFetch {
    fetch(
        cluster,
        Some(context_slot),
        vec![program_slot(), programdata_slot(deploy_slot, elf)],
    )
}

fn replay_report(
    cluster: &str,
    counts: BTreeMap<String, usize>,
    uncovered: usize,
) -> BlockReplayReport {
    BlockReplayReport {
        bundle_name: "cont2-09".to_string(),
        cluster: cluster.to_string(),
        provenance: "synthetic".to_string(),
        slot: 500,
        state_source: ReplayStateSource::SyntheticLabelled,
        total: uncovered,
        covered: 0,
        uncovered,
        reason_counts: BTreeMap::new(),
        primary_reason_counts: BTreeMap::new(),
        uncovered_by_version: BTreeMap::new(),
        missing_lookup_table_counts: BTreeMap::new(),
        version_counts: BTreeMap::new(),
        covered_by_version: BTreeMap::new(),
        uncovered_program_counts: counts,
        transfer_only_covered: 0,
        covered_after_uncovered: 0,
        compared: 0,
        matched_txs: 0,
        diverged_txs: 0,
        not_compared: uncovered,
        not_compared_uncovered: uncovered,
        not_compared_missing_expected: 0,
        not_compared_incomplete_state: 0,
        cu_not_compared_txs: 0,
        cu_compared_txs: 0,
        cu_matched_txs: 0,
        cu_diverged_txs: 0,
        cu_not_recorded_txs: 0,
        divergences: Vec::new(),
        actual_state_root: [0; 32],
        root_comparison: RootComparison::NotPinned,
        balance_checks: Vec::new(),
        balance_divergences: 0,
        entries: Vec::new(),
        final_balances: BTreeMap::new(),
        warnings: Vec::new(),
        verdict: BlockReplayVerdict::NothingCompared,
    }
}

#[test]
fn later_refetch_supersedes_missing_and_stale_elf() {
    // First observation: program missing. Refetch: present.
    let missing = fetch(
        "devnet",
        Some(500),
        vec![AccountSlot {
            pubkey: PROG,
            account: None,
        }],
    );
    let present = full_fetch("devnet", 501, 480, &exit_zero_elf());
    let program = extract_program_elf(&[&missing, &present], &PROG).unwrap();
    assert_eq!(program.deploy_slot, Some(480));

    // Upgrade between fetches: the later programdata observation
    // is the current ELF, not the stale first one.
    let before = full_fetch("devnet", 500, 480, &exit_zero_elf());
    let after = full_fetch("devnet", 501, 490, &exit_seven_elf());
    let program = extract_program_elf(&[&before, &after], &PROG).unwrap();
    assert_eq!(program.deploy_slot, Some(490));
    assert_eq!(program.elf_sha256, sha256(&exit_seven_elf()));
}

#[test]
fn cross_cluster_programdata_pairing_refused() {
    let program = fetch("devnet", Some(500), vec![program_slot()]);
    let pd = fetch(
        "mainnet-beta",
        Some(500),
        vec![programdata_slot(480, &exit_zero_elf())],
    );
    let err = extract_program_elf(&[&program, &pd], &PROG).unwrap_err();
    assert_eq!(err.kind(), "cluster-mismatch");
    assert!(matches!(
        err,
        ElfResolveError::ClusterMismatch { ref program_cluster, ref programdata_cluster, .. }
        if program_cluster == "devnet" && programdata_cluster == "mainnet-beta"
    ));
}

#[test]
fn same_elf_newer_deploy_refresh_blocks_intermediate_stale() {
    let mut cache = ProgramElfCache::default();
    let v1 =
        extract_program_elf(&[&full_fetch("devnet", 500, 480, &exit_zero_elf())], &PROG).unwrap();
    assert_eq!(cache.insert(v1).unwrap(), InsertOutcome::Inserted);

    // Same bytes redeployed at 490: binding refreshes.
    let same =
        extract_program_elf(&[&full_fetch("devnet", 501, 490, &exit_zero_elf())], &PROG).unwrap();
    assert_eq!(
        cache.insert(same).unwrap(),
        InsertOutcome::RefreshedNewerDeploySameElf {
            old_deploy_slot: 480,
            new_deploy_slot: 490,
        }
    );
    assert_eq!(cache.get(&PROG).unwrap().deploy_slot, Some(490));

    // A different ELF from the intermediate deploy 485 is stale
    // against the refreshed binding, not "newer than 480".
    let intermediate =
        extract_program_elf(&[&full_fetch("devnet", 502, 485, &exit_seven_elf())], &PROG).unwrap();
    assert_eq!(
        cache.insert(intermediate).unwrap_err(),
        CacheError::StaleDeploy {
            program_id: PROG,
            cached_deploy_slot: 490,
            incoming_deploy_slot: 485,
        }
    );
}

#[test]
fn cache_is_per_cluster_and_fetch_plan_is_cluster_aware() {
    let mut cache = ProgramElfCache::default();
    let devnet =
        extract_program_elf(&[&full_fetch("devnet", 500, 480, &exit_zero_elf())], &PROG).unwrap();
    let mainnet = extract_program_elf(
        &[&full_fetch("mainnet-beta", 900, 870, &exit_seven_elf())],
        &PROG,
    )
    .unwrap();
    // Same program id, two clusters: neither replaces the other,
    // even though mainnet's deploy slot is numerically newer.
    assert_eq!(cache.insert(devnet).unwrap(), InsertOutcome::Inserted);
    assert_eq!(cache.insert(mainnet).unwrap(), InsertOutcome::Inserted);
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.program_ids(), vec![PROG]);
    assert_eq!(cache.clusters_for(&PROG), vec!["devnet", "mainnet-beta"]);
    assert!(cache.get(&PROG).is_none(), "ambiguous across clusters");
    assert_eq!(
        cache.get_in_cluster("devnet", &PROG).unwrap().elf_sha256,
        sha256(&exit_zero_elf())
    );

    // A devnet replay gap is covered only by the devnet ELF; a
    // testnet gap is not covered by either.
    let mut counts = BTreeMap::new();
    counts.insert(to_hex(&PROG), 7usize);
    let plan = fetch_plan_from_replay(&replay_report("devnet", counts.clone(), 7), &cache);
    assert_eq!(plan.already_cached, vec![(PROG, 7)]);
    assert!(plan.to_fetch.is_empty());
    let plan = fetch_plan_from_replay(&replay_report("testnet", counts, 7), &cache);
    assert!(plan.already_cached.is_empty());
    assert_eq!(plan.to_fetch, vec![(PROG, 7)]);

    // Execution without a cluster is refused as ambiguous; naming
    // the cluster runs that cluster's ELF.
    let inv = || Invocation::new(PROG, vec![], vec![]);
    let expect = ComparedExpectation {
        outcome_kind: Some("exited_zero"),
        return_value: Some(0),
        ..ComparedExpectation::default()
    };
    let err = execute_cached(&cache, &PROG, inv(), &expect).unwrap_err();
    assert_eq!(err.kind(), "ambiguous-cluster");
    assert!(matches!(err, ExecuteCachedError::AmbiguousCluster { .. }));
    let run = execute_cached_in_cluster(&cache, "devnet", &PROG, inv(), &expect).unwrap();
    assert_eq!(run.cluster, "devnet");
    assert_eq!(run.proof.verdict, Verdict::Matched);
    // The mainnet ELF exits 7, so the same expectation diverges
    // there — proof the two ELFs were not conflated.
    let run = execute_cached_in_cluster(&cache, "mainnet-beta", &PROG, inv(), &expect).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Diverged);
}

#[test]
fn fetch_plan_counts_incidences_and_unparseable_share() {
    let cache = ProgramElfCache::default();
    let mut counts = BTreeMap::new();
    counts.insert(to_hex(&PROG), 40usize);
    counts.insert(to_hex(&[12; 32]), 40usize);
    counts.insert("not-hex".to_string(), 3usize);
    // 45 uncovered txs, 83 program-tx incidences (multi-program
    // txs counted once per program): the two numbers must both
    // be reported and never conflated.
    let plan = fetch_plan_from_replay(&replay_report("devnet", counts, 45), &cache);
    assert_eq!(plan.uncovered_transactions, 45);
    assert_eq!(plan.to_fetch_program_tx_count, 80);
    assert_eq!(plan.already_cached_program_tx_count, 0);
    assert_eq!(plan.unparseable_program_tx_count, 3);
    assert_eq!(
        plan.unparseable_program_counts,
        vec![("not-hex".to_string(), 3)]
    );
    assert_eq!(plan.total_program_tx_count, 83);
}

#[test]
fn final_data_hash_and_owner_are_compared() {
    let mut cache = ProgramElfCache::default();
    let program =
        extract_program_elf(&[&full_fetch("devnet", 500, 480, &write_data_elf())], &PROG).unwrap();
    cache.insert(program).unwrap();

    // Alice is owned by the program, so the data write is legal.
    let alice = HarnessAccount::new(ALICE, PROG, 1_000_000, vec![0; 4]);
    let inv = || Invocation::new(PROG, vec![alice.clone()], vec![]);

    let mut expect = ComparedExpectation {
        outcome_kind: Some("exited_zero"),
        ..ComparedExpectation::default()
    };
    expect
        .final_data_sha256
        .insert(ALICE, sha256(&[0xab, 0, 0, 0]));
    expect.final_owner.insert(ALICE, PROG);
    let run = execute_cached(&cache, &PROG, inv(), &expect).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Matched, "{:?}", run.proof);
    assert_eq!(
        run.report.account_diffs[0].data_after_sha256,
        sha256(&[0xab, 0, 0, 0])
    );
    assert_eq!(run.report.account_diffs[0].owner_after, PROG);
    assert!(
        run.proof
            .compared
            .iter()
            .any(|f| f.starts_with("final_data_sha256:"))
    );

    // Wrong expected final data: diverged, with both hashes named.
    let mut wrong = ComparedExpectation::default();
    wrong.final_data_sha256.insert(ALICE, sha256(&[0; 4]));
    let run = execute_cached(&cache, &PROG, inv(), &wrong).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Diverged);
    assert!(run.proof.divergences[0].contains("final_data_sha256"));

    // Expected final state for an account that was not invoked:
    // not-compared, never matched.
    let mut absent = ComparedExpectation::default();
    absent.final_data_sha256.insert([77; 32], sha256(&[]));
    absent.final_owner.insert([77; 32], PROG);
    let run = execute_cached(&cache, &PROG, inv(), &absent).unwrap();
    assert_eq!(run.proof.verdict, Verdict::NotCompared);
    assert_eq!(run.proof.not_compared.len(), 2);
}

#[test]
fn pipe_coverage_counts_refusals_and_partial_matches() {
    let mut cache = ProgramElfCache::new(1, 1_000_000);
    let fetched = full_fetch("devnet", 500, 480, &exit_zero_elf());
    let mut coverage = PipeCoverage::default();

    // Ingest PROG twice (insert + already-same), then a second
    // program that the full cache refuses, then an unfetched one.
    let outcomes = cache.ingest(&[&fetched], &[PROG, PROG, [12; 32], [99; 32]]);
    coverage.record_ingest(&outcomes);
    assert_eq!(coverage.requested, 4);
    assert_eq!(coverage.cached, 2);
    assert_eq!(coverage.cached_inserted, 1);
    assert_eq!(coverage.cached_already_same, 1);
    // [12;32] was never fetched, so it is unresolved, not refused.
    assert_eq!(coverage.cache_refused, 0);
    assert_eq!(coverage.unresolved_by_kind["not-fetched"], 2);

    // Cache-refused accounting: direct insert past the cap.
    let mut other = extract_program_elf(&[&fetched], &PROG).unwrap();
    other.program_id = [12; 32];
    let refused = cache.insert(other).unwrap_err();
    assert_eq!(refused.kind(), "cache-full-programs");

    // One fully compared match, one matched-with-not-compared
    // (recorded CU), one refusal that must stay in the denominator.
    let inv = || Invocation::new(PROG, vec![], vec![]);
    let full = ComparedExpectation {
        outcome_kind: Some("exited_zero"),
        return_value: Some(0),
        ..ComparedExpectation::default()
    };
    coverage.record_execute_result(&execute_cached(&cache, &PROG, inv(), &full));
    let with_cu = ComparedExpectation {
        outcome_kind: Some("exited_zero"),
        recorded_cu: Some(123),
        ..ComparedExpectation::default()
    };
    coverage.record_execute_result(&execute_cached(&cache, &PROG, inv(), &with_cu));
    coverage.record_execute_result(&execute_cached(&cache, &[55; 32], inv(), &full));

    assert_eq!(coverage.execute_attempted(), 3);
    assert_eq!(coverage.executed, 2);
    assert_eq!(coverage.matched, 2);
    assert_eq!(coverage.matched_with_not_compared, 1);
    assert_eq!(coverage.execute_refused, 1);
    assert_eq!(coverage.execute_refused_by_kind["cache-miss"], 1);
    assert_eq!(coverage.compared_fields, 3);
    assert_eq!(coverage.not_compared_fields, 1);
    assert_eq!(coverage.divergence_fields, 0);
    assert!(coverage.invariant_holds(), "{}", coverage.summary_line());
    println!("{}", coverage.summary_line());
}

#[test]
fn divergence_ledger_error_accounting_and_cap() {
    let report = |error: String| ExecutionReport {
        elf: ElfSummary {
            len: 0,
            sha256_hex: to_hex(&sha256(&[])),
            info: None,
            static_syscalls: BTreeMap::new(),
            unknown_static_syscalls: Vec::new(),
        },
        program_id: PROG,
        input_len: 0,
        outcome: ExecutionOutcome::GuestError { error },
        compute_used: Some(1),
        compute_limit: 200_000,
        instructions_executed: Some(1),
        logs: Vec::new(),
        syscalls_attempted: BTreeMap::new(),
        syscalls_denied: BTreeMap::new(),
        return_data: None,
        account_diffs: Vec::new(),
        verdict: Verdict::NotCompared,
    };

    let mut ledger = DivergenceLedger::default();
    ledger.record(&report("boom".to_string()));
    ledger.record(&report("boom".to_string()));
    assert_eq!(ledger.error_counts["boom"], 2);
    assert!(ledger.invariant_holds());

    // More distinct errors than the key cap: the map stays within
    // the cap (overflow bucket included), every error is still
    // counted exactly once, and the overflow is flagged rather
    // than the invariant silently passing.
    let mut ledger = DivergenceLedger::default();
    for i in 0..(MAX_LEDGER_ERROR_KEYS + 40) {
        ledger.record(&report(format!("error-{i}")));
    }
    assert!(ledger.error_counts.len() <= MAX_LEDGER_ERROR_KEYS);
    assert_eq!(
        ledger.error_counts.values().sum::<usize>(),
        MAX_LEDGER_ERROR_KEYS + 40
    );
    assert!(ledger.overflowed);
    assert!(!ledger.invariant_holds());
}
