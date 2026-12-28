//! sBPF pipeline coverage-accounting / comparison
//! honesty (`src/sbpf_pipeline.rs`).
//!
//! The holes closed here, each with a test that would previously
//! have over-claimed or silently dropped a count:
//! - a cached ELF deployed *after* a replay block (or observed
//!   before it, or paired at an unknown slot) counted as
//!   already-cached coverage for that block;
//! - zero-incidence report entries inflating fetch/cache lists;
//! - contradictory same-slot account observations silently
//!   resolved by picking one;
//! - impossible cache bindings (native/other owner, upgradeable
//!   without programdata/deploy slot) and same-ELF binding
//!   metadata changes with no newer observation;
//! - matched proofs under an unknown slot binding presented
//!   without that fact in the coverage totals;
//! - empty expectations, return data, and final data length not
//!   compared (or not-compared without a named reason).
//!
//! All synthetic and offline. A matched verdict is a compared
//! local proof for one instruction under the `sbpf_devnet`
//! model, never chain equivalence, and nothing here moves the
//! saved-bundle replay coverage count by itself.

use std::collections::BTreeMap;

use shc_core::hash::{sha256, to_hex};
use shc_core::sbpf::{SYSCALL_ABORT, SYSCALL_SOL_SET_RETURN_DATA, encode_raw};
use shc_oracle::block_replay::{
    BlockReplayReport, BlockReplayVerdict, ReplayStateSource, RootComparison,
};
use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    BPF_LOADER_UPGRADEABLE_ID, LoaderKind,
};
use shc_oracle::sbpf_devnet::{HarnessAccount, Invocation, Verdict};
use shc_oracle::sbpf_pipeline::{
    CacheError, ComparedExpectation, InsertOutcome, PipeCoverage, ProgramElf, ProgramElfCache,
    ReturnDataExpectation, SlotBinding, SlotProof, execute_cached, extract_program_elf,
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

/// Sets return data to the first 3 instruction-data bytes
/// (0 accounts: input = count(8) + ix_len(8) + ix data + program),
/// then exits 0.
fn set_return_data_elf() -> Vec<u8> {
    make_elf(&[
        encode_raw(0x07, 1, 0, 0, 16), // add64 r1, 16 -> ix data
        encode_raw(0xb7, 2, 0, 0, 3),  // mov r2, 3
        encode_raw(0x85, 0, 0, 0, SYSCALL_SOL_SET_RETURN_DATA as i32),
        encode_raw(0xb7, 0, 0, 0, 0), // mov r0, 0
        encode_raw(0x95, 0, 0, 0, 0), // exit
    ])
}

fn abort_elf() -> Vec<u8> {
    make_elf(&[
        encode_raw(0x85, 0, 0, 0, SYSCALL_ABORT as i32),
        encode_raw(0x95, 0, 0, 0, 0),
    ])
}

/// Hand-built cache binding (the shape `extract_program_elf`
/// produces), so slot provenance can be set exactly.
fn binding(
    program_id: [u8; 32],
    elf: Vec<u8>,
    deploy_slot: Option<u64>,
    slot_binding: SlotBinding,
) -> ProgramElf {
    ProgramElf {
        program_id,
        loader: LoaderKind::Upgradeable,
        elf_sha256: sha256(&elf),
        elf,
        programdata_address: Some(PDATA),
        deploy_slot,
        upgrade_authority: None,
        slot_binding,
        cluster: "devnet".to_string(),
    }
}

fn replay_report(counts: BTreeMap<String, usize>, uncovered: usize) -> BlockReplayReport {
    BlockReplayReport {
        bundle_name: "err4".to_string(),
        cluster: "devnet".to_string(),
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

// Fetch plan: proven-for-slot partition

#[test]
fn fetch_plan_only_proven_cached_counts_as_already_cached() {
    let elf = exit_zero_elf();
    let mut cache = ProgramElfCache::default();
    // Proven for slot 500: deployed 480, observed 500.
    cache
        .insert(binding(
            PROG,
            elf.clone(),
            Some(480),
            SlotBinding::SameSlot(500),
        ))
        .unwrap();
    // Deployed after the block: cannot cover it.
    cache
        .insert(binding(
            [10; 32],
            elf.clone(),
            Some(510),
            SlotBinding::SameSlot(520),
        ))
        .unwrap();
    // Observed before the block: an upgrade in between is possible.
    cache
        .insert(binding(
            [12; 32],
            elf.clone(),
            Some(480),
            SlotBinding::SameSlot(490),
        ))
        .unwrap();
    // Unknown pairing slot: no slot claim at all.
    cache
        .insert(binding(
            [13; 32],
            elf.clone(),
            Some(480),
            SlotBinding::Unknown,
        ))
        .unwrap();
    // Immutable direct loader observed at the block slot: proven.
    let mut direct = binding([16; 32], elf, None, SlotBinding::SameSlot(500));
    direct.loader = LoaderKind::BpfLoaderV2;
    direct.programdata_address = None;
    cache.insert(direct).unwrap();

    let mut counts = BTreeMap::new();
    counts.insert(to_hex(&PROG), 5usize);
    counts.insert(to_hex(&[10; 32]), 7usize);
    counts.insert(to_hex(&[12; 32]), 3usize);
    counts.insert(to_hex(&[13; 32]), 2usize);
    counts.insert(to_hex(&[16; 32]), 1usize);
    counts.insert(to_hex(&[14; 32]), 11usize); // not cached
    counts.insert(to_hex(&[15; 32]), 0usize); // zero incidence
    counts.insert("not-hex".to_string(), 4usize);
    counts.insert("also-not-hex".to_string(), 0usize);
    let plan = fetch_plan_from_replay(&replay_report(counts, 33), &cache);

    assert_eq!(plan.report_slot, 500);
    // Only the proven two are already-cached coverage.
    assert_eq!(plan.already_cached, vec![(PROG, 5), ([16; 32], 1)]);
    assert_eq!(plan.already_cached_program_tx_count, 6);
    // The other three cached ELFs are named unproven, with reasons,
    // and their incidences are not in the already-cached total.
    assert_eq!(
        plan.cached_unproven_for_slot,
        vec![
            ([10; 32], 7, "deploy-after-slot"),
            ([12; 32], 3, "observed-before-slot"),
            ([13; 32], 2, "unknown-slot-binding"),
        ]
    );
    assert_eq!(plan.cached_unproven_program_tx_count, 12);
    assert_eq!(plan.to_fetch, vec![([14; 32], 11)]);
    assert_eq!(plan.unparseable_program_tx_count, 4);
    assert_eq!(plan.zero_count_program_keys.len(), 2);
    assert_eq!(plan.total_program_tx_count, 33);
    assert!(plan.invariant_holds(), "{}", plan.summary_line());
    println!("{}", plan.summary_line());
}

#[test]
fn slot_proof_variants_are_exact() {
    let elf = exit_zero_elf();
    let proven = binding(PROG, elf.clone(), Some(500), SlotBinding::SameSlot(500));
    assert_eq!(proven.proof_for_slot(500), SlotProof::Proven);
    assert_eq!(
        proven.proof_for_slot(501),
        SlotProof::ObservedBeforeSlot {
            observed_slot: 500,
            slot: 501
        }
    );
    let missing_deploy = binding(PROG, elf.clone(), None, SlotBinding::SameSlot(500));
    assert_eq!(
        missing_deploy.proof_for_slot(500),
        SlotProof::MissingDeploySlot
    );
    let mut native = binding(PROG, elf, Some(480), SlotBinding::SameSlot(500));
    native.loader = LoaderKind::Native;
    assert_eq!(native.proof_for_slot(500), SlotProof::UnsupportedLoader);
    assert_eq!(SlotProof::Proven.kind(), "proven-for-slot");
}

// Ambiguous observations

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

fn fetch(context_slot: u64, accounts: Vec<AccountSlot>) -> AccountFetch {
    let found = accounts.iter().filter(|s| s.exists()).count();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://example.invalid".to_string(),
            cluster: "devnet".to_string(),
            fetched_at_label: "err4-test".to_string(),
            method: AccountRpcMethod::GetMultipleAccounts,
            context_slot: Some(context_slot),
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
    data.extend_from_slice(elf);
    AccountSlot {
        pubkey: PDATA,
        account: Some(snapshot(false, data)),
    }
}

#[test]
fn contradictory_same_slot_observations_are_refused_not_picked() {
    let elf = exit_zero_elf();
    // Duplicate programdata slots inside one fetch disagree.
    let dup = fetch(
        500,
        vec![
            program_slot(),
            programdata_slot(480, &elf),
            programdata_slot(481, &elf),
        ],
    );
    let err = extract_program_elf(&[&dup], &PROG).unwrap_err();
    assert_eq!(err.kind(), "ambiguous-observation");

    // Identical duplicates are fine.
    let same = fetch(
        500,
        vec![
            program_slot(),
            programdata_slot(480, &elf),
            programdata_slot(480, &elf),
        ],
    );
    assert_eq!(
        extract_program_elf(&[&same], &PROG).unwrap().deploy_slot,
        Some(480)
    );

    // Same cluster + context slot, different programdata state,
    // even with a consistent fetch in between (500, 501, 500).
    let a = fetch(500, vec![program_slot(), programdata_slot(480, &elf)]);
    let b = fetch(501, vec![program_slot(), programdata_slot(480, &elf)]);
    let c = fetch(500, vec![program_slot(), programdata_slot(481, &elf)]);
    let err = extract_program_elf(&[&a, &b, &c], &PROG).unwrap_err();
    assert_eq!(err.kind(), "ambiguous-observation");

    // A genuine later observation still supersedes.
    let later = fetch(502, vec![program_slot(), programdata_slot(490, &elf)]);
    assert_eq!(
        extract_program_elf(&[&a, &later], &PROG)
            .unwrap()
            .deploy_slot,
        Some(490)
    );
}

// Cache binding honesty

#[test]
fn impossible_bindings_and_unexplained_metadata_changes_refused() {
    let elf = exit_zero_elf();
    let mut cache = ProgramElfCache::default();

    // Native/other owner has no ELF to cache.
    let mut native = binding(PROG, elf.clone(), Some(480), SlotBinding::SameSlot(500));
    native.loader = LoaderKind::Native;
    assert_eq!(
        cache.insert(native).unwrap_err().kind(),
        "conflicting-binding"
    );
    // Upgradeable without programdata/deploy slot.
    let mut no_pd = binding(PROG, elf.clone(), Some(480), SlotBinding::SameSlot(500));
    no_pd.programdata_address = None;
    assert_eq!(
        cache.insert(no_pd).unwrap_err().kind(),
        "conflicting-binding"
    );
    let no_deploy = binding(PROG, elf.clone(), None, SlotBinding::SameSlot(500));
    assert_eq!(
        cache.insert(no_deploy).unwrap_err().kind(),
        "conflicting-binding"
    );
    // Direct loader carrying upgradeable metadata.
    let mut direct = binding(PROG, elf.clone(), Some(480), SlotBinding::SameSlot(500));
    direct.loader = LoaderKind::BpfLoaderV2;
    assert_eq!(
        cache.insert(direct).unwrap_err().kind(),
        "conflicting-binding"
    );
    assert!(cache.is_empty());

    // Same ELF/deploy, authority appears with no newer observation:
    // contradiction, cached binding unchanged.
    cache
        .insert(binding(
            PROG,
            elf.clone(),
            Some(480),
            SlotBinding::SameSlot(500),
        ))
        .unwrap();
    let mut authority = binding(PROG, elf.clone(), Some(480), SlotBinding::SameSlot(500));
    authority.upgrade_authority = Some([7; 32]);
    assert!(matches!(
        cache.insert(authority.clone()),
        Err(CacheError::ConflictingBinding { .. })
    ));
    assert_eq!(cache.get(&PROG).unwrap().upgrade_authority, None);

    // The same change at a strictly newer observation refreshes
    // and is counted as a binding refresh, not a plain re-insert.
    authority.slot_binding = SlotBinding::SameSlot(501);
    assert_eq!(
        cache.insert(authority).unwrap(),
        InsertOutcome::RefreshedBindingSameElf
    );
    assert_eq!(cache.get(&PROG).unwrap().upgrade_authority, Some([7; 32]));

    // An unknown-slot re-observation must not weaken the binding.
    let unknown = binding(PROG, elf, Some(480), SlotBinding::Unknown);
    // (authority differs from cached, so this is refused outright;
    // either way the same-slot binding survives.)
    assert!(cache.insert(unknown).is_err());
    assert_eq!(
        cache.get(&PROG).unwrap().slot_binding,
        SlotBinding::SameSlot(501)
    );
}

#[test]
fn unknown_slot_binding_strengthens_to_same_slot() {
    let elf = exit_zero_elf();
    let mut cache = ProgramElfCache::default();
    cache
        .insert(binding(PROG, elf.clone(), Some(480), SlotBinding::Unknown))
        .unwrap();
    assert_eq!(
        cache
            .insert(binding(PROG, elf, Some(480), SlotBinding::SameSlot(500)))
            .unwrap(),
        InsertOutcome::RefreshedBindingSameElf
    );
    assert_eq!(
        cache.get(&PROG).unwrap().proof_for_slot(500),
        SlotProof::Proven
    );
}

// Compared execution provenance + comparison fields

#[test]
fn matched_under_unknown_binding_is_counted_separately() {
    let elf = exit_zero_elf();
    let mut cache = ProgramElfCache::default();
    cache
        .insert(binding(PROG, elf, Some(480), SlotBinding::Unknown))
        .unwrap();
    let expect = ComparedExpectation {
        outcome_kind: Some("exited_zero"),
        return_value: Some(0),
        ..ComparedExpectation::default()
    };
    let run = execute_cached(
        &cache,
        &PROG,
        Invocation::new(PROG, vec![], vec![]),
        &expect,
    )
    .unwrap();
    assert_eq!(run.proof.verdict, Verdict::Matched);
    // The proof itself carries the provenance limit.
    assert_eq!(run.slot_binding, SlotBinding::Unknown);
    assert_eq!(run.deploy_slot, Some(480));
    assert_eq!(run.proof_for_slot(500), SlotProof::UnknownSlotBinding);

    let mut coverage = PipeCoverage::default();
    coverage.record_execution(&run);
    assert_eq!(coverage.matched, 1);
    assert_eq!(coverage.executed_unknown_slot_binding, 1);
    assert_eq!(coverage.matched_unknown_slot_binding, 1);
    assert!(coverage.invariant_holds(), "{}", coverage.summary_line());
    println!("{}", coverage.summary_line());
}

#[test]
fn empty_expectation_and_return_data_and_final_len_compared() {
    let mut cache = ProgramElfCache::default();
    cache
        .insert(binding(
            PROG,
            set_return_data_elf(),
            Some(480),
            SlotBinding::SameSlot(500),
        ))
        .unwrap();
    let alice = HarnessAccount::new(ALICE, PROG, 1_000_000, vec![0; 4]);
    // No accounts, so instruction data sits at input+16 (see ELF).
    let inv = || Invocation::new(PROG, vec![], b"abc".to_vec());
    let inv_alice = || Invocation::new(PROG, vec![alice.clone()], b"abc".to_vec());

    // Empty expectation: not-compared with the reason named.
    let run = execute_cached(&cache, &PROG, inv(), &ComparedExpectation::default()).unwrap();
    assert_eq!(run.proof.verdict, Verdict::NotCompared);
    assert_eq!(run.proof.not_compared.len(), 1);
    assert!(run.proof.not_compared[0].contains("no expectation fields"));

    // Return data present and exact (program, len, hash): matched.
    let expect = ComparedExpectation {
        outcome_kind: Some("exited_zero"),
        return_data: Some(ReturnDataExpectation::Present {
            program_id: PROG,
            data_len: 3,
            data_sha256: sha256(b"abc"),
        }),
        ..ComparedExpectation::default()
    };
    let run = execute_cached(&cache, &PROG, inv(), &expect).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Matched, "{:?}", run.proof);
    assert!(run.proof.compared.iter().any(|f| f == "return_data"));

    // Final data length compared on its own run.
    let mut expect = ComparedExpectation {
        outcome_kind: Some("exited_zero"),
        ..ComparedExpectation::default()
    };
    expect.final_data_len.insert(ALICE, 4);
    let run = execute_cached(&cache, &PROG, inv_alice(), &expect).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Matched, "{:?}", run.proof);
    assert!(
        run.proof
            .compared
            .iter()
            .any(|f| f.starts_with("final_data_len:"))
    );

    // Wrong return-data hash diverges; wrong final length diverges.
    let wrong = ComparedExpectation {
        return_data: Some(ReturnDataExpectation::Present {
            program_id: PROG,
            data_len: 3,
            data_sha256: sha256(b"xyz"),
        }),
        ..ComparedExpectation::default()
    };
    let run = execute_cached(&cache, &PROG, inv(), &wrong).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Diverged);
    assert_eq!(run.proof.divergences.len(), 1);
    let mut wrong_len = ComparedExpectation::default();
    wrong_len.final_data_len.insert(ALICE, 5);
    let run = execute_cached(&cache, &PROG, inv_alice(), &wrong_len).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Diverged);
    assert_eq!(run.proof.divergences.len(), 1);

    // Expected absent but present diverges; on a guest error the
    // return data is not-compared, never matched.
    let absent = ComparedExpectation {
        return_data: Some(ReturnDataExpectation::Absent),
        ..ComparedExpectation::default()
    };
    let run = execute_cached(&cache, &PROG, inv(), &absent).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Diverged);

    let mut abort_cache = ProgramElfCache::default();
    abort_cache
        .insert(binding(
            PROG,
            abort_elf(),
            Some(480),
            SlotBinding::SameSlot(500),
        ))
        .unwrap();
    let run = execute_cached(
        &abort_cache,
        &PROG,
        Invocation::new(PROG, vec![], vec![]),
        &absent,
    )
    .unwrap();
    assert_eq!(run.proof.verdict, Verdict::NotCompared);
    assert!(run.proof.not_compared[0].contains("return_data"));
}

#[test]
fn pipe_coverage_invariant_rejects_forged_totals() {
    // A matched run with zero compared fields cannot be real.
    let mut coverage = PipeCoverage {
        executed: 1,
        matched: 1,
        ..PipeCoverage::default()
    };
    coverage.outcome_counts.insert("exited_zero", 1);
    assert!(!coverage.invariant_holds());

    // matched_unknown exceeding matched cannot be real.
    let mut coverage = PipeCoverage {
        executed: 1,
        matched: 1,
        compared_fields: 1,
        executed_unknown_slot_binding: 1,
        matched_unknown_slot_binding: 2,
        ..PipeCoverage::default()
    };
    coverage.outcome_counts.insert("exited_zero", 1);
    assert!(!coverage.invariant_holds());

    // Overflowing unresolved buckets reject instead of wrapping.
    let mut coverage = PipeCoverage::default();
    coverage
        .unresolved_by_kind
        .insert("not-fetched", usize::MAX);
    coverage.unresolved_by_kind.insert("missing-account", 1);
    assert!(!coverage.invariant_holds());
    assert_eq!(coverage.unresolved(), usize::MAX); // saturates, no panic
}
