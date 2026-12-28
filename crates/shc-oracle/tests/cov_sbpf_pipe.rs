//! Offline tests for the sBPF pipeline wiring
//! (`src/sbpf_pipeline.rs`): fetched program/programdata accounts ->
//! ELF extraction -> bounded cache -> local execution -> compared
//! proof, plus the block_replay fetch plan and the pipeline
//! unsupported-program bridge.
//!
//! All accounts and ELFs are synthetic and built in-test. No keys,
//! no funds, no transactions, no network. A matched verdict here is
//! a compared local proof for one instruction under the
//! `sbpf_devnet` model, never chain equivalence.

use std::collections::BTreeMap;

use shc_core::hash::{sha256, to_hex};
use shc_core::pipeline::AdmissionError;
use shc_core::sbpf::encode_raw;
use shc_oracle::block_replay::{
    BlockReplayReport, BlockReplayVerdict, ReplayStateSource, RootComparison,
};
use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    BPF_LOADER_UPGRADEABLE_ID, BPF_LOADER_V2_ID, LoaderKind, NATIVE_LOADER_ID,
};
use shc_oracle::sbpf_devnet::{HarnessAccount, Invocation, Verdict};
use shc_oracle::sbpf_pipeline::{
    CacheError, ComparedExpectation, ElfResolveError, ExecuteCachedError, IngestOutcome,
    InsertOutcome, PipeCoverage, ProgramElf, ProgramElfCache, SlotBinding, execute_cached,
    extract_program_elf, fetch_plan_from_replay, pipeline_unsupported_program,
};

const PROG: [u8; 32] = [9; 32];
const PROG2: [u8; 32] = [10; 32];
const PDATA: [u8; 32] = [11; 32];
const ALICE: [u8; 32] = [1; 32];
const TEXT_VADDR: u64 = 0x1_0000_0000;

/// Minimal ELF64 sBPF program (same shape as tests/sbpf_devnet.rs).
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

fn snapshot(owner: [u8; 32], executable: bool, data: Vec<u8>) -> AccountSnapshot {
    AccountSnapshot {
        lamports: 1_000_000,
        owner,
        executable,
        rent_epoch: None,
        space: None,
        data,
    }
}

fn slot(pubkey: [u8; 32], account: Option<AccountSnapshot>) -> AccountSlot {
    AccountSlot { pubkey, account }
}

fn fetch(context_slot: Option<u64>, accounts: Vec<AccountSlot>) -> AccountFetch {
    let found = accounts.iter().filter(|s| s.exists()).count();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://api.devnet.solana.com".to_string(),
            cluster: "devnet".to_string(),
            fetched_at_label: "cov-sbpf-pipe-test".to_string(),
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

/// Upgradeable-loader program account pointing at `PDATA`.
fn program_slot() -> AccountSlot {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes()); // program state
    data.extend_from_slice(&PDATA);
    slot(PROG, Some(snapshot(BPF_LOADER_UPGRADEABLE_ID, true, data)))
}

/// Programdata account: 45-byte header (discriminant, deploy slot,
/// absent upgrade authority) + ELF.
fn programdata_slot(deploy_slot: u64, elf: &[u8]) -> AccountSlot {
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes()); // programdata state
    data.extend_from_slice(&deploy_slot.to_le_bytes());
    data.push(0); // no upgrade authority
    data.extend_from_slice(&[0u8; 32]);
    assert_eq!(data.len(), 45);
    data.extend_from_slice(elf);
    slot(
        PDATA,
        Some(snapshot(BPF_LOADER_UPGRADEABLE_ID, false, data)),
    )
}

fn upgradeable_fetch(context_slot: Option<u64>, deploy_slot: u64, elf: &[u8]) -> AccountFetch {
    fetch(
        context_slot,
        vec![program_slot(), programdata_slot(deploy_slot, elf)],
    )
}

// ---- ELF extraction -------------------------------------------------------

#[test]
fn upgradeable_two_step_fetch_then_extract_with_binding() {
    let elf = exit_zero_elf();
    // Step 1: program only -> exact next key named, not a guess.
    let first = fetch(Some(500), vec![program_slot()]);
    let err = extract_program_elf(&[&first], &PROG).unwrap_err();
    assert_eq!(
        err,
        ElfResolveError::NeedsProgramData {
            program_id: PROG,
            programdata_address: PDATA,
        }
    );
    assert_eq!(err.kind(), "needs-programdata");

    // Step 2: programdata fetched separately at the same slot.
    let second = fetch(Some(500), vec![programdata_slot(480, &elf)]);
    let program = extract_program_elf(&[&first, &second], &PROG).unwrap();
    assert_eq!(program.program_id, PROG);
    assert_eq!(program.loader, LoaderKind::Upgradeable);
    assert_eq!(program.elf, elf);
    assert_eq!(program.elf_sha256, sha256(&elf));
    assert_eq!(program.programdata_address, Some(PDATA));
    assert_eq!(program.deploy_slot, Some(480));
    assert_eq!(program.upgrade_authority, None);
    assert_eq!(program.slot_binding, SlotBinding::SameSlot(500));
    assert_eq!(program.cluster, "devnet");
}

#[test]
fn context_slot_mismatch_refused_and_unknown_slot_labelled() {
    let elf = exit_zero_elf();
    let program_fetch = fetch(Some(500), vec![program_slot()]);
    let pd_fetch = fetch(Some(501), vec![programdata_slot(480, &elf)]);
    assert_eq!(
        extract_program_elf(&[&program_fetch, &pd_fetch], &PROG).unwrap_err(),
        ElfResolveError::ContextSlotMismatch {
            program_id: PROG,
            program_slot: 500,
            programdata_slot: 501,
        }
    );

    let unknown = upgradeable_fetch(None, 480, &elf);
    let program = extract_program_elf(&[&unknown], &PROG).unwrap();
    assert_eq!(program.slot_binding, SlotBinding::Unknown);
}

#[test]
fn direct_loader_v2_and_named_blockers() {
    let elf = exit_zero_elf();
    // Loader v2: ELF is the program account's own data.
    let direct = fetch(
        Some(700),
        vec![slot(
            PROG2,
            Some(snapshot(BPF_LOADER_V2_ID, true, elf.clone())),
        )],
    );
    let program = extract_program_elf(&[&direct], &PROG2).unwrap();
    assert_eq!(program.loader, LoaderKind::BpfLoaderV2);
    assert_eq!(program.programdata_address, None);
    assert_eq!(program.deploy_slot, None);
    assert_eq!(program.slot_binding, SlotBinding::SameSlot(700));

    // Not fetched / missing / not executable / native / unknown owner.
    assert_eq!(
        extract_program_elf(&[&direct], &PROG).unwrap_err().kind(),
        "not-fetched"
    );
    let missing = fetch(Some(1), vec![slot(PROG, None)]);
    assert_eq!(
        extract_program_elf(&[&missing], &PROG).unwrap_err().kind(),
        "missing-account"
    );
    let not_exec = fetch(
        Some(1),
        vec![slot(
            PROG,
            Some(snapshot(BPF_LOADER_V2_ID, false, elf.clone())),
        )],
    );
    assert_eq!(
        extract_program_elf(&[&not_exec], &PROG).unwrap_err().kind(),
        "not-executable"
    );
    let native = fetch(
        Some(1),
        vec![slot(PROG, Some(snapshot(NATIVE_LOADER_ID, true, vec![])))],
    );
    assert_eq!(
        extract_program_elf(&[&native], &PROG).unwrap_err(),
        ElfResolveError::NativeProgram { program_id: PROG }
    );
    let unknown = fetch(
        Some(1),
        vec![slot(PROG, Some(snapshot([42; 32], true, elf.clone())))],
    );
    assert_eq!(
        extract_program_elf(&[&unknown], &PROG).unwrap_err(),
        ElfResolveError::UnknownLoader {
            program_id: PROG,
            owner: [42; 32],
        }
    );
    // Empty ELF on a direct loader.
    let empty = fetch(
        Some(1),
        vec![slot(PROG, Some(snapshot(BPF_LOADER_V2_ID, true, vec![])))],
    );
    assert_eq!(
        extract_program_elf(&[&empty], &PROG).unwrap_err().kind(),
        "empty-elf"
    );
}

#[test]
fn programdata_blockers_are_exact() {
    let elf = exit_zero_elf();
    // Programdata fetched but missing.
    let missing_pd = fetch(Some(500), vec![program_slot(), slot(PDATA, None)]);
    assert_eq!(
        extract_program_elf(&[&missing_pd], &PROG)
            .unwrap_err()
            .kind(),
        "programdata-missing"
    );
    // Wrong owner.
    let mut wrong = programdata_slot(480, &elf);
    wrong.account.as_mut().unwrap().owner = [42; 32];
    let f = fetch(Some(500), vec![program_slot(), wrong]);
    assert_eq!(
        extract_program_elf(&[&f], &PROG).unwrap_err().kind(),
        "programdata-malformed"
    );
    // Executable programdata.
    let mut exec_pd = programdata_slot(480, &elf);
    exec_pd.account.as_mut().unwrap().executable = true;
    let f = fetch(Some(500), vec![program_slot(), exec_pd]);
    assert_eq!(
        extract_program_elf(&[&f], &PROG).unwrap_err().kind(),
        "programdata-malformed"
    );
    // Buffer state where programdata belongs.
    let mut buffer_data = Vec::new();
    buffer_data.extend_from_slice(&1u32.to_le_bytes());
    buffer_data.push(0);
    buffer_data.extend_from_slice(&[0u8; 32]);
    buffer_data.extend_from_slice(&elf);
    let f = fetch(
        Some(500),
        vec![
            program_slot(),
            slot(
                PDATA,
                Some(snapshot(BPF_LOADER_UPGRADEABLE_ID, false, buffer_data)),
            ),
        ],
    );
    assert_eq!(
        extract_program_elf(&[&f], &PROG).unwrap_err().kind(),
        "programdata-malformed"
    );
    // Buffer state on the executable program account itself.
    let mut prog_buffer = Vec::new();
    prog_buffer.extend_from_slice(&1u32.to_le_bytes());
    prog_buffer.push(0);
    prog_buffer.extend_from_slice(&[0u8; 32]);
    prog_buffer.extend_from_slice(&elf);
    let f = fetch(
        Some(500),
        vec![slot(
            PROG,
            Some(snapshot(BPF_LOADER_UPGRADEABLE_ID, true, prog_buffer)),
        )],
    );
    assert_eq!(
        extract_program_elf(&[&f], &PROG).unwrap_err().kind(),
        "malformed-loader-state"
    );
}

// ---- Cache ----------------------------------------------------------------

fn cached_program(deploy_slot: u64, elf: Vec<u8>) -> ProgramElf {
    let f = upgradeable_fetch(Some(500), deploy_slot, &elf);
    extract_program_elf(&[&f], &PROG).unwrap()
}

#[test]
fn cache_insert_same_conflict_stale_and_newer_deploy() {
    let mut cache = ProgramElfCache::default();
    let v1 = cached_program(480, exit_zero_elf());
    assert_eq!(cache.insert(v1.clone()).unwrap(), InsertOutcome::Inserted);
    assert_eq!(
        cache.insert(v1.clone()).unwrap(),
        InsertOutcome::AlreadyCachedSame
    );
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.total_elf_bytes(), v1.elf_len());

    // Different ELF at the same deploy slot: conflict, cache unchanged.
    let conflict = cached_program(480, exit_seven_elf());
    assert!(matches!(
        cache.insert(conflict),
        Err(CacheError::ConflictingElf { .. })
    ));
    assert_eq!(cache.get(&PROG).unwrap().elf_sha256, v1.elf_sha256);

    // Older deploy slot: stale.
    let stale = cached_program(470, exit_seven_elf());
    assert_eq!(
        cache.insert(stale).unwrap_err(),
        CacheError::StaleDeploy {
            program_id: PROG,
            cached_deploy_slot: 480,
            incoming_deploy_slot: 470,
        }
    );

    // Newer deploy slot: replaced, old hash reported.
    let v2 = cached_program(490, exit_seven_elf());
    assert_eq!(
        cache.insert(v2.clone()).unwrap(),
        InsertOutcome::ReplacedNewerDeploy {
            old_elf_sha256: v1.elf_sha256,
        }
    );
    assert_eq!(cache.get(&PROG).unwrap().elf_sha256, v2.elf_sha256);
    assert_eq!(cache.total_elf_bytes(), v2.elf_len());
}

#[test]
fn cache_caps_and_binding_mismatch_refuse_without_eviction() {
    let elf = exit_zero_elf();
    // Program-count cap.
    let mut cache = ProgramElfCache::new(1, 1_000_000);
    cache.insert(cached_program(480, elf.clone())).unwrap();
    let mut other = cached_program(480, elf.clone());
    other.program_id = PROG2;
    assert_eq!(
        cache.insert(other).unwrap_err(),
        CacheError::CacheFullPrograms { max: 1 }
    );
    assert_eq!(cache.program_ids(), vec![PROG]);

    // Byte cap smaller than one ELF.
    let mut cache = ProgramElfCache::new(64, elf.len() - 1);
    assert!(matches!(
        cache.insert(cached_program(480, elf.clone())),
        Err(CacheError::CacheFullBytes { .. })
    ));
    assert!(cache.is_empty());

    // Broken binding: hash does not match bytes.
    let mut broken = cached_program(480, elf);
    broken.elf_sha256 = [0; 32];
    let mut cache = ProgramElfCache::default();
    assert_eq!(
        cache.insert(broken).unwrap_err(),
        CacheError::BindingMismatch { program_id: PROG }
    );
}

// ---- Replay fetch plan + pipeline bridge ----------------------------------

fn replay_report(
    uncovered_program_counts: BTreeMap<String, usize>,
    uncovered: usize,
) -> BlockReplayReport {
    BlockReplayReport {
        bundle_name: "cov-test".to_string(),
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
        uncovered_program_counts,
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
fn fetch_plan_orders_by_coverage_and_splits_cached() {
    let mut cache = ProgramElfCache::default();
    cache.insert(cached_program(480, exit_zero_elf())).unwrap();

    let mut counts = BTreeMap::new();
    counts.insert(to_hex(&PROG), 5usize); // already cached
    counts.insert(to_hex(&PROG2), 40usize); // biggest gap first
    counts.insert(to_hex(&[12; 32]), 40usize); // tie: id order
    counts.insert("not-hex".to_string(), 3usize);
    let report = replay_report(counts, 88);
    let plan = fetch_plan_from_replay(&report, &cache);
    assert_eq!(plan.already_cached, vec![(PROG, 5)]);
    assert_eq!(plan.to_fetch, vec![(PROG2, 40), ([12; 32], 40)]);
    assert_eq!(plan.unparseable_program_keys, vec!["not-hex".to_string()]);
    assert_eq!(plan.uncovered_transactions, 88);
}

#[test]
fn pipeline_unsupported_program_bridge() {
    assert_eq!(
        pipeline_unsupported_program(&AdmissionError::UnsupportedProgram(PROG)),
        Some(PROG)
    );
    assert_eq!(
        pipeline_unsupported_program(&AdmissionError::UnsupportedInstruction),
        None
    );
}

// ---- Compared execution ---------------------------------------------------

fn invocation() -> Invocation {
    let alice = HarnessAccount {
        is_signer: true,
        ..HarnessAccount::new(ALICE, [0; 32], 1_000_000, Vec::new())
    };
    Invocation::new(PROG, vec![alice], Vec::new())
}

#[test]
fn execute_cached_matched_diverged_and_not_compared() {
    let mut cache = ProgramElfCache::default();
    cache.insert(cached_program(480, exit_zero_elf())).unwrap();

    // Matched: outcome + return value + final lamports all compared.
    let mut expect = ComparedExpectation {
        outcome_kind: Some("exited_zero"),
        return_value: Some(0),
        ..ComparedExpectation::default()
    };
    expect.final_lamports.insert(ALICE, 1_000_000);
    expect.recorded_cu = Some(12_345);
    let run = execute_cached(&cache, &PROG, invocation(), &expect).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Matched);
    assert_eq!(run.proof.compared.len(), 3);
    assert!(run.proof.divergences.is_empty());
    // Recorded CU is named not-compared, never matched.
    assert_eq!(run.proof.not_compared.len(), 1);
    assert!(run.proof.not_compared[0].contains("recorded_cu"));
    assert_eq!(run.elf_sha256, sha256(&exit_zero_elf()));

    // Diverged: wrong expected final lamports.
    let mut wrong = ComparedExpectation::default();
    wrong.final_lamports.insert(ALICE, 999_999);
    let run = execute_cached(&cache, &PROG, invocation(), &wrong).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Diverged);
    assert_eq!(run.proof.divergences.len(), 1);

    // Not compared: only recorded CU supplied.
    let cu_only = ComparedExpectation {
        recorded_cu: Some(1),
        ..ComparedExpectation::default()
    };
    let run = execute_cached(&cache, &PROG, invocation(), &cu_only).unwrap();
    assert_eq!(run.proof.verdict, Verdict::NotCompared);
    assert!(run.proof.compared.is_empty());

    // Expected lamports for an account that was not invoked:
    // not-compared, not matched.
    let mut absent = ComparedExpectation::default();
    absent.final_lamports.insert([77; 32], 5);
    let run = execute_cached(&cache, &PROG, invocation(), &absent).unwrap();
    assert_eq!(run.proof.verdict, Verdict::NotCompared);
    assert_eq!(run.proof.not_compared.len(), 1);
}

#[test]
fn execute_cached_nonzero_return_and_start_refusals() {
    let mut cache = ProgramElfCache::default();
    cache.insert(cached_program(480, exit_seven_elf())).unwrap();
    let expect = ComparedExpectation {
        outcome_kind: Some("exited_nonzero"),
        return_value: Some(7),
        ..ComparedExpectation::default()
    };
    let run = execute_cached(&cache, &PROG, invocation(), &expect).unwrap();
    assert_eq!(run.proof.verdict, Verdict::Matched);

    // Cache miss: nothing runs.
    assert_eq!(
        execute_cached(&cache, &PROG2, invocation(), &expect).unwrap_err(),
        ExecuteCachedError::CacheMiss { program_id: PROG2 }
    );
    // Invocation for a different program than the cache key.
    let mut wrong_prog = invocation();
    wrong_prog.program_id = PROG2;
    assert!(matches!(
        execute_cached(&cache, &PROG, wrong_prog, &expect),
        Err(ExecuteCachedError::ProgramMismatch { .. })
    ));
    // Caller binding disagrees with the cache binding.
    let bound = invocation().with_program_binding([0; 32]);
    assert!(matches!(
        execute_cached(&cache, &PROG, bound, &expect),
        Err(ExecuteCachedError::BindingMismatch { .. })
    ));
}

// ---- End to end + exact coverage ------------------------------------------

#[test]
fn end_to_end_plan_ingest_execute_coverage_exact() {
    // Replay says PROG blocks 5 txs, PROG2 blocks 40, a native
    // program blocks 2. Plan -> fetch -> ingest -> execute -> count.
    let mut counts = BTreeMap::new();
    counts.insert(to_hex(&PROG), 5usize);
    counts.insert(to_hex(&PROG2), 40usize);
    let report = replay_report(counts, 45);

    let mut cache = ProgramElfCache::default();
    let plan = fetch_plan_from_replay(&report, &cache);
    assert_eq!(plan.to_fetch, vec![(PROG2, 40), (PROG, 5)]);
    assert!(plan.already_cached.is_empty());

    // Fetched: PROG fully (program + programdata); PROG2 program
    // only, so its programdata is still the named next fetch.
    let elf = exit_zero_elf();
    let fetched = fetch(
        Some(500),
        vec![
            program_slot(),
            programdata_slot(480, &elf),
            slot(
                PROG2,
                Some(snapshot(BPF_LOADER_UPGRADEABLE_ID, true, {
                    let mut d = Vec::new();
                    d.extend_from_slice(&2u32.to_le_bytes());
                    d.extend_from_slice(&[13; 32]);
                    d
                })),
            ),
        ],
    );
    let outcomes = cache.ingest(&[&fetched], &[PROG, PROG2, [99; 32]]);
    assert!(matches!(outcomes[0], IngestOutcome::Cached { .. }));
    assert_eq!(outcomes[1].kind(), "needs-programdata");
    assert_eq!(outcomes[2].kind(), "not-fetched");

    let mut coverage = PipeCoverage::default();
    coverage.record_ingest(&outcomes);

    let expect = ComparedExpectation {
        outcome_kind: Some("exited_zero"),
        return_value: Some(0),
        ..ComparedExpectation::default()
    };
    let run = execute_cached(&cache, &PROG, invocation(), &expect).unwrap();
    coverage.record_execution(&run);
    let run2 =
        execute_cached(&cache, &PROG, invocation(), &ComparedExpectation::default()).unwrap();
    coverage.record_execution(&run2);

    // Exact coverage: every requested/executed item in one bucket.
    assert_eq!(coverage.requested, 3);
    assert_eq!(coverage.cached, 1);
    assert_eq!(coverage.cache_refused, 0);
    assert_eq!(coverage.unresolved(), 2);
    assert_eq!(coverage.unresolved_by_kind["needs-programdata"], 1);
    assert_eq!(coverage.unresolved_by_kind["not-fetched"], 1);
    assert_eq!(coverage.executed, 2);
    assert_eq!(coverage.matched, 1);
    assert_eq!(coverage.diverged, 0);
    assert_eq!(coverage.not_compared, 1);
    assert_eq!(coverage.outcome_counts["exited_zero"], 2);
    assert!(coverage.invariant_holds());
    println!("{}", coverage.summary_line());
}
