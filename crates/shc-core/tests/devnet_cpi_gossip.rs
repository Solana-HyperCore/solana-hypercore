#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet-ready CPI callee coverage + gossip handshake simulation.
//!
//! CPI: tagged executor registry (system executed-for-real, native
//! adapter shape-gated, sBPF executor, model executor), coverage
//! report/summary, preflight dry-run, signer-seed summary, return
//! data outcome/clear. Native adapter dispatch is host code behind
//! a strict shape gate; nothing here claims the engine executed a
//! native program other than system.
//!
//! Gossip: bounded in-memory contact-info handshake over exact
//! signed bytes. Deterministic throwaway test seeds only; no
//! socket, no peer contacted, no real keys, no live-compat claim.

use shc_core::auth::sign_message;
use shc_core::compute_budget::{COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit};
use shc_core::gossip_crds::{
    ContactInfoCompat, ContactInfoView, GossipCrdsError, HANDSHAKE_SIM_LABEL, HandshakeLimits,
    HandshakeNode, HandshakeStopped, ShredVersionGate, TableConfig, assess_contact_info_compat,
    build_crds_filter, encode_crds_filter, encode_pull_request_datagram, parse_crds_filter_prefix,
    parse_pull_request, simulate_contact_info_handshake, verify_any_crds_value_signature,
};
use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::native_programs::{AdditionalNativeProgram, NativeProgram, VOTE_PROGRAM_ID};
use shc_core::sbpf::{
    CpiAccountMeta, CpiCallContext, CpiCalleeKind, CpiCalleeStatus, CpiEngine, CpiFrame,
    CpiInstruction, MAX_CPI_DEPTH, MAX_CPI_EXECUTORS, SbpfError, SharedComputeBudget,
    cpi_native_callee_label, find_program_address, signer_seed_summary,
};
use shc_core::system_program::{Account, AccountMap, SYSTEM_PROGRAM_ID, SystemInstruction};

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const ROOT: [u8; 32] = [200; 32];
const PROG_A: [u8; 32] = [10; 32];
const PROG_B: [u8; 32] = [11; 32];
const NOW: u64 = 1_700_000_000_000;

fn noop(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
}

fn set_vote_ok(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    assert_eq!(ctx.callee_kind(), CpiCalleeKind::NativeAdapter);
    ctx.set_return_data(b"vote-ok")
}

fn root_frame() -> CpiFrame {
    CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap()
}

fn engine_with_alice() -> CpiEngine {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(10_000));
    CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap()
}

fn transfer_ix(from: [u8; 32], to: [u8; 32], lamports: u64) -> CpiInstruction {
    CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(from),
            CpiAccountMeta::writable(to),
        ],
        SystemInstruction::Transfer { lamports }.encode(),
    )
    .unwrap()
}

// ---------------------------------------------------------------- CPI

#[test]
fn coverage_report_default_is_honest_inventory() {
    let engine = engine_with_alice();
    let report = engine.callee_coverage_report();
    // system + 7 native + 6 additional + memo + compute-budget.
    assert_eq!(report.len(), 16);
    assert_eq!(report[0].program_id, SYSTEM_PROGRAM_ID);
    assert_eq!(report[0].status, CpiCalleeStatus::ExecutedForReal);
    assert_eq!(report[0].native_label, Some("system"));
    let summary = engine.coverage_summary();
    assert_eq!(summary.total, 16);
    assert_eq!(summary.executed_for_real, 1);
    assert_eq!(summary.dispatchable, 1, "only system dispatches by default");
    assert_eq!(summary.identified_only_native, 3);
    assert_eq!(summary.known_native_not_registered, 12);
    assert_eq!(
        summary.native_adapter + summary.sbpf_executor + summary.model_executor,
        0
    );
    // Labels resolve for every inventory row; unknown ids do not.
    assert!(report.iter().all(|row| row.native_label.is_some()));
    assert_eq!(cpi_native_callee_label(&PROG_A), None);
    assert_eq!(
        engine.callee_coverage(&PROG_A).status,
        CpiCalleeStatus::NotAllowed
    );
    assert_eq!(
        engine
            .callee_coverage(&AdditionalNativeProgram::BpfLoaderV4.program_id())
            .status,
        CpiCalleeStatus::IdentifiedOnlyNative
    );
}

#[test]
fn typed_registration_rejects_mislabel_duplicate_and_identified_only() {
    let mut engine = engine_with_alice();
    // Known native cannot hide as sBPF/model-typed registration.
    assert!(
        engine
            .register_sbpf_executor(VOTE_PROGRAM_ID, noop)
            .is_err()
    );
    assert!(
        engine
            .register_sbpf_executor(MEMO_PROGRAM_ID, noop)
            .is_err()
    );
    // Unknown id cannot claim native adapter.
    assert!(engine.register_native_executor(PROG_A, noop).is_err());
    // System cannot be replaced by any path.
    assert!(
        engine
            .register_native_executor(SYSTEM_PROGRAM_ID, noop)
            .is_err()
    );
    assert!(
        engine
            .register_sbpf_executor(SYSTEM_PROGRAM_ID, noop)
            .is_err()
    );
    // Identified-only natives cannot be adapter-executed.
    for program in [
        AdditionalNativeProgram::BpfLoaderV4,
        AdditionalNativeProgram::ZkElGamalProof,
        AdditionalNativeProgram::NativeLoader,
    ] {
        assert!(
            engine
                .register_native_executor(program.program_id(), noop)
                .is_err(),
            "{}",
            program.as_str()
        );
    }
    engine.register_sbpf_executor(PROG_A, noop).unwrap();
    assert!(
        engine.register_sbpf_executor(PROG_A, noop).is_err(),
        "duplicate"
    );
    engine
        .register_native_executor(VOTE_PROGRAM_ID, set_vote_ok)
        .unwrap();
    assert!(
        engine
            .register_native_executor(VOTE_PROGRAM_ID, noop)
            .is_err()
    );
    assert_eq!(
        engine.executor_kind(&PROG_A),
        Some(CpiCalleeKind::SbpfExecutor)
    );
    assert_eq!(
        engine.executor_kind(&VOTE_PROGRAM_ID),
        Some(CpiCalleeKind::NativeAdapter)
    );
    assert_eq!(
        engine.executor_kind(&SYSTEM_PROGRAM_ID),
        Some(CpiCalleeKind::SystemNative)
    );
    let summary = engine.coverage_summary();
    assert_eq!(summary.total, 17, "16 inventory + PROG_A");
    assert_eq!(summary.dispatchable, 3);
    assert_eq!(summary.sbpf_executor, 1);
    assert_eq!(summary.native_adapter, 1);
    // Removal keeps allowlist: unsupported, not not-allowed.
    assert!(engine.remove_executor(&PROG_A));
    assert!(!engine.remove_executor(&PROG_A));
    assert_eq!(
        engine.callee_coverage(&PROG_A).status,
        CpiCalleeStatus::AllowlistedNoExecutor
    );
    assert_eq!(engine.registered_executors().len(), 1);
}

#[test]
fn registry_cap_bounds_executor_growth() {
    let mut engine = engine_with_alice();
    for i in 0..MAX_CPI_EXECUTORS {
        let mut id = [0u8; 32];
        id[0] = (i % 251 + 1) as u8;
        id[1] = (i / 251) as u8;
        id[2] = 0xEE;
        engine.register_executor(id, noop).unwrap();
    }
    let mut extra = [0u8; 32];
    extra[2] = 0xDD;
    assert!(matches!(
        engine.register_executor(extra, noop),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "cpi_executors",
            ..
        })
    ));
    // Legacy path never silently replaces: duplicate
    // registration is rejected, at the cap and below it.
    let mut first = [0u8; 32];
    first[0] = 1;
    first[2] = 0xEE;
    assert!(engine.register_executor(first, noop).is_err());
    assert_eq!(engine.registered_executors().len(), MAX_CPI_EXECUTORS);
    // And it cannot downgrade a known native adapter.
    assert!(engine.register_executor(VOTE_PROGRAM_ID, noop).is_err());
}

#[test]
fn native_adapter_dispatch_shape_gate_and_return_data() {
    let mut engine = engine_with_alice();
    engine
        .register_native_executor(VOTE_PROGRAM_ID, set_vote_ok)
        .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    // Vote UpdateCommission { commission: 10 }: discriminant 5 + u8.
    let ix = CpiInstruction::new(VOTE_PROGRAM_ID, vec![], vec![5, 0, 0, 0, 10]).unwrap();
    let out = engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(out.callee_kind, CpiCalleeKind::NativeAdapter);
    assert!(!out.callee_kind.executed_for_real());
    assert_eq!(out.return_data, Some((VOTE_PROGRAM_ID, 7)));
    assert_eq!(engine.return_data().unwrap().1, b"vote-ok");

    // Commission 101 fails strict shape validation before the
    // adapter: charge kept, prior return data restored.
    engine.seed_return_data(ROOT, b"prior").unwrap();
    let used_before = budget.used();
    let bad = CpiInstruction::new(VOTE_PROGRAM_ID, vec![], vec![5, 0, 0, 0, 101]).unwrap();
    let err = engine.invoke(&root_frame(), &bad, &mut budget).unwrap_err();
    assert!(matches!(
        err,
        SbpfError::CpiNativeInstructionInvalid { program_id, .. } if program_id == VOTE_PROGRAM_ID
    ));
    assert!(
        budget.used() > used_before,
        "dispatched failure keeps charge"
    );
    assert_eq!(engine.return_data().unwrap().1, b"prior");
}

#[test]
fn memo_and_compute_budget_adapters_gate_shape() {
    let mut engine = engine_with_alice();
    engine
        .register_native_executor(MEMO_PROGRAM_ID, noop)
        .unwrap();
    engine
        .register_native_executor(COMPUTE_BUDGET_PROGRAM_ID, noop)
        .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);

    let memo = CpiInstruction::new(
        MEMO_PROGRAM_ID,
        vec![CpiAccountMeta::readonly_signer(ALICE)],
        b"hello devnet".to_vec(),
    )
    .unwrap();
    let out = engine.invoke(&root_frame(), &memo, &mut budget).unwrap();
    assert_eq!(out.callee_kind, CpiCalleeKind::NativeAdapter);

    // Non-signer memo account and invalid UTF-8 both gate-fail.
    let memo_unsigned = CpiInstruction::new(
        MEMO_PROGRAM_ID,
        vec![CpiAccountMeta::readonly(BOB)],
        b"hi".to_vec(),
    )
    .unwrap();
    assert!(matches!(
        engine.invoke(&root_frame(), &memo_unsigned, &mut budget),
        Err(SbpfError::CpiNativeInstructionInvalid { reason, .. })
            if reason == "memo account is not a signer"
    ));
    let memo_bad_utf8 = CpiInstruction::new(MEMO_PROGRAM_ID, vec![], vec![0xff, 0xfe]).unwrap();
    assert!(matches!(
        engine.invoke(&root_frame(), &memo_bad_utf8, &mut budget),
        Err(SbpfError::CpiNativeInstructionInvalid { reason, .. })
            if reason == "memo data is not valid UTF-8"
    ));

    let cb = CpiInstruction::new(
        COMPUTE_BUDGET_PROGRAM_ID,
        vec![],
        encode_set_compute_unit_limit(200_000).to_vec(),
    )
    .unwrap();
    engine.invoke(&root_frame(), &cb, &mut budget).unwrap();
    let cb_bad = CpiInstruction::new(COMPUTE_BUDGET_PROGRAM_ID, vec![], vec![0]).unwrap();
    assert!(matches!(
        engine.invoke(&root_frame(), &cb_bad, &mut budget),
        Err(SbpfError::CpiNativeInstructionInvalid { .. })
    ));
}

fn sbpf_vault_transfer(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    assert_eq!(ctx.callee_kind(), CpiCalleeKind::SbpfExecutor);
    let pda = ctx.frame().accounts()[0].id;
    let (_derived, bump) = find_program_address(&[b"vault"], &PROG_A)?;
    let seeds = vec![vec![b"vault".to_vec(), vec![bump]]];
    let ix = transfer_ix(pda, BOB, 400);
    let out = ctx.invoke_signed(&ix, &seeds)?;
    assert_eq!(out.callee_kind, CpiCalleeKind::SystemNative);
    assert!(out.callee_kind.executed_for_real());
    ctx.set_return_data(b"vault-paid")
}

#[test]
fn sbpf_executor_nested_system_transfer_with_pda_signer_seeds() {
    let (pda, _bump) = find_program_address(&[b"vault"], &PROG_A).unwrap();
    let mut accounts = AccountMap::new();
    accounts.insert(pda, Account::system(5_000));
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine
        .register_sbpf_executor(PROG_A, sbpf_vault_transfer)
        .unwrap();
    let caller = CpiFrame::new(
        ROOT,
        vec![CpiAccountMeta::writable(pda), CpiAccountMeta::writable(BOB)],
    )
    .unwrap();
    let ix = CpiInstruction::new(
        PROG_A,
        vec![CpiAccountMeta::writable(pda), CpiAccountMeta::writable(BOB)],
        vec![1],
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    let out = engine.invoke(&caller, &ix, &mut budget).unwrap();
    assert_eq!(out.callee_kind, CpiCalleeKind::SbpfExecutor);
    assert_eq!(out.return_data, Some((PROG_A, 10)));
    assert_eq!(engine.account(&pda).unwrap().lamports, 4_600);
    assert_eq!(engine.account(&BOB).unwrap().lamports, 400);
    assert_eq!(engine.dispatched_invokes(), 2);
}

fn inner_sets(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_return_data(b"inner")
}
fn outer_consumes(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    let ix = CpiInstruction::new(PROG_B, vec![], vec![])?;
    ctx.invoke(&ix)?;
    assert_eq!(ctx.return_data().unwrap().1, b"inner");
    ctx.clear_return_data();
    assert!(ctx.return_data().is_none());
    Ok(())
}

#[test]
fn return_data_clear_in_context_and_engine() {
    let mut engine = engine_with_alice();
    engine.register_executor(PROG_B, inner_sets).unwrap();
    engine
        .register_sbpf_executor(PROG_A, outer_consumes)
        .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    let out = engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(out.return_data, None);
    assert!(engine.return_data().is_none());
    engine.seed_return_data(PROG_A, b"x").unwrap();
    engine.clear_return_data();
    assert!(engine.return_data().is_none());
}

#[test]
fn signer_seed_summary_caps_and_cost() {
    let seeds = vec![vec![b"vault".to_vec(), vec![254u8]], vec![b"a".to_vec()]];
    let summary = signer_seed_summary(&seeds).unwrap();
    assert_eq!(summary.signers, 2);
    assert_eq!(summary.total_seeds, 3);
    assert_eq!(summary.total_seed_bytes, 5 + 1 + 1);
    assert_eq!(summary.derivation_cost, 200 + 7);
    assert!(signer_seed_summary(&vec![vec![vec![0u8]]; 17]).is_err());
    assert!(signer_seed_summary(&vec![vec![vec![0u8; 33]]]).is_err());
    assert_eq!(signer_seed_summary(&vec![]).unwrap().derivation_cost, 0);
}

#[test]
fn preflight_dry_run_mutates_nothing_and_mirrors_failures() {
    let (pda, bump) = find_program_address(&[b"vault"], &PROG_A).unwrap();
    let mut accounts = AccountMap::new();
    accounts.insert(pda, Account::system(5_000));
    accounts.insert(ALICE, Account::system(10_000));
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine
        .register_native_executor(MEMO_PROGRAM_ID, noop)
        .unwrap();
    engine.seed_return_data(ROOT, b"keep").unwrap();
    let budget = SharedComputeBudget::new(1_000_000);

    // PDA-signed system transfer from PROG_A's frame.
    let caller = CpiFrame::new(
        PROG_A,
        vec![CpiAccountMeta::writable(pda), CpiAccountMeta::writable(BOB)],
    )
    .unwrap();
    let seeds = vec![vec![b"vault".to_vec(), vec![bump]]];
    let pre = engine
        .preflight_invoke(&caller, &transfer_ix(pda, BOB, 1), &seeds, &budget)
        .unwrap();
    assert_eq!(pre.pda_signers, vec![pda]);
    assert_eq!(pre.coverage.status, CpiCalleeStatus::ExecutedForReal);
    // 1000 base + 2*10 accounts + 12 data + (100 + 6 seed bytes).
    assert_eq!(pre.compute_cost, 1_138);
    assert_eq!(pre.depth, 1);
    // Nothing mutated: budget, balances, return data, dispatch count.
    assert_eq!(budget.used(), 0);
    assert_eq!(engine.account(&pda).unwrap().lamports, 5_000);
    assert_eq!(engine.return_data().unwrap().1, b"keep");
    assert_eq!(engine.dispatched_invokes(), 0);

    // Failures mirror invoke: not-allowed, escalation, budget,
    // native shape, self-call.
    let unknown = CpiInstruction::new(PROG_B, vec![], vec![]).unwrap();
    assert!(matches!(
        engine.preflight_invoke(&root_frame(), &unknown, &vec![], &budget),
        Err(SbpfError::CpiProgramNotAllowed { .. })
    ));
    let escalate = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![CpiAccountMeta::writable_signer(BOB)],
        vec![],
    )
    .unwrap();
    assert!(matches!(
        engine.preflight_invoke(&root_frame(), &escalate, &vec![], &budget),
        Err(SbpfError::CpiPrivilegeEscalation { .. })
    ));
    let tiny = SharedComputeBudget::new(10);
    assert!(matches!(
        engine.preflight_invoke(&root_frame(), &transfer_ix(ALICE, BOB, 1), &vec![], &tiny),
        Err(SbpfError::CpiComputeBudgetExceeded { .. })
    ));
    let bad_memo = CpiInstruction::new(MEMO_PROGRAM_ID, vec![], vec![0xff]).unwrap();
    assert!(matches!(
        engine.preflight_invoke(&root_frame(), &bad_memo, &vec![], &budget),
        Err(SbpfError::CpiNativeInstructionInvalid { .. })
    ));
    // Self-CPI is allowed within depth; with no
    // executor registered it is unsupported, not reentrancy.
    let self_call = CpiInstruction::new(ROOT, vec![], vec![]).unwrap();
    engine.allow_program(ROOT).unwrap();
    assert!(matches!(
        engine.preflight_invoke(&root_frame(), &self_call, &vec![], &budget),
        Err(SbpfError::CpiProgramUnsupported { .. })
    ));
    // Known native without adapter: unsupported, labelled.
    let vote = CpiInstruction::new(
        NativeProgram::Vote.program_id(),
        vec![],
        vec![5, 0, 0, 0, 10],
    )
    .unwrap();
    engine.allow_program(VOTE_PROGRAM_ID).unwrap();
    assert!(matches!(
        engine.preflight_invoke(&root_frame(), &vote, &vec![], &budget),
        Err(SbpfError::CpiProgramUnsupported { .. })
    ));
    assert_eq!(
        engine.callee_coverage(&VOTE_PROGRAM_ID).status,
        CpiCalleeStatus::AllowlistedNoExecutor
    );
}

// ------------------------------------------------------------- gossip

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return out;
        }
    }
}

/// Modern ContactInfo (11) with one gossip socket 1.2.3.4:port.
fn contact_info_data(
    pubkey: [u8; 32],
    wallclock: u64,
    outset: u64,
    shred: u16,
    port: u64,
) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&pubkey);
    d.extend(varint(wallclock));
    d.extend_from_slice(&outset.to_le_bytes());
    d.extend_from_slice(&shred.to_le_bytes());
    d.extend(varint(3)); // version major/minor/patch varints
    d.extend(varint(0));
    d.extend(varint(8));
    d.extend_from_slice(&0xdead_beefu32.to_le_bytes()); // commit
    d.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // feature set
    d.extend(varint(3)); // client
    d.push(1); // one addr
    d.extend_from_slice(&0u32.to_le_bytes()); // addr entry index
    d.extend_from_slice(&[1, 2, 3, 4]);
    d.push(1); // one socket
    d.extend_from_slice(&[0, 0]); // socket key 0 (gossip), addr index 0
    d.extend(varint(port));
    d.push(0); // no extensions
    d
}

fn signed(data: Vec<u8>, seed: [u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let (signature, pubkey) = sign_message(&seed, &data);
    let mut out = signature.to_vec();
    out.extend(data);
    (out, pubkey)
}

fn node(seed: u8, shred: u16, port: u64, config: TableConfig) -> HandshakeNode {
    node_at(seed, shred, port, config, NOW)
}

fn node_at(seed: u8, shred: u16, port: u64, config: TableConfig, wallclock: u64) -> HandshakeNode {
    // Identity is derived from the data's pubkey field, so sign a
    // probe first to learn it, then build the real value.
    let pubkey = sign_message(&[seed; 32], b"probe").1;
    let (value, owner) = signed(
        contact_info_data(pubkey, wallclock, 1, shred, port),
        [seed; 32],
    );
    assert_eq!(owner, pubkey);
    HandshakeNode::new(pubkey, value, config, NOW).unwrap()
}

#[test]
fn pull_filter_build_encode_parse_roundtrip_and_bounds() {
    let known = [[0x11u8; 32], [0x22u8; 32]];
    let filter = build_crds_filter(&known, &[1, 2], 1_024).unwrap();
    assert!(filter.suppresses(&known[0]));
    assert!(filter.suppresses(&known[1]));
    assert!(!filter.suppresses(&[0x99u8; 32]));
    let encoded = encode_crds_filter(&filter);
    let (parsed, consumed) = parse_crds_filter_prefix(&encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(parsed, filter);
    assert!(build_crds_filter(&known, &[], 1_024).is_err());
    assert!(build_crds_filter(&known, &[1], 63).is_err());
    assert!(build_crds_filter(&vec![[0u8; 32]; 4_097], &[1], 1_024).is_err());
}

#[test]
fn pull_request_encode_parse_roundtrip_and_caller_rules() {
    let pubkey = sign_message(&[7u8; 32], b"probe").1;
    let (value, _) = signed(contact_info_data(pubkey, NOW, 1, 42, 8000), [7u8; 32]);
    let datagram = encode_pull_request_datagram(&pubkey, &value, &[[0x11u8; 32]]).unwrap();
    let request = parse_pull_request(&datagram).unwrap();
    assert_eq!(request.caller.data.pubkey(), pubkey);
    assert!(request.filter.suppresses(&[0x11u8; 32]));
    verify_any_crds_value_signature(&value, &request.caller).unwrap();
    // Owner/identity mismatch and non-contact caller fail closed.
    assert!(encode_pull_request_datagram(&[9u8; 32], &value, &[]).is_err());
    let mut node_instance = Vec::new();
    node_instance.extend_from_slice(&8u32.to_le_bytes());
    node_instance.extend_from_slice(&pubkey);
    node_instance.extend_from_slice(&NOW.to_le_bytes());
    node_instance.extend_from_slice(&1u64.to_le_bytes());
    node_instance.extend_from_slice(&2u64.to_le_bytes());
    let (bad_value, _) = signed(node_instance, [7u8; 32]);
    assert!(matches!(
        encode_pull_request_datagram(&pubkey, &bad_value, &[]),
        Err(GossipCrdsError::CallerNotContactInfo(8))
    ));
}

#[test]
fn contact_info_compat_verdicts() {
    let view = |owner: u8, shred: u16, wallclock: u64, socket: bool| ContactInfoView {
        owner: [owner; 32],
        wallclock,
        outset: Some(1),
        shred_version: shred,
        gossip_socket: socket.then(|| "1.2.3.4:8000".parse().unwrap()),
        legacy: false,
        socket_count: 1,
    };
    let local = view(1, 42, NOW, true);
    let cases = [
        (view(2, 42, NOW, true), ContactInfoCompat::Compatible),
        (view(1, 42, NOW, true), ContactInfoCompat::SameIdentity),
        (
            view(2, 43, NOW, true),
            ContactInfoCompat::ShredVersionMismatch {
                local: 42,
                remote: 43,
            },
        ),
        // Unknown shred version (0) is never a mismatch.
        (view(2, 0, NOW, true), ContactInfoCompat::Compatible),
        (
            view(2, 42, NOW - 20_000, true),
            ContactInfoCompat::Stale { age_ms: 20_000 },
        ),
        (
            view(2, 42, NOW + 20_000, true),
            ContactInfoCompat::Future { ahead_ms: 20_000 },
        ),
        (
            view(2, 42, NOW, false),
            ContactInfoCompat::MissingGossipSocket,
        ),
    ];
    for (remote, expected) in cases {
        assert_eq!(
            assess_contact_info_compat(&local, &remote, NOW, 15_000, 15_000),
            expected
        );
    }
}

#[test]
fn handshake_converges_one_round_with_exact_tallies() {
    let mut a = node(21, 42, 8000, TableConfig::default());
    let mut b = node(22, 42, 8001, TableConfig::default());
    let report =
        simulate_contact_info_handshake(&mut a, &mut b, NOW, HandshakeLimits::default()).unwrap();
    assert_eq!(report.label, HANDSHAKE_SIM_LABEL);
    assert!(report.converged);
    assert_eq!(report.stopped, HandshakeStopped::Converged);
    assert_eq!(report.rounds_run, 1);
    assert!(report.a_knows_b && report.b_knows_a);
    assert_eq!(report.compat_a_view_of_b, ContactInfoCompat::Compatible);
    assert_eq!(report.pull_requests, 2);
    // Each side inserts exactly the other's contact info once.
    assert_eq!(report.values_inserted, 2);
    assert_eq!(report.values_rejected, 0);
    assert!(report.bytes_sent <= HandshakeLimits::default().max_total_bytes);
    assert!(a.knows_peer(&b.identity(), NOW));
    assert!(b.knows_peer(&a.identity(), NOW));
}

#[test]
fn handshake_shred_gate_mismatch_no_progress() {
    let mut config_a = TableConfig::default();
    config_a.shred_version_gate = ShredVersionGate::Exact(42);
    let mut config_b = TableConfig::default();
    config_b.shred_version_gate = ShredVersionGate::Exact(43);
    let mut a = node(31, 42, 8000, config_a);
    let mut b = node(32, 43, 8001, config_b);
    let report =
        simulate_contact_info_handshake(&mut a, &mut b, NOW, HandshakeLimits::default()).unwrap();
    assert!(!report.converged);
    assert_eq!(report.stopped, HandshakeStopped::NoProgress);
    assert_eq!(report.values_inserted, 0);
    assert!(report.values_rejected > 0);
    assert_eq!(
        report.compat_a_view_of_b,
        ContactInfoCompat::ShredVersionMismatch {
            local: 42,
            remote: 43
        }
    );
}

#[test]
fn handshake_byte_budget_and_value_cap_bounds() {
    let mut a = node(41, 42, 8000, TableConfig::default());
    let mut b = node(42, 42, 8001, TableConfig::default());
    let report = simulate_contact_info_handshake(
        &mut a,
        &mut b,
        NOW,
        HandshakeLimits {
            max_total_bytes: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.stopped, HandshakeStopped::TotalByteBudget);
    assert_eq!(report.datagrams_sent, 0);
    assert_eq!(report.bytes_sent, 0);
    assert!(!report.converged);

    // Per-message value cap withholds push extras but pull still
    // converges the contact-info exchange.
    let mut a = node(43, 42, 8000, TableConfig::default());
    let mut b = node(44, 42, 8001, TableConfig::default());
    let report = simulate_contact_info_handshake(
        &mut a,
        &mut b,
        NOW,
        HandshakeLimits {
            max_values_per_message: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.converged);
    assert!(report.values_withheld_by_cap >= 1);

    // Limits clamp to hard caps; zero/invalid jitter rejected.
    let clamped = HandshakeLimits {
        max_rounds: 10_000,
        max_total_bytes: usize::MAX,
        ..Default::default()
    }
    .clamped()
    .unwrap();
    assert_eq!(clamped.max_rounds, 16);
    assert_eq!(clamped.max_total_bytes, 65_536);
    assert!(
        HandshakeLimits {
            max_rounds: 0,
            ..Default::default()
        }
        .clamped()
        .is_err()
    );
    assert!(
        HandshakeLimits {
            jitter_ms: 15_000,
            ..Default::default()
        }
        .clamped()
        .is_err()
    );
}

#[test]
fn handshake_stale_caller_and_node_validation() {
    // A advertises a stale contact info (its own table tolerates
    // it); B must not answer A's pull, so B never learns A.
    let mut config_a = TableConfig::default();
    config_a.max_age_ms = 3_600_000;
    let mut a = node_at(51, 42, 8000, config_a, NOW - 20_000);
    let mut b = node(52, 42, 8001, TableConfig::default());
    let report =
        simulate_contact_info_handshake(&mut a, &mut b, NOW, HandshakeLimits::default()).unwrap();
    assert!(!report.converged);
    assert_eq!(report.stopped, HandshakeStopped::CallerStale);
    assert!(report.a_knows_b);
    assert!(!report.b_knows_a);

    // Same identity rejected; stale own contact info rejected at
    // node construction under default admission.
    let mut c = node(53, 42, 8002, TableConfig::default());
    let mut d = node(53, 42, 8003, TableConfig::default());
    assert!(
        simulate_contact_info_handshake(&mut c, &mut d, NOW, HandshakeLimits::default()).is_err()
    );
    let pubkey = sign_message(&[54u8; 32], b"probe").1;
    let (stale_value, _) = signed(
        contact_info_data(pubkey, NOW - 100_000, 1, 42, 8000),
        [54u8; 32],
    );
    assert!(HandshakeNode::new(pubkey, stale_value, TableConfig::default(), NOW).is_err());
    // Tampered signature rejected.
    let (mut value, _) = signed(contact_info_data(pubkey, NOW, 1, 42, 8000), [54u8; 32]);
    value[0] ^= 1;
    assert!(HandshakeNode::new(pubkey, value, TableConfig::default(), NOW).is_err());
}
