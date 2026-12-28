#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Offline tests for the sBPF real-program execution harness
//! (`src/sbpf_devnet.rs`, included by path until lib.rs wires it).
//! All ELFs here are synthetic and built in-test; the one real-devnet
//! test is `#[ignore]`d and needs an ELF fetched read-only beforehand:
//!
//! SHC_SBPF_DEVNET_ELF=/tmp/memo-devnet.elf \
//! cargo test -p shc-oracle --test sbpf_devnet -- --ignored --nocapture
//!
//! No keys, no funds, no transactions, no network in any test.

#[path = "../src/sbpf_devnet.rs"]
mod sbpf_devnet;

use std::collections::BTreeSet;

use sbpf_devnet::{
    ComputeBudget, DivergenceLedger, ExecutionOutcome, Expectation, HarnessAccount, HarnessError,
    Invocation, MAX_PERMITTED_DATA_INCREASE, SyscallPolicy, Verdict, diff_accounts, execute,
    parse_input, serialize_input, syscall_name,
};
use shc_core::sbpf::{LogEntry, SYSCALL_ABORT, SYSCALL_SOL_LOG_64, encode_raw};

const PROG: [u8; 32] = [9; 32];
const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const TEXT_VADDR: u64 = 0x1_0000_0000;

/// Minimal ELF64 sBPF program: one PT_LOAD R+X text segment at
/// TEXT_VADDR, entry at its start, sBPF version 3 in e_flags.
fn make_elf(text: &[[u8; 8]]) -> Vec<u8> {
    let phoff = 64usize;
    let text_off = phoff + 56;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1; // EV_CURRENT
    b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[18..20].copy_from_slice(&247u16.to_le_bytes()); // EM_BPF
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes()); // sBPF v3
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    let p = phoff;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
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

fn exit() -> [u8; 8] {
    encode_raw(0x95, 0, 0, 0, 0)
}
fn mov_imm(dst: u8, imm: i32) -> [u8; 8] {
    encode_raw(0xb7, dst, 0, 0, imm)
}
fn syscall(hash: u32) -> [u8; 8] {
    encode_raw(0x85, 0, 0, 0, hash as i32)
}

fn signer(key: [u8; 32]) -> HarnessAccount {
    HarnessAccount {
        is_signer: true,
        ..HarnessAccount::new(key, [0; 32], 1_000_000, Vec::new())
    }
}

// Serialization model

#[test]
fn serialize_parse_round_trip_with_duplicate_and_reserve() {
    let mut alice = signer(ALICE);
    alice.data = vec![7u8; 5]; // unaligned data length exercises padding
    let bob = HarnessAccount::new(BOB, PROG, 42, vec![1, 2, 3]);
    let mut alice_dup = alice.clone();
    alice_dup.is_writable = true;
    alice.is_writable = false; // union must make the first record writable
    let accounts = vec![alice, bob, alice_dup];
    let bytes = serialize_input(&PROG, &accounts, b"hello").unwrap();
    // num_accounts + alice record + bob record + dup record + ix + prog
    let alice_rec = 88 + 5 + MAX_PERMITTED_DATA_INCREASE;
    let alice_aligned = (8 + alice_rec).div_ceil(8) * 8 + 8;
    let bob_rec = 88 + 3 + MAX_PERMITTED_DATA_INCREASE;
    let bob_aligned = (alice_aligned + bob_rec).div_ceil(8) * 8 + 8;
    assert_eq!(bytes.len(), bob_aligned + 8 + 8 + 5 + 32);
    assert_eq!(u64::from_le_bytes(bytes[0..8].try_into().unwrap()), 3);
    assert_eq!(bytes[8], 0xff); // non-dup marker
    assert_eq!(bytes[9], 1); // signer
    assert_eq!(bytes[10], 1); // writable (unioned from duplicate)
    let (parsed, ix, prog) = parse_input(&bytes).unwrap();
    assert_eq!(ix, b"hello");
    assert_eq!(prog, PROG);
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].key, ALICE);
    assert_eq!(parsed[0].data, vec![7u8; 5]);
    assert!(parsed[0].is_writable);
    assert_eq!(parsed[1].owner, PROG);
    assert_eq!(parsed[1].lamports, 42);
    assert_eq!(parsed[2].duplicate_of, Some(0));
    assert_eq!(parsed[2].key, ALICE);
}

#[test]
fn serialize_rejects_conflicting_duplicate_and_oversized() {
    let a = HarnessAccount::new(ALICE, PROG, 1, vec![]);
    let mut conflict = a.clone();
    conflict.lamports = 2;
    assert_eq!(
        serialize_input(&PROG, &[a.clone(), conflict], b""),
        Err(HarnessError::ConflictingDuplicate { key: ALICE })
    );
    let many: Vec<_> = (0..65u8)
        .map(|i| HarnessAccount::new([i; 32], PROG, 0, vec![]))
        .collect();
    assert!(matches!(
        serialize_input(&PROG, &many, b""),
        Err(HarnessError::TooManyAccounts { .. })
    ));
    assert!(matches!(
        serialize_input(&PROG, &[a], &vec![0u8; 10_241]),
        Err(HarnessError::InstructionDataTooLarge { .. })
    ));
    assert_eq!(
        ComputeBudget::new(0),
        Err(HarnessError::BadComputeLimit { limit: 0 })
    );
    assert!(ComputeBudget::new(1_400_001).is_err());
    assert!(ComputeBudget::new(1_400_000).is_ok());
}

#[test]
fn parse_rejects_malformed_buffers() {
    assert!(parse_input(&[]).is_err());
    assert!(parse_input(&[0u8; 8]).is_err()); // 0 accounts, then truncated
    let bytes = serialize_input(&PROG, &[signer(ALICE)], b"x").unwrap();
    let mut bad_flag = bytes.clone();
    bad_flag[9] = 2; // signer byte must be boolean
    assert!(parse_input(&bad_flag).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(parse_input(&trailing).is_err());
}

#[test]
fn diff_flags_unauthorized_changes_only() {
    let before = vec![
        HarnessAccount::new(ALICE, PROG, 100, vec![1]),
        HarnessAccount {
            is_writable: false,
            ..HarnessAccount::new(BOB, [3; 32], 50, vec![2])
        },
    ];
    let bytes = serialize_input(&PROG, &before, b"").unwrap();
    let (mut after, _, _) = parse_input(&bytes).unwrap();
    // Program-owned writable account: lamport+data change is fine.
    after[0].lamports = 90;
    after[0].data = vec![9];
    // Read-only foreign account debited and mutated: violations.
    after[1].lamports = 40;
    after[1].data = vec![8];
    let diffs = diff_accounts(&PROG, &before, &after);
    assert!(diffs[0].changed());
    assert_eq!(diffs[0].violations, vec!["lamport conservation violated"]);
    assert!(diffs[1].violations.contains(&"read-only account changed"));
    assert!(
        diffs[1]
            .violations
            .contains(&"data changed on account not owned by program")
    );
    assert!(
        diffs[1]
            .violations
            .contains(&"lamports debited from account not owned by program")
    );
}

// Execution

#[test]
fn exit_zero_program_runs_and_matches_expectation() {
    let elf = make_elf(&[exit()]);
    let inv = Invocation::new(PROG, vec![signer(ALICE)], b"memo".to_vec());
    let expect = Expectation {
        outcome_kind: Some("exited_zero"),
        return_value: Some(0),
    };
    let report = execute(&elf, &inv, &expect);
    assert_eq!(report.outcome, ExecutionOutcome::Exited { return_value: 0 });
    assert_eq!(report.verdict, Verdict::Matched);
    assert_eq!(report.compute_used, Some(1));
    assert!(report.elf.info.is_some());
    assert_eq!(report.account_diffs.len(), 1);
    assert!(!report.account_diffs[0].changed());
    println!("{}", report.summary_line());
}

#[test]
fn guest_reads_serialized_account_count_from_input() {
    // ldxdw r0, [r1+0] ; exit  -> returns num_accounts
    let elf = make_elf(&[encode_raw(0x79, 0, 1, 0, 0), exit()]);
    let inv = Invocation::new(PROG, vec![signer(ALICE), signer(BOB)], vec![]);
    let report = execute(&elf, &inv, &Expectation::default());
    assert_eq!(report.outcome, ExecutionOutcome::Exited { return_value: 2 });
    assert_eq!(report.verdict, Verdict::NotCompared);
}

#[test]
fn log_64_syscall_is_captured_and_accounted() {
    let elf = make_elf(&[
        mov_imm(1, 11),
        mov_imm(2, 22),
        mov_imm(3, 33),
        mov_imm(4, 44),
        mov_imm(5, 55),
        syscall(SYSCALL_SOL_LOG_64),
        exit(),
    ]);
    let inv = Invocation::new(PROG, vec![], vec![]);
    let report = execute(&elf, &inv, &Expectation::default());
    assert_eq!(report.outcome.kind(), "exited_zero");
    assert_eq!(report.logs, vec![LogEntry::Values([11, 22, 33, 44, 55])]);
    assert_eq!(report.syscalls_attempted.get(&SYSCALL_SOL_LOG_64), Some(&1));
    assert_eq!(
        report.elf.static_syscalls.get(&SYSCALL_SOL_LOG_64),
        Some(&1)
    );
    assert!(report.elf.unknown_static_syscalls.is_empty());
    assert_eq!(syscall_name(SYSCALL_SOL_LOG_64), Some("sol_log_64_"));
}

#[test]
fn unknown_syscall_and_abort_are_exact_guest_errors() {
    let elf = make_elf(&[syscall(0xdead_beef), exit()]);
    let report = execute(
        &elf,
        &Invocation::new(PROG, vec![], vec![]),
        &Expectation::default(),
    );
    assert_eq!(report.outcome.kind(), "guest_error");
    assert_eq!(report.elf.unknown_static_syscalls, vec![0xdead_beef]);
    assert_eq!(syscall_name(0xdead_beef), None);
    match &report.outcome {
        ExecutionOutcome::GuestError { error } => {
            assert!(error.contains("UnknownSyscall"), "{error}")
        }
        other => panic!("{other:?}"),
    }

    let elf = make_elf(&[syscall(SYSCALL_ABORT), exit()]);
    let report = execute(
        &elf,
        &Invocation::new(PROG, vec![], vec![]),
        &Expectation::default(),
    );
    match &report.outcome {
        ExecutionOutcome::GuestError { error } => assert!(error.contains("GuestAbort"), "{error}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn syscall_policy_deny_all_and_allowlist() {
    let elf = make_elf(&[syscall(SYSCALL_SOL_LOG_64), exit()]);
    let mut inv = Invocation::new(PROG, vec![], vec![]);
    inv.policy = SyscallPolicy::DenyAll;
    let report = execute(&elf, &inv, &Expectation::default());
    assert_eq!(report.outcome.kind(), "guest_error");
    assert_eq!(report.syscalls_denied.get(&SYSCALL_SOL_LOG_64), Some(&1));

    inv.policy = SyscallPolicy::AllowList(BTreeSet::from([SYSCALL_SOL_LOG_64]));
    let report = execute(&elf, &inv, &Expectation::default());
    assert_eq!(report.outcome.kind(), "exited_zero");
    assert!(report.syscalls_denied.is_empty());
}

#[test]
fn compute_budget_stops_infinite_loop() {
    // ja -1 (jump to self)
    let elf = make_elf(&[encode_raw(0x05, 0, 0, -1, 0)]);
    let mut inv = Invocation::new(PROG, vec![], vec![]);
    inv.budget = ComputeBudget::new(1_000).unwrap();
    let report = execute(&elf, &inv, &Expectation::default());
    match &report.outcome {
        ExecutionOutcome::GuestError { error } => {
            assert!(error.contains("ComputeLimitExceeded"), "{error}")
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(report.compute_used, Some(1_000)); // partial use reported
}

#[test]
fn writing_input_region_is_a_named_divergence() {
    // stxdw [r1+0], r0 ; exit -- input is writable (canonical), so
    // zeroing the account count corrupts the output layout and the
    // harness reports it as a named guest error, never a match.
    let elf = make_elf(&[encode_raw(0x7b, 1, 0, 0, 0), exit()]);
    let inv = Invocation::new(PROG, vec![signer(ALICE)], vec![]);
    let report = execute(&elf, &inv, &Expectation::default());
    match &report.outcome {
        ExecutionOutcome::GuestError { error } => {
            assert!(error.contains("output buffer unparseable"), "{error}")
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn bad_elf_is_load_rejected_not_guest_error() {
    let report = execute(
        b"not an elf at all, definitely",
        &Invocation::new(PROG, vec![], vec![]),
        &Expectation::default(),
    );
    assert_eq!(report.outcome.kind(), "load_rejected");
    assert!(report.elf.info.is_none());
    assert_eq!(report.elf.len, 29);
}

#[test]
fn divergence_ledger_invariant_and_counts() {
    let mut ledger = DivergenceLedger::default();
    let ok = execute(
        &make_elf(&[exit()]),
        &Invocation::new(PROG, vec![], vec![]),
        &Expectation {
            outcome_kind: Some("exited_zero"),
            return_value: None,
        },
    );
    let diverged = execute(
        &make_elf(&[mov_imm(0, 7), exit()]),
        &Invocation::new(PROG, vec![], vec![]),
        &Expectation {
            outcome_kind: Some("exited_zero"),
            return_value: None,
        },
    );
    let bad = execute(
        b"junk",
        &Invocation::new(PROG, vec![], vec![]),
        &Expectation::default(),
    );
    for r in [&ok, &diverged, &bad] {
        ledger.record(r);
    }
    assert!(ledger.invariant_holds());
    assert_eq!(ledger.total, 3);
    assert_eq!(ledger.matched, 1);
    assert_eq!(ledger.diverged, 1);
    assert_eq!(ledger.not_compared, 1);
    assert_eq!(ledger.outcome_counts.get("exited_nonzero"), Some(&1));
    assert_eq!(ledger.error_counts.len(), 1);
}

// Real devnet ELF (ignored; fetch read-only first)

/// Memo v2 program id bytes (MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr).
const MEMO_PROGRAM_ID: [u8; 32] = [
    5, 74, 83, 90, 153, 41, 33, 6, 77, 36, 232, 113, 96, 218, 56, 124, 124, 53, 181, 221, 188, 146,
    187, 129, 228, 31, 168, 64, 65, 5, 68, 141,
];

#[test]
#[ignore = "needs SHC_SBPF_DEVNET_ELF pointing at a read-only fetched devnet ELF"]
fn real_devnet_memo_elf_attempt() {
    let path = std::env::var("SHC_SBPF_DEVNET_ELF")
        .expect("set SHC_SBPF_DEVNET_ELF to the fetched ELF path");
    let elf = std::fs::read(&path).expect("read fetched ELF");
    // Memo semantics: signer accounts + memo bytes as instruction data.
    // Canonical result is exit 0 with the memo logged. We record the
    // exact local outcome either way; the expectation makes any
    // divergence explicit instead of hiding it.
    let inv = Invocation::new(
        MEMO_PROGRAM_ID,
        vec![signer(ALICE)],
        b"hypercore sbpf harness probe".to_vec(),
    );
    let expect = Expectation {
        outcome_kind: Some("exited_zero"),
        return_value: Some(0),
    };
    let report = execute(&elf, &inv, &expect);
    println!("{}", report.summary_line());
    println!("outcome: {:?}", report.outcome);
    println!("elf info: {:?}", report.elf.info);
    println!(
        "static syscalls: {:?}",
        report
            .elf
            .static_syscalls
            .iter()
            .map(|(h, n)| (syscall_name(*h).unwrap_or("<unknown>"), *h, *n))
            .collect::<Vec<_>>()
    );
    println!(
        "unknown static syscalls: {:#x?}",
        report.elf.unknown_static_syscalls
    );
    println!("logs: {:?}", report.logs);
    println!("account diffs: {:?}", report.account_diffs);
}
