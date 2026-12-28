//! sBPF execution wiring into the replay path
//! (`sbpf_pipeline::execute_replay_tx`): program + programdata
//! loading, instruction execution against replay `AccountMap`
//! state, atomic commit/rollback, and fail-closed behaviour on
//! a missing program, missing programdata, unproven-for-slot
//! ELF, or missing account pre-state.
//!
//! Everything is synthetic and labelled as such: hand-built ELF
//! bytes and hand-built fetched accounts, no network, no keys,
//! no funds. A committed synthetic transaction proves the wiring
//! executes and commits under the `sbpf_devnet` model; it is not
//! devnet/mainnet equivalence and moves no coverage number by
//! itself — that needs `block_replay` to route real
//! `unsupported-program` transactions here with real pre-state.

use shc_core::sbpf::{SYSCALL_ABORT, encode_raw};
use shc_core::system_program::{Account, AccountMap};
use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    BPF_LOADER_UPGRADEABLE_ID,
};
use shc_oracle::sbpf_pipeline::{
    ElfResolveError, ProgramElfCache, ReplayAccountMeta, ReplayInstruction, ReplayTx,
    ReplayTxOutcome, ReplayUncovered, execute_replay_tx,
};

const PROG: [u8; 32] = [9; 32];
const PDATA: [u8; 32] = [11; 32];
const PROG2: [u8; 32] = [10; 32];
const PDATA2: [u8; 32] = [12; 32];
const COUNTER: [u8; 32] = [1; 32];
const TEXT_VADDR: u64 = 0x1_0000_0000;
const SLOT: u64 = 500;
const DEPLOY_SLOT: u64 = 480;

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

/// Synthetic counter program: increments byte 0 of account 0's
/// data. Serialized input: num_accounts (8) + account header
/// (88) puts account 0's data at input offset 96; r1 = input.
fn counter_elf() -> Vec<u8> {
    make_elf(&[
        encode_raw(0x71, 2, 1, 96, 0), // ldxb r2, [r1+96]
        encode_raw(0x07, 2, 0, 0, 1),  // add64 r2, 1
        encode_raw(0x73, 1, 2, 96, 0), // stxb [r1+96], r2
        encode_raw(0xb7, 0, 0, 0, 0),  // mov r0, 0
        encode_raw(0x95, 0, 0, 0, 0),  // exit
    ])
}

fn exit_seven_elf() -> Vec<u8> {
    make_elf(&[encode_raw(0xb7, 0, 0, 0, 7), encode_raw(0x95, 0, 0, 0, 0)])
}

fn abort_elf() -> Vec<u8> {
    make_elf(&[
        encode_raw(0x85, 0, 0, 0, SYSCALL_ABORT as i32),
        encode_raw(0x95, 0, 0, 0, 0),
    ])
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

fn fetch(context_slot: u64, accounts: Vec<AccountSlot>) -> AccountFetch {
    let found = accounts.iter().filter(|s| s.exists()).count();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://api.devnet.solana.com".to_string(),
            cluster: "devnet".to_string(),
            fetched_at_label: "nr01-synthetic".to_string(),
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

/// Synthetic upgradeable-loader program + programdata fetch.
fn program_fetch(
    prog: [u8; 32],
    pdata: [u8; 32],
    context_slot: u64,
    deploy_slot: u64,
    elf: &[u8],
) -> AccountFetch {
    let mut program_data = Vec::new();
    program_data.extend_from_slice(&2u32.to_le_bytes()); // program state
    program_data.extend_from_slice(&pdata);
    let mut pdata_data = Vec::new();
    pdata_data.extend_from_slice(&3u32.to_le_bytes()); // programdata state
    pdata_data.extend_from_slice(&deploy_slot.to_le_bytes());
    pdata_data.push(0); // no upgrade authority
    pdata_data.extend_from_slice(&[0u8; 32]);
    assert_eq!(pdata_data.len(), 45);
    pdata_data.extend_from_slice(elf);
    fetch(
        context_slot,
        vec![
            AccountSlot {
                pubkey: prog,
                account: Some(snapshot(BPF_LOADER_UPGRADEABLE_ID, true, program_data)),
            },
            AccountSlot {
                pubkey: pdata,
                account: Some(snapshot(BPF_LOADER_UPGRADEABLE_ID, false, pdata_data)),
            },
        ],
    )
}

fn counter_state(value: u8) -> AccountMap {
    let mut state = AccountMap::new();
    state.insert(
        COUNTER,
        Account {
            lamports: 2_000_000,
            owner: PROG,
            data: vec![value],
            nonce: 0,
            version: 0,
        },
    );
    state
}

fn counter_tx() -> ReplayTx {
    ReplayTx {
        instructions: vec![ReplayInstruction {
            program_id: PROG,
            accounts: vec![ReplayAccountMeta {
                key: COUNTER,
                is_signer: false,
                is_writable: true,
            }],
            data: vec![],
        }],
    }
}

#[test]
fn custom_program_tx_executes_end_to_end_and_commits() {
    let elf = counter_elf();
    let fetched = program_fetch(PROG, PDATA, SLOT, DEPLOY_SLOT, &elf);
    let mut state = counter_state(41);
    let mut cache = ProgramElfCache::default();

    // Two instructions in one tx: the second sees the first's
    // effect, and both commit atomically (41 -> 43).
    let mut tx = counter_tx();
    tx.instructions.push(tx.instructions[0].clone());
    let report = execute_replay_tx(
        &mut state,
        &mut cache,
        "devnet",
        Some(SLOT),
        &[&fetched],
        &tx,
    );
    println!("{}", report.summary_line());
    assert_eq!(report.outcome, ReplayTxOutcome::Committed);
    assert!(report.covered());
    assert_eq!(report.instructions.len(), 2);
    assert_eq!(report.instructions[0].program_source, "fetch");
    assert_eq!(report.committed_keys, vec![COUNTER]);
    assert_eq!(state[&COUNTER].data, vec![43]);
    assert_eq!(state[&COUNTER].lamports, 2_000_000);
    assert!(cache.contains_in_cluster("devnet", &PROG));

    // Second transaction, no fetches: resolved from the cache
    // (proven for the slot) and commits again (43 -> 44).
    let report = execute_replay_tx(
        &mut state,
        &mut cache,
        "devnet",
        Some(SLOT),
        &[],
        &counter_tx(),
    );
    assert_eq!(report.outcome, ReplayTxOutcome::Committed);
    assert_eq!(report.instructions[0].program_source, "cache");
    assert_eq!(state[&COUNTER].data, vec![44]);
}

#[test]
fn missing_program_fails_closed_state_untouched() {
    let mut state = counter_state(41);
    let before = state.clone();
    let mut cache = ProgramElfCache::default();
    let report = execute_replay_tx(
        &mut state,
        &mut cache,
        "devnet",
        Some(SLOT),
        &[],
        &counter_tx(),
    );
    assert!(!report.covered());
    assert_eq!(
        report.outcome,
        ReplayTxOutcome::Uncovered {
            instruction_index: Some(0),
            reason: ReplayUncovered::ProgramUnresolved {
                program_id: PROG,
                error: ElfResolveError::NotFetched { program_id: PROG },
            },
        }
    );
    assert!(report.instructions.is_empty());
    assert_eq!(state, before);
}

#[test]
fn missing_programdata_fails_closed_and_names_next_fetch() {
    // Program account fetched, programdata not: the exact next
    // key is named and nothing executes.
    let mut program_data = Vec::new();
    program_data.extend_from_slice(&2u32.to_le_bytes());
    program_data.extend_from_slice(&PDATA);
    let fetched = fetch(
        SLOT,
        vec![AccountSlot {
            pubkey: PROG,
            account: Some(snapshot(BPF_LOADER_UPGRADEABLE_ID, true, program_data)),
        }],
    );
    let mut state = counter_state(41);
    let before = state.clone();
    let mut cache = ProgramElfCache::default();
    let report = execute_replay_tx(
        &mut state,
        &mut cache,
        "devnet",
        Some(SLOT),
        &[&fetched],
        &counter_tx(),
    );
    assert!(!report.covered());
    assert_eq!(
        report.outcome,
        ReplayTxOutcome::Uncovered {
            instruction_index: Some(0),
            reason: ReplayUncovered::ProgramUnresolved {
                program_id: PROG,
                error: ElfResolveError::NeedsProgramData {
                    program_id: PROG,
                    programdata_address: PDATA,
                },
            },
        }
    );
    assert_eq!(state, before);
}

#[test]
fn missing_account_prestate_fails_closed_state_untouched() {
    let elf = counter_elf();
    let fetched = program_fetch(PROG, PDATA, SLOT, DEPLOY_SLOT, &elf);
    // Pre-state has no COUNTER account at all.
    let mut state = AccountMap::new();
    let mut cache = ProgramElfCache::default();
    let report = execute_replay_tx(
        &mut state,
        &mut cache,
        "devnet",
        Some(SLOT),
        &[&fetched],
        &counter_tx(),
    );
    assert!(!report.covered());
    assert_eq!(
        report.outcome,
        ReplayTxOutcome::Uncovered {
            instruction_index: Some(0),
            reason: ReplayUncovered::MissingPreState { key: COUNTER },
        }
    );
    assert!(state.is_empty());
}

#[test]
fn program_error_rolls_back_whole_tx() {
    // ix1 increments the counter, ix2 (second synthetic program)
    // exits 7: canonical program error, ix1's effect rolled back.
    let fetched = program_fetch(PROG, PDATA, SLOT, DEPLOY_SLOT, &counter_elf());
    let fetched2 = program_fetch(PROG2, PDATA2, SLOT, DEPLOY_SLOT, &exit_seven_elf());
    let mut tx = counter_tx();
    tx.instructions.push(ReplayInstruction {
        program_id: PROG2,
        accounts: vec![],
        data: vec![],
    });
    let mut state = counter_state(41);
    let before = state.clone();
    let mut cache = ProgramElfCache::default();
    let report = execute_replay_tx(
        &mut state,
        &mut cache,
        "devnet",
        Some(SLOT),
        &[&fetched, &fetched2],
        &tx,
    );
    assert_eq!(
        report.outcome,
        ReplayTxOutcome::ProgramError {
            instruction_index: 1,
            return_value: 7,
        }
    );
    assert!(report.covered());
    assert_eq!(report.instructions.len(), 2);
    assert!(report.committed_keys.is_empty());
    assert_eq!(state, before);
}

#[test]
fn guest_error_rolls_back_and_is_not_covered() {
    let fetched = program_fetch(PROG, PDATA, SLOT, DEPLOY_SLOT, &counter_elf());
    let fetched2 = program_fetch(PROG2, PDATA2, SLOT, DEPLOY_SLOT, &abort_elf());
    let mut tx = counter_tx();
    tx.instructions.push(ReplayInstruction {
        program_id: PROG2,
        accounts: vec![],
        data: vec![],
    });
    let mut state = counter_state(41);
    let before = state.clone();
    let mut cache = ProgramElfCache::default();
    let report = execute_replay_tx(
        &mut state,
        &mut cache,
        "devnet",
        Some(SLOT),
        &[&fetched, &fetched2],
        &tx,
    );
    assert!(!report.covered());
    match &report.outcome {
        ReplayTxOutcome::ExecutionFailed {
            instruction_index,
            kind,
            ..
        } => {
            assert_eq!(*instruction_index, 1);
            assert_eq!(*kind, "guest_error");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(state, before);
}

#[test]
fn elf_deployed_after_replay_slot_fails_closed() {
    // ELF deployed at slot 600 cannot cover a slot-500 replay,
    // even though it was fetched successfully.
    let fetched = program_fetch(PROG, PDATA, 600, 600, &counter_elf());
    let mut state = counter_state(41);
    let before = state.clone();
    let mut cache = ProgramElfCache::default();
    let report = execute_replay_tx(
        &mut state,
        &mut cache,
        "devnet",
        Some(SLOT),
        &[&fetched],
        &counter_tx(),
    );
    assert!(!report.covered());
    assert_eq!(
        report.outcome,
        ReplayTxOutcome::Uncovered {
            instruction_index: Some(0),
            reason: ReplayUncovered::ElfUnprovenForSlot {
                program_id: PROG,
                slot: SLOT,
                proof_kind: "deploy-after-slot",
            },
        }
    );
    assert_eq!(state, before);
}
