#![allow(dead_code, clippy::too_many_arguments)]
//! (sBPF / native / bank) regression tests.
//! Model only; nothing here claims canonical Solana equivalence.

use shc_core::bank_accounts::{
    Account as BankAccount, BankConfig, BankForks, BankHasher, Hash32, RentConfig,
};
use shc_core::native_programs::{
    ED25519_PROGRAM_ID, NativeProgram, validate_any_native_strict_cpi,
};
use shc_core::sbpf::{
    Config, CpiAccountMeta, CpiCallContext, CpiEngine, CpiFrame, CpiInstruction, MAX_CPI_ALLOWLIST,
    MAX_CPI_DEPTH, Memory, Program, SbpfError, SharedComputeBudget, SyscallHandler, encode_raw,
};
use shc_core::state::{AccountState, State, StateDiff};
use shc_core::system_program::{
    Account, AccountMap, AccountMeta, RentParams, SYSTEM_PROGRAM_ID, SystemContext, SystemError,
    SystemInstruction, apply,
};

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const ROOT: [u8; 32] = [200; 32];
const PROG_A: [u8; 32] = [10; 32];
const PROG_B: [u8; 32] = [11; 32];
const TEXT_VADDR: u64 = 0x1_0000_0000;

fn ins(opcode: u8, dst: u8, src: u8, offset: i16, imm: i32) -> [u8; 8] {
    encode_raw(opcode, dst, src, offset, imm)
}
fn exit() -> [u8; 8] {
    ins(0x95, 0, 0, 0, 0)
}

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

fn noop(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
}

fn engine() -> CpiEngine {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(10_000));
    CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap()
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

// Setup allocation hard-capped before allocation.
#[test]
fn h6_setup_too_large_rejected() {
    let prog = Program::from_elf(&make_elf(&[exit()])).unwrap();
    let cfg = Config {
        stack_size: 16 * 1024 * 1024,
        heap_size: 16 * 1024 * 1024,
        ..Config::default()
    };
    assert!(matches!(
        prog.run(&[], &cfg),
        Err(SbpfError::SetupTooLarge { .. })
    ));
}

// Panicking handler contained; handler reusable after.
struct PanicOnce {
    armed: bool,
    ended: bool,
}
impl SyscallHandler for PanicOnce {
    fn syscall(
        &mut self,
        _hash: u32,
        _regs: &mut [u64; 11],
        _memory: &mut Memory,
    ) -> Result<u64, SbpfError> {
        if self.armed {
            self.armed = false;
            panic!("handler boom");
        }
        Ok(0)
    }
    fn end_run(&mut self, _success: bool) {
        self.ended = true;
    }
}

#[test]
fn m3_handler_panic_contained() {
    // call <any hash>: opcode 0x85 imm = syscall hash.
    let prog = Program::from_elf(&make_elf(&[ins(0x85, 0, 0, 0, 42), exit()])).unwrap();
    let mut handler = PanicOnce {
        armed: true,
        ended: false,
    };
    let err = prog
        .run_with_syscalls(&[], &Config::default(), &mut handler)
        .unwrap_err();
    assert_eq!(err, SbpfError::HandlerPanicked);
    assert!(handler.ended, "end_run rollback must run after panic");
    // Reusable: second run succeeds.
    prog.run_with_syscalls(&[], &Config::default(), &mut handler)
        .unwrap();
}

// State commit purges zero-lamport; forged program-owned
// data change and nonce jump rejected.
fn acct_state(
    lamports: u64,
    owner: [u8; 32],
    data: Vec<u8>,
    nonce: u64,
    version: u64,
) -> AccountState {
    AccountState {
        lamports,
        owner,
        data,
        nonce,
        version,
    }
}

#[test]
fn h2_state_purges_zero_lamport_with_data() {
    let mut state = State::new();
    state.insert(ALICE, acct_state(100, [0; 32], vec![9; 64], 0, 1));
    let diff = StateDiff {
        tx_id: [1; 32],
        seq: 1,
        read_versions: vec![(ALICE, 1)],
        writes: vec![
            (ALICE, acct_state(0, [0; 32], vec![9; 64], 0, 2)),
            (BOB, acct_state(100, [0; 32], vec![], 0, 1)),
        ],
        fee_charged: 0,
        success: true,
    };
    state.commit_diff(diff).unwrap();
    assert!(state.get(&ALICE).is_none(), "zero-lamport account purged");
    assert_eq!(state.get(&BOB).unwrap().lamports, 100);
}

#[test]
fn m9_forged_diff_rules() {
    let prog_owner = [77; 32];
    let mut state = State::new();
    state.insert(ALICE, acct_state(100, prog_owner, vec![1; 8], 0, 1));
    state.insert(BOB, acct_state(100, [0; 32], vec![], 0, 1));
    // Data change on program-owned account rejected.
    let diff = StateDiff {
        tx_id: [2; 32],
        seq: 1,
        read_versions: vec![(ALICE, 1)],
        writes: vec![(ALICE, acct_state(100, prog_owner, vec![2; 8], 0, 2))],
        fee_charged: 0,
        success: true,
    };
    assert!(state.commit_diff(diff.clone()).is_err());
    // Debit of program-owned account rejected.
    let diff = StateDiff {
        writes: vec![
            (ALICE, acct_state(50, prog_owner, vec![1; 8], 0, 2)),
            (BOB, acct_state(150, [0; 32], vec![], 0, 2)),
        ],
        read_versions: vec![(ALICE, 1), (BOB, 1)],
        ..diff.clone()
    };
    assert!(state.commit_diff(diff).is_err());
    // Nonce jump rejected.
    let diff = StateDiff {
        tx_id: [3; 32],
        seq: 1,
        read_versions: vec![(BOB, 1)],
        writes: vec![(BOB, acct_state(100, [0; 32], vec![], 5, 2))],
        fee_charged: 0,
        success: true,
    };
    assert!(state.commit_diff(diff).is_err());
}

// Snapshot cost charged; insert cap; allowlist cap.
#[test]
fn h3_snapshot_cost_and_caps() {
    let mut accounts = AccountMap::new();
    let mut big = Account::system(10_000);
    big.data = vec![1u8; 100_000];
    accounts.insert(ALICE, big);
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine.register_executor(PROG_A, noop).unwrap();
    let ix = CpiInstruction::new(PROG_A, vec![CpiAccountMeta::writable(ALICE)], vec![]).unwrap();
    // Budget covers base cost but not the 100k snapshot bytes.
    let mut budget = SharedComputeBudget::new(50_000);
    assert!(matches!(
        engine.invoke(&root_frame(), &ix, &mut budget),
        Err(SbpfError::CpiComputeBudgetExceeded { .. })
    ));
    // Oversized insert rejected.
    let mut huge = Account::system(1);
    huge.data = vec![0u8; 10 * 1024 * 1024 + 1];
    assert!(engine.insert_account(BOB, huge).is_err());
}

#[test]
fn m11_allowlist_capped() {
    let mut engine = engine();
    // Allowlist may be pre-seeded with native ids; fill to the cap.
    let mut added = 0usize;
    for i in 0..MAX_CPI_ALLOWLIST {
        let mut id = [0u8; 32];
        id[0..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        id[31] = 0xAA;
        if engine.allow_program(id).is_err() {
            break;
        }
        added += 1;
    }
    assert!(added > 0 && added <= MAX_CPI_ALLOWLIST);
    let mut extra = [0u8; 32];
    extra[31] = 0xBB;
    assert!(engine.allow_program(extra).is_err());
    // Re-allowing an existing id is a no-op success.
    let mut first = [0u8; 32];
    first[0..8].copy_from_slice(&1u64.to_le_bytes());
    first[31] = 0xAA;
    engine.allow_program(first).unwrap();
}

// Legacy registration cannot replace or downgrade natives.
#[test]
fn m1_legacy_registration_guards() {
    let mut engine = engine();
    assert!(engine.register_executor(SYSTEM_PROGRAM_ID, noop).is_err());
    assert!(
        engine
            .register_executor(NativeProgram::Vote.program_id(), noop)
            .is_err()
    );
    engine.register_executor(PROG_A, noop).unwrap();
    assert!(engine.register_executor(PROG_A, noop).is_err());
}

// Shape-only native rejected in CPI by default; opt-in allows;
// precompile index-0 rejected in CPI context.
#[test]
fn m2_native_cpi_gate() {
    // CompactUpdateVoteState (discriminant 12) is shape-only:
    // must not pass the CPI gate without explicit opt-in.
    let vote = NativeProgram::Vote.program_id();
    assert!(
        validate_any_native_strict_cpi(&vote, &[12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0], false)
            .is_err()
    );
    assert!(
        validate_any_native_strict_cpi(&vote, &[12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0], true).is_ok()
    );
    // Ed25519 entry referencing instruction 0: rejected in CPI.
    // Header: count=1, padding, offsets... build minimal entry with
    // signature_instruction_index = 0.
    let mut data = vec![1u8, 0];
    data.extend_from_slice(&[0u8; 14]); // offsets struct (7 x u16)
    assert!(validate_any_native_strict_cpi(&ED25519_PROGRAM_ID, &data, true).is_err());
}

// Nested CPI failure caught by executor still aborts outer.
fn inner_fails(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Err(SbpfError::CpiProgramUnsupported { program_id: PROG_B })
}
fn outer_catches(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    let ix = CpiInstruction::new(PROG_B, vec![], vec![]).unwrap();
    let _ = ctx.invoke(&ix); // catch and swallow
    Ok(())
}

#[test]
fn m10_nested_failure_aborts_outer() {
    let mut engine = engine();
    engine.register_executor(PROG_A, outer_catches).unwrap();
    engine.register_executor(PROG_B, inner_fails).unwrap();
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert!(engine.invoke(&root_frame(), &ix, &mut budget).is_err());
}

// Sysvar identity + rent params.
#[test]
fn m8_sysvar_identity_and_rent_params() {
    let ctx = SystemContext::default();
    let mut map: AccountMap = [(ALICE, Account::system(1_000_000))].into_iter().collect();
    // Advance nonce with wrong sysvar id.
    let err = apply(
        &mut map,
        &[
            AccountMeta::writable(ALICE),
            AccountMeta::readonly([9; 32]),
            AccountMeta::readonly_signer(ALICE),
        ],
        &SystemInstruction::AdvanceNonceAccount,
        &ctx,
    )
    .unwrap_err();
    assert!(matches!(err, SystemError::InvalidSysvarAccount { .. }));
    // Zero rent params rejected.
    let bad_ctx = SystemContext {
        rent: RentParams {
            lamports_per_byte_year: 0,
            ..RentParams::CLASSIC
        },
        ..SystemContext::default()
    };
    let err = apply(
        &mut map,
        &[
            AccountMeta::writable_signer(ALICE),
            AccountMeta::writable(BOB),
        ],
        &SystemInstruction::Transfer { lamports: 1 },
        &bad_ctx,
    )
    .unwrap_err();
    assert!(matches!(err, SystemError::InvalidContext));
}

// Bank: root history independence, trusted hash, rent
// binding, arrears.
struct TestHasher;
impl BankHasher for TestHasher {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> Hash32 {
        let mut out = [0u8; 32];
        for lane in 0..4u64 {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325 ^ lane.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut mix = |bytes: &[u8]| {
                for &byte in bytes {
                    hash ^= byte as u64;
                    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                }
            };
            mix(&(domain.len() as u64).to_le_bytes());
            mix(domain);
            for part in parts {
                mix(&(part.len() as u64).to_le_bytes());
                mix(part);
            }
            out[lane as usize * 8..lane as usize * 8 + 8].copy_from_slice(&hash.to_le_bytes());
        }
        out
    }
}
const H: TestHasher = TestHasher;

fn bank_config() -> BankConfig {
    BankConfig {
        max_banks: 64,
        max_root_distance_slots: 1_000,
        max_accounts: 1_000,
        max_total_data_bytes: 10_000_000,
        slots_per_epoch: 10,
        rent: RentConfig {
            collection_enabled: true,
            ..RentConfig::default()
        },
    }
}

#[test]
fn bank_manifest_trusted_hash_and_tamper() {
    let forks = BankForks::genesis(
        bank_config(),
        0,
        vec![(ALICE, BankAccount::system(1_000_000))],
        &H,
    )
    .unwrap();
    let manifest = forks.snapshot_manifest(0, &H).unwrap();
    manifest.verify_internal_consistency(&H).unwrap();
    let trusted = manifest.bank_hash;
    manifest
        .verify_against_trusted_bank_hash(&H, &trusted)
        .unwrap();
    // Fabricated-but-consistent manifest fails trusted check.
    assert!(
        manifest
            .verify_against_trusted_bank_hash(&H, &[42; 32])
            .is_err()
    );
    // Tampered header field breaks bank-hash recomputation.
    let mut tampered = manifest.clone();
    tampered.tx_count += 1;
    assert!(tampered.verify_internal_consistency(&H).is_err());
    let mut tampered = manifest.clone();
    tampered.rent_collected += 100;
    tampered.rent_distributable += 100;
    assert!(tampered.verify_internal_consistency(&H).is_err());
    // Encode/decode round-trip.
    let decoded = shc_core::bank_accounts::SnapshotManifest::decode(&manifest.encode()).unwrap();
    assert_eq!(decoded, manifest);
    decoded
        .verify_against_trusted(&H, &trusted, &bank_config())
        .unwrap();
}

#[test]
fn bank_rent_arrears_charged_for_elapsed_epochs() {
    // Account below exemption: 500_000 lamports, 0 data.
    // due/epoch = 128 * 3480 / epochs_per_year... exact value from
    // RentConfig::default; assert multi-epoch > single-epoch.
    let mut forks = BankForks::genesis(
        bank_config(),
        0,
        vec![(ALICE, BankAccount::system(500_000))],
        &H,
    )
    .unwrap();
    // Jump to epoch 3 (slot 30) without collecting in between.
    forks.new_bank(30, 0).unwrap();
    let report = forks.collect_rent(30).unwrap();
    let single = RentConfig::default().rent_due_per_epoch(0).unwrap();
    assert_eq!(report.lamports_collected, single * 3, "3 epochs arrears");
    // Second call same epoch charges nothing more.
    let report2 = forks.collect_rent(30).unwrap();
    assert_eq!(report2.lamports_collected, 0);
}
