//! Remaining Acknowledged sBPF/CPI/PDA/syscall fixes:
//! Strict program-account owner/executable binding
//! native CPI present-account ownership + secp256r1 point-on-curve.
//! (system self-withdraw/absent-account and pipeline
//! memo duplicates are covered in system_program unit tests and
//! the pipeline memo path respectively.)

use shc_core::native_programs::{
    ADDRESS_LOOKUP_TABLE_PROGRAM_ID, BPF_LOADER_UPGRADEABLE_PROGRAM_ID, NATIVE_LOADER_PROGRAM_ID,
    NativeParseError, VOTE_PROGRAM_ID, validate_secp256r1_strict,
};
use shc_core::sbpf::{
    CpiAccountMeta, CpiCallContext, CpiEngine, CpiFrame, CpiInstruction, MAX_CPI_DEPTH, SbpfError,
    SharedComputeBudget, find_program_address,
};
use shc_core::system_program::{Account, AccountMap, SYSTEM_PROGRAM_ID};

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const ROOT: [u8; 32] = [200; 32];
const PROG: [u8; 32] = [10; 32];

fn noop(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
}

fn owned(owner: [u8; 32], lamports: u64) -> Account {
    Account {
        lamports,
        owner,
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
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

#[test]
fn c_c_08_strict_binding_requires_owner_class_and_executable_mark() {
    let ix = CpiInstruction::new(PROG, vec![CpiAccountMeta::writable(BOB)], vec![]).unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);

    // Present but system-owned: a plain user account is not a program.
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(10_000));
    accounts.insert(PROG, Account::system(1));
    let mut engine = CpiEngine::new_strict(accounts, MAX_CPI_DEPTH).unwrap();
    engine.register_executor(PROG, noop).unwrap();
    assert!(matches!(
        engine.invoke(&root_frame(), &ix, &mut budget),
        Err(SbpfError::CpiProgramAccountOwnerMismatch { program_id, .. })
            if program_id == PROG
    ));
    // Preflight agrees with dispatch.
    assert!(matches!(
        engine.preflight_invoke(&root_frame(), &ix, &Vec::new(), &budget),
        Err(SbpfError::CpiProgramAccountOwnerMismatch { .. })
    ));

    // Loader-owned but not marked executable: still rejected.
    engine
        .insert_account(PROG, owned(BPF_LOADER_UPGRADEABLE_PROGRAM_ID, 1))
        .unwrap();
    assert!(matches!(
        engine.invoke(&root_frame(), &ix, &mut budget),
        Err(SbpfError::CpiProgramAccountNotExecutable { program_id })
            if program_id == PROG
    ));

    // Loader-owned + marked executable from committed state: binds.
    engine.mark_program_executable(PROG);
    assert!(engine.is_program_executable(&PROG));
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();

    // Known native program account must be native-loader-owned.
    let vote_ix = CpiInstruction::new(VOTE_PROGRAM_ID, vec![], vec![5, 0, 0, 0, 10]).unwrap();
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(10_000));
    accounts.insert(VOTE_PROGRAM_ID, Account::system(1));
    let mut engine = CpiEngine::new_strict(accounts, MAX_CPI_DEPTH).unwrap();
    engine
        .register_native_executor(VOTE_PROGRAM_ID, noop)
        .unwrap();
    assert!(matches!(
        engine.invoke(&root_frame(), &vote_ix, &mut budget),
        Err(SbpfError::CpiProgramAccountOwnerMismatch { .. })
    ));
    engine
        .insert_account(VOTE_PROGRAM_ID, owned(NATIVE_LOADER_PROGRAM_ID, 1))
        .unwrap();
    // Native programs are executable by definition: no mark needed.
    engine.invoke(&root_frame(), &vote_ix, &mut budget).unwrap();
}

#[test]
fn c4_13_native_cpi_gate_rejects_present_wrong_owner_state_account() {
    let mut budget = SharedComputeBudget::new(1_000_000);
    // Vote UpdateCommission with the vote account present but
    // system-owned: shape is fine, ownership is not.
    let vote_account = [55; 32];
    let ix = CpiInstruction::new(
        VOTE_PROGRAM_ID,
        vec![CpiAccountMeta::writable(vote_account)],
        vec![5, 0, 0, 0, 10],
    )
    .unwrap();
    let frame = CpiFrame::new(ROOT, vec![CpiAccountMeta::writable(vote_account)]).unwrap();
    let mut accounts = AccountMap::new();
    accounts.insert(vote_account, Account::system(1_000));
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine
        .register_native_executor(VOTE_PROGRAM_ID, noop)
        .unwrap();
    assert!(matches!(
        engine.invoke(&frame, &ix, &mut budget),
        Err(SbpfError::CpiNativeInstructionInvalid { program_id, .. })
            if program_id == VOTE_PROGRAM_ID
    ));
    assert!(matches!(
        engine.preflight_invoke(&frame, &ix, &Vec::new(), &budget),
        Err(SbpfError::CpiNativeInstructionInvalid { .. })
    ));
    // Vote-owned: passes the gate to the adapter.
    engine
        .insert_account(vote_account, owned(VOTE_PROGRAM_ID, 1_000))
        .unwrap();
    engine.invoke(&frame, &ix, &mut budget).unwrap();

    // Loader Write: buffer account must be loader-owned when present.
    let buffer = [56; 32];
    let authority = [57; 32];
    let mut data = 1u32.to_le_bytes().to_vec(); // Write
    data.extend_from_slice(&0u32.to_le_bytes()); // offset
    data.extend_from_slice(&1u64.to_le_bytes()); // byte count
    data.push(0xAB);
    let ix = CpiInstruction::new(
        BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable(buffer),
            CpiAccountMeta::readonly_signer(authority),
        ],
        data,
    )
    .unwrap();
    let frame = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(buffer),
            CpiAccountMeta::readonly_signer(authority),
        ],
    )
    .unwrap();
    let mut accounts = AccountMap::new();
    accounts.insert(buffer, Account::system(1_000));
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine
        .register_native_executor(BPF_LOADER_UPGRADEABLE_PROGRAM_ID, noop)
        .unwrap();
    assert!(matches!(
        engine.invoke(&frame, &ix, &mut budget),
        Err(SbpfError::CpiNativeInstructionInvalid { .. })
    ));
    engine
        .insert_account(buffer, owned(BPF_LOADER_UPGRADEABLE_PROGRAM_ID, 1_000))
        .unwrap();
    engine.invoke(&frame, &ix, &mut budget).unwrap();
}

#[test]
fn c4_13_lookup_table_create_rejects_existing_table_account() {
    let authority = [42u8; 32];
    let payer = [43u8; 32];
    let slot = 12_345u64;
    let (table, bump) = find_program_address(
        &[&authority, &slot.to_le_bytes()],
        &ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
    )
    .unwrap();
    let mut data = 0u32.to_le_bytes().to_vec(); // Create
    data.extend_from_slice(&slot.to_le_bytes());
    data.push(bump);
    let ix = CpiInstruction::new(
        ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable(table),
            CpiAccountMeta::readonly_signer(authority),
            CpiAccountMeta::writable_signer(payer),
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ],
        data,
    )
    .unwrap();
    let frame = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(table),
            CpiAccountMeta::readonly_signer(authority),
            CpiAccountMeta::writable_signer(payer),
            CpiAccountMeta::readonly(SYSTEM_PROGRAM_ID),
        ],
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);

    // Existing ALT-owned table cannot be re-created.
    let mut accounts = AccountMap::new();
    accounts.insert(table, owned(ADDRESS_LOOKUP_TABLE_PROGRAM_ID, 1_000));
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine
        .register_native_executor(ADDRESS_LOOKUP_TABLE_PROGRAM_ID, noop)
        .unwrap();
    assert!(matches!(
        engine.invoke(&frame, &ix, &mut budget),
        Err(SbpfError::CpiNativeInstructionInvalid { .. })
    ));
    // Empty system account is the canonical create target.
    engine.insert_account(table, Account::system(0)).unwrap();
    engine.invoke(&frame, &ix, &mut budget).unwrap();
}

fn secp256r1_ix(pubkey: [u8; 33]) -> Vec<u8> {
    // One entry, self-referenced slices after the 16-byte header:
    // signature (64) | pubkey (33) | message (3).
    let mut data = vec![1u8, 0];
    for field in [16u16, 0xFFFF, 80, 0xFFFF, 113, 3, 0xFFFF] {
        data.extend_from_slice(&field.to_le_bytes());
    }
    let mut r = [0u8; 32];
    r[31] = 1;
    let mut s = [0u8; 32];
    s[31] = 1;
    data.extend_from_slice(&r);
    data.extend_from_slice(&s);
    data.extend_from_slice(&pubkey);
    data.extend_from_slice(b"msg");
    data
}

#[test]
fn c4_13_secp256r1_pubkey_must_be_on_curve() {
    // Generator point G (Gy odd, prefix 0x03) and -G (0x02) pass.
    let gx: [u8; 32] = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96,
    ];
    for prefix in [0x02u8, 0x03] {
        let mut key = [0u8; 33];
        key[0] = prefix;
        key[1..].copy_from_slice(&gx);
        let data = secp256r1_ix(key);
        assert_eq!(validate_secp256r1_strict(&data, &[&data], 0).unwrap(), 1);
    }
    // x = 1: x^3 - 3x + b is a non-residue mod p — no such point.
    let mut key = [0u8; 33];
    key[0] = 0x02;
    key[32] = 1;
    let data = secp256r1_ix(key);
    assert!(matches!(
        validate_secp256r1_strict(&data, &[&data], 0),
        Err(NativeParseError::InvalidSecp256k1Scalar {
            field: "secp256r1 pubkey not on curve",
            ..
        })
    ));
}
