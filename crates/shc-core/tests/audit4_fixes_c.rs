//! Regression tests (sBPF/native/bank).
use shc_core::bank_accounts::{
    Account as BankAccount, BankConfig, BankError, BankForks, BankHasher, Hash32,
    RENT_EXEMPT_RENT_EPOCH, RentConfig,
};
use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::native_programs::{
    ED25519_PROGRAM_ID, MAX_NATIVE_COVERAGE_TOTAL_BYTES, account_native_coverage,
    decode_vote_strict, validate_native_strict,
};
use shc_core::sbpf::{
    CpiAccountMeta, CpiCallContext, CpiEngine, CpiFrame, CpiInstruction, CpiStateEffect,
    MAX_CPI_DEPTH, SbpfError, SharedComputeBudget,
};
use shc_core::system_program::{Account, AccountMap, SYSTEM_PROGRAM_ID, SystemInstruction};

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const CAROL: [u8; 32] = [3; 32];
const ROOT: [u8; 32] = [200; 32];
const PROG: [u8; 32] = [10; 32];

fn noop(_: &mut CpiCallContext<'_>, _: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
}
fn budget() -> SharedComputeBudget {
    SharedComputeBudget::new(10_000_000)
}
fn frame(metas: Vec<CpiAccountMeta>) -> CpiFrame {
    CpiFrame::new(ROOT, metas).unwrap()
}

// Pre-existing zero-lamport read-only account survives CPI;
// allocate-then-fund across two CPIs works; drained account purged.
#[test]
fn c4_02_zero_lamport_purge_narrowed() {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(1_000_000));
    let mut zero = Account::system(0);
    zero.owner = PROG;
    zero.data = vec![7, 7, 7];
    accounts.insert(BOB, zero);
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine.register_executor(PROG, noop).unwrap();
    let root = frame(vec![
        CpiAccountMeta::writable_signer(ALICE),
        CpiAccountMeta::readonly(BOB),
        CpiAccountMeta::writable_signer(CAROL),
    ]);
    let ix = CpiInstruction::new(PROG, vec![CpiAccountMeta::readonly(BOB)], vec![]).unwrap();
    engine.invoke(&root, &ix, &mut budget()).unwrap();
    assert_eq!(engine.account(&BOB).unwrap().data, vec![7, 7, 7]);

    // Allocate CAROL (absent -> zero-lamport with space), then fund.
    let alloc = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![CpiAccountMeta::writable_signer(CAROL)],
        SystemInstruction::Allocate { space: 16 }.encode(),
    )
    .unwrap();
    engine.invoke(&root, &alloc, &mut budget()).unwrap();
    let carol = engine.account(&CAROL).expect("allocated account preserved");
    assert_eq!(carol.lamports, 0);
    assert_eq!(carol.data.len(), 16);
    let fund = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(CAROL),
        ],
        SystemInstruction::Transfer { lamports: 500 }.encode(),
    )
    .unwrap();
    engine.invoke(&root, &fund, &mut budget()).unwrap();
    assert_eq!(engine.account(&CAROL).unwrap().lamports, 500);

    // Drain CAROL back to ALICE: purged.
    let drain = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(CAROL),
            CpiAccountMeta::writable(ALICE),
        ],
        SystemInstruction::Transfer { lamports: 500 }.encode(),
    )
    .unwrap();
    engine.invoke(&root, &drain, &mut budget()).unwrap();
    assert!(engine.account(&CAROL).is_none(), "drained account purged");
}

// Noop adapter labelled no-state-effect; checked writes work
// and are owner/writable/conservation constrained.
fn writer(ctx: &mut CpiCallContext<'_>, _: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_account_data(&BOB, vec![9, 9])?;
    ctx.debit_lamports(&BOB, 100)?;
    ctx.credit_lamports(&ALICE, 100)?;
    Ok(())
}
fn minter(ctx: &mut CpiCallContext<'_>, _: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.credit_lamports(&ALICE, 100)
}
fn foreign_writer(ctx: &mut CpiCallContext<'_>, _: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_account_data(&ALICE, vec![1])
}

#[test]
fn c4_03_checked_writes_and_state_effect_label() {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(1_000));
    let mut bob = Account::system(1_000);
    bob.owner = PROG;
    accounts.insert(BOB, bob);
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine.register_executor(PROG, noop).unwrap();
    let root = frame(vec![
        CpiAccountMeta::writable(ALICE),
        CpiAccountMeta::writable(BOB),
    ]);
    let ix = CpiInstruction::new(
        PROG,
        vec![
            CpiAccountMeta::writable(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        vec![],
    )
    .unwrap();
    let out = engine.invoke(&root, &ix, &mut budget()).unwrap();
    assert_eq!(out.state_effect, CpiStateEffect::NoStateEffectObserved);

    // Writer executor in a fresh engine.
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(1_000));
    let mut bob = Account::system(1_000);
    bob.owner = PROG;
    accounts.insert(BOB, bob);
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine.register_executor(PROG, writer).unwrap();
    let out = engine.invoke(&root, &ix, &mut budget()).unwrap();
    assert_eq!(out.state_effect, CpiStateEffect::StateChanged);
    assert_eq!(engine.account(&BOB).unwrap().data, vec![9, 9]);
    assert_eq!(engine.account(&BOB).unwrap().lamports, 900);
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 1_100);

    // Unpaired credit violates conservation and rolls back.
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(1_000));
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine.register_executor(PROG, minter).unwrap();
    let err = engine.invoke(&root, &ix, &mut budget()).unwrap_err();
    assert!(matches!(
        err,
        SbpfError::CpiLamportConservationViolated { .. }
    ));
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 1_000);

    // Data write to foreign-owned account denied.
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(1_000));
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine.register_executor(PROG, foreign_writer).unwrap();
    let err = engine.invoke(&root, &ix, &mut budget()).unwrap_err();
    assert!(matches!(err, SbpfError::CpiAccountWriteDenied { .. }));
}

// Memo duplicate split signer/non-signer merges; executor
// sees merged metas.
fn memo_adapter(_: &mut CpiCallContext<'_>, ix: &CpiInstruction) -> Result<(), SbpfError> {
    assert_eq!(ix.accounts().len(), 1, "merged view");
    assert!(ix.accounts()[0].is_signer);
    Ok(())
}

#[test]
fn c4_06_memo_duplicate_merged() {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(1_000));
    let mut engine = CpiEngine::new(accounts, MAX_CPI_DEPTH).unwrap();
    engine
        .register_native_executor(MEMO_PROGRAM_ID, memo_adapter)
        .unwrap();
    let root = frame(vec![CpiAccountMeta::readonly_signer(ALICE)]);
    let ix = CpiInstruction::new(
        MEMO_PROGRAM_ID,
        vec![
            CpiAccountMeta::readonly_signer(ALICE),
            CpiAccountMeta::readonly(ALICE),
        ],
        b"hi".to_vec(),
    )
    .unwrap();
    engine.invoke(&root, &ix, &mut budget()).unwrap();
}

// Bank: write validation, exempt advance.
struct H;
impl BankHasher for H {
    fn hash_domain(&self, domain: &[u8], parts: &[&[u8]]) -> Hash32 {
        let mut out = [0u8; 32];
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for part in std::iter::once(&domain).chain(parts.iter()) {
            for b in part.iter() {
                h ^= u64::from(*b);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            h ^= part.len() as u64;
        }
        out[0..8].copy_from_slice(&h.to_le_bytes());
        out
    }
}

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
fn c4_12_bank_write_validation_and_exempt_advance() {
    // Exempt balance: (128+0)*3480*2 = 890_880.
    let mut forks = BankForks::genesis(
        bank_config(),
        0,
        vec![(ALICE, BankAccount::system(2_000_000))],
        &H,
    )
    .unwrap();
    forks.new_bank(10, 0).unwrap(); // epoch 1
    // Future rent_epoch rejected.
    let mut bad = BankAccount::system(1_000_000);
    bad.rent_epoch = 5;
    assert!(matches!(
        forks.write_account(10, BOB, Some(bad), None),
        Err(BankError::InvalidAccount(_))
    ));
    // Unjustified exempt marker rejected.
    let mut bad = BankAccount::system(1_000);
    bad.rent_epoch = RENT_EXEMPT_RENT_EPOCH;
    assert!(matches!(
        forks.write_account(10, BOB, Some(bad), None),
        Err(BankError::InvalidAccount(_))
    ));
    // Executable system-owned rejected.
    let mut bad = BankAccount::system(1_000_000);
    bad.executable = true;
    assert!(matches!(
        forks.write_account(10, BOB, Some(bad), None),
        Err(BankError::InvalidAccount(_))
    ));
    // Exempt ALICE: collect advances rent_epoch to 1, no charge.
    let report = forks.collect_rent(10).unwrap();
    assert_eq!(report.lamports_collected, 0);
    let (_, alice) = forks.get_account(10, &ALICE).unwrap().unwrap();
    assert_eq!(alice.rent_epoch, 1);
    assert_eq!(alice.lamports, 2_000_000);
}

// All-zero BLS rejected. Index 0 not self.
#[test]
fn c4_13_14_native_strict() {
    // Vote InitializeAccountV2 discriminant 16, total 4+244 bytes.
    let mut data = vec![0u8; 248];
    data[0..4].copy_from_slice(&16u32.to_le_bytes());
    assert!(decode_vote_strict(&data).is_err(), "all-zero BLS");
    data[68] = 1; // bls pubkey nonzero
    assert!(decode_vote_strict(&data).is_err(), "all-zero proof");
    data[116] = 1;
    assert!(decode_vote_strict(&data).is_ok());

    // Ed25519 entry with instruction index 0: context-free strict
    // must need transaction context, not treat 0 as self.
    let mut data = vec![1u8, 0];
    data.extend_from_slice(&[0u8; 14]);
    let err = validate_native_strict(&ED25519_PROGRAM_ID, &data).unwrap_err();
    assert!(
        format!("{err:?}").contains("NeedsTransactionContext"),
        "{err:?}"
    );
}

// Byte budget truncates and stops.
#[test]
fn c4_16_coverage_byte_budget() {
    let big = vec![0u8; MAX_NATIVE_COVERAGE_TOTAL_BYTES + 1];
    let prog = [9u8; 32];
    let small: &[u8] = b"x";
    let acc = account_native_coverage([(&prog, big.as_slice()), (&prog, small)].into_iter());
    assert!(acc.truncated);
    assert_eq!(
        acc.total_instructions, 0,
        "over-budget ix not counted, stream stopped"
    );
}
