#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Canonical PDA differential hardening: off-curve rejection, bump
//! search order, published vectors, and CPI signer-seed privilege
//! edge cases.
//!
//! Reference behaviour pinned here (Solana `Pubkey`):
//! `create_program_address` hashes seeds || program_id ||
//! "ProgramDerivedAddress" and fails (`InvalidSeeds`) when the hash
//! decompresses as an Ed25519 point (`CompressedEdwardsY`
//! decompression, the `is_on_curve` test); `try_find_program_address`
//! tries bump seeds 255 down to 1 inclusive and returns the first
//! off-curve candidate. Expected addresses below are published
//! base58 vectors, decoded to bytes in the constants (no base58
//! dependency in this crate); the base58 string is named in each
//! comment so the vector can be re-checked externally.

use shc_core::sbpf::{
    BuiltinSyscalls, CpiAccountMeta, CpiCallContext, CpiEngine, CpiFrame, CpiInstruction,
    CpiSignerSeeds, HEAP_BASE, MAX_CPI_SIGNERS, MAX_PDA_SEED_LEN, MAX_PDA_SEEDS, Memory,
    MemoryRegion, Permissions, SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
    SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS, SbpfError, SharedComputeBudget, SyscallHandler,
    create_program_address, derive_model_pda, derive_pda_signers, find_program_address,
    is_on_curve,
};
use shc_core::system_program::{Account, AccountMap, SYSTEM_PROGRAM_ID, SystemInstruction};

const ROOT: [u8; 32] = [200; 32];
const PROG_A: [u8; 32] = [10; 32];
const BOB: [u8; 32] = [2; 32];

// Solana docs PDA examples, program = System Program (111...111,
// 32 zero bytes):
//   findProgramAddressSync([], system)
//     = Cu7NwqCXSmsR5vgGA3Vw9uYVViPi3kQvkbKByVQ8nPY9, bump 255
//   findProgramAddressSync(["helloWorld"], system)
//     = 46GZzzetjCURsdFPb7rcnspbEMnCBXe9kpjrsZAkKb6X, bump 254
const DOCS_EMPTY_PDA: [u8; 32] = [
    176, 201, 248, 101, 246, 103, 172, 131, 205, 155, 170, 233, 23, 45, 122, 162, 37, 191, 135, 70,
    151, 239, 138, 79, 91, 239, 72, 25, 23, 115, 246, 254,
];
const DOCS_HELLO_WORLD_PDA: [u8; 32] = [
    45, 236, 145, 150, 214, 136, 253, 173, 176, 164, 64, 165, 73, 186, 6, 115, 23, 39, 102, 78,
    239, 109, 91, 178, 118, 20, 244, 122, 28, 49, 41, 40,
];
// Same seeds at the non-canonical bump 253: also off-curve, a
// different valid PDA (GBNWBGxKmdcd7JrMnBdZke9Fumj9sir4rpbruwEGmR4y).
const HELLO_WORLD_BUMP_253_PDA: [u8; 32] = [
    225, 135, 108, 241, 248, 132, 53, 216, 246, 152, 11, 191, 198, 105, 204, 16, 168, 200, 110, 37,
    132, 10, 115, 199, 199, 30, 85, 38, 56, 119, 164, 182,
];
// Published example: findProgramAddress(["helloWorld"],
// BPFLoaderUpgradeab1e11111111111111111111111)
//   = BkJopytB5Ah8hxg8A9joeGLjQxPVNigk1D8JDj5JkPqq, bump 255.
const BPF_LOADER_UPGRADEABLE: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
];
const BPF_LOADER_HELLO_WORLD_PDA: [u8; 32] = [
    159, 172, 250, 153, 169, 67, 175, 130, 143, 147, 250, 7, 248, 175, 14, 35, 28, 68, 57, 214, 22,
    25, 240, 133, 189, 210, 161, 234, 154, 215, 80, 240,
];

#[test]
fn published_vectors_find_and_create() {
    assert_eq!(
        find_program_address(&[], &SYSTEM_PROGRAM_ID).unwrap(),
        (DOCS_EMPTY_PDA, 255)
    );
    assert_eq!(
        create_program_address(&[&[255]], &SYSTEM_PROGRAM_ID).unwrap(),
        DOCS_EMPTY_PDA
    );
    assert_eq!(
        find_program_address(&[b"helloWorld"], &SYSTEM_PROGRAM_ID).unwrap(),
        (DOCS_HELLO_WORLD_PDA, 254),
        "bump 255 is on-curve for these seeds, so the search must skip it"
    );
    assert_eq!(
        create_program_address(&[b"helloWorld", &[255]], &SYSTEM_PROGRAM_ID).unwrap_err(),
        SbpfError::PdaAddressOnCurve
    );
    assert_eq!(
        create_program_address(&[b"helloWorld", &[254]], &SYSTEM_PROGRAM_ID).unwrap(),
        DOCS_HELLO_WORLD_PDA
    );
    assert_eq!(
        find_program_address(&[b"helloWorld"], &BPF_LOADER_UPGRADEABLE).unwrap(),
        (BPF_LOADER_HELLO_WORLD_PDA, 255)
    );
    // Every published PDA is off-curve by construction.
    for pda in [
        DOCS_EMPTY_PDA,
        DOCS_HELLO_WORLD_PDA,
        BPF_LOADER_HELLO_WORLD_PDA,
    ] {
        assert!(!is_on_curve(&pda));
    }
}

#[test]
fn non_canonical_bump_is_valid_but_not_canonical() {
    // Bump 253 also derives an off-curve address for the docs seeds.
    // create accepts it (canonical runtime behaviour); find still
    // returns the canonical 254. Enforcing the canonical bump is the
    // calling program's job, and this pin keeps that distinction
    // explicit instead of silently "fixing" it in derivation.
    assert_eq!(
        create_program_address(&[b"helloWorld", &[253]], &SYSTEM_PROGRAM_ID).unwrap(),
        HELLO_WORLD_BUMP_253_PDA
    );
    assert_ne!(HELLO_WORLD_BUMP_253_PDA, DOCS_HELLO_WORLD_PDA);
    assert_eq!(
        find_program_address(&[b"helloWorld"], &SYSTEM_PROGRAM_ID)
            .unwrap()
            .1,
        254
    );
}

#[test]
fn agave_on_curve_vector_rejected() {
    // Agave invoke-program test: create_program_address(
    // ["You pass butter"], [6; 32]) is InvalidSeeds (on-curve).
    let program_id = [6u8; 32];
    let candidate = derive_model_pda(&[b"You pass butter"], &program_id).unwrap();
    assert!(is_on_curve(&candidate));
    assert_eq!(
        create_program_address(&[b"You pass butter"], &program_id).unwrap_err(),
        SbpfError::PdaAddressOnCurve
    );
}

#[test]
fn is_on_curve_edge_encodings_match_dalek_decompress() {
    // Ed25519 basepoint encoding (0x58 followed by 0x66 bytes).
    let mut basepoint = [0x66u8; 32];
    basepoint[0] = 0x58;
    assert!(is_on_curve(&basepoint));
    // Identity (y = 1, x = 0), with and without the x sign bit:
    // plain dalek decompress (Solana's test) accepts the sign-bit
    // "negative zero" encoding; strict RFC 8032 decoding would not.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(is_on_curve(&identity));
    identity[31] = 0x80;
    assert!(is_on_curve(&identity));
    // y = 0 (small-order point), both sign bits.
    assert!(is_on_curve(&[0u8; 32]));
    let mut zero_signed = [0u8; 32];
    zero_signed[31] = 0x80;
    assert!(is_on_curve(&zero_signed));
    // y = 2 has no curve point.
    let mut y2 = [0u8; 32];
    y2[0] = 2;
    assert!(!is_on_curve(&y2));
    // Non-canonical y = p and y = p + 1 (p = 2^255 - 19): dalek
    // decompress reduces y modulo p, so Solana's is_on_curve calls
    // these on-curve (they reduce to y = 0 and y = 1). Pinning this
    // prevents a future "strict canonicality" change from silently
    // diverging from the validator's PDA check.
    let mut y_eq_p = [0xffu8; 32];
    y_eq_p[0] = 237;
    y_eq_p[31] = 0x7f;
    assert!(is_on_curve(&y_eq_p));
    let mut y_eq_p_plus_1 = [0xffu8; 32];
    y_eq_p_plus_1[0] = 238;
    y_eq_p_plus_1[31] = 0x7f;
    assert!(is_on_curve(&y_eq_p_plus_1));
}

#[test]
fn bump_search_order_sweep() {
    // For a deterministic sweep of seed/program pairs, the returned
    // bump must be the FIRST off-curve candidate from 255 down:
    // every higher bump is on-curve, the returned one is off-curve
    // and equals create with that bump, and bump 0 is never used.
    // (Exhausting all 255 bumps is not constructible by search, so
    // PdaBumpNotFound itself is covered only by code inspection.)
    let mut bumps_seen = std::collections::BTreeSet::new();
    for i in 0..64u8 {
        let seed = [i; 4];
        let program_id = [i.wrapping_mul(37).wrapping_add(11); 32];
        let (address, bump) = find_program_address(&[&seed], &program_id).unwrap();
        assert!((1..=255).contains(&bump));
        bumps_seen.insert(bump);
        assert!(!is_on_curve(&address));
        assert_eq!(
            create_program_address(&[&seed, &[bump]], &program_id).unwrap(),
            address
        );
        for higher in (bump as u16 + 1)..=255 {
            assert_eq!(
                create_program_address(&[&seed, &[higher as u8]], &program_id).unwrap_err(),
                SbpfError::PdaAddressOnCurve,
                "bump {higher} above canonical {bump} must be on-curve (seed {i})"
            );
        }
    }
    // The sweep really exercised skipped bumps, not only 255.
    assert!(bumps_seen.len() > 1, "bumps seen: {bumps_seen:?}");
    assert!(bumps_seen.iter().any(|b| *b < 255));
}

#[test]
fn canonical_caps_and_seed_split_collision() {
    // Find: 15 caller seeds fit (bump is the 16th), 16 do not.
    let fifteen: Vec<&[u8]> = vec![b"x"; MAX_PDA_SEEDS - 1];
    assert!(find_program_address(&fifteen, &ROOT).is_ok());
    let sixteen: Vec<&[u8]> = vec![b"x"; MAX_PDA_SEEDS];
    assert!(matches!(
        find_program_address(&sixteen, &ROOT),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            len: 17,
            max: 16,
        })
    ));
    // Create: 16 seeds accepted by the cap (result may still be
    // on-curve), 17 rejected before hashing.
    assert!(matches!(
        create_program_address(&sixteen, &ROOT),
        Ok(_) | Err(SbpfError::PdaAddressOnCurve)
    ));
    let seventeen: Vec<&[u8]> = vec![b"x"; MAX_PDA_SEEDS + 1];
    assert!(matches!(
        create_program_address(&seventeen, &ROOT),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            ..
        })
    ));
    // Seed length: 32 fits, 33 is a cap error on both paths, never
    // masked as on-curve / bump-not-found.
    let max_seed = [7u8; MAX_PDA_SEED_LEN];
    assert!(matches!(
        create_program_address(&[&max_seed], &ROOT),
        Ok(_) | Err(SbpfError::PdaAddressOnCurve)
    ));
    let long_seed = [7u8; MAX_PDA_SEED_LEN + 1];
    for result in [
        create_program_address(&[&long_seed], &ROOT),
        find_program_address(&[&long_seed], &ROOT).map(|(a, _)| a),
    ] {
        assert!(matches!(
            result,
            Err(SbpfError::CpiArgumentTooLarge {
                what: "pda_seed_len",
                len: 33,
                max: 32,
            })
        ));
    }
    // No length prefixing (canonical): seed splits of one byte
    // string derive identically, including the on-curve outcome.
    assert_eq!(
        create_program_address(&[b"ab", b"c"], &ROOT),
        create_program_address(&[b"a", b"bc"], &ROOT)
    );
    // Empty seed list and one empty seed hash the same candidate.
    assert_eq!(
        create_program_address(&[], &SYSTEM_PROGRAM_ID),
        create_program_address(&[b""], &SYSTEM_PROGRAM_ID)
    );
}

// ---- CPI signer-seed privilege edges -----------------------------------

fn root_vault_pda() -> [u8; 32] {
    find_program_address(&[b"vault"], &ROOT).unwrap().0
}

fn engine_with(account: [u8; 32], lamports: u64) -> CpiEngine {
    let mut accounts = AccountMap::new();
    accounts.insert(account, Account::system(lamports));
    CpiEngine::new(accounts, 4).unwrap()
}

fn transfer_from(from: [u8; 32], lamports: u64) -> CpiInstruction {
    CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(from),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports }.encode(),
    )
    .unwrap()
}

#[test]
fn on_curve_signer_seeds_mint_no_privilege() {
    // ROOT + ["vault", 255] is the on-curve candidate the old model
    // derivation accepted. A private key may exist for it, so
    // canonical signer derivation must refuse it outright: no
    // dispatch, no balance or return-data change (derivation host
    // work is charged), even
    // though the caller holds the account writable.
    let on_curve = derive_model_pda(&[b"vault", &[255]], &ROOT).unwrap();
    assert!(is_on_curve(&on_curve));
    let mut engine = engine_with(on_curve, 10_000);
    engine.seed_return_data(ROOT, b"prior").unwrap();
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(on_curve),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    let seeds: CpiSignerSeeds = vec![vec![b"vault".to_vec(), vec![255]]];
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine
            .invoke_signed(&caller, &transfer_from(on_curve, 300), &seeds, &mut budget)
            .unwrap_err(),
        SbpfError::PdaAddressOnCurve
    );
    assert_eq!(budget.used(), 106, "derivation cost charged on failure");
    assert_eq!(engine.dispatched_invokes(), 0);
    assert_eq!(engine.account(&on_curve).unwrap().lamports, 10_000);
    assert!(engine.account(&BOB).is_none());
    assert_eq!(engine.return_data(), Some((&ROOT, b"prior".as_slice())));
}

#[test]
fn unused_and_second_on_curve_signers_still_fail() {
    fn noop(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
        Ok(())
    }
    let pda = root_vault_pda();
    let mut engine = engine_with(pda, 10_000);
    let _ = engine.register_executor(PROG_A, noop);
    let caller = CpiFrame::new(
        ROOT,
        vec![CpiAccountMeta::writable(pda), CpiAccountMeta::writable(BOB)],
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    // Unused on-curve signer: canonical invoke_signed validates
    // every supplied seed set, so this fails before dispatch.
    let unused_on_curve: CpiSignerSeeds = vec![vec![b"vault".to_vec(), vec![255]]];
    assert_eq!(
        engine
            .invoke_signed(&caller, &ix, &unused_on_curve, &mut budget)
            .unwrap_err(),
        SbpfError::PdaAddressOnCurve
    );
    // Valid signer first, on-curve signer second: whole invoke fails.
    let mixed: CpiSignerSeeds = vec![
        vec![b"vault".to_vec(), vec![254]],
        vec![b"vault".to_vec(), vec![255]],
    ];
    assert_eq!(
        engine
            .invoke_signed(&caller, &transfer_from(pda, 1), &mixed, &mut budget)
            .unwrap_err(),
        SbpfError::PdaAddressOnCurve
    );
    assert_eq!(budget.used(), 318, "derivation costs charged on failure");
    assert_eq!(engine.dispatched_invokes(), 0);
    assert_eq!(engine.account(&pda).unwrap().lamports, 10_000);
}

#[test]
fn non_canonical_bump_signer_grants_only_that_pda() {
    // ROOT + ["vault"]: canonical bump 254, bump 253 on-curve,
    // bump 252 off-curve again. Seeds with bump 252 sign for the
    // bump-252 PDA (canonical runtime accepts any off-curve bump),
    // but not for the canonical PDA.
    let canonical = root_vault_pda();
    let bump_252 = create_program_address(&[b"vault", &[252]], &ROOT).unwrap();
    assert_ne!(bump_252, canonical);
    let seeds: CpiSignerSeeds = vec![vec![b"vault".to_vec(), vec![252]]];
    assert_eq!(derive_pda_signers(&ROOT, &seeds).unwrap(), vec![bump_252]);

    let mut engine = engine_with(bump_252, 10_000);
    engine
        .insert_account(canonical, Account::system(10_000))
        .unwrap();
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(bump_252),
            CpiAccountMeta::writable(canonical),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    engine
        .invoke_signed(&caller, &transfer_from(bump_252, 40), &seeds, &mut budget)
        .unwrap();
    assert_eq!(engine.account(&BOB).unwrap().lamports, 40);
    // Same seeds cannot sign for the canonical PDA.
    assert!(matches!(
        engine.invoke_signed(&caller, &transfer_from(canonical, 40), &seeds, &mut budget),
        Err(SbpfError::CpiPrivilegeEscalation { signer: true, .. })
    ));
    assert_eq!(engine.account(&canonical).unwrap().lamports, 10_000);
}

#[test]
fn derive_pda_signers_cap_order_and_limits() {
    // Signer-count cap first.
    let many: CpiSignerSeeds = vec![vec![vec![1]]; MAX_CPI_SIGNERS + 1];
    assert!(matches!(
        derive_pda_signers(&ROOT, &many),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            ..
        })
    ));
    // A cap failure in a later signer is reported, not masked by an
    // on-curve earlier signer (caps are validated for all signers
    // before any derivation).
    let on_curve_then_long: CpiSignerSeeds = vec![
        vec![b"vault".to_vec(), vec![255]],
        vec![vec![1; MAX_PDA_SEED_LEN + 1]],
    ];
    assert!(matches!(
        derive_pda_signers(&ROOT, &on_curve_then_long),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seed_len",
            ..
        })
    ));
    // Empty signer list and an empty seed set: the empty set derives
    // the no-seed PDA candidate for ROOT, which is off-curve.
    assert_eq!(
        derive_pda_signers(&ROOT, &CpiSignerSeeds::new()).unwrap(),
        Vec::<[u8; 32]>::new()
    );
    assert_eq!(
        derive_pda_signers(&ROOT, &vec![vec![]]).unwrap(),
        vec![create_program_address(&[], &ROOT).unwrap()]
    );
}

// ---- PDA syscalls -------------------------------------------------------

fn heap_memory(bytes: Vec<u8>) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: HEAP_BASE,
        data: bytes,
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

fn put_u64(bytes: &mut [u8], off: usize, v: u64) {
    bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Descriptors at 0, seed bytes at 256, program id at 1024, result
/// at 2048, bump at 2200; heap pre-filled with 0xAA.
fn pda_memory(seeds: &[&[u8]], program_id: [u8; 32]) -> Memory {
    let mut bytes = vec![0xaau8; 8192];
    let mut seed_off = 256usize;
    for (i, seed) in seeds.iter().enumerate() {
        put_u64(&mut bytes, i * 16, HEAP_BASE + seed_off as u64);
        put_u64(&mut bytes, i * 16 + 8, seed.len() as u64);
        bytes[seed_off..seed_off + seed.len()].copy_from_slice(seed);
        seed_off += seed.len().max(1);
    }
    bytes[1024..1056].copy_from_slice(&program_id);
    heap_memory(bytes)
}

fn arg_regs(args: &[u64]) -> [u64; 11] {
    let mut regs = [0u64; 11];
    regs[1..1 + args.len()].copy_from_slice(args);
    regs
}

#[test]
fn pda_syscalls_canonical_vectors_and_on_curve_writes_nothing() {
    let mut handler = BuiltinSyscalls::new();
    // Find the docs helloWorld PDA through the syscall.
    let mut mem = pda_memory(&[b"helloWorld"], SYSTEM_PROGRAM_ID);
    handler
        .syscall(
            SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
            &mut arg_regs(&[
                HEAP_BASE,
                1,
                HEAP_BASE + 1024,
                HEAP_BASE + 2048,
                HEAP_BASE + 2200,
            ]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(
        mem.read_bytes(HEAP_BASE + 2048, 32).unwrap(),
        DOCS_HELLO_WORLD_PDA
    );
    assert_eq!(mem.read_bytes(HEAP_BASE + 2200, 1).unwrap(), vec![254]);

    // Create with the on-curve bump 255: error, result untouched.
    let mut mem = pda_memory(&[b"helloWorld", &[255]], SYSTEM_PROGRAM_ID);
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
                &mut arg_regs(&[HEAP_BASE, 2, HEAP_BASE + 1024, HEAP_BASE + 2048]),
                &mut mem,
            )
            .unwrap_err(),
        SbpfError::PdaAddressOnCurve
    );
    assert_eq!(
        mem.read_bytes(HEAP_BASE + 2048, 32).unwrap(),
        vec![0xaa; 32]
    );
    assert_eq!(mem.read_bytes(HEAP_BASE + 2200, 1).unwrap(), vec![0xaa]);
}
