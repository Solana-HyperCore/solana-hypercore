#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Canonical PDA derivation, CPI signer seeds, return data, and the
//! Rust ABI serialization subset, including adversarial cases.
//! Published-vector differential tests live in
//! `pda_canonical_differential.rs`.
//!
//! Honest scope: PDA derivation is canonical (hash preimage,
//! Ed25519 off-curve rejection, bump search 255..=1). For ROOT
//! ([200; 32]) + ["vault"] the bump-255 candidate is on-curve, so
//! the canonical bump is 254; the hash-only model helpers are pinned
//! only to prove that differential. CPI here is still this subset's
//! engine, not a claim of full canonical Solana CPI equivalence.

use shc_core::sbpf::{
    BuiltinSyscalls, Config, CpiAccountMeta, CpiCallContext, CpiEngine, CpiFrame, CpiInstruction,
    CpiSignerSeeds, CpiSyscalls, HEAP_BASE, INPUT_BASE, MAX_CPI_SIGNERS, MAX_MEM_OP_BYTES,
    MAX_PDA_SEED_LEN, MAX_PDA_SEEDS, MAX_RETURN_DATA, Memory, MemoryRegion, PDA_MARKER,
    Permissions, Program, SYSCALL_SOL_CREATE_PROGRAM_ADDRESS, SYSCALL_SOL_GET_RETURN_DATA,
    SYSCALL_SOL_INVOKE_SIGNED_C, SYSCALL_SOL_INVOKE_SIGNED_RUST, SYSCALL_SOL_SET_RETURN_DATA,
    SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS, SbpfError, SharedComputeBudget, SyscallHandler,
    create_program_address, derive_model_pda, derive_model_pda_signers, derive_pda_signers,
    encode_raw, find_model_pda, find_program_address, is_on_curve,
    parse_sol_invoke_signed_c_with_seeds, parse_sol_invoke_signed_rust,
};
use shc_core::system_program::{Account, AccountMap, SYSTEM_PROGRAM_ID, SystemInstruction};

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const ROOT: [u8; 32] = [200; 32];
const PROG_A: [u8; 32] = [10; 32];
const PROG_B: [u8; 32] = [11; 32];
const DEAD: u64 = 0xdead_0000;

fn vault_seeds() -> CpiSignerSeeds {
    vec![vec![b"vault".to_vec(), vec![254]]]
}

fn root_pda() -> [u8; 32] {
    derive_model_pda(&[b"vault", &[254]], &ROOT).unwrap()
}

fn heap_memory(bytes: Vec<u8>) -> Memory {
    Memory::new(vec![
        MemoryRegion {
            base: HEAP_BASE,
            data: bytes,
            permissions: Permissions::READ_WRITE,
        },
        MemoryRegion {
            base: INPUT_BASE,
            data: vec![0xbb; 4096],
            permissions: Permissions::READ_ONLY,
        },
    ])
    .unwrap()
}

fn arg_regs(args: &[u64]) -> [u64; 11] {
    let mut regs = [0u64; 11];
    regs[1..1 + args.len()].copy_from_slice(args);
    regs
}

fn put_u64(bytes: &mut [u8], off: usize, v: u64) {
    bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

// ---- Model PDA derivation ---------------------------------------------

#[test]
fn model_pda_preimage_is_canonical_hash() {
    // Independent reconstruction: seeds || program_id || marker.
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"vault");
    preimage.extend_from_slice(&[254]);
    preimage.extend_from_slice(&ROOT);
    preimage.extend_from_slice(PDA_MARKER);
    assert_eq!(PDA_MARKER, b"ProgramDerivedAddress");
    assert_eq!(PDA_MARKER.len(), 21);
    assert_eq!(root_pda(), shc_core::hash::sha256(&preimage));
    // Deterministic, program-bound, seed-order sensitive.
    assert_eq!(root_pda(), root_pda());
    assert_ne!(
        root_pda(),
        derive_model_pda(&[b"vault", &[254]], &PROG_A).unwrap()
    );
    assert_ne!(
        derive_model_pda(&[b"a", b"b"], &ROOT).unwrap(),
        derive_model_pda(&[b"b", b"a"], &ROOT).unwrap()
    );
    // No length prefixing (canonical property, pinned on purpose):
    // different seed splits of one byte string collide.
    assert_eq!(
        derive_model_pda(&[b"ab", b"c"], &ROOT).unwrap(),
        derive_model_pda(&[b"a", b"bc"], &ROOT).unwrap()
    );
    // Empty seed list and empty seeds are accepted.
    assert!(derive_model_pda(&[], &ROOT).is_ok());
    assert_eq!(
        derive_model_pda(&[b"", b"vault"], &ROOT).unwrap(),
        derive_model_pda(&[b"vault"], &ROOT).unwrap()
    );
}

#[test]
fn model_pda_caps_and_find_bump() {
    let max_seeds: Vec<&[u8]> = vec![b"x"; MAX_PDA_SEEDS];
    assert!(derive_model_pda(&max_seeds, &ROOT).is_ok());
    let too_many: Vec<&[u8]> = vec![b"x"; MAX_PDA_SEEDS + 1];
    assert_eq!(
        derive_model_pda(&too_many, &ROOT).unwrap_err(),
        SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            len: 17,
            max: 16,
        }
    );
    let max_seed = [7u8; MAX_PDA_SEED_LEN];
    assert!(derive_model_pda(&[&max_seed], &ROOT).is_ok());
    let long_seed = [7u8; MAX_PDA_SEED_LEN + 1];
    assert_eq!(
        derive_model_pda(&[&long_seed], &ROOT).unwrap_err(),
        SbpfError::CpiArgumentTooLarge {
            what: "pda_seed_len",
            len: 33,
            max: 32,
        }
    );
    // Model find: bump is always 255 (no off-curve rejection). For
    // ROOT + ["vault"] that candidate is on-curve, so canonical
    // create rejects it and canonical find returns bump 254. This
    // is the labelled differential the model helper exists to pin.
    let (model_address, model_bump) = find_model_pda(&[b"vault"], &ROOT).unwrap();
    assert_eq!(model_bump, 255);
    assert!(is_on_curve(&model_address));
    assert_eq!(
        create_program_address(&[b"vault", &[255]], &ROOT).unwrap_err(),
        SbpfError::PdaAddressOnCurve
    );
    let (address, bump) = find_program_address(&[b"vault"], &ROOT).unwrap();
    assert_eq!(bump, 254);
    assert_eq!(address, root_pda());
    assert!(!is_on_curve(&address));
    // The bump counts as a seed: 15 caller seeds fit, 16 do not.
    let fifteen: Vec<&[u8]> = vec![b"x"; MAX_PDA_SEEDS - 1];
    assert!(find_model_pda(&fifteen, &ROOT).is_ok());
    assert!(matches!(
        find_model_pda(&max_seeds, &ROOT),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            ..
        })
    ));
    // Signer derivation caps: signer count first, then seed caps.
    let many_signers: CpiSignerSeeds = vec![vec![vec![1]]; MAX_CPI_SIGNERS + 1];
    assert!(matches!(
        derive_model_pda_signers(&ROOT, &many_signers),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            ..
        })
    ));
    assert_eq!(
        derive_model_pda_signers(&ROOT, &vault_seeds()).unwrap(),
        vec![root_pda()]
    );
    assert_eq!(
        derive_pda_signers(&ROOT, &vault_seeds()).unwrap(),
        vec![root_pda()]
    );
}

// ---- PDA syscalls ------------------------------------------------------

/// Heap layout: descriptors at 0, seed bytes at 256, program id at
/// 1024, result at 2048, bump at 2200. Heap is 0xAA-filled so unwritten
/// outputs are visible.
fn pda_syscall_memory(seeds: &[&[u8]], program_id: [u8; 32]) -> Memory {
    let mut bytes = vec![0xaa; 8192];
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

#[test]
fn pda_syscalls_create_find_and_zero_seeds() {
    let mut handler = BuiltinSyscalls::new();
    let mut mem = pda_syscall_memory(&[b"vault", &[254]], ROOT);
    let r0 = handler
        .syscall(
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
            &mut arg_regs(&[HEAP_BASE, 2, HEAP_BASE + 1024, HEAP_BASE + 2048]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(r0, 0);
    assert_eq!(mem.read_bytes(HEAP_BASE + 2048, 32).unwrap(), root_pda());

    let mut mem = pda_syscall_memory(&[b"vault"], ROOT);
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
    assert_eq!(mem.read_bytes(HEAP_BASE + 2048, 32).unwrap(), root_pda());
    assert_eq!(mem.read_bytes(HEAP_BASE + 2200, 1).unwrap(), vec![254]);

    // Zero seeds: descriptor pointer is never dereferenced.
    let mut mem = pda_syscall_memory(&[], ROOT);
    handler
        .syscall(
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
            &mut arg_regs(&[0, 0, HEAP_BASE + 1024, HEAP_BASE + 2048]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(
        mem.read_bytes(HEAP_BASE + 2048, 32).unwrap(),
        derive_model_pda(&[], &ROOT).unwrap()
    );
    // Quote: base 100 + total seed bytes.
    let mem = pda_syscall_memory(&[b"vault", &[254]], ROOT);
    assert_eq!(
        handler
            .syscall_compute_cost(
                SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
                &arg_regs(&[HEAP_BASE, 2, HEAP_BASE + 1024, HEAP_BASE + 2048]),
                &mem,
            )
            .unwrap(),
        106
    );
}

#[test]
fn pda_syscalls_adversarial_write_nothing() {
    let mut handler = BuiltinSyscalls::new();
    let untouched = |mem: &Memory| {
        assert_eq!(
            mem.read_bytes(HEAP_BASE + 2048, 32).unwrap(),
            vec![0xaa; 32]
        );
        assert_eq!(mem.read_bytes(HEAP_BASE + 2200, 1).unwrap(), vec![0xaa]);
    };
    // Seed count cap fires before the descriptor array is read.
    let mut mem = pda_syscall_memory(&[b"vault"], ROOT);
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
            &mut arg_regs(&[DEAD, 17, HEAP_BASE + 1024, HEAP_BASE + 2048]),
            &mut mem,
        ),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            ..
        })
    ));
    untouched(&mem);
    // Seed length cap.
    let mem = pda_syscall_memory(&[b"vault"], ROOT);
    let mut bytes = mem.read_bytes(HEAP_BASE, 8192).unwrap();
    put_u64(&mut bytes, 8, 33);
    let mut mem = heap_memory(bytes);
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
            &mut arg_regs(&[HEAP_BASE, 1, HEAP_BASE + 1024, HEAP_BASE + 2048]),
            &mut mem,
        ),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seed_len",
            ..
        })
    ));
    untouched(&mem);
    // Seed bytes pointer unmapped.
    let mem = pda_syscall_memory(&[b"vault"], ROOT);
    let mut bytes = mem.read_bytes(HEAP_BASE, 8192).unwrap();
    put_u64(&mut bytes, 0, DEAD);
    let mut mem = heap_memory(bytes);
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
            &mut arg_regs(&[HEAP_BASE, 1, HEAP_BASE + 1024, HEAP_BASE + 2048]),
            &mut mem,
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    untouched(&mem);
    // Program-id pointer unmapped; result in read-only region.
    let mut mem = pda_syscall_memory(&[b"vault"], ROOT);
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
            &mut arg_regs(&[HEAP_BASE, 1, DEAD, HEAP_BASE + 2048]),
            &mut mem,
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_CREATE_PROGRAM_ADDRESS,
            &mut arg_regs(&[HEAP_BASE, 1, HEAP_BASE + 1024, INPUT_BASE]),
            &mut mem,
        ),
        Err(SbpfError::MemoryPermissionDenied { write: true, .. })
    ));
    untouched(&mem);
    // Find: bump buffer read-only rejects before the address write.
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
            &mut arg_regs(&[HEAP_BASE, 1, HEAP_BASE + 1024, HEAP_BASE + 2048, INPUT_BASE]),
            &mut mem,
        ),
        Err(SbpfError::MemoryPermissionDenied { write: true, .. })
    ));
    untouched(&mem);
    // Find with 16 seeds: the bump would be seed 17.
    let seeds: Vec<&[u8]> = vec![b"x"; MAX_PDA_SEEDS];
    let mut mem = pda_syscall_memory(&seeds, ROOT);
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS,
            &mut arg_regs(&[
                HEAP_BASE,
                MAX_PDA_SEEDS as u64,
                HEAP_BASE + 1024,
                HEAP_BASE + 2048,
                HEAP_BASE + 2200,
            ]),
            &mut mem,
        ),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            ..
        })
    ));
    untouched(&mem);
}

// ---- Return data (standalone handler) ---------------------------------

#[test]
fn return_data_set_get_overwrite_truncate() {
    let mut handler = BuiltinSyscalls::with_program_id(ROOT);
    let mut bytes = vec![0xaa; 8192];
    bytes[0..10].copy_from_slice(b"0123456789");
    let mut mem = heap_memory(bytes);
    // Nothing set: returns 0, writes nothing (dst and program-id).
    let r0 = handler
        .syscall(
            SYSCALL_SOL_GET_RETURN_DATA,
            &mut arg_regs(&[HEAP_BASE + 1024, 16, HEAP_BASE + 2048]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(r0, 0);
    assert_eq!(
        mem.read_bytes(HEAP_BASE + 1024, 16).unwrap(),
        vec![0xaa; 16]
    );
    assert_eq!(
        mem.read_bytes(HEAP_BASE + 2048, 32).unwrap(),
        vec![0xaa; 32]
    );
    // Set, then get with a small capacity: full length returned,
    // prefix copied, setter stamped, rest untouched.
    handler
        .syscall(
            SYSCALL_SOL_SET_RETURN_DATA,
            &mut arg_regs(&[HEAP_BASE, 10]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(
        handler.return_data(),
        Some((&ROOT, b"0123456789".as_slice()))
    );
    let r0 = handler
        .syscall(
            SYSCALL_SOL_GET_RETURN_DATA,
            &mut arg_regs(&[HEAP_BASE + 1024, 4, HEAP_BASE + 2048]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(r0, 10);
    assert_eq!(
        mem.read_bytes(HEAP_BASE + 1024, 8).unwrap(),
        b"0123\xaa\xaa\xaa\xaa"
    );
    assert_eq!(mem.read_bytes(HEAP_BASE + 2048, 32).unwrap(), ROOT);
    // Zero capacity: copies nothing, still stamps and returns length.
    let r0 = handler
        .syscall(
            SYSCALL_SOL_GET_RETURN_DATA,
            &mut arg_regs(&[0, 0, HEAP_BASE + 3072]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(r0, 10);
    assert_eq!(mem.read_bytes(HEAP_BASE + 3072, 32).unwrap(), ROOT);
    // Overwrite replaces data and stamp follows the handler identity.
    handler.set_program_id(PROG_A);
    handler
        .syscall(
            SYSCALL_SOL_SET_RETURN_DATA,
            &mut arg_regs(&[HEAP_BASE, 3]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(handler.return_data(), Some((&PROG_A, b"012".as_slice())));
    // Empty set: get returns 0 and stamps nothing.
    handler
        .syscall(
            SYSCALL_SOL_SET_RETURN_DATA,
            &mut arg_regs(&[0, 0]),
            &mut mem,
        )
        .unwrap();
    let r0 = handler
        .syscall(
            SYSCALL_SOL_GET_RETURN_DATA,
            &mut arg_regs(&[HEAP_BASE + 1024, 16, HEAP_BASE + 4096]),
            &mut mem,
        )
        .unwrap();
    assert_eq!(r0, 0);
    assert_eq!(
        mem.read_bytes(HEAP_BASE + 4096, 32).unwrap(),
        vec![0xaa; 32]
    );
    // Exactly at the cap is accepted (host seed path).
    handler
        .seed_return_data(ROOT, &vec![9u8; MAX_RETURN_DATA])
        .unwrap();
    assert_eq!(handler.return_data().unwrap().1.len(), MAX_RETURN_DATA);
}

#[test]
fn return_data_adversarial() {
    let mut handler = BuiltinSyscalls::with_program_id(ROOT);
    handler.seed_return_data(PROG_B, b"prior").unwrap();
    let mut mem = heap_memory(vec![0xaa; 8192]);
    // Over-cap set: error, never truncation, prior slot untouched.
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_SET_RETURN_DATA,
                &mut arg_regs(&[HEAP_BASE, (MAX_RETURN_DATA + 1) as u64]),
                &mut mem,
            )
            .unwrap_err(),
        SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_set_return_data",
            len: 1025,
            max: 1024,
        }
    );
    assert_eq!(handler.return_data(), Some((&PROG_B, b"prior".as_slice())));
    assert!(handler.seed_return_data(ROOT, &vec![0; 1025]).is_err());
    assert_eq!(handler.return_data(), Some((&PROG_B, b"prior".as_slice())));
    // Unmapped set source: prior slot untouched.
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_SET_RETURN_DATA,
            &mut arg_regs(&[DEAD, 4]),
            &mut mem,
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    assert_eq!(handler.return_data(), Some((&PROG_B, b"prior".as_slice())));
    // Get with unmapped dst, then read-only program-id dst: the
    // validated-first rule means dst is not written either.
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_GET_RETURN_DATA,
            &mut arg_regs(&[DEAD, 4, HEAP_BASE + 2048]),
            &mut mem,
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    assert_eq!(
        mem.read_bytes(HEAP_BASE + 2048, 32).unwrap(),
        vec![0xaa; 32]
    );
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_GET_RETURN_DATA,
            &mut arg_regs(&[HEAP_BASE + 1024, 4, INPUT_BASE]),
            &mut mem,
        ),
        Err(SbpfError::MemoryPermissionDenied { write: true, .. })
    ));
    assert_eq!(
        mem.read_bytes(HEAP_BASE + 1024, 16).unwrap(),
        vec![0xaa; 16]
    );
    // Claimed capacity over the subset cap.
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_GET_RETURN_DATA,
            &mut arg_regs(&[HEAP_BASE + 1024, MAX_MEM_OP_BYTES + 1, HEAP_BASE + 2048]),
            &mut mem,
        ),
        Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_get_return_data",
            ..
        })
    ));
    // Quotes: set 10+len, get 10+copied.
    assert_eq!(
        handler
            .syscall_compute_cost(
                SYSCALL_SOL_SET_RETURN_DATA,
                &arg_regs(&[HEAP_BASE, 5]),
                &mem,
            )
            .unwrap(),
        15
    );
    assert_eq!(
        handler
            .syscall_compute_cost(
                SYSCALL_SOL_GET_RETURN_DATA,
                &arg_regs(&[HEAP_BASE + 1024, 3, HEAP_BASE + 2048]),
                &mem,
            )
            .unwrap(),
        13
    );
}

// ---- CPI signer seeds (engine) ----------------------------------------

fn pda_transfer_ix(lamports: u64) -> CpiInstruction {
    CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(root_pda()),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports }.encode(),
    )
    .unwrap()
}

fn engine_with_pda(lamports: u64) -> CpiEngine {
    let mut accounts = AccountMap::new();
    accounts.insert(root_pda(), Account::system(lamports));
    CpiEngine::new(accounts, 4).unwrap()
}

/// Caller holds the PDA writable but NOT signer: only seeds can
/// grant the signer flag the transfer needs.
fn pda_caller() -> CpiFrame {
    CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(root_pda()),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap()
}

#[test]
fn pda_signer_transfer_dispatches_and_charges() {
    let mut engine = engine_with_pda(10_000);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let out = engine
        .invoke_signed(
            &pda_caller(),
            &pda_transfer_ix(300),
            &vault_seeds(),
            &mut budget,
        )
        .unwrap();
    // Invoke 1032 + one signer 100 + 6 seed bytes.
    assert_eq!(out.compute_charged, 1138);
    assert_eq!(budget.used(), 1138);
    assert_eq!(engine.account(&root_pda()).unwrap().lamports, 9_700);
    assert_eq!(engine.account(&BOB).unwrap().lamports, 300);
    // Without seeds the same invoke is a signer escalation.
    let mut engine = engine_with_pda(10_000);
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine
            .invoke(&pda_caller(), &pda_transfer_ix(300), &mut budget)
            .unwrap_err(),
        SbpfError::CpiPrivilegeEscalation {
            account: root_pda(),
            signer: true,
            writable: false,
        }
    );
    assert_eq!(budget.used(), 0);
}

#[test]
fn pda_seeds_never_escalate_beyond_signer() {
    // Wrong seeds derive a different address: no grant.
    let mut engine = engine_with_pda(10_000);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let wrong: CpiSignerSeeds = vec![vec![b"vault2".to_vec(), vec![254]]];
    assert!(matches!(
        engine.invoke_signed(&pda_caller(), &pda_transfer_ix(1), &wrong, &mut budget),
        Err(SbpfError::CpiPrivilegeEscalation { signer: true, .. })
    ));
    // Derivation cost (100 + 7 seed bytes) is kept.
    assert_eq!(budget.used(), 107);
    assert_eq!(engine.account(&root_pda()).unwrap().lamports, 10_000);

    // Seeds for another program's PDA: the account is PROG_A's PDA, held writable by ROOT; derivation under ROOT cannot match.
    let prog_a_pda = derive_model_pda(&[b"vault", &[254]], &PROG_A).unwrap();
    let mut accounts = AccountMap::new();
    accounts.insert(prog_a_pda, Account::system(10_000));
    let mut engine = CpiEngine::new(accounts, 4).unwrap();
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(prog_a_pda),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(prog_a_pda),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports: 1 }.encode(),
    )
    .unwrap();
    assert!(matches!(
        engine.invoke_signed(&caller, &ix, &vault_seeds(), &mut budget),
        Err(SbpfError::CpiPrivilegeEscalation {
            account,
            signer: true,
            writable: false,
        }) if account == prog_a_pda
    ));

    // Valid PDA signer, but writable exceeds the caller: seeds never
    // grant writable.
    let readonly_caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::readonly(root_pda()),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    let mut engine = engine_with_pda(10_000);
    assert_eq!(
        engine
            .invoke_signed(
                &readonly_caller,
                &pda_transfer_ix(1),
                &vault_seeds(),
                &mut budget,
            )
            .unwrap_err(),
        SbpfError::CpiPrivilegeEscalation {
            account: root_pda(),
            signer: false,
            writable: true,
        }
    );

    // Valid seeds, but the PDA is not held by the caller at all:
    // seeds cannot introduce an account.
    let bob_only = CpiFrame::new(ROOT, vec![CpiAccountMeta::writable(BOB)]).unwrap();
    assert_eq!(
        engine
            .invoke_signed(&bob_only, &pda_transfer_ix(1), &vault_seeds(), &mut budget)
            .unwrap_err(),
        SbpfError::CpiAccountNotInCaller {
            account: root_pda()
        }
    );
    // Only the two derivation charges above; cheap writable /
    // not-in-caller failures charged nothing.
    assert_eq!(budget.used(), 213);
    assert_eq!(engine.account(&root_pda()).unwrap().lamports, 10_000);
}

#[test]
fn pda_seed_caps_unused_and_duplicate_signers() {
    fn noop(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
        Ok(())
    }
    let mut engine = engine_with_pda(10_000);
    let _ = engine.register_executor(PROG_A, noop);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    // Caps: too many signers / seeds / seed bytes, nothing charged.
    let many: CpiSignerSeeds = vec![vec![vec![1]]; MAX_CPI_SIGNERS + 1];
    assert!(matches!(
        engine.invoke_signed(&pda_caller(), &ix, &many, &mut budget),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            ..
        })
    ));
    let many_seeds: CpiSignerSeeds = vec![vec![vec![1]; MAX_PDA_SEEDS + 1]];
    assert!(matches!(
        engine.invoke_signed(&pda_caller(), &ix, &many_seeds, &mut budget),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            ..
        })
    ));
    let long_seed: CpiSignerSeeds = vec![vec![vec![1; MAX_PDA_SEED_LEN + 1]]];
    assert!(matches!(
        engine.invoke_signed(&pda_caller(), &ix, &long_seed, &mut budget),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seed_len",
            ..
        })
    ));
    assert_eq!(budget.used(), 0);
    assert_eq!(engine.dispatched_invokes(), 0);
    // Unused signer seeds grant nothing but are charged derivation.
    let out = engine
        .invoke_signed(&pda_caller(), &ix, &vault_seeds(), &mut budget)
        .unwrap();
    assert_eq!(out.compute_charged, 1000 + 100 + 6);
    // Duplicate signer entries are idempotent and charged per entry.
    let dup = vec![vault_seeds()[0].clone(), vault_seeds()[0].clone()];
    let out = engine
        .invoke_signed(&pda_caller(), &pda_transfer_ix(100), &dup, &mut budget)
        .unwrap();
    assert_eq!(out.compute_charged, 1032 + 2 * 106);
    assert_eq!(engine.account(&BOB).unwrap().lamports, 100);
}

#[test]
fn pda_seed_cost_budget_exhaustion_is_atomic() {
    let mut engine = engine_with_pda(10_000);
    engine.seed_return_data(ROOT, b"prior").unwrap();
    // One unit short of invoke + derivation.
    let mut budget = SharedComputeBudget::new(1137);
    assert_eq!(
        engine
            .invoke_signed(
                &pda_caller(),
                &pda_transfer_ix(300),
                &vault_seeds(),
                &mut budget
            )
            .unwrap_err(),
        SbpfError::CpiComputeBudgetExceeded {
            limit: 1137,
            used: 0,
            cost: 1138,
        }
    );
    assert_eq!(budget.used(), 0);
    assert_eq!(engine.account(&root_pda()).unwrap().lamports, 10_000);
    assert!(engine.account(&BOB).is_none());
    assert_eq!(engine.return_data(), Some((&ROOT, b"prior".as_slice())));
}

fn sign_own_pda(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    let pda = derive_model_pda(&[b"vault", &[254]], &PROG_A).unwrap();
    let ix = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(pda),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports: 50 }.encode(),
    )
    .unwrap();
    ctx.invoke_signed(&ix, &vault_seeds()).map(|_| ())
}

fn try_sign_root_pda(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    // Same seed bytes, but this program is PROG_A: derivation under
    // PROG_A cannot produce ROOT's PDA.
    ctx.invoke_signed(&pda_transfer_ix(50), &vault_seeds())
        .map(|_| ())
}

#[test]
fn nested_executor_signs_only_own_pda() {
    let prog_a_pda = derive_model_pda(&[b"vault", &[254]], &PROG_A).unwrap();
    let mut accounts = AccountMap::new();
    accounts.insert(prog_a_pda, Account::system(10_000));
    accounts.insert(root_pda(), Account::system(10_000));
    let mut engine = CpiEngine::new(accounts, 4).unwrap();
    let _ = engine.register_executor(PROG_A, sign_own_pda);
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(prog_a_pda),
            CpiAccountMeta::writable(root_pda()),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    // Outer grants PROG_A writable (not signer) on its PDA and BOB.
    let outer = CpiInstruction::new(
        PROG_A,
        vec![
            CpiAccountMeta::writable(prog_a_pda),
            CpiAccountMeta::writable(BOB),
        ],
        vec![],
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    engine.invoke(&caller, &outer, &mut budget).unwrap();
    assert_eq!(engine.account(&prog_a_pda).unwrap().lamports, 9_950);
    assert_eq!(engine.account(&BOB).unwrap().lamports, 50);

    // The same executor cannot sign for ROOT's PDA with those seeds.
    // (Duplicate registration is refused, so use a fresh engine with
    // the same accounts/balances.)
    let mut accounts = AccountMap::new();
    accounts.insert(prog_a_pda, Account::system(9_950));
    accounts.insert(root_pda(), Account::system(10_000));
    accounts.insert(BOB, Account::system(50));
    let mut engine = CpiEngine::new(accounts, 4).unwrap();
    engine.register_executor(PROG_A, try_sign_root_pda).unwrap();
    let outer = CpiInstruction::new(
        PROG_A,
        vec![
            CpiAccountMeta::writable(root_pda()),
            CpiAccountMeta::writable(BOB),
        ],
        vec![],
    )
    .unwrap();
    assert!(matches!(
        engine.invoke(&caller, &outer, &mut budget),
        Err(SbpfError::CpiPrivilegeEscalation { signer: true, .. })
    ));
    assert_eq!(engine.account(&root_pda()).unwrap().lamports, 10_000);
    assert_eq!(engine.account(&BOB).unwrap().lamports, 50);
}

// ---- Return data (engine / CPI) ---------------------------------------

fn set_hello(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_return_data(b"hello")
}

fn noop_exec(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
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
    CpiEngine::new(accounts, 4).unwrap()
}

#[test]
fn engine_return_data_clear_set_and_system() {
    let mut engine = engine_with_alice();
    let _ = engine.register_executor(PROG_A, set_hello);
    engine.seed_return_data(ROOT, b"old").unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(engine.return_data(), Some((&PROG_A, b"hello".as_slice())));

    // A callee that sets nothing leaves the slot empty: the prior
    // value was cleared before dispatch, not left stale.
    let mut engine = engine_with_alice();
    engine.register_executor(PROG_A, noop_exec).unwrap();
    engine.seed_return_data(PROG_A, b"hello").unwrap();
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(engine.return_data(), None);

    // The system program never sets return data.
    engine.seed_return_data(ROOT, b"old").unwrap();
    let transfer = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports: 1 }.encode(),
    )
    .unwrap();
    engine
        .invoke(&root_frame(), &transfer, &mut budget)
        .unwrap();
    assert_eq!(engine.return_data(), None);

    // Validation failure (program not allowed) leaves the slot and
    // the budget untouched.
    engine.seed_return_data(ROOT, b"prior").unwrap();
    let used = budget.used();
    let ix = CpiInstruction::new(PROG_B, vec![], vec![]).unwrap();
    assert!(matches!(
        engine.invoke(&root_frame(), &ix, &mut budget),
        Err(SbpfError::CpiProgramNotAllowed { .. })
    ));
    assert_eq!(engine.return_data(), Some((&ROOT, b"prior".as_slice())));
    assert_eq!(budget.used(), used);
}

fn transfer_set_abort(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    let transfer = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports: 300 }.encode(),
    )
    .unwrap();
    ctx.invoke(&transfer)?;
    ctx.set_return_data(b"doomed")?;
    Err(SbpfError::GuestAbort)
}

fn set_too_much(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_return_data(&vec![1u8; MAX_RETURN_DATA + 1])
}

#[test]
fn engine_return_data_rolls_back_with_accounts() {
    let mut engine = engine_with_alice();
    let _ = engine.register_executor(PROG_A, transfer_set_abort);
    engine.seed_return_data(ROOT, b"prior").unwrap();
    let outer = CpiInstruction::new(
        PROG_A,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        vec![],
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine
            .invoke(&root_frame(), &outer, &mut budget)
            .unwrap_err(),
        SbpfError::GuestAbort
    );
    // Nested transfer and return-data set both rolled back.
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 10_000);
    assert!(engine.account(&BOB).is_none());
    assert_eq!(engine.return_data(), Some((&ROOT, b"prior".as_slice())));

    // Over-cap set inside an executor is an error, never truncation,
    // and the prior slot is restored.
    let mut engine = engine_with_alice();
    engine.register_executor(PROG_A, set_too_much).unwrap();
    engine.seed_return_data(ROOT, b"prior").unwrap();
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    assert!(matches!(
        engine.invoke(&root_frame(), &ix, &mut budget),
        Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_set_return_data",
            ..
        })
    ));
    assert_eq!(engine.return_data(), Some((&ROOT, b"prior".as_slice())));
}

fn outer_sets_invokes_reads(
    ctx: &mut CpiCallContext<'_>,
    _ix: &CpiInstruction,
) -> Result<(), SbpfError> {
    ctx.set_return_data(b"outer")?;
    let ix = CpiInstruction::new(PROG_B, vec![], vec![]).unwrap();
    ctx.invoke(&ix)?;
    // The nested callee's data (or its absence) is what we read now.
    match ctx.return_data() {
        Some((pid, data)) if *pid == PROG_B && data == b"inner" => {}
        None => {}
        _ => return Err(SbpfError::GuestAbort),
    }
    ctx.set_return_data(b"final")
}

fn set_inner(ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    ctx.set_return_data(b"inner")
}

#[test]
fn engine_return_data_nested_clear_and_overwrite() {
    let mut engine = engine_with_alice();
    let _ = engine.register_executor(PROG_A, outer_sets_invokes_reads);
    let _ = engine.register_executor(PROG_B, set_inner);
    let mut budget = SharedComputeBudget::new(1_000_000);
    let ix = CpiInstruction::new(PROG_A, vec![], vec![]).unwrap();
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(engine.return_data(), Some((&PROG_A, b"final".as_slice())));

    // Nested callee sets nothing: outer's earlier value was cleared
    // by the nested invoke, so the outer read sees None (the
    // executor accepts either inner or None, then sets final).
    let mut engine = engine_with_alice();
    engine
        .register_executor(PROG_A, outer_sets_invokes_reads)
        .unwrap();
    engine.register_executor(PROG_B, noop_exec).unwrap();
    engine.invoke(&root_frame(), &ix, &mut budget).unwrap();
    assert_eq!(engine.return_data(), Some((&PROG_A, b"final".as_slice())));
}

// ---- ABI parse layouts --------------------------------------------------

struct Layout {
    bytes: Vec<u8>,
    infos_off: usize,
    seeds_off: usize,
}

/// Append signer-seed descriptors + bytes at `off`; returns the
/// offset just past them. Shared shape for both ABIs.
fn write_signer_seeds(
    bytes: &mut [u8],
    base: u64,
    off: usize,
    signer_seeds: &CpiSignerSeeds,
) -> usize {
    let outer_off = off;
    let mut inner_off = outer_off + signer_seeds.len() * 16;
    let total_inner: usize = signer_seeds.iter().map(|s| s.len()).sum();
    let mut seed_off = inner_off + total_inner * 16;
    for (i, seeds) in signer_seeds.iter().enumerate() {
        put_u64(bytes, outer_off + i * 16, base + inner_off as u64);
        put_u64(bytes, outer_off + i * 16 + 8, seeds.len() as u64);
        for seed in seeds {
            put_u64(bytes, inner_off, base + seed_off as u64);
            put_u64(bytes, inner_off + 8, seed.len() as u64);
            bytes[seed_off..seed_off + seed.len()].copy_from_slice(seed);
            inner_off += 16;
            seed_off += seed.len().max(1);
        }
    }
    seed_off
}

/// C ABI guest bytes: SolInstruction at 0, metas, data, keys,
/// account-infos (56 each), signer seeds.
fn c_layout(
    base: u64,
    program_id: [u8; 32],
    metas: &[(bool, bool, [u8; 32])],
    data: &[u8],
    infos: &[(bool, bool, [u8; 32])],
    signer_seeds: &CpiSignerSeeds,
) -> Layout {
    let mut bytes = vec![0u8; 16384];
    let metas_off = 64usize;
    let data_off = metas_off + metas.len() * 16;
    let mut key_off = data_off + data.len();
    let mut store_key = |bytes: &mut [u8], key: [u8; 32]| -> u64 {
        bytes[key_off..key_off + 32].copy_from_slice(&key);
        let ptr = base + key_off as u64;
        key_off += 32;
        ptr
    };
    let program_key_ptr = store_key(&mut bytes, program_id);
    let meta_key_ptrs: Vec<u64> = metas.iter().map(|m| store_key(&mut bytes, m.2)).collect();
    let info_key_ptrs: Vec<u64> = infos.iter().map(|m| store_key(&mut bytes, m.2)).collect();
    let infos_off = key_off;
    put_u64(&mut bytes, 0, program_key_ptr);
    put_u64(&mut bytes, 8, base + metas_off as u64);
    put_u64(&mut bytes, 16, metas.len() as u64);
    put_u64(&mut bytes, 24, base + data_off as u64);
    put_u64(&mut bytes, 32, data.len() as u64);
    bytes[data_off..data_off + data.len()].copy_from_slice(data);
    for (i, (signer, writable, _)) in metas.iter().enumerate() {
        let off = metas_off + i * 16;
        put_u64(&mut bytes, off, meta_key_ptrs[i]);
        bytes[off + 8] = *writable as u8;
        bytes[off + 9] = *signer as u8;
    }
    for (i, (signer, writable, _)) in infos.iter().enumerate() {
        let off = infos_off + i * 56;
        put_u64(&mut bytes, off, info_key_ptrs[i]);
        bytes[off + 48] = *signer as u8;
        bytes[off + 49] = *writable as u8;
    }
    let seeds_off = infos_off + infos.len() * 56;
    write_signer_seeds(&mut bytes, base, seeds_off, signer_seeds);
    Layout {
        bytes,
        infos_off,
        seeds_off,
    }
}

/// Rust ABI guest bytes: StableInstruction at 0 (80 bytes), metas
/// (34 each) at 128, data, info keys, account-infos (48 each),
/// signer seeds.
fn rust_layout(
    base: u64,
    program_id: [u8; 32],
    metas: &[(bool, bool, [u8; 32])],
    data: &[u8],
    infos: &[(bool, bool, [u8; 32])],
    signer_seeds: &CpiSignerSeeds,
) -> Layout {
    let mut bytes = vec![0u8; 16384];
    let metas_off = 128usize;
    let data_off = metas_off + metas.len() * 34;
    let mut key_off = data_off + data.len();
    let info_key_ptrs: Vec<u64> = infos
        .iter()
        .map(|m| {
            bytes[key_off..key_off + 32].copy_from_slice(&m.2);
            let ptr = base + key_off as u64;
            key_off += 32;
            ptr
        })
        .collect();
    let infos_off = key_off;
    // StableVec accounts (ptr, cap, len), data (ptr, cap, len),
    // program_id inline at 48.
    put_u64(&mut bytes, 0, base + metas_off as u64);
    put_u64(&mut bytes, 8, metas.len() as u64);
    put_u64(&mut bytes, 16, metas.len() as u64);
    put_u64(&mut bytes, 24, base + data_off as u64);
    put_u64(&mut bytes, 32, data.len() as u64);
    put_u64(&mut bytes, 40, data.len() as u64);
    bytes[48..80].copy_from_slice(&program_id);
    bytes[data_off..data_off + data.len()].copy_from_slice(data);
    for (i, (signer, writable, id)) in metas.iter().enumerate() {
        let off = metas_off + i * 34;
        bytes[off..off + 32].copy_from_slice(id);
        bytes[off + 32] = *signer as u8;
        bytes[off + 33] = *writable as u8;
    }
    for (i, (signer, writable, _)) in infos.iter().enumerate() {
        let off = infos_off + i * 48;
        put_u64(&mut bytes, off, info_key_ptrs[i]);
        bytes[off + 40] = *signer as u8;
        bytes[off + 41] = *writable as u8;
    }
    let seeds_off = infos_off + infos.len() * 48;
    write_signer_seeds(&mut bytes, base, seeds_off, signer_seeds);
    Layout {
        bytes,
        infos_off,
        seeds_off,
    }
}

fn parse_regs(base: u64, layout: &Layout, infos_len: u64, signers_len: u64) -> [u64; 11] {
    let mut regs = [0u64; 11];
    regs[1] = base;
    regs[2] = base + layout.infos_off as u64;
    regs[3] = infos_len;
    regs[4] = base + layout.seeds_off as u64;
    regs[5] = signers_len;
    regs
}

fn transfer_metas() -> Vec<(bool, bool, [u8; 32])> {
    vec![(true, true, ALICE), (false, true, BOB)]
}

#[test]
fn parse_c_abi_with_seeds_happy_and_caps() {
    let data = SystemInstruction::Transfer { lamports: 300 }.encode();
    let layout = c_layout(
        HEAP_BASE,
        SYSTEM_PROGRAM_ID,
        &transfer_metas(),
        &data,
        &transfer_metas(),
        &vault_seeds(),
    );
    let mem = heap_memory(layout.bytes.clone());
    let parsed =
        parse_sol_invoke_signed_c_with_seeds(&mem, &parse_regs(HEAP_BASE, &layout, 2, 1)).unwrap();
    assert_eq!(parsed.signer_seeds, vault_seeds());
    assert_eq!(parsed.instruction.program_id(), SYSTEM_PROGRAM_ID);
    assert_eq!(parsed.instruction.data(), data.as_slice());

    // Signer count cap fires before the seeds pointer is read.
    let mut regs = parse_regs(HEAP_BASE, &layout, 2, (MAX_CPI_SIGNERS + 1) as u64);
    regs[4] = DEAD;
    assert!(matches!(
        parse_sol_invoke_signed_c_with_seeds(&mem, &regs),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            ..
        })
    ));
    // 17 seeds for one signer; one 33-byte seed.
    let many: CpiSignerSeeds = vec![vec![vec![1]; MAX_PDA_SEEDS + 1]];
    let layout = c_layout(HEAP_BASE, PROG_A, &[], &[], &[], &many);
    let mem = heap_memory(layout.bytes.clone());
    assert!(matches!(
        parse_sol_invoke_signed_c_with_seeds(&mem, &parse_regs(HEAP_BASE, &layout, 0, 1)),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seeds",
            ..
        })
    ));
    let long: CpiSignerSeeds = vec![vec![vec![1; MAX_PDA_SEED_LEN + 1]]];
    let layout = c_layout(HEAP_BASE, PROG_A, &[], &[], &[], &long);
    let mem = heap_memory(layout.bytes.clone());
    assert!(matches!(
        parse_sol_invoke_signed_c_with_seeds(&mem, &parse_regs(HEAP_BASE, &layout, 0, 1)),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "pda_seed_len",
            ..
        })
    ));
    // Inner descriptor array unmapped; seed bytes unmapped.
    let layout = c_layout(
        HEAP_BASE,
        SYSTEM_PROGRAM_ID,
        &transfer_metas(),
        &data,
        &transfer_metas(),
        &vault_seeds(),
    );
    let mut bytes = layout.bytes.clone();
    put_u64(&mut bytes, layout.seeds_off, DEAD);
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_c_with_seeds(&mem, &parse_regs(HEAP_BASE, &layout, 2, 1)),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    let mut bytes = layout.bytes.clone();
    // First inner descriptor sits just past the outer array.
    put_u64(&mut bytes, layout.seeds_off + 16, DEAD);
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_c_with_seeds(&mem, &parse_regs(HEAP_BASE, &layout, 2, 1)),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    // Zero signers with a null seeds pointer never dereferences.
    let layout = c_layout(
        HEAP_BASE,
        SYSTEM_PROGRAM_ID,
        &transfer_metas(),
        &data,
        &transfer_metas(),
        &vec![],
    );
    let mem = heap_memory(layout.bytes.clone());
    let mut regs = parse_regs(HEAP_BASE, &layout, 2, 0);
    regs[4] = 0;
    let parsed = parse_sol_invoke_signed_c_with_seeds(&mem, &regs).unwrap();
    assert!(parsed.signer_seeds.is_empty());
}

#[test]
fn parse_rust_abi_happy_path() {
    let data = SystemInstruction::Transfer { lamports: 300 }.encode();
    let layout = rust_layout(
        HEAP_BASE,
        SYSTEM_PROGRAM_ID,
        &transfer_metas(),
        &data,
        &transfer_metas(),
        &vault_seeds(),
    );
    let mem = heap_memory(layout.bytes.clone());
    let parsed = parse_sol_invoke_signed_rust(&mem, &parse_regs(HEAP_BASE, &layout, 2, 1)).unwrap();
    assert_eq!(parsed.signer_seeds, vault_seeds());
    assert_eq!(parsed.instruction.program_id(), SYSTEM_PROGRAM_ID);
    assert_eq!(parsed.instruction.data(), data.as_slice());
    assert_eq!(
        parsed.instruction.accounts(),
        &[
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ]
    );
    // Flag order is signer-then-writable in Rust metas (reverse of
    // C): a readonly signer must not parse as writable non-signer.
    let layout = rust_layout(
        HEAP_BASE,
        PROG_A,
        &[(true, false, ALICE)],
        &[],
        &[(true, false, ALICE)],
        &vec![],
    );
    let mem = heap_memory(layout.bytes.clone());
    let parsed = parse_sol_invoke_signed_rust(&mem, &parse_regs(HEAP_BASE, &layout, 1, 0)).unwrap();
    assert_eq!(
        parsed.instruction.accounts(),
        &[CpiAccountMeta::readonly_signer(ALICE)]
    );
    // Zero accounts/data with null pointers and zero caps.
    let layout = rust_layout(HEAP_BASE, PROG_A, &[], &[], &[], &vec![]);
    let mut bytes = layout.bytes.clone();
    put_u64(&mut bytes, 0, 0);
    put_u64(&mut bytes, 24, 0);
    let mem = heap_memory(bytes);
    let mut regs = parse_regs(HEAP_BASE, &layout, 0, 0);
    regs[2] = 0;
    regs[4] = 0;
    let parsed = parse_sol_invoke_signed_rust(&mem, &regs).unwrap();
    assert_eq!(parsed.instruction.program_id(), PROG_A);
    assert!(parsed.instruction.accounts().is_empty());
    assert!(parsed.instruction.data().is_empty());
}

#[test]
fn parse_rust_abi_adversarial() {
    let data = SystemInstruction::Transfer { lamports: 300 }.encode();
    let layout = rust_layout(
        HEAP_BASE,
        SYSTEM_PROGRAM_ID,
        &transfer_metas(),
        &data,
        &transfer_metas(),
        &vault_seeds(),
    );
    let regs = parse_regs(HEAP_BASE, &layout, 2, 1);
    // StableVec cap smaller than len (accounts, then data).
    for cap_off in [8usize, 32] {
        let mut bytes = layout.bytes.clone();
        put_u64(&mut bytes, cap_off, 0);
        let mem = heap_memory(bytes);
        assert!(matches!(
            parse_sol_invoke_signed_rust(&mem, &regs),
            Err(SbpfError::CpiMalformedInstruction(_))
        ));
    }
    // Cap larger than len is accepted and never allocated against.
    let mut bytes = layout.bytes.clone();
    put_u64(&mut bytes, 8, u64::MAX);
    put_u64(&mut bytes, 32, u64::MAX);
    let mem = heap_memory(bytes);
    assert!(parse_sol_invoke_signed_rust(&mem, &regs).is_ok());
    // Account/data length caps fire before the arrays are read.
    let mut bytes = layout.bytes.clone();
    put_u64(&mut bytes, 0, DEAD);
    put_u64(&mut bytes, 16, 65);
    put_u64(&mut bytes, 8, 65);
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_rust(&mem, &regs),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "accounts",
            ..
        })
    ));
    let mut bytes = layout.bytes.clone();
    put_u64(&mut bytes, 24, DEAD);
    put_u64(&mut bytes, 40, 10_241);
    put_u64(&mut bytes, 32, 10_241);
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_rust(&mem, &regs),
        Err(SbpfError::CpiArgumentTooLarge { what: "data", .. })
    ));
    // Non-boolean meta flag (signer byte of first meta at 128+32).
    let mut bytes = layout.bytes.clone();
    bytes[128 + 32] = 2;
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_rust(&mem, &regs),
        Err(SbpfError::CpiMalformedInstruction(_))
    ));
    // Non-boolean account-info flag.
    let mut bytes = layout.bytes.clone();
    bytes[layout.infos_off + 40] = 2;
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_rust(&mem, &regs),
        Err(SbpfError::CpiMalformedInstruction(_))
    ));
    // Account-info key pointer unmapped.
    let mut bytes = layout.bytes.clone();
    put_u64(&mut bytes, layout.infos_off, DEAD);
    let mem = heap_memory(bytes);
    assert!(matches!(
        parse_sol_invoke_signed_rust(&mem, &regs),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
    // Duplicate instruction accounts; missing info; duplicate infos.
    let dup = rust_layout(
        HEAP_BASE,
        PROG_A,
        &[(true, true, ALICE), (false, true, ALICE)],
        &[],
        &[(true, true, ALICE)],
        &vec![],
    );
    let mem = heap_memory(dup.bytes.clone());
    // Duplicate instruction accounts parse; the engine merges them
    // with privilege union. Duplicate infos still reject.
    let parsed = parse_sol_invoke_signed_rust(&mem, &parse_regs(HEAP_BASE, &dup, 1, 0)).unwrap();
    assert_eq!(parsed.instruction.accounts().len(), 2);
    let missing = rust_layout(
        HEAP_BASE,
        PROG_A,
        &transfer_metas(),
        &[],
        &[(true, true, ALICE)],
        &vec![],
    );
    let mem = heap_memory(missing.bytes.clone());
    assert!(matches!(
        parse_sol_invoke_signed_rust(&mem, &parse_regs(HEAP_BASE, &missing, 1, 0)),
        Err(SbpfError::CpiMalformedInstruction(_))
    ));
    let dup_info = rust_layout(
        HEAP_BASE,
        PROG_A,
        &[(true, true, ALICE)],
        &[],
        &[(true, true, ALICE), (true, true, ALICE)],
        &vec![],
    );
    let mem = heap_memory(dup_info.bytes.clone());
    assert!(matches!(
        parse_sol_invoke_signed_rust(&mem, &parse_regs(HEAP_BASE, &dup_info, 2, 0)),
        Err(SbpfError::CpiMalformedInstruction(_))
    ));
    // Signer-seed caps apply on the Rust path too.
    let mut regs = parse_regs(HEAP_BASE, &layout, 2, (MAX_CPI_SIGNERS + 1) as u64);
    regs[4] = DEAD;
    let mem = heap_memory(layout.bytes.clone());
    assert!(matches!(
        parse_sol_invoke_signed_rust(&mem, &regs),
        Err(SbpfError::CpiArgumentTooLarge {
            what: "signer_seeds",
            ..
        })
    ));
}

#[test]
fn forged_rust_account_info_flags_do_not_grant_privilege() {
    // Guest memory claims ALICE signer+writable everywhere; the host
    // caller frame holds her writable non-signer and no seeds are
    // supplied. Host frame wins.
    let data = SystemInstruction::Transfer { lamports: 300 }.encode();
    let layout = rust_layout(
        HEAP_BASE,
        SYSTEM_PROGRAM_ID,
        &transfer_metas(),
        &data,
        &transfer_metas(),
        &vec![],
    );
    let mem = heap_memory(layout.bytes.clone());
    let parsed = parse_sol_invoke_signed_rust(&mem, &parse_regs(HEAP_BASE, &layout, 2, 0)).unwrap();
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    let mut engine = engine_with_alice();
    let mut budget = SharedComputeBudget::new(1_000_000);
    assert_eq!(
        engine
            .invoke_signed(
                &caller,
                &parsed.instruction,
                &parsed.signer_seeds,
                &mut budget
            )
            .unwrap_err(),
        SbpfError::CpiPrivilegeEscalation {
            account: ALICE,
            signer: true,
            writable: false,
        }
    );
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 10_000);
}

// ---- Guest end-to-end ---------------------------------------------------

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

fn lddw(dst: u8, imm: u64) -> [[u8; 8]; 2] {
    [
        encode_raw(0x18, dst, 0, 0, imm as u32 as i32),
        encode_raw(0, 0, 0, 0, (imm >> 32) as u32 as i32),
    ]
}

fn mov_imm(dst: u8, imm: i32) -> [u8; 8] {
    encode_raw(0xb7, dst, 0, 0, imm)
}

fn syscall(hash: u32) -> [u8; 8] {
    encode_raw(0x85, 0, 0, 0, hash as i32)
}

fn exit() -> [u8; 8] {
    encode_raw(0x95, 0, 0, 0, 0)
}

/// Guest: r1=INPUT, r2=INPUT+infos_off, r3=infos, r4=INPUT+seeds_off
/// (or 0), r5=signers, invoke, exit.
fn invoke_guest(hash: u32, layout: &Layout, infos: i32, signers: i32) -> Program {
    let [a1, a2] = lddw(1, INPUT_BASE);
    let [b1, b2] = lddw(2, INPUT_BASE + layout.infos_off as u64);
    let [c1, c2] = lddw(4, INPUT_BASE + layout.seeds_off as u64);
    let text = [
        a1,
        a2,
        b1,
        b2,
        mov_imm(3, infos),
        c1,
        c2,
        mov_imm(5, signers),
        syscall(hash),
        exit(),
    ];
    Program::from_elf(&make_elf(&text)).unwrap()
}

#[test]
fn guest_rust_abi_transfer_end_to_end() {
    let data = SystemInstruction::Transfer { lamports: 300 }.encode();
    let layout = rust_layout(
        INPUT_BASE,
        SYSTEM_PROGRAM_ID,
        &transfer_metas(),
        &data,
        &transfer_metas(),
        &vec![],
    );
    let prog = invoke_guest(SYSCALL_SOL_INVOKE_SIGNED_RUST, &layout, 2, 0);
    let mut handler = CpiSyscalls::new(
        root_frame(),
        engine_with_alice(),
        SharedComputeBudget::new(1_000_000),
    );
    let out = prog
        .run_with_syscalls(&layout.bytes, &Config::default(), &mut handler)
        .unwrap();
    assert_eq!(out.return_value, 0);
    assert_eq!(handler.engine().account(&ALICE).unwrap().lamports, 9_700);
    assert_eq!(handler.engine().account(&BOB).unwrap().lamports, 300);
    assert_eq!(handler.budget().used(), 1032);
    // System callee set no return data.
    assert_eq!(handler.return_data(), None);
}

#[test]
fn guest_c_abi_pda_signed_transfer_end_to_end() {
    let data = SystemInstruction::Transfer { lamports: 300 }.encode();
    let metas = vec![(true, true, root_pda()), (false, true, BOB)];
    let layout = c_layout(
        INPUT_BASE,
        SYSTEM_PROGRAM_ID,
        &metas,
        &data,
        &metas,
        &vault_seeds(),
    );
    let prog = invoke_guest(SYSCALL_SOL_INVOKE_SIGNED_C, &layout, 2, 1);
    let mut handler = CpiSyscalls::new(
        pda_caller(),
        engine_with_pda(10_000),
        SharedComputeBudget::new(1_000_000),
    );
    let out = prog
        .run_with_syscalls(&layout.bytes, &Config::default(), &mut handler)
        .unwrap();
    assert_eq!(out.return_value, 0);
    assert_eq!(
        handler.engine().account(&root_pda()).unwrap().lamports,
        9_700
    );
    assert_eq!(handler.engine().account(&BOB).unwrap().lamports, 300);
    assert_eq!(handler.budget().used(), 1138);
}

#[test]
fn guest_reads_callee_return_data() {
    // Guest invokes PROG_A (model executor sets "hello"), then reads
    // return data into the heap and exits with its length in r0.
    let layout = c_layout(INPUT_BASE, PROG_A, &[], &[], &[], &vec![]);
    let [a1, a2] = lddw(1, INPUT_BASE);
    let [b1, b2] = lddw(1, HEAP_BASE);
    let [c1, c2] = lddw(3, HEAP_BASE + 2048);
    let text = [
        a1,
        a2,
        mov_imm(2, 0),
        mov_imm(3, 0),
        mov_imm(4, 0),
        mov_imm(5, 0),
        syscall(SYSCALL_SOL_INVOKE_SIGNED_C),
        b1,
        b2,
        mov_imm(2, 1024),
        c1,
        c2,
        syscall(SYSCALL_SOL_GET_RETURN_DATA),
        mov_imm(0, 0), // exit 0; nonzero exit would roll the run back
        exit(),
    ];
    let prog = Program::from_elf(&make_elf(&text)).unwrap();
    let mut engine = engine_with_alice();
    let _ = engine.register_executor(PROG_A, set_hello);
    engine.seed_return_data(ROOT, b"stale").unwrap();
    let mut handler = CpiSyscalls::new(root_frame(), engine, SharedComputeBudget::new(1_000_000));
    let out = prog
        .run_with_syscalls(&layout.bytes, &Config::default(), &mut handler)
        .unwrap();
    assert_eq!(out.return_value, 0);
    assert_eq!(out.memory.read_bytes(HEAP_BASE, 5).unwrap(), b"hello");
    assert_eq!(out.memory.read_bytes(HEAP_BASE + 2048, 32).unwrap(), PROG_A);
    assert_eq!(handler.return_data(), Some((&PROG_A, b"hello".as_slice())));
}

#[test]
fn guest_sets_return_data_and_finds_canonical_pda() {
    // Guest sets return data from its input, stamped with the caller
    // frame's program id.
    let [a1, a2] = lddw(1, INPUT_BASE);
    let text = [
        a1,
        a2,
        mov_imm(2, 10),
        syscall(SYSCALL_SOL_SET_RETURN_DATA),
        exit(),
    ];
    let prog = Program::from_elf(&make_elf(&text)).unwrap();
    let mut handler = CpiSyscalls::new(
        root_frame(),
        engine_with_alice(),
        SharedComputeBudget::new(1_000_000),
    );
    prog.run_with_syscalls(b"guest-data", &Config::default(), &mut handler)
        .unwrap();
    assert_eq!(
        handler.return_data(),
        Some((&ROOT, b"guest-data".as_slice()))
    );

    // Guest finds the canonical PDA: descriptors + seed + program id in
    // input, address and bump written to the heap.
    let mut input = vec![0u8; 512];
    put_u64(&mut input, 0, INPUT_BASE + 64);
    put_u64(&mut input, 8, 5);
    input[64..69].copy_from_slice(b"vault");
    input[128..160].copy_from_slice(&ROOT);
    let [a1, a2] = lddw(1, INPUT_BASE);
    let [b1, b2] = lddw(3, INPUT_BASE + 128);
    let [c1, c2] = lddw(4, HEAP_BASE);
    let [d1, d2] = lddw(5, HEAP_BASE + 64);
    let text = [
        a1,
        a2,
        mov_imm(2, 1),
        b1,
        b2,
        c1,
        c2,
        d1,
        d2,
        syscall(SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS),
        exit(),
    ];
    let prog = Program::from_elf(&make_elf(&text)).unwrap();
    let out = prog.run(&input, &Config::default()).unwrap();
    assert_eq!(out.return_value, 0);
    assert_eq!(out.memory.read_bytes(HEAP_BASE, 32).unwrap(), root_pda());
    assert_eq!(out.memory.read_bytes(HEAP_BASE + 64, 1).unwrap(), vec![254]);
}
