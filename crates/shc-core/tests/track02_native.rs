//! Adversarial tests: Ed25519/secp256k1(/r1) strict
//! shapes and BPFLoaderUpgradeable parsing/account-shape
//! validation. Throwaway test seeds only; no network, no funds.
//! Strict-model failures are subset failures, not canonical
//! verdicts; nothing here executes an instruction.

use shc_core::auth::sign_message;
use shc_core::native_programs::*;
use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, RENT_SYSVAR_ID};

fn disc(discriminant: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = discriminant.to_le_bytes().to_vec();
    data.extend_from_slice(payload);
    data
}

fn key(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn meta(byte: u8, signer: bool, writable: bool) -> LoaderAccountMeta {
    LoaderAccountMeta::new(key(byte), signer, writable)
}

/// Self-contained Ed25519 instruction: header+record, then
/// pubkey | signature | message.
fn ed25519_ix(seed: u8, message: &[u8]) -> Vec<u8> {
    let (signature, public_key) = sign_message(&[seed; 32], message);
    let key_at = 16u16;
    let sig_at = key_at + 32;
    let msg_at = sig_at + 64;
    let mut data = vec![1u8, 0];
    for value in [
        sig_at,
        u16::MAX,
        key_at,
        u16::MAX,
        msg_at,
        message.len() as u16,
        u16::MAX,
    ] {
        data.extend_from_slice(&value.to_le_bytes());
    }
    data.extend_from_slice(&public_key);
    data.extend_from_slice(&signature);
    data.extend_from_slice(message);
    data
}

/// Self-contained secp256k1 instruction with r = s = 1 (shape
/// only; no verification is claimed anywhere for secp256k1).
fn secp256k1_ix(message: &[u8]) -> Vec<u8> {
    let sig_at = 12u16;
    let addr_at = sig_at + 65;
    let msg_at = addr_at + 20;
    let mut data = vec![1u8];
    data.extend_from_slice(&sig_at.to_le_bytes());
    data.push(u8::MAX);
    data.extend_from_slice(&addr_at.to_le_bytes());
    data.push(u8::MAX);
    data.extend_from_slice(&msg_at.to_le_bytes());
    data.extend_from_slice(&(message.len() as u16).to_le_bytes());
    data.push(u8::MAX);
    let mut scalar = [0u8; 32];
    scalar[31] = 1;
    data.extend_from_slice(&scalar);
    data.extend_from_slice(&scalar);
    data.push(1); // recovery id
    data.extend_from_slice(&[0x42; 20]);
    data.extend_from_slice(message);
    data
}

#[test]
fn ed25519_strict_verify_rejects_empty_and_tampered() {
    let data = ed25519_ix(3, b"track02");
    assert_eq!(verify_ed25519_self_contained_strict(&data), Ok(1));
    // Old helper pins Ok(0); strict must never mean verified-nothing.
    assert_eq!(verify_ed25519_self_contained(&[0, 0]), Ok(0));
    assert!(matches!(
        verify_ed25519_self_contained_strict(&[0, 0]),
        Err(NativeParseError::EmptyPrecompile { .. })
    ));
    let mut tampered = data.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(matches!(
        verify_ed25519_self_contained_strict(&tampered),
        Err(NativeParseError::Ed25519VerificationFailed { index: 0 })
    ));
    // Non-zero padding and truncated records stay parse errors.
    assert_eq!(
        verify_ed25519_self_contained_strict(&[1, 9]),
        Err(NativeParseError::NonZeroPadding)
    );
    assert!(verify_ed25519_self_contained_strict(&[2, 0, 0, 0]).is_err());
}

#[test]
fn ed25519_strict_verify_rejects_header_aliased_message() {
    // Craft a *valid* signature over the header+record bytes
    // themselves: message slice points at offset 0. The old
    // verifier accepts; strict shape must refuse.
    let key_at = 16u16;
    let sig_at = key_at + 32;
    let mut data = vec![1u8, 0];
    for value in [sig_at, u16::MAX, key_at, u16::MAX, 0, 16, u16::MAX] {
        data.extend_from_slice(&value.to_le_bytes());
    }
    let header_message = data[..16].to_vec();
    let (signature, public_key) = sign_message(&[4; 32], &header_message);
    data.extend_from_slice(&public_key);
    data.extend_from_slice(&signature);
    assert_eq!(verify_ed25519_self_contained(&data), Ok(1));
    assert!(matches!(
        verify_ed25519_self_contained_strict(&data),
        Err(NativeParseError::ReferencedHeaderBytes { field: "message" })
    ));
}

#[test]
fn ed25519_strict_verify_rejects_message_aliasing_public_key() {
    // Message slice == public-key slice, signed over the pubkey
    // bytes: cryptographically valid, strict-subset refused.
    let (_, public_key) = sign_message(&[5; 32], b"placeholder");
    let (signature, _) = sign_message(&[5; 32], &public_key);
    let key_at = 16u16;
    let sig_at = key_at + 32;
    let mut data = vec![1u8, 0];
    for value in [sig_at, u16::MAX, key_at, u16::MAX, key_at, 32, u16::MAX] {
        data.extend_from_slice(&value.to_le_bytes());
    }
    data.extend_from_slice(&public_key);
    data.extend_from_slice(&signature);
    assert_eq!(verify_ed25519_self_contained(&data), Ok(1));
    assert!(matches!(
        verify_ed25519_self_contained_strict(&data),
        Err(NativeParseError::OverlappingSlices { .. })
    ));
}

#[test]
fn ed25519_strict_verify_cross_instruction_and_refs() {
    let carrier = ed25519_ix(6, b"cross");
    let mut data = vec![1u8, 0];
    for value in [48u16, 0, 16, 0, 112, 5, 0] {
        data.extend_from_slice(&value.to_le_bytes());
    }
    assert_eq!(
        verify_ed25519_instruction_strict(&data, &[&carrier, &data], 1),
        Ok(1)
    );
    // Wrong current_index / mismatched supplied self data.
    assert!(verify_ed25519_instruction_strict(&data, &[&carrier, &data], 0).is_err());
    assert!(verify_ed25519_instruction_strict(&data, &[&data], 1).is_err());
    // Refs resolve MAX -> current, keep explicit indices.
    let refs = ed25519_slice_refs(&carrier, 7).unwrap();
    assert_eq!(refs.len(), 3);
    assert!(refs.iter().all(|r| r.instruction_index == 7));
    assert_eq!(refs[0].field, "signature");
    assert_eq!(refs[0].len, 64);
    assert_eq!(refs[1].len, 32);
    assert_eq!(refs[2].len, 5);
    let cross_refs = ed25519_slice_refs(&data, 1).unwrap();
    assert!(cross_refs.iter().all(|r| r.instruction_index == 0));
    // Overlap predicate: disjoint, touching, zero-length.
    let a = PrecompileSliceRef {
        entry_index: 0,
        field: "signature",
        instruction_index: 0,
        offset: 10,
        len: 5,
    };
    let touching = PrecompileSliceRef { offset: 15, ..a };
    let inside = PrecompileSliceRef { offset: 14, ..a };
    let empty = PrecompileSliceRef {
        offset: 12,
        len: 0,
        ..a
    };
    let other_ix = PrecompileSliceRef {
        instruction_index: 1,
        ..a
    };
    assert!(!a.overlaps(&touching));
    assert!(a.overlaps(&inside));
    assert!(!a.overlaps(&empty));
    assert!(!a.overlaps(&other_ix));
}

#[test]
fn secp256k1_unaliased_strict_shape() {
    let data = secp256k1_ix(b"msg");
    let entries = validate_secp256k1_strict_unaliased(&data, &[&data], 0).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].recovery_id, 1);
    assert_eq!(entries[0].eth_address, [0x42; 20]);
    let refs = secp256k1_slice_refs(&data, 2).unwrap();
    assert_eq!(refs[0].len, 65);
    assert_eq!(refs[1].field, "eth address");
    assert_eq!(refs[1].len, 20);
    assert!(refs.iter().all(|r| r.instruction_index == 2));

    // Message aliasing the eth address: plain strict shape
    // passes, unaliased refuses.
    let mut aliased = data.clone();
    let addr_at = 12u16 + 65;
    aliased[7..9].copy_from_slice(&addr_at.to_le_bytes()); // message offset
    aliased[9..11].copy_from_slice(&20u16.to_le_bytes()); // message size
    assert!(validate_secp256k1_strict(&aliased, &[&aliased], 0).is_ok());
    assert!(matches!(
        validate_secp256k1_strict_unaliased(&aliased, &[&aliased], 0),
        Err(NativeParseError::OverlappingSlices { .. })
    ));

    // Recovery id and empty precompile still rejected strictly.
    let mut bad_recid = data.clone();
    bad_recid[12 + 64] = 4;
    assert!(matches!(
        validate_secp256k1_strict_unaliased(&bad_recid, &[&bad_recid], 0),
        Err(NativeParseError::InvalidRecoveryId { .. })
    ));
    assert!(matches!(
        validate_secp256k1_strict_unaliased(&[0], &[&[0]], 0),
        Err(NativeParseError::EmptyPrecompile { .. })
    ));
    // Cross-instruction refs keep explicit index; out-of-range
    // instruction reference is an error, never a panic.
    let mut cross = data.clone();
    cross[10] = 9; // message instruction index
    assert!(validate_secp256k1_strict_unaliased(&cross, &[&cross], 0).is_err());
}

#[test]
fn loader_deploy_and_extend_bounds_include_programdata_header() {
    let cap = MAX_PROGRAM_DATA_LEN;
    let header = LOADER_PROGRAMDATA_METADATA_BYTES;
    assert_eq!(header, 45);
    assert_eq!(LOADER_BUFFER_METADATA_BYTES, 37);
    assert_eq!(LOADER_PROGRAM_ACCOUNT_BYTES, 36);
    // max_data_len is capacity; account = 45 + max_data_len.
    assert!(validate_bpf_loader_strict(&disc(2, &(cap - header).to_le_bytes())).is_ok());
    assert!(matches!(
        validate_bpf_loader_strict(&disc(2, &(cap - header + 1).to_le_bytes())),
        Err(NativeParseError::ValueTooLarge { .. })
    ));
    assert!(validate_bpf_loader_strict(&disc(2, &cap.to_le_bytes())).is_err());
    assert!(validate_bpf_loader_strict(&disc(2, &44u64.to_le_bytes())).is_err());
    assert!(validate_bpf_loader_strict(&disc(2, &45u64.to_le_bytes())).is_ok());
    for discriminant in [6u32, 9] {
        assert!(
            validate_bpf_loader_strict(&disc(discriminant, &((cap - header) as u32).to_le_bytes()))
                .is_ok()
        );
        assert!(
            validate_bpf_loader_strict(&disc(
                discriminant,
                &((cap - header + 1) as u32).to_le_bytes()
            ))
            .is_err()
        );
        assert!(validate_bpf_loader_strict(&disc(discriminant, &0u32.to_le_bytes())).is_err());
    }
    // Write end includes the 37-byte buffer header, exactly.
    let mut write = ((cap - 37 - 1) as u32).to_le_bytes().to_vec();
    write.extend_from_slice(&1u64.to_le_bytes());
    write.push(0xAB);
    assert!(validate_bpf_loader_strict(&disc(1, &write)).is_ok());
    let mut past = ((cap - 37) as u32).to_le_bytes().to_vec();
    past.extend_from_slice(&1u64.to_le_bytes());
    past.push(0xAB);
    assert!(validate_bpf_loader_strict(&disc(1, &past)).is_err());
    // Declared Vec length must match exactly; unknown
    // discriminant and trailing bytes are errors.
    let mut lying = 0u32.to_le_bytes().to_vec();
    lying.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(validate_bpf_loader_strict(&disc(1, &lying)).is_err());
    assert!(validate_bpf_loader_strict(&disc(10, &[])).is_err());
    assert!(validate_bpf_loader_strict(&disc(3, &[0])).is_err());
    assert!(validate_bpf_loader_strict(&[]).is_err());
    assert!(validate_bpf_loader_strict(&[1, 0]).is_err());
}

fn deploy_accounts() -> Vec<LoaderAccountMeta> {
    vec![
        meta(1, true, true),  // payer
        meta(2, false, true), // programdata
        meta(3, false, true), // program
        meta(4, false, true), // buffer
        LoaderAccountMeta::new(RENT_SYSVAR_ID, false, false),
        LoaderAccountMeta::new(CLOCK_SYSVAR_ID, false, false),
        LoaderAccountMeta::new(SYSTEM_PROGRAM_ID, false, false),
        meta(5, true, false), // authority
    ]
}

#[test]
fn loader_account_shape_deploy_and_upgrade() {
    let deploy = disc(2, &4096u64.to_le_bytes());
    assert_eq!(
        validate_bpf_loader_accounts_strict(&deploy, &deploy_accounts()),
        Ok(BpfLoaderInstruction::DeployWithMaxDataLen { max_data_len: 4096 })
    );
    // Too few / extra accounts refused (strict subset).
    assert!(matches!(
        validate_bpf_loader_accounts_strict(&deploy, &deploy_accounts()[..7]),
        Err(NativeParseError::AccountCount {
            min: 8,
            max: 8,
            len: 7,
            ..
        })
    ));
    let mut extra = deploy_accounts();
    extra.push(meta(9, false, false));
    assert!(matches!(
        validate_bpf_loader_accounts_strict(&deploy, &extra),
        Err(NativeParseError::AccountCount { len: 9, .. })
    ));
    // Payer must sign; authority must sign; buffer writable.
    for index in [0usize, 7] {
        let mut accounts = deploy_accounts();
        accounts[index].is_signer = false;
        assert!(matches!(
            validate_bpf_loader_accounts_strict(&deploy, &accounts),
            Err(NativeParseError::AccountMismatch { .. })
        ));
    }
    let mut accounts = deploy_accounts();
    accounts[3].is_writable = false;
    assert!(matches!(
        validate_bpf_loader_accounts_strict(&deploy, &accounts),
        Err(NativeParseError::AccountMismatch { role: "buffer" })
    ));
    // Pinned sysvar/system positions: wrong id, swapped
    // rent/clock, writable sysvar, signer system program.
    let mut accounts = deploy_accounts();
    accounts.swap(4, 5);
    assert!(validate_bpf_loader_accounts_strict(&deploy, &accounts).is_err());
    let mut accounts = deploy_accounts();
    accounts[4].is_writable = true;
    assert!(matches!(
        validate_bpf_loader_accounts_strict(&deploy, &accounts),
        Err(NativeParseError::AccountMismatch {
            role: "rent sysvar"
        })
    ));
    let mut accounts = deploy_accounts();
    accounts[6].is_signer = true;
    assert!(validate_bpf_loader_accounts_strict(&deploy, &accounts).is_err());
    // State roles pairwise distinct: program == buffer impossible.
    let mut accounts = deploy_accounts();
    accounts[3].pubkey = accounts[2].pubkey;
    assert!(matches!(
        validate_bpf_loader_accounts_strict(&deploy, &accounts),
        Err(NativeParseError::DuplicateEntry { .. })
    ));
    // Payer == authority is legitimate.
    let mut accounts = deploy_accounts();
    accounts[7].pubkey = accounts[0].pubkey;
    assert!(validate_bpf_loader_accounts_strict(&deploy, &accounts).is_ok());

    let upgrade = disc(3, &[]);
    let upgrade_accounts = vec![
        meta(2, false, true),
        meta(3, false, true),
        meta(4, false, true),
        meta(6, false, true), // spill
        LoaderAccountMeta::new(RENT_SYSVAR_ID, false, false),
        LoaderAccountMeta::new(CLOCK_SYSVAR_ID, false, false),
        meta(5, true, false),
    ];
    assert_eq!(
        validate_bpf_loader_accounts_strict(&upgrade, &upgrade_accounts),
        Ok(BpfLoaderInstruction::Upgrade)
    );
    let mut no_spill_writable = upgrade_accounts.clone();
    no_spill_writable[3].is_writable = false;
    assert!(validate_bpf_loader_accounts_strict(&upgrade, &no_spill_writable).is_err());
}

#[test]
fn loader_account_shape_optional_slots_and_checked_variants() {
    // InitializeBuffer: 1..=2 accounts.
    assert!(validate_bpf_loader_accounts_strict(&disc(0, &[]), &[meta(1, false, true)]).is_ok());
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(0, &[]),
            &[meta(1, false, true), meta(2, false, false)]
        )
        .is_ok()
    );
    assert!(validate_bpf_loader_accounts_strict(&disc(0, &[]), &[]).is_err());

    // Write: buffer writable + authority signer.
    let mut write = 0u32.to_le_bytes().to_vec();
    write.extend_from_slice(&3u64.to_le_bytes());
    write.extend_from_slice(b"elf");
    let write = disc(1, &write);
    assert!(
        validate_bpf_loader_accounts_strict(&write, &[meta(1, false, true), meta(2, true, false)])
            .is_ok()
    );
    assert!(
        validate_bpf_loader_accounts_strict(&write, &[meta(1, false, true), meta(2, false, false)])
            .is_err()
    );

    // SetAuthority 2..=3; SetAuthorityChecked requires new signer.
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(4, &[]),
            &[meta(1, false, true), meta(2, true, false)]
        )
        .is_ok()
    );
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(7, &[]),
            &[
                meta(1, false, true),
                meta(2, true, false),
                meta(3, false, false)
            ]
        )
        .is_err()
    );
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(7, &[]),
            &[
                meta(1, false, true),
                meta(2, true, false),
                meta(3, true, false)
            ]
        )
        .is_ok()
    );

    // Close 2..=4; third account read positionally as authority.
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(5, &[]),
            &[meta(1, false, true), meta(2, false, true)]
        )
        .is_ok()
    );
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(5, &[]),
            &[
                meta(1, false, true),
                meta(2, false, true),
                meta(3, true, false),
                meta(4, false, true)
            ]
        )
        .is_ok()
    );
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(5, &[]),
            &[
                meta(1, false, true),
                meta(2, false, true),
                meta(3, false, false)
            ]
        )
        .is_err()
    );

    // ExtendProgram 2..=4 with pinned optional system + payer.
    let extend = disc(6, &128u32.to_le_bytes());
    let base = [meta(1, false, true), meta(2, false, true)];
    assert!(validate_bpf_loader_accounts_strict(&extend, &base).is_ok());
    let with_system = [
        base[0],
        base[1],
        LoaderAccountMeta::new(SYSTEM_PROGRAM_ID, false, false),
    ];
    assert!(validate_bpf_loader_accounts_strict(&extend, &with_system).is_ok());
    let wrong_system = [base[0], base[1], meta(9, false, false)];
    assert!(validate_bpf_loader_accounts_strict(&extend, &wrong_system).is_err());
    let with_payer = [
        with_system[0],
        with_system[1],
        with_system[2],
        meta(3, true, true),
    ];
    assert!(validate_bpf_loader_accounts_strict(&extend, &with_payer).is_ok());
    let payer_not_signer = [
        with_system[0],
        with_system[1],
        with_system[2],
        meta(3, false, true),
    ];
    assert!(validate_bpf_loader_accounts_strict(&extend, &payer_not_signer).is_err());

    // ExtendProgramChecked: authority signer required at slot 2.
    let extend_checked = disc(9, &128u32.to_le_bytes());
    assert!(
        validate_bpf_loader_accounts_strict(
            &extend_checked,
            &[
                meta(1, false, true),
                meta(2, false, true),
                meta(3, true, false)
            ]
        )
        .is_ok()
    );
    assert!(
        validate_bpf_loader_accounts_strict(
            &extend_checked,
            &[
                meta(1, false, true),
                meta(2, false, true),
                meta(3, false, false)
            ]
        )
        .is_err()
    );
    assert!(
        validate_bpf_loader_accounts_strict(
            &extend_checked,
            &[meta(1, false, true), meta(2, false, true)]
        )
        .is_err()
    );

    // Migrate: programdata/program writable + authority signer;
    // programdata == program refused.
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(8, &[]),
            &[
                meta(1, false, true),
                meta(2, false, true),
                meta(3, true, false)
            ]
        )
        .is_ok()
    );
    assert!(matches!(
        validate_bpf_loader_accounts_strict(
            &disc(8, &[]),
            &[
                meta(1, false, true),
                meta(1, false, true),
                meta(3, true, false)
            ]
        ),
        Err(NativeParseError::DuplicateEntry { .. })
    ));

    // Specs table sanity: optional slots only trailing.
    for instruction in [
        BpfLoaderInstruction::InitializeBuffer,
        BpfLoaderInstruction::Upgrade,
        BpfLoaderInstruction::Close,
        BpfLoaderInstruction::ExtendProgram {
            additional_bytes: 1,
        },
        BpfLoaderInstruction::ExtendProgramChecked {
            additional_bytes: 1,
        },
    ] {
        let specs = bpf_loader_account_specs(instruction);
        let first_optional = specs.iter().position(|s| s.optional).unwrap_or(specs.len());
        assert!(specs[first_optional..].iter().all(|s| s.optional));
    }
}

#[test]
fn adversarial_mutations_never_panic() {
    // Deterministic LCG mutations of valid shapes through every
    // Entry point; results may err, never panic.
    let seeds = [
        ed25519_ix(11, b"fuzz"),
        secp256k1_ix(b"fuzz"),
        disc(1, &[0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3]),
        disc(2, &4096u64.to_le_bytes()),
    ];
    let accounts = deploy_accounts();
    let mut state = 0x243f_6a88_85a3_08d3u64;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u32
    };
    for round in 0..2000 {
        let mut data = seeds[round % seeds.len()].clone();
        for _ in 0..(next() % 4 + 1) {
            if data.is_empty() {
                break;
            }
            let at = (next() as usize) % data.len();
            data[at] = next() as u8;
        }
        if next() % 3 == 0 && !data.is_empty() {
            data.truncate((next() as usize) % data.len());
        }
        let _ = parse_ed25519_instruction(&data);
        let _ = verify_ed25519_instruction_strict(&data, &[&data], 0);
        let _ = ed25519_slice_refs(&data, 0);
        let _ = parse_secp256k1_instruction(&data);
        let _ = validate_secp256k1_strict_unaliased(&data, &[&data], 0);
        let _ = secp256k1_slice_refs(&data, 0);
        let _ = validate_secp256r1_strict_unaliased(&data, &[&data], 0);
        let _ = validate_bpf_loader_strict(&data);
        let _ = validate_bpf_loader_accounts_strict(&data, &accounts);
        let _ = validate_bpf_loader_accounts_strict(&data, &[]);
    }
    // Oversized data refused before parsing everywhere.
    let huge = vec![0u8; MAX_CLASSIFY_DATA_BYTES + 1];
    assert!(matches!(
        validate_bpf_loader_accounts_strict(&huge, &accounts),
        Err(NativeParseError::DataTooLarge { .. })
    ));
    assert!(matches!(
        verify_ed25519_self_contained_strict(&huge),
        Err(NativeParseError::DataTooLarge { .. })
    ));
}
