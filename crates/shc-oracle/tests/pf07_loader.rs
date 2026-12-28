//! BPF loader upgradeable (loader-v3) semantics.
//!
//! State layout (bincode `UpgradeableLoaderState`, discriminant
//! u32 LE): 0 uninitialized, 1 buffer (37-byte header: authority
//! option tag at 4, key at 5, ELF at 37), 2 program (exactly 36
//! bytes, programdata address at 4; the executable account), 3
//! programdata (45-byte header: deployment slot u64 LE at 4,
//! upgrade-authority option tag at 12, key at 13, ELF at 45; not
//! executable, owned by the loader like the other two).
//!
//! Reserved-bytes verdict: an immutable programdata
//! (tag 0) with non-zero bytes in the key region is canonical, not
//! malformed. `Option::None` bincode-serializes as the single tag
//! byte, so SetAuthority-to-None leaves the old authority key in
//! the reserved region and Agave deserialization ignores it. The
//! decoder accepts that shape for programdata and buffer alike;
//! everything actually malformed (unknown discriminant/tag,
//! truncated header, wrong program-account length) still fails
//! closed.
//!
//! Instruction/account-shape semantics are the strict model in
//! `shc_core::native_programs` (deploy/upgrade/close/set-authority
//! positional accounts, pinned rent/clock/system ids, authority
//! signer slots); account state, PDA derivation, ELF verification
//! and execution are not modelled there and are not claimed here.

use shc_core::native_programs::{
    BPF_LOADER_UPGRADEABLE_PROGRAM_ID, BpfLoaderInstruction, LOADER_BUFFER_METADATA_BYTES,
    LOADER_PROGRAM_ACCOUNT_BYTES, LOADER_PROGRAMDATA_METADATA_BYTES, LoaderAccountMeta,
    MAX_PROGRAM_DATA_LEN, SYSTEM_PROGRAM_ID, bpf_loader_account_specs,
    validate_bpf_loader_accounts_strict, validate_bpf_loader_strict,
};
use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, RENT_SYSVAR_ID, RentSysvar};
use shc_oracle::devnet_accounts::{
    BPF_LOADER_UPGRADEABLE_ID, BUFFER_METADATA_SIZE, PROGRAMDATA_METADATA_SIZE,
    UPGRADEABLE_PROGRAM_ACCOUNT_BYTES, UpgradeableLoaderState, decode_upgradeable_loader_state,
};

fn key(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn program_account(programdata: [u8; 32]) -> Vec<u8> {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&programdata);
    data
}

fn buffer_account(authority: Option<[u8; 32]>, elf: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; BUFFER_METADATA_SIZE];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    if let Some(authority) = authority {
        data[4] = 1;
        data[5..37].copy_from_slice(&authority);
    }
    data.extend_from_slice(elf);
    data
}

fn programdata_account(slot: u64, authority: Option<[u8; 32]>, elf: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; PROGRAMDATA_METADATA_SIZE];
    data[0..4].copy_from_slice(&3u32.to_le_bytes());
    data[4..12].copy_from_slice(&slot.to_le_bytes());
    if let Some(authority) = authority {
        data[12] = 1;
        data[13..45].copy_from_slice(&authority);
    }
    data.extend_from_slice(elf);
    data
}

const ELF: &[u8] = b"\x7fELF\x02\x01\x01\x00pf07-test-elf";

#[test]
fn loader_ids_and_header_sizes_agree_across_crates() {
    assert_eq!(BPF_LOADER_UPGRADEABLE_ID, BPF_LOADER_UPGRADEABLE_PROGRAM_ID);
    assert_eq!(BUFFER_METADATA_SIZE as u64, LOADER_BUFFER_METADATA_BYTES);
    assert_eq!(
        PROGRAMDATA_METADATA_SIZE as u64,
        LOADER_PROGRAMDATA_METADATA_BYTES
    );
    assert_eq!(
        UPGRADEABLE_PROGRAM_ACCOUNT_BYTES as u64,
        LOADER_PROGRAM_ACCOUNT_BYTES
    );
    assert_eq!(
        (
            BUFFER_METADATA_SIZE,
            PROGRAMDATA_METADATA_SIZE,
            UPGRADEABLE_PROGRAM_ACCOUNT_BYTES
        ),
        (37, 45, 36)
    );
}

#[test]
fn program_account_points_at_programdata() {
    let data = program_account(key(9));
    assert_eq!(data.len(), 36);
    assert_eq!(
        decode_upgradeable_loader_state(&data),
        Ok(UpgradeableLoaderState::Program {
            programdata_address: key(9)
        })
    );
}

#[test]
fn buffer_and_programdata_with_authority_decode() {
    assert_eq!(
        decode_upgradeable_loader_state(&buffer_account(Some(key(3)), ELF)),
        Ok(UpgradeableLoaderState::Buffer {
            authority: Some(key(3)),
            elf_len: ELF.len(),
            elf_sha256: shc_core::hash::sha256(ELF),
        })
    );
    assert_eq!(
        decode_upgradeable_loader_state(&programdata_account(123_456, Some(key(4)), ELF)),
        Ok(UpgradeableLoaderState::ProgramData {
            slot: 123_456,
            upgrade_authority: Some(key(4)),
            elf_len: ELF.len(),
            elf_sha256: shc_core::hash::sha256(ELF),
        })
    );
}

#[test]
fn immutable_programdata_nonzero_reserved_bytes_are_canonical() {
    // Real accounts (L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95) and
    // (DMFxwagvZTHas1TxrNawvg8wHtUPXDC9KuJZkUxy9PVG) shape: tag 0,
    // old authority key still in bytes 13..45. Accepted as
    // authority None; ELF still starts at byte 45.
    let mut data = programdata_account(777, Some(key(0xAB)), ELF);
    data[12] = 0; // SetAuthority to None rewrites only the tag.
    assert!(data[13..45].iter().any(|b| *b != 0));
    assert_eq!(
        decode_upgradeable_loader_state(&data),
        Ok(UpgradeableLoaderState::ProgramData {
            slot: 777,
            upgrade_authority: None,
            elf_len: ELF.len(),
            elf_sha256: shc_core::hash::sha256(ELF),
        })
    );
    // Zeroed reserved region (never had an authority / fresh
    // immutable deploy) decodes identically.
    assert_eq!(
        decode_upgradeable_loader_state(&programdata_account(777, None, ELF)),
        decode_upgradeable_loader_state(&data)
    );
    // Same for a buffer whose authority was set to None.
    let mut buffer = buffer_account(Some(key(0xCD)), ELF);
    buffer[4] = 0;
    assert_eq!(
        decode_upgradeable_loader_state(&buffer),
        Ok(UpgradeableLoaderState::Buffer {
            authority: None,
            elf_len: ELF.len(),
            elf_sha256: shc_core::hash::sha256(ELF),
        })
    );
}

#[test]
fn malformed_loader_state_fails_closed() {
    // Empty / under the 4-byte discriminant.
    for len in 0..4 {
        assert!(
            decode_upgradeable_loader_state(&vec![0u8; len]).is_err(),
            "len {len}"
        );
    }
    // Unknown discriminants.
    for disc in [4u32, 5, u32::MAX] {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(&disc.to_le_bytes());
        assert!(
            decode_upgradeable_loader_state(&data).is_err(),
            "disc {disc}"
        );
    }
    // Program account must be exactly 36 bytes.
    for len in [35usize, 37, 64] {
        let mut data = program_account(key(1));
        data.resize(len, 0);
        assert!(
            decode_upgradeable_loader_state(&data).is_err(),
            "program len {len}"
        );
    }
    // Truncated buffer / programdata headers, even with tag 0
    // (the fixed header, hence the ELF offset, must exist).
    assert!(decode_upgradeable_loader_state(&buffer_account(None, ELF)[..36]).is_err());
    assert!(decode_upgradeable_loader_state(&programdata_account(1, None, ELF)[..44]).is_err());
    assert!(decode_upgradeable_loader_state(&programdata_account(1, None, ELF)[..13]).is_err());
    // Option tags other than 0/1, both account kinds.
    for tag in [2u8, 0xFF] {
        let mut buffer = buffer_account(Some(key(1)), ELF);
        buffer[4] = tag;
        assert!(
            decode_upgradeable_loader_state(&buffer).is_err(),
            "buffer tag {tag}"
        );
        let mut pd = programdata_account(1, Some(key(1)), ELF);
        pd[12] = tag;
        assert!(
            decode_upgradeable_loader_state(&pd).is_err(),
            "programdata tag {tag}"
        );
    }
    // Uninitialized decodes as itself, never as a program.
    assert_eq!(
        decode_upgradeable_loader_state(&[0u8; 36]),
        Ok(UpgradeableLoaderState::Uninitialized { data_len: 36 })
    );
    // Header-only buffer/programdata decode with an empty ELF
    // region; rejecting the empty ELF is the caller's check.
    match decode_upgradeable_loader_state(&programdata_account(1, Some(key(1)), &[])) {
        Ok(UpgradeableLoaderState::ProgramData { elf_len: 0, .. }) => {}
        other => panic!("header-only programdata: {other:?}"),
    }
}

fn disc(discriminant: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = discriminant.to_le_bytes().to_vec();
    data.extend_from_slice(payload);
    data
}

fn meta(seed: u8, signer: bool, writable: bool) -> LoaderAccountMeta {
    LoaderAccountMeta::new(key(seed), signer, writable)
}

#[test]
fn loader_instruction_shapes_and_bounds() {
    assert_eq!(
        validate_bpf_loader_strict(&disc(0, &[])),
        Ok(BpfLoaderInstruction::InitializeBuffer)
    );
    let mut write = 16u32.to_le_bytes().to_vec();
    write.extend_from_slice(&3u64.to_le_bytes());
    write.extend_from_slice(b"elf");
    assert_eq!(
        validate_bpf_loader_strict(&disc(1, &write)),
        Ok(BpfLoaderInstruction::Write {
            offset: 16,
            byte_count: 3
        })
    );
    // Deploy: max_data_len is ELF capacity; the programdata
    // account is 45 + max_data_len and must fit the 10 MiB cap.
    assert!(validate_bpf_loader_strict(&disc(2, &4096u64.to_le_bytes())).is_ok());
    assert!(
        validate_bpf_loader_strict(&disc(2, &(MAX_PROGRAM_DATA_LEN - 45).to_le_bytes())).is_ok()
    );
    assert!(
        validate_bpf_loader_strict(&disc(2, &(MAX_PROGRAM_DATA_LEN - 44).to_le_bytes())).is_err()
    );
    assert_eq!(
        validate_bpf_loader_strict(&disc(3, &[])),
        Ok(BpfLoaderInstruction::Upgrade)
    );
    assert_eq!(
        validate_bpf_loader_strict(&disc(4, &[])),
        Ok(BpfLoaderInstruction::SetAuthority)
    );
    assert_eq!(
        validate_bpf_loader_strict(&disc(5, &[])),
        Ok(BpfLoaderInstruction::Close)
    );
    assert_eq!(
        validate_bpf_loader_strict(&disc(6, &128u32.to_le_bytes())),
        Ok(BpfLoaderInstruction::ExtendProgram {
            additional_bytes: 128
        })
    );
    assert!(validate_bpf_loader_strict(&disc(6, &0u32.to_le_bytes())).is_err());
    assert_eq!(
        validate_bpf_loader_strict(&disc(7, &[])),
        Ok(BpfLoaderInstruction::SetAuthorityChecked)
    );
    assert_eq!(
        validate_bpf_loader_strict(&disc(8, &[])),
        Ok(BpfLoaderInstruction::Migrate)
    );
    // Malformed: unknown discriminant, trailing bytes, truncated
    // payloads, lying write length.
    assert!(validate_bpf_loader_strict(&disc(10, &[])).is_err());
    assert!(validate_bpf_loader_strict(&disc(3, &[0])).is_err());
    assert!(validate_bpf_loader_strict(&disc(2, &[0; 7])).is_err());
    assert!(validate_bpf_loader_strict(&[]).is_err());
    let mut lying = 0u32.to_le_bytes().to_vec();
    lying.extend_from_slice(&100u64.to_le_bytes());
    lying.extend_from_slice(b"elf");
    assert!(validate_bpf_loader_strict(&disc(1, &lying)).is_err());
}

#[test]
fn deploy_upgrade_account_shape() {
    let deploy = disc(2, &4096u64.to_le_bytes());
    let accounts = [
        meta(1, true, true),  // payer
        meta(2, false, true), // programdata
        meta(3, false, true), // program
        meta(4, false, true), // buffer
        LoaderAccountMeta::new(RENT_SYSVAR_ID, false, false),
        LoaderAccountMeta::new(CLOCK_SYSVAR_ID, false, false),
        LoaderAccountMeta::new(SYSTEM_PROGRAM_ID, false, false),
        meta(5, true, false), // program authority
    ];
    assert!(validate_bpf_loader_accounts_strict(&deploy, &accounts).is_ok());
    // Missing authority, non-signer authority, wrong/writable
    // pinned sysvar, extra account: all refused.
    assert!(validate_bpf_loader_accounts_strict(&deploy, &accounts[..7]).is_err());
    let mut bad = accounts;
    bad[7] = meta(5, false, false);
    assert!(validate_bpf_loader_accounts_strict(&deploy, &bad).is_err());
    let mut bad = accounts;
    bad[4] = meta(9, false, false);
    assert!(validate_bpf_loader_accounts_strict(&deploy, &bad).is_err());
    let mut bad = accounts;
    bad[5] = LoaderAccountMeta::new(CLOCK_SYSVAR_ID, false, true);
    assert!(validate_bpf_loader_accounts_strict(&deploy, &bad).is_err());
    let mut extra = accounts.to_vec();
    extra.push(meta(6, false, false));
    assert!(validate_bpf_loader_accounts_strict(&deploy, &extra).is_err());
    // Program == programdata (one account, two states) refused.
    let mut bad = accounts;
    bad[2] = meta(2, false, true);
    assert!(validate_bpf_loader_accounts_strict(&deploy, &bad).is_err());

    let upgrade = disc(3, &[]);
    let accounts = [
        meta(2, false, true), // programdata
        meta(3, false, true), // program
        meta(4, false, true), // buffer
        meta(6, false, true), // spill
        LoaderAccountMeta::new(RENT_SYSVAR_ID, false, false),
        LoaderAccountMeta::new(CLOCK_SYSVAR_ID, false, false),
        meta(5, true, false), // authority
    ];
    assert!(validate_bpf_loader_accounts_strict(&upgrade, &accounts).is_ok());
    let mut bad = accounts;
    bad[3] = meta(6, false, false); // spill not writable
    assert!(validate_bpf_loader_accounts_strict(&upgrade, &bad).is_err());
    let mut bad = accounts;
    bad[6] = meta(5, false, false); // authority not signer
    assert!(validate_bpf_loader_accounts_strict(&upgrade, &bad).is_err());
}

#[test]
fn set_authority_close_and_buffer_account_shape() {
    // InitializeBuffer: authority optional (omitted = immutable
    // buffer); Write needs the buffer authority signing.
    assert!(validate_bpf_loader_accounts_strict(&disc(0, &[]), &[meta(1, false, true)]).is_ok());
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(0, &[]),
            &[meta(1, false, true), meta(2, false, false)]
        )
        .is_ok()
    );
    let mut write = 0u32.to_le_bytes().to_vec();
    write.extend_from_slice(&1u64.to_le_bytes());
    write.push(0x7f);
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(1, &write),
            &[meta(1, false, true), meta(2, true, false)]
        )
        .is_ok()
    );
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(1, &write),
            &[meta(1, false, true), meta(2, false, false)]
        )
        .is_err()
    );

    // SetAuthority with no new authority makes the program
    // immutable; with one, transfers. Checked requires the new
    // authority to sign too.
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(4, &[]),
            &[meta(1, false, true), meta(2, true, false)]
        )
        .is_ok()
    );
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(4, &[]),
            &[
                meta(1, false, true),
                meta(2, true, false),
                meta(3, false, false)
            ]
        )
        .is_ok()
    );
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(4, &[]),
            &[meta(1, false, true), meta(2, false, false)]
        )
        .is_err()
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

    // Close: uninitialized needs only account + recipient;
    // initialized needs the authority signer; closing a
    // programdata also names the associated program, which must
    // not be the account being closed.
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
    assert!(
        validate_bpf_loader_accounts_strict(
            &disc(5, &[]),
            &[
                meta(1, false, true),
                meta(2, false, true),
                meta(3, true, false),
                meta(1, false, true)
            ]
        )
        .is_err()
    );
}

#[test]
fn rent_exempt_minimums_for_loader_accounts() {
    // (128 + data_len) * 6960 lamports at the default rate; the
    // buffer's rent funds the programdata account on deploy, and
    // upgrade spill is whatever exceeds the programdata minimum.
    let rent = RentSysvar::legacy();
    let program_min = rent.try_minimum_balance(36).unwrap();
    assert_eq!(program_min, (128 + 36) * 6_960);
    let buffer_min = rent.try_minimum_balance(37 + ELF.len()).unwrap();
    let programdata_min = rent.try_minimum_balance(45 + ELF.len()).unwrap();
    assert_eq!(programdata_min - buffer_min, 8 * 6_960);
    assert!(rent.is_exempt(programdata_min, 45 + ELF.len()).unwrap());
    assert!(!rent.is_exempt(programdata_min - 1, 45 + ELF.len()).unwrap());
    assert_eq!(
        rent.shortfall(programdata_min - 1, 45 + ELF.len()).unwrap(),
        1
    );
    // Specs table: rent/clock are pinned read-only slots on
    // deploy and upgrade (checked positionally above).
    for instruction in [
        BpfLoaderInstruction::DeployWithMaxDataLen { max_data_len: 1 },
        BpfLoaderInstruction::Upgrade,
    ] {
        let specs = bpf_loader_account_specs(instruction);
        assert!(
            specs
                .iter()
                .any(|s| s.role == "rent sysvar" && s.expected_id == Some(RENT_SYSVAR_ID))
        );
        assert!(
            specs
                .iter()
                .any(|s| s.role == "clock sysvar" && s.expected_id == Some(CLOCK_SYSVAR_ID))
        );
    }
}
