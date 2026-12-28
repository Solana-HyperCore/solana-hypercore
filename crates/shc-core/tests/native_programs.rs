#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Native/precompile shape classification tests: strict bounds,
//! exact discriminants, Ed25519 strict verification, secp256k1
//! parse+label, and classify-vs-execute accounting. No keys with
//! funds, no network: the only signing is a throwaway test seed via
//! `auth::sign_message`, exactly as other core tests do.

use shc_core::auth::sign_message;
use shc_core::native_programs::*;

/// Bincode discriminant prefix + payload.
fn disc(discriminant: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = discriminant.to_le_bytes().to_vec();
    data.extend_from_slice(payload);
    data
}

fn class(program_id: &[u8; 32], data: &[u8]) -> NativeInstructionClass {
    classify_native_instruction(program_id, data)
        .expect("shape parses")
        .expect("program is modelled")
}

/// Canonical self-contained Ed25519 instruction for one signature:
/// header, one offset record, then pubkey | signature | message.
fn ed25519_instruction(seed: u8, message: &[u8]) -> Vec<u8> {
    let (signature, public_key) = sign_message(&[seed; 32], message);
    let public_key_offset = 16u16;
    let signature_offset = public_key_offset + 32;
    let message_offset = signature_offset + 64;
    let mut data = vec![1u8, 0];
    for value in [
        signature_offset,
        u16::MAX,
        public_key_offset,
        u16::MAX,
        message_offset,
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

#[test]
fn program_ids_are_distinct_and_round_trip() {
    let mut ids: Vec<[u8; 32]> = NativeProgram::ALL.iter().map(|p| p.program_id()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 7);
    for program in NativeProgram::ALL {
        assert_eq!(
            NativeProgram::from_program_id(&program.program_id()),
            Some(program)
        );
        assert!(!program.base58().is_empty());
        assert!(!program.as_str().is_empty());
    }
    // System program and an application program are not modelled.
    assert_eq!(NativeProgram::from_program_id(&[0; 32]), None);
    assert_eq!(
        classify_native_instruction(&[0; 32], &[1, 2, 3]).unwrap(),
        None
    );
    assert_eq!(classify_native_instruction(&[0xAB; 32], &[]).unwrap(), None);
}

#[test]
fn ed25519_self_contained_verifies_and_classifies() {
    let data = ed25519_instruction(7, b"hello hypercore");
    let parsed = parse_ed25519_instruction(&data).unwrap();
    assert_eq!(parsed.entries.len(), 1);
    assert!(parsed.all_self_contained());
    assert_eq!(verify_ed25519_self_contained(&data), Ok(1));
    assert_eq!(
        class(&ED25519_PROGRAM_ID, &data),
        NativeInstructionClass::Ed25519 {
            signature_count: 1,
            all_self_contained: true,
        }
    );
    assert_eq!(
        class(&ED25519_PROGRAM_ID, &data).label(),
        "ed25519-precompile"
    );

    // Tampered message byte: strict verification fails, parse ok.
    let mut tampered = data.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(parse_ed25519_instruction(&tampered).is_ok());
    assert_eq!(
        verify_ed25519_self_contained(&tampered),
        Err(NativeParseError::Ed25519VerificationFailed { index: 0 })
    );

    // Empty message is a valid shape.
    let empty_msg = ed25519_instruction(8, b"");
    assert_eq!(verify_ed25519_self_contained(&empty_msg), Ok(1));

    // Zero signatures: bare header only.
    assert_eq!(verify_ed25519_self_contained(&[0, 0]), Ok(0));
    assert!(parse_ed25519_instruction(&[0, 0, 0]).is_err());
}

#[test]
fn ed25519_cross_instruction_reference_resolves() {
    // Signature/key/message live in instruction 0's data; the
    // precompile instruction at index 1 only carries offsets.
    let carrier = ed25519_instruction(9, b"cross");
    let mut data = vec![1u8, 0];
    for value in [48u16, 0, 16, 0, 112, 5, 0] {
        data.extend_from_slice(&value.to_le_bytes());
    }
    let parsed = parse_ed25519_instruction(&data).unwrap();
    assert!(!parsed.all_self_contained());
    assert_eq!(
        verify_ed25519_instruction(&data, &[&carrier, &data], 1),
        Ok(1)
    );
    // Referenced instruction not supplied: exact error, no panic.
    // (Index 0 exists here but is the offsets-only data itself, so
    // the referenced slices fall outside it.)
    assert!(matches!(
        verify_ed25519_instruction(&data, &[&data], 0),
        Err(NativeParseError::SliceOutOfBounds { .. })
    ));
    let mut far = data.clone();
    far[4..6].copy_from_slice(&5u16.to_le_bytes()); // signature_instruction_index
    assert!(matches!(
        verify_ed25519_instruction(&far, &[&carrier, &far], 1),
        Err(NativeParseError::InstructionIndexOutOfRange {
            field: "signature",
            index: 5
        })
    ));
    // Wrong current_index / mismatched supplied data is refused.
    assert!(verify_ed25519_instruction(&data, &[&carrier], 1).is_err());
    assert!(verify_ed25519_instruction(&data, &[&carrier, &carrier], 1).is_err());
}

#[test]
fn ed25519_strict_bounds() {
    // Truncated header, non-zero padding, count overrunning data.
    assert!(matches!(
        parse_ed25519_instruction(&[1]),
        Err(NativeParseError::Truncated { .. })
    ));
    assert_eq!(
        parse_ed25519_instruction(&[1, 1]),
        Err(NativeParseError::NonZeroPadding)
    );
    assert!(matches!(
        parse_ed25519_instruction(&[2, 0]),
        Err(NativeParseError::CountExceedsData { count: 2, .. })
    ));
    assert!(parse_ed25519_instruction(&[]).is_err());

    // Offset pointing outside the data: parse ok, verify refuses.
    let mut data = ed25519_instruction(3, b"bounds");
    data[2..4].copy_from_slice(&u16::MAX.to_le_bytes()); // signature_offset
    assert!(matches!(
        verify_ed25519_self_contained(&data),
        Err(NativeParseError::SliceOutOfBounds {
            field: "signature",
            ..
        })
    ));
    // Message size overrunning the end.
    let mut data = ed25519_instruction(3, b"bounds");
    data[12..14].copy_from_slice(&u16::MAX.to_le_bytes()); // message_data_size
    assert!(matches!(
        verify_ed25519_self_contained(&data),
        Err(NativeParseError::SliceOutOfBounds {
            field: "message",
            ..
        })
    ));
    // Oversized input refused before parsing.
    let huge = vec![0u8; MAX_CLASSIFY_DATA_BYTES + 1];
    assert!(matches!(
        parse_ed25519_instruction(&huge),
        Err(NativeParseError::DataTooLarge { .. })
    ));
}

/// Canonical self-contained secp256k1 shape: count, one 11-byte
/// record, then signature(65) | eth address(20) | message.
fn secp256k1_instruction(recovery_id: u8, message: &[u8]) -> Vec<u8> {
    let signature_offset = 12u16;
    let eth_offset = signature_offset + 65;
    let message_offset = eth_offset + 20;
    let mut data = vec![1u8];
    data.extend_from_slice(&signature_offset.to_le_bytes());
    data.push(u8::MAX);
    data.extend_from_slice(&eth_offset.to_le_bytes());
    data.push(u8::MAX);
    data.extend_from_slice(&message_offset.to_le_bytes());
    data.extend_from_slice(&(message.len() as u16).to_le_bytes());
    data.push(u8::MAX);
    data.extend_from_slice(&[0x11; 64]);
    data.push(recovery_id);
    data.extend_from_slice(&[0x22; 20]);
    data.extend_from_slice(message);
    data
}

#[test]
fn secp256k1_shape_only_never_verified() {
    let data = secp256k1_instruction(1, b"eth message");
    let parsed = parse_secp256k1_instruction(&data).unwrap();
    assert_eq!(parsed.entries.len(), 1);
    assert!(parsed.all_self_contained());
    assert_eq!(check_secp256k1_shape(&data, &[&data], 0), Ok(1));
    assert_eq!(
        class(&SECP256K1_PROGRAM_ID, &data),
        NativeInstructionClass::Secp256k1 {
            signature_count: 1,
            all_self_contained: true,
        }
    );

    // Recovery id outside 0..=3 is a shape failure.
    let bad = secp256k1_instruction(4, b"eth message");
    assert_eq!(
        check_secp256k1_shape(&bad, &[&bad], 0),
        Err(NativeParseError::InvalidRecoveryId {
            index: 0,
            recovery_id: 4
        })
    );
    // Truncated signature area.
    let mut short = data.clone();
    short.truncate(40);
    assert!(matches!(
        check_secp256k1_shape(&short, &[&short], 0),
        Err(NativeParseError::SliceOutOfBounds {
            field: "signature",
            ..
        })
    ));
    // Count overrun / empty / zero-count trailing bytes.
    assert!(parse_secp256k1_instruction(&[3, 0, 0]).is_err());
    assert!(parse_secp256k1_instruction(&[]).is_err());
    assert_eq!(parse_secp256k1_instruction(&[0]).unwrap().entries.len(), 0);
    assert!(parse_secp256k1_instruction(&[0, 0]).is_err());
}

#[test]
fn bpf_loader_discriminants_exact() {
    let id = &BPF_LOADER_UPGRADEABLE_PROGRAM_ID;
    assert_eq!(
        class(id, &disc(0, &[])),
        NativeInstructionClass::BpfLoaderUpgradeable(BpfLoaderInstruction::InitializeBuffer)
    );
    // Write: offset u32 + Vec<u8> (u64 len + bytes), exact length.
    let mut payload = 4096u32.to_le_bytes().to_vec();
    payload.extend_from_slice(&3u64.to_le_bytes());
    payload.extend_from_slice(b"elf");
    assert_eq!(
        class(id, &disc(1, &payload)),
        NativeInstructionClass::BpfLoaderUpgradeable(BpfLoaderInstruction::Write {
            offset: 4096,
            byte_count: 3,
        })
    );
    // Declared byte count disagreeing with data length is malformed.
    let mut lying = 0u32.to_le_bytes().to_vec();
    lying.extend_from_slice(&900u64.to_le_bytes());
    lying.extend_from_slice(b"elf");
    assert!(classify_native_instruction(id, &disc(1, &lying)).is_err());

    assert_eq!(
        class(id, &disc(2, &1_000_000u64.to_le_bytes())),
        NativeInstructionClass::BpfLoaderUpgradeable(BpfLoaderInstruction::DeployWithMaxDataLen {
            max_data_len: 1_000_000
        })
    );
    for (d, expected) in [
        (3, BpfLoaderInstruction::Upgrade),
        (4, BpfLoaderInstruction::SetAuthority),
        (5, BpfLoaderInstruction::Close),
        (7, BpfLoaderInstruction::SetAuthorityChecked),
        (8, BpfLoaderInstruction::Migrate),
    ] {
        assert_eq!(
            class(id, &disc(d, &[])),
            NativeInstructionClass::BpfLoaderUpgradeable(expected)
        );
        assert_eq!(expected.discriminant(), d);
        // Trailing bytes on a unit variant are malformed, not ignored.
        assert!(classify_native_instruction(id, &disc(d, &[0])).is_err());
    }
    assert_eq!(
        class(id, &disc(6, &10240u32.to_le_bytes())),
        NativeInstructionClass::BpfLoaderUpgradeable(BpfLoaderInstruction::ExtendProgram {
            additional_bytes: 10240
        })
    );
    assert_eq!(
        class(id, &disc(6, &10240u32.to_le_bytes())).label(),
        "bpf-loader-upgradeable:extend-program"
    );
    // Unknown discriminant: labelled, not guessed, not an error.
    let unknown = class(id, &disc(99, &[1, 2, 3]));
    assert_eq!(
        unknown,
        NativeInstructionClass::UnknownDiscriminant {
            program: NativeProgram::BpfLoaderUpgradeable,
            discriminant: 99,
        }
    );
    assert!(!unknown.is_named_shape());
    assert_eq!(unknown.label(), "bpf-loader-upgradeable:unknown-99");
    // Shorter than a discriminant is malformed.
    assert!(classify_native_instruction(id, &[3, 0]).is_err());
    assert!(classify_native_instruction(id, &[]).is_err());
}

#[test]
fn vote_discriminants_exact() {
    let id = &VOTE_PROGRAM_ID;
    let cases: [(u32, VoteInstructionKind, Vec<u8>); 8] = [
        (0, VoteInstructionKind::InitializeAccount, vec![0; 97]),
        (
            3,
            VoteInstructionKind::Withdraw,
            5u64.to_le_bytes().to_vec(),
        ),
        (4, VoteInstructionKind::UpdateValidatorIdentity, vec![]),
        (5, VoteInstructionKind::UpdateCommission, vec![10]),
        (
            7,
            VoteInstructionKind::AuthorizeChecked,
            1u32.to_le_bytes().to_vec(),
        ),
        (14, VoteInstructionKind::TowerSync, vec![0; 64]),
        (15, VoteInstructionKind::TowerSyncSwitch, vec![0; 96]),
        (
            19,
            VoteInstructionKind::DepositDelegatorRewards,
            7u64.to_le_bytes().to_vec(),
        ),
    ];
    for (d, kind, payload) in cases {
        assert_eq!(kind.discriminant(), d);
        assert_eq!(
            class(id, &disc(d, &payload)),
            NativeInstructionClass::Vote {
                kind,
                payload_len: payload.len(),
            }
        );
    }
    assert_eq!(class(id, &disc(14, &[0; 64])).label(), "vote:tower-sync");
    // Authorize: pubkey + VoteAuthorize 0/1 only.
    let mut payload = vec![0x55; 32];
    payload.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        class(id, &disc(1, &payload)),
        NativeInstructionClass::Vote {
            kind: VoteInstructionKind::Authorize,
            ..
        }
    ));
    let mut bad = vec![0x55; 32];
    bad.extend_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        classify_native_instruction(id, &disc(1, &bad)),
        Err(NativeParseError::InvalidNestedDiscriminant { .. })
    ));
    // Fixed shape with wrong length, variable shape below minimum,
    // and unknown discriminant.
    assert!(classify_native_instruction(id, &disc(5, &[1, 2])).is_err());
    assert!(classify_native_instruction(id, &disc(2, &[0; 4])).is_err());
    assert_eq!(
        class(id, &disc(20, &[])),
        NativeInstructionClass::UnknownDiscriminant {
            program: NativeProgram::Vote,
            discriminant: 20,
        }
    );
}

#[test]
fn stake_discriminants_exact() {
    let id = &STAKE_PROGRAM_ID;
    assert_eq!(
        class(id, &disc(0, &[0; 112])),
        NativeInstructionClass::Stake {
            kind: StakeInstructionKind::Initialize,
            payload_len: 112,
        }
    );
    for (d, kind) in [
        (2, StakeInstructionKind::DelegateStake),
        (5, StakeInstructionKind::Deactivate),
        (7, StakeInstructionKind::Merge),
        (9, StakeInstructionKind::InitializeChecked),
        (13, StakeInstructionKind::GetMinimumDelegation),
        (14, StakeInstructionKind::DeactivateDelinquent),
        (15, StakeInstructionKind::Redelegate),
    ] {
        assert_eq!(kind.discriminant(), d);
        assert_eq!(
            class(id, &disc(d, &[])),
            NativeInstructionClass::Stake {
                kind,
                payload_len: 0,
            }
        );
    }
    for (d, kind) in [
        (3, StakeInstructionKind::Split),
        (4, StakeInstructionKind::Withdraw),
        (16, StakeInstructionKind::MoveStake),
        (17, StakeInstructionKind::MoveLamports),
    ] {
        assert_eq!(
            class(id, &disc(d, &42u64.to_le_bytes())),
            NativeInstructionClass::Stake {
                kind,
                payload_len: 8,
            }
        );
    }
    // SetLockup: three Option tags, exact consumption.
    assert!(matches!(
        class(id, &disc(6, &[0, 0, 0])),
        NativeInstructionClass::Stake {
            kind: StakeInstructionKind::SetLockup,
            ..
        }
    ));
    let mut lockup = vec![1u8];
    lockup.extend_from_slice(&123i64.to_le_bytes());
    lockup.push(0);
    lockup.push(1);
    lockup.extend_from_slice(&[0x77; 32]);
    assert!(classify_native_instruction(id, &disc(12, &lockup)).is_ok());
    assert!(matches!(
        classify_native_instruction(id, &disc(6, &[2, 0, 0])),
        Err(NativeParseError::InvalidTag { .. })
    ));
    assert!(classify_native_instruction(id, &disc(6, &[0, 0, 0, 0])).is_err());

    // AuthorizeWithSeed: pubkey, authorize enum, seed string, owner.
    let mut payload = vec![0x11; 32];
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&4u64.to_le_bytes());
    payload.extend_from_slice(b"seed");
    payload.extend_from_slice(&[0x22; 32]);
    assert!(matches!(
        class(id, &disc(8, &payload)),
        NativeInstructionClass::Stake {
            kind: StakeInstructionKind::AuthorizeWithSeed,
            ..
        }
    ));
    // Seed length lying about the remaining bytes is malformed.
    let mut lying = payload.clone();
    lying[36..44].copy_from_slice(&999u64.to_le_bytes());
    assert!(classify_native_instruction(id, &disc(8, &lying)).is_err());

    assert_eq!(class(id, &disc(18, &[])).label(), "stake:unknown-18");
}

#[test]
fn lookup_table_discriminants_exact() {
    let id = &ADDRESS_LOOKUP_TABLE_PROGRAM_ID;
    let mut payload = 533_729_156u64.to_le_bytes().to_vec();
    payload.push(254);
    assert_eq!(
        class(id, &disc(0, &payload)),
        NativeInstructionClass::AddressLookupTable(
            AddressLookupTableInstruction::CreateLookupTable {
                recent_slot: 533_729_156,
                bump_seed: 254,
            }
        )
    );
    for (d, expected) in [
        (1, AddressLookupTableInstruction::FreezeLookupTable),
        (3, AddressLookupTableInstruction::DeactivateLookupTable),
        (4, AddressLookupTableInstruction::CloseLookupTable),
    ] {
        assert_eq!(
            class(id, &disc(d, &[])),
            NativeInstructionClass::AddressLookupTable(expected)
        );
    }
    let mut extend = 2u64.to_le_bytes().to_vec();
    extend.extend_from_slice(&[0xAA; 64]);
    assert_eq!(
        class(id, &disc(2, &extend)),
        NativeInstructionClass::AddressLookupTable(
            AddressLookupTableInstruction::ExtendLookupTable {
                new_address_count: 2
            }
        )
    );
    // Count disagreeing with bytes, and count over the table cap.
    assert!(classify_native_instruction(id, &disc(2, &3u64.to_le_bytes())).is_err());
    assert!(classify_native_instruction(id, &disc(2, &257u64.to_le_bytes())).is_err());
    assert_eq!(
        class(id, &disc(5, &[])).label(),
        "address-lookup-table:unknown-5"
    );
}

#[test]
fn config_store_shape_strict() {
    let id = &CONFIG_PROGRAM_ID;
    // Two keys (one signer) + 4 bytes of config data. No discriminant.
    let mut data = 2u64.to_le_bytes().to_vec();
    data.extend_from_slice(&[0x11; 32]);
    data.push(1);
    data.extend_from_slice(&[0x22; 32]);
    data.push(0);
    data.extend_from_slice(b"cfg!");
    assert_eq!(
        class(id, &data),
        NativeInstructionClass::ConfigStore(ConfigStoreShape {
            key_count: 2,
            signer_key_count: 1,
            config_data_len: 4,
        })
    );
    assert_eq!(class(id, &data).label(), "config:store");
    // Zero keys, empty config data.
    assert_eq!(
        parse_config_store(&0u64.to_le_bytes()),
        Ok(ConfigStoreShape {
            key_count: 0,
            signer_key_count: 0,
            config_data_len: 0,
        })
    );
    // Bool tag other than 0/1, count overrunning data, truncation.
    let mut bad_tag = 1u64.to_le_bytes().to_vec();
    bad_tag.extend_from_slice(&[0x11; 32]);
    bad_tag.push(2);
    assert!(matches!(
        parse_config_store(&bad_tag),
        Err(NativeParseError::InvalidTag { .. })
    ));
    assert!(matches!(
        parse_config_store(&u64::MAX.to_le_bytes()),
        Err(NativeParseError::CountExceedsData { .. })
    ));
    assert!(parse_config_store(&[1, 2, 3]).is_err());
    assert!(parse_config_store(&[]).is_err());
}

#[test]
fn accounting_never_conflates_classified_with_executed() {
    let ed = ed25519_instruction(11, b"accounted");
    let loader_write = {
        let mut payload = 0u32.to_le_bytes().to_vec();
        payload.extend_from_slice(&2u64.to_le_bytes());
        payload.extend_from_slice(b"el");
        disc(1, &payload)
    };
    let vote_unknown = disc(99, &[]);
    let malformed_loader = vec![3u8, 0]; // truncated discriminant
    let app = vec![1u8, 2, 3];
    let instructions: Vec<(&[u8; 32], &[u8])> = vec![
        (&ED25519_PROGRAM_ID, &ed),
        (&BPF_LOADER_UPGRADEABLE_PROGRAM_ID, &loader_write),
        (&VOTE_PROGRAM_ID, &vote_unknown),
        (&BPF_LOADER_UPGRADEABLE_PROGRAM_ID, &malformed_loader),
        (&[0xAB; 32], &app),
    ];
    let accounting = account_native_coverage(instructions.into_iter());
    assert_eq!(accounting.total_instructions, 5);
    assert_eq!(accounting.classified_named_shape, 2);
    assert_eq!(accounting.classified_unknown_discriminant, 1);
    assert_eq!(accounting.malformed_native_shape, 1);
    assert_eq!(accounting.other_program_instructions, 1);
    assert_eq!(accounting.ed25519_entries_strict_verified, 1);
    // The point of the module: none of that is execution/coverage.
    assert_eq!(accounting.instructions_executed, 0);
    assert_eq!(accounting.transactions_made_covered, 0);
}

#[test]
fn devnet_sample_accounting_is_honest() {
    // docs/ARCHITECTURE.md measured sample: 124/127 uncovered, loader in
    // 15 txs, Ed25519 precompile in 6 txs.
    assert_eq!(DEVNET_SAMPLE_TOTAL_TXS, 127);
    let accounting = devnet_sample_accounting();
    assert_eq!(accounting.uncovered_txs, 124);
    assert_eq!(accounting.txs_with_classified_program_min, 15);
    assert_eq!(accounting.txs_with_classified_program_max, 21);
    assert_eq!(accounting.txs_executed_by_this_module, 0);
    assert_eq!(accounting.txs_made_covered_by_this_module, 0);
    assert_eq!(accounting.uncovered_txs_remaining, 124);
}

#[test]
fn parsers_never_panic_on_garbage() {
    // Deterministic pseudo-random garbage across every modelled
    // program and the standalone parsers: errors are fine, panics
    // are not.
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for len in 0..300usize {
        let data: Vec<u8> = (0..len).map(|_| (next() >> 32) as u8).collect();
        for program in NativeProgram::ALL {
            let _ = classify_native_instruction(&program.program_id(), &data);
        }
        let _ = parse_ed25519_instruction(&data);
        let _ = verify_ed25519_self_contained(&data);
        let _ = parse_secp256k1_instruction(&data);
        let _ = check_secp256k1_shape(&data, &[&data], 0);
        let _ = parse_config_store(&data);
    }
    // All-0xFF and all-zero extremes at several lengths.
    for len in [0usize, 1, 2, 4, 8, 16, 64, 256, 1232] {
        for fill in [0u8, 0xFF] {
            let data = vec![fill; len];
            for program in NativeProgram::ALL {
                let _ = classify_native_instruction(&program.program_id(), &data);
            }
            let _ = verify_ed25519_self_contained(&data);
            let _ = check_secp256k1_shape(&data, &[&data], 0);
        }
    }
}
