#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Strict native/precompile decode layer + canonical inventory.
//! Classification/validation is never execution: every test here
//! also pins that the strict layer claims no coverage.

use shc_core::native_programs::*;

fn disc(discriminant: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = discriminant.to_le_bytes().to_vec();
    data.extend_from_slice(payload);
    data
}

fn vote_payload(slots: &[u64], timestamp: Option<i64>) -> Vec<u8> {
    let mut payload = (slots.len() as u64).to_le_bytes().to_vec();
    for slot in slots {
        payload.extend_from_slice(&slot.to_le_bytes());
    }
    payload.extend_from_slice(&[0xAB; 32]);
    match timestamp {
        Some(ts) => {
            payload.push(1);
            payload.extend_from_slice(&ts.to_le_bytes());
        }
        None => payload.push(0),
    }
    payload
}

#[test]
fn vote_strict_decodes_and_rejects_exactly() {
    let data = disc(2, &vote_payload(&[100, 101, 105], Some(42)));
    assert_eq!(
        decode_vote_strict(&data).unwrap(),
        VoteStrictModel::Vote {
            slots: vec![100, 101, 105],
            hash: [0xAB; 32],
            timestamp: Some(42),
            switch_proof_hash: None,
        }
    );
    // Enough bytes but malformed must not get a named model.
    let mut trailing = data.clone();
    trailing.push(0);
    assert!(matches!(
        decode_vote_strict(&trailing),
        Err(NativeParseError::WrongLength { .. })
    ));
    assert!(matches!(
        decode_vote_strict(&disc(2, &vote_payload(&[105, 101], None))),
        Err(NativeParseError::NonMonotonicSlots { .. })
    ));
    assert!(matches!(
        decode_vote_strict(&disc(2, &vote_payload(&[], None))),
        Err(NativeParseError::ZeroValue { .. })
    ));
    // Lying slot count.
    let mut lying = vote_payload(&[1], None);
    lying[0..8].copy_from_slice(&999u64.to_le_bytes());
    assert!(decode_vote_strict(&disc(2, &lying)).is_err());
    // Bad timestamp option tag.
    let mut bad_tag = vote_payload(&[1], None);
    *bad_tag.last_mut().unwrap() = 7;
    assert!(matches!(
        decode_vote_strict(&disc(2, &bad_tag)),
        Err(NativeParseError::InvalidTag { .. })
    ));
    // VoteSwitch carries the proof hash, exact length.
    let mut switch = vote_payload(&[9], None);
    switch.extend_from_slice(&[0xCD; 32]);
    match decode_vote_strict(&disc(6, &switch)).unwrap() {
        VoteStrictModel::Vote {
            switch_proof_hash, ..
        } => {
            assert_eq!(switch_proof_hash, Some([0xCD; 32]))
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(decode_vote_strict(&disc(6, &vote_payload(&[9], None))).is_err());
}

#[test]
fn vote_state_update_and_tower_sync_strict() {
    let mut payload = 2u64.to_le_bytes().to_vec();
    for (slot, conf) in [(90u64, 2u32), (100, 1)] {
        payload.extend_from_slice(&slot.to_le_bytes());
        payload.extend_from_slice(&conf.to_le_bytes());
    }
    payload.push(1);
    payload.extend_from_slice(&80u64.to_le_bytes()); // root < first lockout
    payload.extend_from_slice(&[0x11; 32]);
    payload.push(0); // no timestamp
    match decode_vote_strict(&disc(8, &payload)).unwrap() {
        VoteStrictModel::StateUpdate { kind, update } => {
            assert_eq!(kind, VoteInstructionKind::UpdateVoteState);
            assert_eq!(update.lockouts.len(), 2);
            assert_eq!(update.root, Some(80));
            assert_eq!(update.block_id, None);
        }
        other => panic!("unexpected {other:?}"),
    }
    // TowerSync = same body + block_id; without it, exact rejection.
    assert!(decode_vote_strict(&disc(14, &payload)).is_err());
    let mut tower = payload.clone();
    tower.extend_from_slice(&[0x22; 32]);
    match decode_vote_strict(&disc(14, &tower)).unwrap() {
        VoteStrictModel::StateUpdate { update, .. } => {
            assert_eq!(update.block_id, Some([0x22; 32]))
        }
        other => panic!("unexpected {other:?}"),
    }
    // Root at/after first lockout, too many lockouts, huge conf.
    let mut bad_root = payload.clone();
    let root_at = 8 + 24 + 1;
    bad_root[root_at..root_at + 8].copy_from_slice(&90u64.to_le_bytes());
    assert!(matches!(
        decode_vote_strict(&disc(8, &bad_root)),
        Err(NativeParseError::NonMonotonicSlots { .. })
    ));
    let mut many = 32u64.to_le_bytes().to_vec();
    many.extend_from_slice(&[0; 64]);
    assert!(matches!(
        decode_vote_strict(&disc(8, &many)),
        Err(NativeParseError::ValueTooLarge { .. })
    ));
    // The old classify-only fixture (64 zero bytes) is NOT strict-valid.
    assert!(decode_vote_strict(&disc(14, &[0; 64])).is_err());
    // Compact/seed kinds stay explicitly shape-only.
    let compact = decode_vote_strict(&disc(12, &[0; 32])).unwrap();
    assert_eq!(compact.level(), NativeValidationLevel::ShapeOnlyNotVerified);
}

#[test]
fn vote_commission_and_fixed_kinds_strict() {
    assert_eq!(
        decode_vote_strict(&disc(5, &[100])).unwrap(),
        VoteStrictModel::UpdateCommission { commission: 100 }
    );
    assert!(matches!(
        decode_vote_strict(&disc(5, &[101])),
        Err(NativeParseError::CommissionTooHigh { commission: 101 })
    ));
    let mut init = vec![0x01; 32];
    init.extend_from_slice(&[0x02; 32]);
    init.extend_from_slice(&[0x03; 32]);
    init.push(255);
    assert!(decode_vote_strict(&disc(0, &init)).is_err());
    init[96] = 5;
    match decode_vote_strict(&disc(0, &init)).unwrap() {
        VoteStrictModel::InitializeAccount {
            commission,
            authorized_voter,
            ..
        } => {
            assert_eq!(commission, 5);
            assert_eq!(authorized_voter, [0x02; 32]);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(decode_vote_strict(&disc(99, &[])).is_err());
}

#[test]
fn stake_strict_decodes_fields_and_rejects_zero() {
    let mut init = vec![0x01; 32];
    init.extend_from_slice(&[0x02; 32]);
    init.extend_from_slice(&(-5i64).to_le_bytes());
    init.extend_from_slice(&7u64.to_le_bytes());
    init.extend_from_slice(&[0x03; 32]);
    match decode_stake_strict(&disc(0, &init)).unwrap() {
        StakeStrictModel::Initialize {
            lockup_timestamp,
            lockup_epoch,
            ..
        } => {
            assert_eq!(lockup_timestamp, -5);
            assert_eq!(lockup_epoch, 7);
        }
        other => panic!("unexpected {other:?}"),
    }
    for d in [3u32, 4, 16, 17] {
        assert!(matches!(
            decode_stake_strict(&disc(d, &0u64.to_le_bytes())),
            Err(NativeParseError::ZeroValue { .. })
        ));
        assert!(decode_stake_strict(&disc(d, &1u64.to_le_bytes())).is_ok());
    }
    // Seed retained exactly.
    let mut payload = vec![0x11; 32];
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&4u64.to_le_bytes());
    payload.extend_from_slice(b"seed");
    payload.extend_from_slice(&[0x22; 32]);
    match decode_stake_strict(&disc(8, &payload)).unwrap() {
        StakeStrictModel::AuthorizeWithSeed {
            seed,
            authorize_type,
            ..
        } => {
            assert_eq!(seed, "seed");
            assert_eq!(authorize_type, 1);
        }
        other => panic!("unexpected {other:?}"),
    }
    // SetLockup options decoded.
    let mut lockup = vec![1u8];
    lockup.extend_from_slice(&123i64.to_le_bytes());
    lockup.push(0);
    lockup.push(1);
    lockup.extend_from_slice(&[0x77; 32]);
    match decode_stake_strict(&disc(6, &lockup)).unwrap() {
        StakeStrictModel::SetLockup {
            timestamp,
            epoch,
            custodian,
            ..
        } => {
            assert_eq!(timestamp, Some(123));
            assert_eq!(epoch, None);
            assert_eq!(custodian, Some([0x77; 32]));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn config_and_lookup_table_strict() {
    let mut data = 2u64.to_le_bytes().to_vec();
    data.extend_from_slice(&[0x11; 32]);
    data.push(1);
    data.extend_from_slice(&[0x22; 32]);
    data.push(0);
    data.extend_from_slice(b"cfg!");
    let model = decode_config_strict(&data).unwrap();
    assert_eq!(model.keys, vec![([0x11; 32], true), ([0x22; 32], false)]);
    assert_eq!(model.config_data_len, 4);
    // Duplicate key and empty key list rejected (model rules).
    let mut dup = 2u64.to_le_bytes().to_vec();
    dup.extend_from_slice(&[0x11; 32]);
    dup.push(1);
    dup.extend_from_slice(&[0x11; 32]);
    dup.push(0);
    assert!(matches!(
        decode_config_strict(&dup),
        Err(NativeParseError::DuplicateEntry { .. })
    ));
    assert!(matches!(
        decode_config_strict(&0u64.to_le_bytes()),
        Err(NativeParseError::ZeroValue { .. })
    ));

    let mut extend = 2u64.to_le_bytes().to_vec();
    extend.extend_from_slice(&[0xAA; 32]);
    extend.extend_from_slice(&[0xBB; 32]);
    match decode_lookup_table_strict(&disc(2, &extend)).unwrap() {
        LookupTableStrictModel::Extend { addresses } => assert_eq!(addresses.len(), 2),
        other => panic!("unexpected {other:?}"),
    }
    let mut dup_extend = 2u64.to_le_bytes().to_vec();
    dup_extend.extend_from_slice(&[0xAA; 64]);
    assert!(matches!(
        decode_lookup_table_strict(&disc(2, &dup_extend)),
        Err(NativeParseError::DuplicateEntry { .. })
    ));
    assert!(matches!(
        decode_lookup_table_strict(&disc(2, &0u64.to_le_bytes())),
        Err(NativeParseError::ZeroValue { .. })
    ));
}

#[test]
fn loader_strict_beyond_classification() {
    // Empty write classifies but is not strict-valid.
    let mut write = 0u32.to_le_bytes().to_vec();
    write.extend_from_slice(&0u64.to_le_bytes());
    assert!(
        classify_native_instruction(&BPF_LOADER_UPGRADEABLE_PROGRAM_ID, &disc(1, &write)).is_ok()
    );
    assert!(matches!(
        validate_bpf_loader_strict(&disc(1, &write)),
        Err(NativeParseError::ZeroValue { .. })
    ));
    // Write past the account data cap.
    let mut far = (MAX_PROGRAM_DATA_LEN as u32).to_le_bytes().to_vec();
    far.extend_from_slice(&1u64.to_le_bytes());
    far.push(0xFF);
    assert!(matches!(
        validate_bpf_loader_strict(&disc(1, &far)),
        Err(NativeParseError::ValueTooLarge { .. })
    ));
    assert!(validate_bpf_loader_strict(&disc(2, &0u64.to_le_bytes())).is_err());
    assert!(
        validate_bpf_loader_strict(&disc(2, &(MAX_PROGRAM_DATA_LEN + 1).to_le_bytes())).is_err()
    );
    assert!(validate_bpf_loader_strict(&disc(2, &MAX_PROGRAM_DATA_LEN.to_le_bytes())).is_err());
    assert!(
        validate_bpf_loader_strict(&disc(2, &(MAX_PROGRAM_DATA_LEN - 45).to_le_bytes())).is_ok()
    );
    assert!(validate_bpf_loader_strict(&disc(6, &0u32.to_le_bytes())).is_err());
    assert!(validate_bpf_loader_strict(&disc(6, &1u32.to_le_bytes())).is_ok());
    assert!(validate_bpf_loader_strict(&disc(9, &[])).is_err());
}

fn secp256k1_ix(r: [u8; 32], s: [u8; 32], recovery_id: u8) -> Vec<u8> {
    // header 1 + record 11, then sig(65) addr(20) msg(3)
    let mut data = vec![1u8];
    let sig_at = 12u16;
    let addr_at = sig_at + 65;
    let msg_at = addr_at + 20;
    data.extend_from_slice(&sig_at.to_le_bytes());
    data.push(0xFF);
    data.extend_from_slice(&addr_at.to_le_bytes());
    data.push(0xFF);
    data.extend_from_slice(&msg_at.to_le_bytes());
    data.extend_from_slice(&3u16.to_le_bytes());
    data.push(0xFF);
    data.extend_from_slice(&r);
    data.extend_from_slice(&s);
    data.push(recovery_id);
    data.extend_from_slice(&[0x42; 20]);
    data.extend_from_slice(b"msg");
    data
}

#[test]
fn secp256k1_strict_scalar_and_header_rules() {
    let mut one = [0u8; 32];
    one[31] = 1;
    let data = secp256k1_ix(one, one, 0);
    let entries = validate_secp256k1_strict(&data, &[&data], 0).unwrap();
    assert_eq!(entries[0].eth_address, [0x42; 20]);
    assert_eq!(entries[0].message_len, 3);
    // Zero r, r == order, s == order: shape-valid, strict-invalid.
    assert!(matches!(
        validate_secp256k1_strict(
            &secp256k1_ix([0; 32], one, 0),
            &[&secp256k1_ix([0; 32], one, 0)],
            0
        ),
        Err(NativeParseError::InvalidSecp256k1Scalar { field: "r", .. })
    ));
    let at_order = secp256k1_ix(SECP256K1_ORDER, one, 0);
    assert!(validate_secp256k1_strict(&at_order, &[&at_order], 0).is_err());
    let s_order = secp256k1_ix(one, SECP256K1_ORDER, 1);
    assert!(matches!(
        validate_secp256k1_strict(&s_order, &[&s_order], 0),
        Err(NativeParseError::InvalidSecp256k1Scalar { field: "s", .. })
    ));
    // Empty precompile: Ok(0) in the old shape check, strict error.
    assert_eq!(check_secp256k1_shape(&[0], &[&[0]], 0).unwrap(), 0);
    assert!(matches!(
        validate_secp256k1_strict(&[0], &[&[0]], 0),
        Err(NativeParseError::EmptyPrecompile { .. })
    ));
    // Signature pointing into the header/records.
    let mut header_ref = data.clone();
    header_ref[1..3].copy_from_slice(&0u16.to_le_bytes());
    assert!(matches!(
        validate_secp256k1_strict(&header_ref, &[&header_ref], 0),
        Err(NativeParseError::ReferencedHeaderBytes { .. })
    ));
}

#[test]
fn ed25519_strict_shape_rejects_empty_and_header_refs() {
    assert!(matches!(
        validate_ed25519_shape_strict(&[0, 0], &[&[0, 0]], 0),
        Err(NativeParseError::EmptyPrecompile { .. })
    ));
    // One entry, all slices after the 16-byte header+record.
    let mut data = vec![1u8, 0];
    let sig_at = 16u16;
    let key_at = sig_at + 64;
    let msg_at = key_at + 32;
    for (offset, index) in [(sig_at, 0xFFFFu16), (key_at, 0xFFFF)] {
        data.extend_from_slice(&offset.to_le_bytes());
        data.extend_from_slice(&index.to_le_bytes());
    }
    data.extend_from_slice(&msg_at.to_le_bytes());
    data.extend_from_slice(&3u16.to_le_bytes());
    data.extend_from_slice(&0xFFFFu16.to_le_bytes());
    data.extend_from_slice(&[0x01; 64]);
    data.extend_from_slice(&[0x02; 32]);
    data.extend_from_slice(b"msg");
    assert_eq!(
        validate_ed25519_shape_strict(&data, &[&data], 0).unwrap(),
        1
    );
    let mut header_ref = data.clone();
    header_ref[2..4].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        validate_ed25519_shape_strict(&header_ref, &[&header_ref], 0),
        Err(NativeParseError::ReferencedHeaderBytes { .. })
    ));
}

fn secp256r1_ix(s: [u8; 32], pubkey_prefix: u8, count: u8) -> Vec<u8> {
    let mut data = vec![count, 0];
    let records_end = 2 + 14 * usize::from(count);
    let sig_at = records_end as u16;
    let key_at = sig_at + 64;
    let msg_at = key_at + 33;
    for _ in 0..count {
        for (offset, size) in [(sig_at, None), (key_at, None), (msg_at, Some(3u16))] {
            data.extend_from_slice(&offset.to_le_bytes());
            if let Some(size) = size {
                data.extend_from_slice(&size.to_le_bytes());
            }
            data.extend_from_slice(&0xFFFFu16.to_le_bytes());
        }
    }
    let mut r = [0u8; 32];
    r[31] = 1;
    data.extend_from_slice(&r);
    data.extend_from_slice(&s);
    data.push(pubkey_prefix);
    data.extend_from_slice(&[0x09; 32]);
    data.extend_from_slice(b"msg");
    data
}

#[test]
fn secp256r1_missing_precompile_now_modelled_shape_only() {
    assert_eq!(
        AdditionalNativeProgram::from_program_id(&SECP256R1_PROGRAM_ID),
        Some(AdditionalNativeProgram::Secp256r1Precompile)
    );
    // It is NOT in the old NativeProgram registry (replay wiring is
    // a separate step) and classification says shape, not verified.
    assert_eq!(NativeProgram::from_program_id(&SECP256R1_PROGRAM_ID), None);
    let mut low_s = [0u8; 32];
    low_s[31] = 1;
    let data = secp256r1_ix(low_s, 0x02, 1);
    assert_eq!(
        classify_additional_native_instruction(&SECP256R1_PROGRAM_ID, &data).unwrap(),
        Some(AdditionalNativeClass::Secp256r1 { signature_count: 1 })
    );
    assert_eq!(validate_secp256r1_strict(&data, &[&data], 0).unwrap(), 1);
    // High-S is canonically rejected by this precompile (low-S rule).
    let mut high_s = SECP256R1_HALF_ORDER;
    high_s[31] += 1;
    let high = secp256r1_ix(high_s, 0x03, 1);
    assert!(validate_secp256r1_strict(&high, &[&high], 0).is_err());
    // Uncompressed/garbage pubkey prefix, empty, and >8 signatures.
    let bad_prefix = secp256r1_ix(low_s, 0x04, 1);
    assert!(validate_secp256r1_strict(&bad_prefix, &[&bad_prefix], 0).is_err());
    assert!(matches!(
        validate_secp256r1_strict(&[0, 0], &[&[0, 0]], 0),
        Err(NativeParseError::EmptyPrecompile { .. })
    ));
    let nine = secp256r1_ix(low_s, 0x02, 9);
    assert!(matches!(
        parse_secp256r1_instruction(&nine),
        Err(NativeParseError::ValueTooLarge { .. })
    ));
}

#[test]
fn legacy_loaders_and_identified_only_programs() {
    for id in [&BPF_LOADER_V1_PROGRAM_ID, &BPF_LOADER_V2_PROGRAM_ID] {
        let mut write = 0u32.to_le_bytes().to_vec();
        write.extend_from_slice(&3u64.to_le_bytes());
        write.extend_from_slice(b"elf");
        match classify_additional_native_instruction(id, &disc(0, &write)).unwrap() {
            Some(AdditionalNativeClass::LegacyLoader { instruction, .. }) => {
                assert_eq!(
                    instruction,
                    LegacyLoaderInstruction::Write {
                        offset: 0,
                        byte_count: 3
                    }
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(classify_additional_native_instruction(id, &disc(1, &[])).is_ok());
        assert!(classify_additional_native_instruction(id, &disc(2, &[])).is_err());
        assert!(classify_additional_native_instruction(id, &disc(1, &[0])).is_err());
    }
    // Loader v4 / ZK ElGamal / native loader: identified, layout
    // never guessed, precise uncovered reason attached.
    for (id, program) in [
        (
            &BPF_LOADER_V4_PROGRAM_ID,
            AdditionalNativeProgram::BpfLoaderV4,
        ),
        (
            &ZK_ELGAMAL_PROOF_PROGRAM_ID,
            AdditionalNativeProgram::ZkElGamalProof,
        ),
        (
            &NATIVE_LOADER_PROGRAM_ID,
            AdditionalNativeProgram::NativeLoader,
        ),
    ] {
        assert_eq!(AdditionalNativeProgram::from_program_id(id), Some(program));
        assert_eq!(
            classify_additional_native_instruction(id, &[1, 2, 3]).unwrap(),
            Some(AdditionalNativeClass::IdentifiedOnly {
                program,
                data_len: 3
            })
        );
        assert!(program.uncovered_reason().contains("not"));
    }
    // Additional ids are distinct from every modelled NativeProgram.
    for additional in AdditionalNativeProgram::ALL {
        assert_eq!(
            NativeProgram::from_program_id(&additional.program_id()),
            None
        );
        assert!(!additional.base58().is_empty());
    }
    assert_eq!(
        classify_additional_native_instruction(&[0xEE; 32], &[]).unwrap(),
        None
    );
}

#[test]
fn canonical_inventory_is_complete_and_honest() {
    // 16 canonical native programs; every one named with a status,
    // none claimed executed here.
    assert_eq!(CANONICAL_NATIVE_INVENTORY.len(), 16);
    for (name, status) in CANONICAL_NATIVE_INVENTORY {
        assert!(!name.is_empty() && !status.is_empty());
        assert!(!status.contains("executed here") || status.contains("only Write"));
    }
    let names: Vec<&str> = CANONICAL_NATIVE_INVENTORY
        .iter()
        .map(|(name, _)| *name)
        .collect();
    for expected in [
        "system",
        "vote",
        "stake",
        "config",
        "address-lookup-table",
        "compute-budget",
        "memo",
        "ed25519-precompile",
        "secp256k1-precompile",
        "secp256r1-precompile",
        "bpf-loader-v1-deprecated",
        "bpf-loader-v2",
        "bpf-loader-upgradeable",
        "bpf-loader-v4",
        "zk-elgamal-proof",
        "native-loader",
    ] {
        assert!(names.contains(&expected), "missing {expected}");
    }
}

#[test]
fn unified_strict_validation_never_claims_execution() {
    let vote = disc(2, &vote_payload(&[1, 2], None));
    let validation = validate_native_strict(&VOTE_PROGRAM_ID, &vote)
        .unwrap()
        .unwrap();
    assert_eq!(validation.label, "vote:vote");
    assert_eq!(validation.level, NativeValidationLevel::StrictDecodedModel);
    assert_eq!(validation.item_count, 2);
    assert!(!validation.is_execution());
    const { assert!(!StrictNativeValidation::EXECUTED) };

    let compact = validate_native_strict(&VOTE_PROGRAM_ID, &disc(12, &[0; 32]))
        .unwrap()
        .unwrap();
    assert_eq!(compact.level, NativeValidationLevel::ShapeOnlyNotVerified);

    let mut one = [0u8; 32];
    one[31] = 1;
    let secp = secp256k1_ix(one, one, 0);
    let validation = validate_native_strict(&SECP256K1_PROGRAM_ID, &secp)
        .unwrap()
        .unwrap();
    assert_eq!(
        validation.level,
        NativeValidationLevel::ShapeOnlyNotVerified
    );

    // Malformed native shape errors; application program is None.
    assert!(validate_native_strict(&VOTE_PROGRAM_ID, &disc(2, &[0; 4])).is_err());
    assert_eq!(validate_native_strict(&[0xEE; 32], &[1, 2]).unwrap(), None);
    // Accounting still structurally zero-executed.
    let accounting = account_native_coverage([(&VOTE_PROGRAM_ID, vote.as_slice())].into_iter());
    assert_eq!(accounting.instructions_executed, 0);
    assert_eq!(accounting.transactions_made_covered, 0);
}

#[test]
fn strict_decoders_never_panic_on_garbage() {
    let mut state = 0x1234_5678u32;
    let mut next = move || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (state >> 24) as u8
    };
    for len in 0..300usize {
        let data: Vec<u8> = (0..len).map(|_| next()).collect();
        let _ = decode_vote_strict(&data);
        let _ = decode_stake_strict(&data);
        let _ = decode_config_strict(&data);
        let _ = decode_lookup_table_strict(&data);
        let _ = validate_bpf_loader_strict(&data);
        let _ = decode_legacy_loader_strict(&data);
        let _ = parse_secp256r1_instruction(&data);
        let _ = validate_secp256r1_strict(&data, &[&data], 0);
        let _ = validate_secp256k1_strict(&data, &[&data], 0);
        let _ = validate_ed25519_shape_strict(&data, &[&data], 0);
        for program in NativeProgram::ALL {
            let _ = validate_native_strict(&program.program_id(), &data);
        }
        for program in AdditionalNativeProgram::ALL {
            let _ = classify_additional_native_instruction(&program.program_id(), &data);
        }
    }
}
