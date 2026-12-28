#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet native-program coverage validation, wave 2: exhaustive
//! discriminant tables for Vote (0–19), Stake (0–17), Config,
//! Address Lookup Table (0–4) and the upgradeable loader (0–9),
//! each with a canonical-shape payload that must classify *and*
//! strict-validate, plus the malformed neighbours that must not.
//!
//! Deterministic and offline: payloads are hand-built bincode
//! shapes (no network, no keys with funds). Classification and
//! strict decoding are never execution — the accounting test pins
//! executed/covered at zero. Compact vote-state kinds (12/13) use
//! a custom compact/varint wire encoding that is not pinned in
//! `native_programs.rs`; they must stay explicitly shape-only.

use shc_core::native_programs::*;

fn disc(discriminant: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = discriminant.to_le_bytes().to_vec();
    data.extend_from_slice(payload);
    data
}

fn label(program_id: &[u8; 32], data: &[u8]) -> String {
    classify_native_instruction(program_id, data)
        .expect("shape parses")
        .expect("program modelled")
        .label()
}

fn vote_state_payload(switch: bool, tower: bool) -> Vec<u8> {
    // 2 lockouts, root, hash, timestamp [block_id] [switch hash]
    let mut payload = 2u64.to_le_bytes().to_vec();
    for (slot, conf) in [(90u64, 2u32), (100, 1)] {
        payload.extend_from_slice(&slot.to_le_bytes());
        payload.extend_from_slice(&conf.to_le_bytes());
    }
    payload.push(1);
    payload.extend_from_slice(&80u64.to_le_bytes());
    payload.extend_from_slice(&[0x11; 32]);
    payload.push(0);
    if tower {
        payload.extend_from_slice(&[0x22; 32]);
    }
    if switch {
        payload.extend_from_slice(&[0x33; 32]);
    }
    payload
}

fn vote_payload(slots: &[u64], switch: bool) -> Vec<u8> {
    let mut payload = (slots.len() as u64).to_le_bytes().to_vec();
    for slot in slots {
        payload.extend_from_slice(&slot.to_le_bytes());
    }
    payload.extend_from_slice(&[0xAB; 32]);
    payload.push(0); // no timestamp
    if switch {
        payload.extend_from_slice(&[0xCD; 32]);
    }
    payload
}

/// Canonical VoteAuthorizeWithSeedArgs: authorization_type u32,
/// owner pubkey, seed String, [new_authority pubkey].
fn vote_seed_payload(seed: &[u8], checked: bool) -> Vec<u8> {
    let mut payload = 1u32.to_le_bytes().to_vec();
    payload.extend_from_slice(&[0x0A; 32]);
    payload.extend_from_slice(&(seed.len() as u64).to_le_bytes());
    payload.extend_from_slice(seed);
    if !checked {
        payload.extend_from_slice(&[0x0B; 32]);
    }
    payload
}

fn vote_init_v2_payload() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0x01; 32]); // node
    payload.extend_from_slice(&[0x02; 32]); // authorized voter
    payload.extend_from_slice(&[0x03; 48]); // BLS pubkey
    payload.extend_from_slice(&[0x04; 96]); // BLS proof of possession
    payload.extend_from_slice(&[0x05; 32]); // withdrawer
    payload.extend_from_slice(&500u16.to_le_bytes()); // inflation bps
    payload.extend_from_slice(&10_000u16.to_le_bytes()); // block bps
    payload
}

#[test]
fn vote_every_discriminant_classifies_and_strict_validates() {
    let mut init = vec![0x01; 96];
    init.push(5); // commission
    let mut authorize = vec![0x55; 32];
    authorize.extend_from_slice(&0u32.to_le_bytes());
    let cases: Vec<(u32, Vec<u8>, &str, NativeValidationLevel)> = vec![
        (
            0,
            init,
            "vote:initialize-account",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            1,
            authorize,
            "vote:authorize",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            2,
            vote_payload(&[10, 11], false),
            "vote:vote",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            3,
            7u64.to_le_bytes().to_vec(),
            "vote:withdraw",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            4,
            vec![],
            "vote:update-validator-identity",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            5,
            vec![10],
            "vote:update-commission",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            6,
            vote_payload(&[10], true),
            "vote:vote-switch",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            7,
            1u32.to_le_bytes().to_vec(),
            "vote:authorize-checked",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            8,
            vote_state_payload(false, false),
            "vote:update-vote-state",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            9,
            vote_state_payload(true, false),
            "vote:update-vote-state-switch",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            10,
            vote_seed_payload(b"s", false),
            "vote:authorize-with-seed",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            11,
            vote_seed_payload(b"", true),
            "vote:authorize-checked-with-seed",
            NativeValidationLevel::StrictDecodedModel,
        ),
        // Compact kinds: custom wire encoding not pinned; shape-only.
        (
            12,
            vec![0; 32],
            "vote:compact-update-vote-state",
            NativeValidationLevel::ShapeOnlyNotVerified,
        ),
        (
            13,
            vec![0; 64],
            "vote:compact-update-vote-state-switch",
            NativeValidationLevel::ShapeOnlyNotVerified,
        ),
        (
            14,
            vote_state_payload(false, true),
            "vote:tower-sync",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            15,
            vote_state_payload(true, true),
            "vote:tower-sync-switch",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            16,
            vote_init_v2_payload(),
            "vote:initialize-account-v2",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            17,
            1u32.to_le_bytes().to_vec(),
            "vote:update-commission-collector",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            18,
            [
                500u16.to_le_bytes().as_slice(),
                0u32.to_le_bytes().as_slice(),
            ]
            .concat(),
            "vote:update-commission-bps",
            NativeValidationLevel::StrictDecodedModel,
        ),
        (
            19,
            9u64.to_le_bytes().to_vec(),
            "vote:deposit-delegator-rewards",
            NativeValidationLevel::StrictDecodedModel,
        ),
    ];
    assert_eq!(cases.len(), 20);
    for (d, payload, expected_label, expected_level) in cases {
        let data = disc(d, &payload);
        assert_eq!(label(&VOTE_PROGRAM_ID, &data), expected_label, "disc {d}");
        let validation = validate_native_strict(&VOTE_PROGRAM_ID, &data)
            .unwrap()
            .unwrap();
        assert_eq!(validation.label, expected_label, "disc {d}");
        assert_eq!(validation.level, expected_level, "disc {d}");
        assert!(!validation.is_execution());
    }
    // First unknown discriminant is labelled, never guessed, and
    // strict validation rejects it.
    assert_eq!(label(&VOTE_PROGRAM_ID, &disc(20, &[])), "vote:unknown-20");
    assert!(decode_vote_strict(&disc(20, &[])).is_err());
}

#[test]
fn vote_seed_short_seed_regression_and_strict_fields() {
    // Regression: empty/1-byte seeds are canonical. The old
    // minimum-length table (112/80 bytes total) rejected both.
    for checked in [false, true] {
        let d = if checked { 11 } else { 10 };
        for seed in [&b""[..], b"s", &[b'x'; 32][..]] {
            let data = disc(d, &vote_seed_payload(seed, checked));
            assert!(classify_native_instruction(&VOTE_PROGRAM_ID, &data).is_ok());
            match decode_vote_strict(&data).unwrap() {
                VoteStrictModel::AuthorizeWithSeed {
                    authorize_type,
                    owner,
                    seed: got,
                    new_authority,
                } => {
                    assert_eq!(authorize_type, 1);
                    assert_eq!(owner, [0x0A; 32]);
                    assert_eq!(got.as_bytes(), seed);
                    assert_eq!(new_authority, if checked { None } else { Some([0x0B; 32]) });
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        // 33-byte seed exceeds the derived-key cap in strict mode.
        let long = disc(d, &vote_seed_payload(&[b'x'; 33], checked));
        assert!(matches!(
            decode_vote_strict(&long),
            Err(NativeParseError::ValueTooLarge { max: 32, .. })
        ));
        // Lying seed length, bad authorize type, trailing byte.
        let mut lying = vote_seed_payload(b"s", checked);
        lying[36..44].copy_from_slice(&999u64.to_le_bytes());
        assert!(classify_native_instruction(&VOTE_PROGRAM_ID, &disc(d, &lying)).is_err());
        let mut bad_type = vote_seed_payload(b"s", checked);
        bad_type[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(matches!(
            classify_native_instruction(&VOTE_PROGRAM_ID, &disc(d, &bad_type)),
            Err(NativeParseError::InvalidNestedDiscriminant { .. })
        ));
        let mut trailing = vote_seed_payload(b"s", checked);
        trailing.push(0);
        assert!(classify_native_instruction(&VOTE_PROGRAM_ID, &disc(d, &trailing)).is_err());
    }
}

#[test]
fn vote_init_v2_exact_244_and_commission_kinds() {
    let payload = vote_init_v2_payload();
    assert_eq!(payload.len(), 244);
    match decode_vote_strict(&disc(16, &payload)).unwrap() {
        VoteStrictModel::InitializeAccountV2 {
            node_pubkey,
            bls_pubkey,
            bls_proof_of_possession,
            authorized_withdrawer,
            inflation_rewards_commission_bps,
            block_revenue_commission_bps,
            ..
        } => {
            assert_eq!(node_pubkey, [0x01; 32]);
            assert_eq!(bls_pubkey, [0x03; 48]);
            assert_eq!(bls_proof_of_possession, [0x04; 96]);
            assert_eq!(authorized_withdrawer, [0x05; 32]);
            assert_eq!(inflation_rewards_commission_bps, 500);
            assert_eq!(block_revenue_commission_bps, 10_000);
        }
        other => panic!("unexpected {other:?}"),
    }
    // One byte short / one byte long: not a named shape at all.
    assert!(classify_native_instruction(&VOTE_PROGRAM_ID, &disc(16, &payload[..243])).is_err());
    let mut long = payload.clone();
    long.push(0);
    assert!(classify_native_instruction(&VOTE_PROGRAM_ID, &disc(16, &long)).is_err());
    // bps above 10_000 is stored canonically (capped only when
    // calculating), so strict decode must retain, not reject.
    let mut high_bps = payload;
    high_bps[240..242].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(decode_vote_strict(&disc(16, &high_bps)).is_ok());
    let bps_ix = [
        u16::MAX.to_le_bytes().as_slice(),
        1u32.to_le_bytes().as_slice(),
    ]
    .concat();
    assert_eq!(
        decode_vote_strict(&disc(18, &bps_ix)).unwrap(),
        VoteStrictModel::UpdateCommissionBps {
            commission_bps: u16::MAX,
            commission_kind: 1
        }
    );
    // CommissionKind outside 0/1 is malformed in both instructions.
    assert!(classify_native_instruction(&VOTE_PROGRAM_ID, &disc(17, &2u32.to_le_bytes())).is_err());
    let bad_kind = [
        500u16.to_le_bytes().as_slice(),
        7u32.to_le_bytes().as_slice(),
    ]
    .concat();
    assert!(matches!(
        classify_native_instruction(&VOTE_PROGRAM_ID, &disc(18, &bad_kind)),
        Err(NativeParseError::InvalidNestedDiscriminant {
            field: "vote commission kind",
            value: 7
        })
    ));
    assert_eq!(
        decode_vote_strict(&disc(19, &0u64.to_le_bytes())).unwrap(),
        VoteStrictModel::DepositDelegatorRewards { lamports: 0 }
    );
}

fn stake_seed_payload(seed: &[u8], checked: bool) -> Vec<u8> {
    let mut payload = Vec::new();
    if !checked {
        payload.extend_from_slice(&[0x11; 32]); // new authority
    }
    payload.extend_from_slice(&1u32.to_le_bytes()); // authorize type
    payload.extend_from_slice(&(seed.len() as u64).to_le_bytes());
    payload.extend_from_slice(seed);
    payload.extend_from_slice(&[0x22; 32]); // owner
    payload
}

#[test]
fn stake_every_discriminant_classifies_and_strict_validates() {
    let mut authorize = vec![0x11; 32];
    authorize.extend_from_slice(&0u32.to_le_bytes());
    let amount = 42u64.to_le_bytes().to_vec();
    let cases: Vec<(u32, Vec<u8>, &str)> = vec![
        (0, vec![0; 112], "stake:initialize"),
        (1, authorize, "stake:authorize"),
        (2, vec![], "stake:delegate-stake"),
        (3, amount.clone(), "stake:split"),
        (4, amount.clone(), "stake:withdraw"),
        (5, vec![], "stake:deactivate"),
        (6, vec![0, 0, 0], "stake:set-lockup"),
        (7, vec![], "stake:merge"),
        (
            8,
            stake_seed_payload(b"seed", false),
            "stake:authorize-with-seed",
        ),
        (9, vec![], "stake:initialize-checked"),
        (10, 1u32.to_le_bytes().to_vec(), "stake:authorize-checked"),
        (
            11,
            stake_seed_payload(b"", true),
            "stake:authorize-checked-with-seed",
        ),
        (12, vec![0, 0, 0], "stake:set-lockup-checked"),
        (13, vec![], "stake:get-minimum-delegation"),
        (14, vec![], "stake:deactivate-delinquent"),
        (15, vec![], "stake:redelegate"),
        (16, amount.clone(), "stake:move-stake"),
        (17, amount, "stake:move-lamports"),
    ];
    assert_eq!(cases.len(), 18);
    for (d, payload, expected_label) in cases {
        let data = disc(d, &payload);
        assert_eq!(label(&STAKE_PROGRAM_ID, &data), expected_label, "disc {d}");
        let validation = validate_native_strict(&STAKE_PROGRAM_ID, &data)
            .unwrap()
            .unwrap();
        assert_eq!(validation.label, expected_label, "disc {d}");
        assert_eq!(validation.level, NativeValidationLevel::StrictDecodedModel);
        // Trailing byte on every kind is malformed, not ignored.
        let mut trailing = data.clone();
        trailing.push(0);
        assert!(
            classify_native_instruction(&STAKE_PROGRAM_ID, &trailing).is_err(),
            "disc {d} trailing"
        );
    }
    assert_eq!(label(&STAKE_PROGRAM_ID, &disc(18, &[])), "stake:unknown-18");
    assert!(decode_stake_strict(&disc(18, &[])).is_err());
    // Seed cap: 32 strict-ok, 33 strict-rejected (both variants).
    for (d, checked) in [(8, false), (11, true)] {
        assert!(decode_stake_strict(&disc(d, &stake_seed_payload(&[b'x'; 32], checked))).is_ok());
        assert!(matches!(
            decode_stake_strict(&disc(d, &stake_seed_payload(&[b'x'; 33], checked))),
            Err(NativeParseError::ValueTooLarge { max: 32, .. })
        ));
        // Non-UTF8 seed is malformed at classification.
        assert!(
            classify_native_instruction(
                &STAKE_PROGRAM_ID,
                &disc(d, &stake_seed_payload(&[0xFF], checked))
            )
            .is_err()
        );
    }
}

fn config_data(keys: &[([u8; 32], bool)], data: &[u8]) -> Vec<u8> {
    let mut out = (keys.len() as u64).to_le_bytes().to_vec();
    for (key, signer) in keys {
        out.extend_from_slice(key);
        out.push(u8::from(*signer));
    }
    out.extend_from_slice(data);
    out
}

#[test]
fn config_coverage_and_duplicate_at_scale() {
    // No signer keys: canonical when the config account itself
    // signs, so strict decode retains it (account checks are not
    // modelled here).
    let no_signer = config_data(&[([0x11; 32], false)], b"cfg");
    assert_eq!(label(&CONFIG_PROGRAM_ID, &no_signer), "config:store");
    assert_eq!(decode_config_strict(&no_signer).unwrap().keys.len(), 1);
    // Empty key list classifies (account initialization shape) but
    // is not strict-valid.
    assert_eq!(
        label(&CONFIG_PROGRAM_ID, &config_data(&[], b"")),
        "config:store"
    );
    assert!(decode_config_strict(&config_data(&[], b"")).is_err());

    // 5_000 distinct keys: duplicate check must stay correct (and
    // non-quadratic) far beyond transaction-size key counts.
    let keys: Vec<([u8; 32], bool)> = (0..5_000u32)
        .map(|i| {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&i.to_le_bytes());
            (key, i % 2 == 0)
        })
        .collect();
    let model = decode_config_strict(&config_data(&keys, b"payload")).unwrap();
    assert_eq!(model.keys.len(), 5_000);
    assert_eq!(model.config_data_len, 7);
    // Duplicate of the first key appended at the end is caught.
    let mut dup_keys = keys.clone();
    dup_keys.push(keys[0]);
    assert!(matches!(
        decode_config_strict(&config_data(&dup_keys, b"")),
        Err(NativeParseError::DuplicateEntry { .. })
    ));
    // Count lying beyond the data, and a bad signer tag.
    assert!(parse_config_store(&u64::MAX.to_le_bytes()).is_err());
    let mut bad_tag = config_data(&[([0x11; 32], true)], b"");
    *bad_tag.last_mut().unwrap() = 2;
    assert!(matches!(
        parse_config_store(&bad_tag),
        Err(NativeParseError::InvalidTag { .. })
    ));
}

#[test]
fn lookup_table_every_discriminant_and_boundaries() {
    let mut create = 533_729_156u64.to_le_bytes().to_vec();
    create.push(254);
    let mut extend = 1u64.to_le_bytes().to_vec();
    extend.extend_from_slice(&[0xAA; 32]);
    for (d, payload, expected) in [
        (0, create, "address-lookup-table:create-lookup-table"),
        (1, vec![], "address-lookup-table:freeze-lookup-table"),
        (2, extend, "address-lookup-table:extend-lookup-table"),
        (3, vec![], "address-lookup-table:deactivate-lookup-table"),
        (4, vec![], "address-lookup-table:close-lookup-table"),
    ] {
        let data = disc(d, &payload);
        assert_eq!(label(&ADDRESS_LOOKUP_TABLE_PROGRAM_ID, &data), expected);
        let validation = validate_native_strict(&ADDRESS_LOOKUP_TABLE_PROGRAM_ID, &data)
            .unwrap()
            .unwrap();
        assert_eq!(validation.label, expected);
        assert_eq!(validation.level, NativeValidationLevel::StrictDecodedModel);
        let mut trailing = data.clone();
        trailing.push(0);
        assert!(classify_native_instruction(&ADDRESS_LOOKUP_TABLE_PROGRAM_ID, &trailing).is_err());
    }
    assert_eq!(
        label(&ADDRESS_LOOKUP_TABLE_PROGRAM_ID, &disc(5, &[])),
        "address-lookup-table:unknown-5"
    );
    // Extend at the 256-address cap strict-validates; 257 does not
    // even classify; zero classifies but is not strict-valid.
    let mut full = 256u64.to_le_bytes().to_vec();
    for i in 0..256u32 {
        let mut address = [0u8; 32];
        address[..4].copy_from_slice(&i.to_le_bytes());
        full.extend_from_slice(&address);
    }
    match decode_lookup_table_strict(&disc(2, &full)).unwrap() {
        LookupTableStrictModel::Extend { addresses } => assert_eq!(addresses.len(), 256),
        other => panic!("unexpected {other:?}"),
    }
    assert!(
        classify_native_instruction(
            &ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            &disc(2, &257u64.to_le_bytes())
        )
        .is_err()
    );
    assert!(decode_lookup_table_strict(&disc(2, &0u64.to_le_bytes())).is_err());
}

#[test]
fn loader_every_discriminant_including_extend_checked() {
    let mut write = 4096u32.to_le_bytes().to_vec();
    write.extend_from_slice(&3u64.to_le_bytes());
    write.extend_from_slice(b"elf");
    let cases: Vec<(u32, Vec<u8>, &str)> = vec![
        (0, vec![], "bpf-loader-upgradeable:initialize-buffer"),
        (1, write, "bpf-loader-upgradeable:write"),
        (
            2,
            1_000_000u64.to_le_bytes().to_vec(),
            "bpf-loader-upgradeable:deploy-with-max-data-len",
        ),
        (3, vec![], "bpf-loader-upgradeable:upgrade"),
        (4, vec![], "bpf-loader-upgradeable:set-authority"),
        (5, vec![], "bpf-loader-upgradeable:close"),
        (
            6,
            10_240u32.to_le_bytes().to_vec(),
            "bpf-loader-upgradeable:extend-program",
        ),
        (7, vec![], "bpf-loader-upgradeable:set-authority-checked"),
        (8, vec![], "bpf-loader-upgradeable:migrate"),
        // Discriminant 9 was previously unknown; it is
        // ExtendProgramChecked in the current loader-v3 interface.
        (
            9,
            10_240u32.to_le_bytes().to_vec(),
            "bpf-loader-upgradeable:extend-program-checked",
        ),
    ];
    assert_eq!(cases.len(), 10);
    for (d, payload, expected) in cases {
        let data = disc(d, &payload);
        assert_eq!(
            label(&BPF_LOADER_UPGRADEABLE_PROGRAM_ID, &data),
            expected,
            "disc {d}"
        );
        let validation = validate_native_strict(&BPF_LOADER_UPGRADEABLE_PROGRAM_ID, &data)
            .unwrap()
            .unwrap();
        assert_eq!(validation.label, expected, "disc {d}");
        assert_eq!(validation.level, NativeValidationLevel::StrictDecodedModel);
        let mut trailing = data.clone();
        trailing.push(0);
        assert!(
            classify_native_instruction(&BPF_LOADER_UPGRADEABLE_PROGRAM_ID, &trailing).is_err(),
            "disc {d} trailing"
        );
    }
    assert_eq!(
        label(&BPF_LOADER_UPGRADEABLE_PROGRAM_ID, &disc(10, &[])),
        "bpf-loader-upgradeable:unknown-10"
    );
    assert!(validate_bpf_loader_strict(&disc(10, &[])).is_err());
    // Extend-checked strict bounds mirror ExtendProgram.
    assert!(validate_bpf_loader_strict(&disc(9, &0u32.to_le_bytes())).is_err());
    assert!(validate_bpf_loader_strict(&disc(9, &u32::MAX.to_le_bytes())).is_err());
    // Write ending exactly at the account data cap (37-byte buffer
    // header + offset + bytes) is strict-valid; one past is not.
    let offset = (MAX_PROGRAM_DATA_LEN - 37 - 1) as u32;
    let mut at_cap = offset.to_le_bytes().to_vec();
    at_cap.extend_from_slice(&1u64.to_le_bytes());
    at_cap.push(0xFF);
    assert!(validate_bpf_loader_strict(&disc(1, &at_cap)).is_ok());
    let mut past_cap = (offset + 1).to_le_bytes().to_vec();
    past_cap.extend_from_slice(&1u64.to_le_bytes());
    past_cap.push(0xFF);
    assert!(validate_bpf_loader_strict(&disc(1, &past_cap)).is_err());
    // Deploy size: 44 below the programdata header, 45 at it.
    assert!(validate_bpf_loader_strict(&disc(2, &44u64.to_le_bytes())).is_err());
    assert!(validate_bpf_loader_strict(&disc(2, &45u64.to_le_bytes())).is_ok());
}

#[test]
fn mixed_native_coverage_accounting_never_executes() {
    let vote = disc(2, &vote_payload(&[1, 2], false));
    let stake = disc(2, &[]);
    let config = config_data(&[([0x11; 32], true)], b"cfg");
    let mut create = 100u64.to_le_bytes().to_vec();
    create.push(255);
    let alt = disc(0, &create);
    let loader = disc(9, &10_240u32.to_le_bytes());
    let unknown_vote = disc(99, &[]);
    let malformed_stake = disc(3, &[0; 4]); // split amount truncated
    let app = vec![1u8, 2, 3];
    let instructions: Vec<(&[u8; 32], &[u8])> = vec![
        (&VOTE_PROGRAM_ID, &vote),
        (&STAKE_PROGRAM_ID, &stake),
        (&CONFIG_PROGRAM_ID, &config),
        (&ADDRESS_LOOKUP_TABLE_PROGRAM_ID, &alt),
        (&BPF_LOADER_UPGRADEABLE_PROGRAM_ID, &loader),
        (&VOTE_PROGRAM_ID, &unknown_vote),
        (&STAKE_PROGRAM_ID, &malformed_stake),
        (&[0xAB; 32], &app),
    ];
    let accounting = account_native_coverage(instructions.into_iter());
    assert_eq!(accounting.total_instructions, 8);
    assert_eq!(accounting.classified_named_shape, 5);
    assert_eq!(accounting.classified_unknown_discriminant, 1);
    assert_eq!(accounting.malformed_native_shape, 1);
    assert_eq!(accounting.other_program_instructions, 1);
    assert_eq!(accounting.instructions_executed, 0);
    assert_eq!(accounting.transactions_made_covered, 0);
    assert!(!accounting.truncated);
    const { assert!(!StrictNativeValidation::EXECUTED) };
}
