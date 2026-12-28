//! Tests: Address Lookup Table exact positional
//! account checks (`validate_lookup_table_accounts_strict` /
//! `validate_lookup_table_program_accounts_strict`), the one
//! native subset hardened here. Unsupported programs and
//! discriminants must reject, never be approximated. Shape
//! evidence only: nothing here executes an instruction, checks
//! account state, or covers a transaction.

use shc_core::native_programs::*;

fn disc(discriminant: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = discriminant.to_le_bytes().to_vec();
    data.extend_from_slice(payload);
    data
}

fn key(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn meta(byte: u8, signer: bool, writable: bool) -> NativeAccountMeta {
    NativeAccountMeta::new(key(byte), signer, writable)
}

fn create_data() -> Vec<u8> {
    let mut payload = 123_456u64.to_le_bytes().to_vec();
    payload.push(254);
    disc(0, &payload)
}

fn extend_data(addresses: &[[u8; 32]]) -> Vec<u8> {
    let mut payload = (addresses.len() as u64).to_le_bytes().to_vec();
    for address in addresses {
        payload.extend_from_slice(address);
    }
    disc(2, &payload)
}

/// table W, authority RO non-signer, payer WS, system pinned.
fn create_accounts() -> Vec<NativeAccountMeta> {
    vec![
        meta(1, false, true),
        meta(2, false, false),
        meta(3, true, true),
        NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, false),
    ]
}

/// table W, authority signer.
fn authority_accounts() -> Vec<NativeAccountMeta> {
    vec![meta(1, false, true), meta(2, true, false)]
}

#[test]
fn specs_are_exact_positional_lists() {
    let roles = |ix| {
        lookup_table_account_specs(ix)
            .iter()
            .map(|s| (s.role, s.writable, s.signer, s.optional, s.expected_id))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        roles(AddressLookupTableInstruction::CreateLookupTable {
            recent_slot: 0,
            bump_seed: 0
        }),
        vec![
            ("lookup table", true, false, false, None),
            // Create authority: signer NOT required (relaxed check).
            ("authority", false, false, false, None),
            ("payer", true, true, false, None),
            (
                "system program",
                false,
                false,
                false,
                Some(SYSTEM_PROGRAM_ID)
            ),
        ]
    );
    assert_eq!(
        roles(AddressLookupTableInstruction::FreezeLookupTable),
        vec![
            ("lookup table", true, false, false, None),
            ("authority", false, true, false, None),
        ]
    );
    assert_eq!(
        roles(AddressLookupTableInstruction::ExtendLookupTable {
            new_address_count: 1
        }),
        vec![
            ("lookup table", true, false, false, None),
            ("authority", false, true, false, None),
            ("payer", true, true, true, None),
            (
                "system program",
                false,
                false,
                true,
                Some(SYSTEM_PROGRAM_ID)
            ),
        ]
    );
    assert_eq!(
        roles(AddressLookupTableInstruction::DeactivateLookupTable),
        roles(AddressLookupTableInstruction::FreezeLookupTable)
    );
    assert_eq!(
        roles(AddressLookupTableInstruction::CloseLookupTable),
        vec![
            ("lookup table", true, false, false, None),
            ("authority", false, true, false, None),
            ("recipient", true, false, false, None),
        ]
    );
}

#[test]
fn all_five_instructions_pass_with_canonical_accounts() {
    assert_eq!(
        validate_lookup_table_accounts_strict(&create_data(), &create_accounts()),
        Ok(LookupTableStrictModel::Create {
            recent_slot: 123_456,
            bump_seed: 254
        })
    );
    // Create authority may also sign (both presentations canonical).
    let mut signed_authority = create_accounts();
    signed_authority[1] = meta(2, true, false);
    assert!(validate_lookup_table_accounts_strict(&create_data(), &signed_authority).is_ok());
    // Payer == authority, presented WS at both positions.
    let payer_is_authority = vec![
        meta(1, false, true),
        meta(2, true, true),
        meta(2, true, true),
        NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, false),
    ];
    assert!(validate_lookup_table_accounts_strict(&create_data(), &payer_is_authority).is_ok());

    for (discriminant, kind) in [
        (1, AddressLookupTableInstruction::FreezeLookupTable),
        (3, AddressLookupTableInstruction::DeactivateLookupTable),
    ] {
        assert_eq!(
            validate_lookup_table_accounts_strict(&disc(discriminant, &[]), &authority_accounts()),
            Ok(LookupTableStrictModel::Unit { kind })
        );
    }

    let extend = extend_data(&[key(9), key(10)]);
    // Pre-funded: funding pair omitted entirely.
    assert_eq!(
        validate_lookup_table_accounts_strict(&extend, &authority_accounts()),
        Ok(LookupTableStrictModel::Extend {
            addresses: vec![key(9), key(10)]
        })
    );
    // Canonical builder shape: payer + system pair present.
    let mut funded = authority_accounts();
    funded.push(meta(3, true, true));
    funded.push(NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, false));
    assert!(validate_lookup_table_accounts_strict(&extend, &funded).is_ok());

    // Close: recipient == authority, WS at both positions.
    let close = vec![
        meta(1, false, true),
        meta(2, true, true),
        meta(2, true, true),
    ];
    assert_eq!(
        validate_lookup_table_accounts_strict(&disc(4, &[]), &close),
        Ok(LookupTableStrictModel::Unit {
            kind: AddressLookupTableInstruction::CloseLookupTable
        })
    );
    const { assert!(!StrictNativeValidation::EXECUTED) };
}

#[test]
fn unsupported_programs_and_discriminants_reject() {
    // Every other modelled native program, plus system/random ids:
    // rejected as unsupported, not checked against ALT accounts.
    for program_id in [
        VOTE_PROGRAM_ID,
        STAKE_PROGRAM_ID,
        CONFIG_PROGRAM_ID,
        BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
        ED25519_PROGRAM_ID,
        SECP256K1_PROGRAM_ID,
        SYSTEM_PROGRAM_ID,
        key(42),
    ] {
        assert_eq!(
            validate_lookup_table_program_accounts_strict(
                &program_id,
                &create_data(),
                &create_accounts()
            ),
            Err(NativeParseError::UnsupportedAccountProgram {
                expected: "address-lookup-table"
            }),
            "program {program_id:?} must reject"
        );
    }
    assert!(
        validate_lookup_table_program_accounts_strict(
            &ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            &create_data(),
            &create_accounts()
        )
        .is_ok()
    );

    // Unknown discriminants reject even with plausible accounts.
    for discriminant in [5u32, 6, 99, u32::MAX] {
        assert_eq!(
            validate_lookup_table_accounts_strict(&disc(discriminant, &[]), &authority_accounts()),
            Err(NativeParseError::InvalidNestedDiscriminant {
                field: "address lookup table instruction",
                value: discriminant
            })
        );
    }
}

#[test]
fn malformed_data_rejects_before_account_shape() {
    let accounts = authority_accounts();
    // Truncated / trailing bytes.
    assert!(validate_lookup_table_accounts_strict(&[], &accounts).is_err());
    assert!(
        validate_lookup_table_accounts_strict(&disc(0, &[1, 2, 3]), &create_accounts()).is_err()
    );
    assert!(validate_lookup_table_accounts_strict(&disc(1, &[0]), &accounts).is_err());
    // Empty extension, duplicate extension addresses, oversized count.
    assert_eq!(
        validate_lookup_table_accounts_strict(&extend_data(&[]), &accounts),
        Err(NativeParseError::ZeroValue {
            field: "lookup table extension"
        })
    );
    assert_eq!(
        validate_lookup_table_accounts_strict(&extend_data(&[key(9), key(9)]), &accounts),
        Err(NativeParseError::DuplicateEntry {
            field: "lookup table extension"
        })
    );
    let oversized = extend_data(&vec![key(9); LOOKUP_TABLE_MAX_ADDRESSES + 1]);
    assert!(matches!(
        validate_lookup_table_accounts_strict(&oversized, &accounts),
        Err(NativeParseError::CountExceedsData { .. })
    ));
    // Exactly at the 256 cap passes data decode (distinct addresses).
    let at_cap: Vec<[u8; 32]> = (0..LOOKUP_TABLE_MAX_ADDRESSES)
        .map(|i| {
            let mut address = [0u8; 32];
            address[..2].copy_from_slice(&(i as u16).to_le_bytes());
            address
        })
        .collect();
    assert!(validate_lookup_table_accounts_strict(&extend_data(&at_cap), &accounts).is_ok());
}

#[test]
fn exact_account_counts_enforced() {
    // Create: exactly 4.
    for len in [0usize, 1, 3, 5] {
        let mut accounts = create_accounts();
        accounts.resize(len, meta(7, true, true));
        assert!(
            matches!(
                validate_lookup_table_accounts_strict(&create_data(), &accounts),
                Err(NativeParseError::AccountCount {
                    instruction: "create-lookup-table",
                    min: 4,
                    max: 4,
                    len: got
                }) if got == len
            ),
            "create with {len} accounts must reject"
        );
    }
    // Freeze/Deactivate: exactly 2 (extra accounts refused).
    for discriminant in [1u32, 3] {
        let mut extra = authority_accounts();
        extra.push(meta(7, true, true));
        assert!(matches!(
            validate_lookup_table_accounts_strict(&disc(discriminant, &[]), &extra),
            Err(NativeParseError::AccountCount {
                min: 2,
                max: 2,
                len: 3,
                ..
            })
        ));
        assert!(matches!(
            validate_lookup_table_accounts_strict(
                &disc(discriminant, &[]),
                &authority_accounts()[..1]
            ),
            Err(NativeParseError::AccountCount { len: 1, .. })
        ));
    }
    // Extend: 2 or 4; a lone payer (3) is an incomplete funding pair.
    let extend = extend_data(&[key(9)]);
    let mut lone_payer = authority_accounts();
    lone_payer.push(meta(3, true, true));
    assert!(matches!(
        validate_lookup_table_accounts_strict(&extend, &lone_payer),
        Err(NativeParseError::AccountCount {
            instruction: "extend-lookup-table",
            min: 2,
            max: 4,
            len: 3
        })
    ));
    let mut extra = lone_payer.clone();
    extra.push(NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, false));
    extra.push(meta(7, true, true));
    assert!(matches!(
        validate_lookup_table_accounts_strict(&extend, &extra),
        Err(NativeParseError::AccountCount { len: 5, .. })
    ));
    // Close: exactly 3.
    let close = vec![
        meta(1, false, true),
        meta(2, true, false),
        meta(3, false, true),
    ];
    assert!(validate_lookup_table_accounts_strict(&disc(4, &[]), &close[..2]).is_err());
    let mut close_extra = close.clone();
    close_extra.push(meta(7, true, true));
    assert!(validate_lookup_table_accounts_strict(&disc(4, &[]), &close_extra).is_err());
}

#[test]
fn required_flags_and_pinned_system_enforced() {
    let mismatch = |role| Err(NativeParseError::AccountMismatch { role });

    // Table must be writable on every instruction.
    let mut accounts = create_accounts();
    accounts[0] = meta(1, false, false);
    assert_eq!(
        validate_lookup_table_accounts_strict(&create_data(), &accounts),
        mismatch("lookup table")
    );
    // Create payer must sign and be writable.
    for payer in [meta(3, false, true), meta(3, true, false)] {
        let mut accounts = create_accounts();
        accounts[2] = payer;
        assert_eq!(
            validate_lookup_table_accounts_strict(&create_data(), &accounts),
            mismatch("payer")
        );
    }
    // Pinned system position: exact id, read-only, non-signer.
    for system in [
        meta(9, false, false),
        NativeAccountMeta::new(SYSTEM_PROGRAM_ID, true, false),
        NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, true),
        NativeAccountMeta::new(ADDRESS_LOOKUP_TABLE_PROGRAM_ID, false, false),
    ] {
        let mut accounts = create_accounts();
        accounts[3] = system;
        assert_eq!(
            validate_lookup_table_accounts_strict(&create_data(), &accounts),
            mismatch("system program")
        );
    }
    // Authority must sign on Freeze/Extend/Deactivate/Close.
    let unsigned = vec![meta(1, false, true), meta(2, false, false)];
    for discriminant in [1u32, 3] {
        assert_eq!(
            validate_lookup_table_accounts_strict(&disc(discriminant, &[]), &unsigned),
            mismatch("authority")
        );
    }
    assert_eq!(
        validate_lookup_table_accounts_strict(&extend_data(&[key(9)]), &unsigned),
        mismatch("authority")
    );
    let close_unsigned = vec![
        meta(1, false, true),
        meta(2, false, false),
        meta(3, false, true),
    ];
    assert_eq!(
        validate_lookup_table_accounts_strict(&disc(4, &[]), &close_unsigned),
        mismatch("authority")
    );
    // Extend payer (when present) must sign and be writable;
    // its system partner is pinned exactly as on Create.
    let extend = extend_data(&[key(9)]);
    for (payer, system, role) in [
        (
            meta(3, false, true),
            NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, false),
            "payer",
        ),
        (
            meta(3, true, false),
            NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, false),
            "payer",
        ),
        (meta(3, true, true), meta(9, false, false), "system program"),
        (
            meta(3, true, true),
            NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, true),
            "system program",
        ),
    ] {
        let mut accounts = authority_accounts();
        accounts.push(payer);
        accounts.push(system);
        assert_eq!(
            validate_lookup_table_accounts_strict(&extend, &accounts),
            mismatch(role)
        );
    }
    // Close recipient must be writable.
    let close = vec![
        meta(1, false, true),
        meta(2, true, false),
        meta(3, false, false),
    ];
    assert_eq!(
        validate_lookup_table_accounts_strict(&disc(4, &[]), &close),
        mismatch("recipient")
    );
}

#[test]
fn duplicate_pubkey_flag_consistency_and_close_distinctness() {
    // Payer == system program: WS vs pinned RO non-signer cannot
    // arise from a resolved transaction.
    let mut accounts = create_accounts();
    accounts[2] = NativeAccountMeta::new(SYSTEM_PROGRAM_ID, true, true);
    assert!(matches!(
        validate_lookup_table_accounts_strict(&create_data(), &accounts),
        Err(NativeParseError::AccountMismatch { .. })
    ));
    // Table == system program (writable vs pinned read-only).
    let mut accounts = create_accounts();
    accounts[0] = NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, true);
    assert!(matches!(
        validate_lookup_table_accounts_strict(&create_data(), &accounts),
        Err(NativeParseError::AccountMismatch { .. })
    ));
    // Authority == system program on Extend (signer vs pinned RO).
    let mut accounts = vec![
        meta(1, false, true),
        NativeAccountMeta::new(SYSTEM_PROGRAM_ID, true, false),
        meta(3, true, true),
        NativeAccountMeta::new(SYSTEM_PROGRAM_ID, false, false),
    ];
    assert!(matches!(
        validate_lookup_table_accounts_strict(&extend_data(&[key(9)]), &accounts),
        Err(NativeParseError::AccountMismatch { .. })
    ));
    // Same pubkey, inconsistent flags across non-pinned roles:
    // recipient == authority presented W-only vs S-only.
    accounts = vec![
        meta(1, false, true),
        meta(2, true, false),
        meta(2, false, true),
    ];
    assert_eq!(
        validate_lookup_table_accounts_strict(&disc(4, &[]), &accounts),
        Err(NativeParseError::AccountMismatch { role: "recipient" })
    );
    // Close table == recipient refuses even with consistent flags.
    accounts = vec![
        meta(1, false, true),
        meta(2, true, false),
        meta(1, false, true),
    ];
    assert_eq!(
        validate_lookup_table_accounts_strict(&disc(4, &[]), &accounts),
        Err(NativeParseError::DuplicateEntry {
            field: "lookup table close recipient"
        })
    );
}

#[test]
fn validator_is_total_on_hostile_inputs() {
    // Deterministic pseudo-random data/accounts: never panics, and
    // an Ok always carries a known discriminant's model.
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2_000 {
        let data_len = (next() % 80) as usize;
        let mut data = vec![0u8; data_len];
        for byte in &mut data {
            *byte = next() as u8;
        }
        // Bias half the cases toward known discriminants.
        if data_len >= 4 && next() % 2 == 0 {
            data[..4].copy_from_slice(&((next() % 7) as u32).to_le_bytes());
        }
        let account_len = (next() % 7) as usize;
        let accounts: Vec<NativeAccountMeta> = (0..account_len)
            .map(|_| {
                NativeAccountMeta::new(key((next() % 5) as u8), next() % 2 == 0, next() % 2 == 0)
            })
            .collect();
        if let Ok(model) = validate_lookup_table_accounts_strict(&data, &accounts) {
            let discriminant = u32::from_le_bytes(data[..4].try_into().unwrap());
            assert!(
                discriminant <= 4,
                "Ok for unknown discriminant {discriminant}"
            );
            match model {
                LookupTableStrictModel::Extend { addresses } => {
                    assert!(!addresses.is_empty());
                    assert!(accounts.len() == 2 || accounts.len() == 4);
                }
                LookupTableStrictModel::Create { .. } => assert_eq!(accounts.len(), 4),
                LookupTableStrictModel::Unit { .. } => {
                    assert!(accounts.len() == 2 || accounts.len() == 3)
                }
            }
        }
        // Program-id gate is total too.
        let _ = validate_lookup_table_program_accounts_strict(&key(next() as u8), &data, &accounts);
    }
    // Oversized data refuses before parsing.
    let huge = vec![0u8; MAX_CLASSIFY_DATA_BYTES + 1];
    assert!(matches!(
        validate_lookup_table_accounts_strict(&huge, &authority_accounts()),
        Err(NativeParseError::DataTooLarge { .. })
    ));
}
