//! Wire / auth / v1 / compute-budget / blockhash
//! low-severity bugs.
//!
//! Covers: `resolve_accounts` trusting manually constructed or
//! mutated messages (readonly fee payer, legacy lookups, missing
//! or out-of-range instructions), checked wire builders copying
//! before the oversized check, auth error-order and raw-batch
//! message-cap contract, v1 detection being prefix-only,
//! `compute_budget::resolve` trusting forged requested counts /
//! indices, and blockhash restore duplicate scope (retained
//! window only). The auth-batch key-cache budget expansion
//! regression is a unit test in `auth_batch.rs` (capacities are
//! not public). Local models only: no validator, network, or
//! funds.

use shc_core::auth::{AuthError, authorize, sign_message, verify_signature};
use shc_core::auth_batch::{
    MAX_RAW_MESSAGE_BYTES, SignatureCheck, first_invalid_signature, verify_signatures_gated_batch,
    verify_signatures_strict_batch,
};
use shc_core::blockhash_nonce::{BlockhashEntry, BlockhashQueue, LifetimeError};
use shc_core::compute_budget::{
    COMPUTE_BUDGET_PROGRAM_ID, ComputeBudgetError, DefaultInstructionCounts,
    RequestedComputeBudget, collect_and_resolve, encode_set_compute_unit_limit,
    encode_set_compute_unit_price, resolve,
};
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, MessageVersion, SYSTEM_PROGRAM_ID,
    SanitizeError, SanitizedTransaction, encode_legacy_message, encode_legacy_message_checked,
    encode_transaction, encode_v0_message_checked, resolve_accounts, sanitize_transaction,
    system_transfer_data,
};
use shc_core::wire_v1::{
    DetectedVersion, HeaderV1, InstructionV1, TransactionConfigV1, V1Error,
    detect_transaction_version, encode_v1_message, sanitize_v1_transaction,
};
use std::collections::BTreeMap;

fn header(required: u8, readonly_signed: u8, readonly_unsigned: u8) -> MessageHeader {
    MessageHeader {
        num_required_signatures: required,
        num_readonly_signed_accounts: readonly_signed,
        num_readonly_unsigned_accounts: readonly_unsigned,
    }
}

/// One valid signed legacy transfer: payer (seed 1), destination,
/// System Program.
fn valid_tx() -> SanitizedTransaction {
    let payer = sign_message(&[1; 32], b"").1;
    let message = encode_legacy_message(
        &header(1, 0, 1),
        &[payer, [2; 32], SYSTEM_PROGRAM_ID],
        &[9; 32],
        &[CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(1_000),
        }],
    );
    let signature = sign_message(&[1; 32], &message).0;
    sanitize_transaction(&encode_transaction(&[signature], &message)).unwrap()
}

#[test]
fn eng14_resolve_rejects_forged_message_shape() {
    let tx = valid_tx();
    let resolved = resolve_accounts(&tx.message, &BTreeMap::new()).unwrap();
    assert_eq!(resolved.writable, vec![true, true, false]);
    assert_eq!(resolved.signer, vec![true, false, false]);

    // Readonly fee payer: header sanitization would reject this.
    let mut message = tx.message.clone();
    message.header.num_readonly_signed_accounts = 1;
    assert!(matches!(
        resolve_accounts(&message, &BTreeMap::new()),
        Err(SanitizeError::InvalidHeader(_))
    ));

    // Legacy message carrying lookups must not load accounts,
    // even when table contents are supplied.
    let mut message = tx.message.clone();
    assert_eq!(message.version, MessageVersion::Legacy);
    message.address_lookups = vec![AddressLookup {
        account_key: [10; 32],
        writable_indices: vec![0],
        readonly_indices: vec![],
    }];
    let tables = BTreeMap::from([([10; 32], vec![[20; 32]])]);
    assert!(matches!(
        resolve_accounts(&message, &tables),
        Err(SanitizeError::InvalidHeader(_))
    ));

    let mut message = tx.message.clone();
    message.instructions.clear();
    assert_eq!(
        resolve_accounts(&message, &BTreeMap::new()),
        Err(SanitizeError::NoInstructions)
    );

    let mut message = tx.message.clone();
    message.instructions[0].program_id_index = 3;
    assert_eq!(
        resolve_accounts(&message, &BTreeMap::new()),
        Err(SanitizeError::ProgramIndexOutOfRange {
            index: 3,
            account_keys: 3
        })
    );

    let mut message = tx.message.clone();
    message.instructions[0].account_indices = vec![0, 3];
    assert_eq!(
        resolve_accounts(&message, &BTreeMap::new()),
        Err(SanitizeError::AccountIndexOutOfRange {
            index: 3,
            accounts: 3
        })
    );
}

#[test]
fn eng14_checked_builders_report_exact_oversized_length() {
    let payer = sign_message(&[1; 32], b"").1;
    let keys = [payer, [2; 32], SYSTEM_PROGRAM_ID];
    let big_data = CompiledInstruction {
        program_id_index: 2,
        account_indices: vec![0, 1],
        data: vec![0; 2_000],
    };
    // 3 header + 1 key-count + 96 keys + 32 blockhash
    // + 1 instruction-count + (1 program + 1 account-count
    // + 2 accounts + 2 data-count + 2000 data) instruction.
    assert_eq!(
        encode_legacy_message_checked(&header(1, 0, 1), &keys, &[9; 32], &[big_data]),
        Err(SanitizeError::Oversized { len: 2_139 })
    );
    // Shortvec overflow still wins over oversized.
    let huge_data = CompiledInstruction {
        program_id_index: 2,
        account_indices: vec![0, 1],
        data: vec![0; 70_000],
    };
    assert_eq!(
        encode_legacy_message_checked(&header(1, 0, 1), &keys, &[9; 32], &[huge_data]),
        Err(SanitizeError::ShortVecOverflow)
    );
    // v0 lookup payload is counted before copying too.
    let lookup = AddressLookup {
        account_key: [10; 32],
        writable_indices: vec![0; 1_200],
        readonly_indices: vec![],
    };
    let instruction = CompiledInstruction {
        program_id_index: 1,
        account_indices: vec![0],
        data: vec![],
    };
    // 1 version + 3 header + 1 key-count + 64 keys + 32 blockhash
    // + 1 instruction-count + 4 instruction + 1 lookup-count
    // + 32 table key + 2 writable-count + 1200 + 1 readonly-count.
    assert_eq!(
        encode_v0_message_checked(
            &header(1, 0, 1),
            &[payer, SYSTEM_PROGRAM_ID],
            &[9; 32],
            &[instruction],
            &[lookup],
        ),
        Err(SanitizeError::Oversized { len: 1_342 })
    );
    // Valid checked encoding is byte-identical to unchecked.
    let instruction = CompiledInstruction {
        program_id_index: 2,
        account_indices: vec![0, 1],
        data: system_transfer_data(5),
    };
    assert_eq!(
        encode_legacy_message_checked(
            &header(1, 0, 1),
            &keys,
            &[9; 32],
            std::slice::from_ref(&instruction)
        )
        .unwrap(),
        encode_legacy_message(&header(1, 0, 1), &keys, &[9; 32], &[instruction])
    );
}

#[test]
fn eng14_auth_error_order_and_raw_message_cap() {
    // Signature-count failure wins over signed-bytes inconsistency;
    // with the count intact, inconsistency is reported.
    let mut tx = valid_tx();
    tx.message.instructions[0].data = vec![9, 9, 9];
    assert_eq!(
        authorize(tx.clone()).unwrap_err(),
        AuthError::InconsistentSignedBytes
    );
    tx.signatures.clear();
    assert_eq!(
        authorize(tx).unwrap_err(),
        AuthError::MissingSignature { index: 0 }
    );

    // Raw batch APIs cap message length; `verify_signature` does
    // not. Pin the documented divergence at the exact boundary.
    for (len, batch_ok) in [
        (MAX_RAW_MESSAGE_BYTES, true),
        (MAX_RAW_MESSAGE_BYTES + 1, false),
    ] {
        let message = vec![7u8; len];
        let (signature, key) = sign_message(&[3; 32], &message);
        assert!(verify_signature(&key, &signature, &message), "len {len}");
        let checks = [SignatureCheck {
            key,
            signature,
            message: &message,
        }];
        assert_eq!(
            verify_signatures_strict_batch(&checks, 1),
            vec![batch_ok],
            "len {len}"
        );
        assert_eq!(
            verify_signatures_strict_batch(&checks, 4),
            vec![batch_ok],
            "len {len}"
        );
        assert_eq!(
            first_invalid_signature(&checks, 1),
            (!batch_ok).then_some(0),
            "len {len}"
        );
        let gated = verify_signatures_gated_batch(&checks, 1);
        assert_eq!(gated.verdicts, vec![batch_ok], "len {len}");
        if batch_ok {
            assert_eq!(gated.prescreen_rejects, vec![None]);
            assert!(gated.invalid_indices.is_empty());
        } else {
            // Not screened, yet invalid: `None` is not a pass.
            assert_eq!(gated.prescreen_rejects, vec![None]);
            assert_eq!(gated.invalid_indices, vec![0]);
        }
    }
}

#[test]
fn eng14_multi_signer_batch_matches_sequential() {
    // Two 12-signer transactions: unique checks (24) exceed the
    // transaction count (2), the shape that expanded the key
    // cache past its budget before the fix.
    let build = |first_seed: u8| {
        let seeds: Vec<u8> = (first_seed..first_seed + 12).collect();
        let mut keys: Vec<[u8; 32]> = seeds
            .iter()
            .map(|&n| sign_message(&[n; 32], b"").1)
            .collect();
        keys.push(SYSTEM_PROGRAM_ID);
        let message = encode_legacy_message(
            &header(12, 0, 1),
            &keys,
            &[9; 32],
            &[CompiledInstruction {
                program_id_index: 12,
                account_indices: vec![0],
                data: vec![1],
            }],
        );
        let signatures: Vec<[u8; 64]> = seeds
            .iter()
            .map(|&n| sign_message(&[n; 32], &message).0)
            .collect();
        sanitize_transaction(&encode_transaction(&signatures, &message)).unwrap()
    };
    let txs = vec![build(1), build(21)];
    let sequential: Vec<_> = txs.clone().into_iter().map(authorize).collect();
    let batch = shc_core::auth::authorize_batch(txs, 64);
    assert_eq!(batch.len(), sequential.len());
    for (batched, sequential) in batch.iter().zip(sequential.iter()) {
        assert_eq!(
            batched.as_ref().map(|a| a.signers().to_vec()),
            sequential.as_ref().map(|a| a.signers().to_vec())
        );
        assert_eq!(batched.as_ref().unwrap().signers().len(), 12);
    }
}

#[test]
fn eng14_v1_detection_is_prefix_only_and_config_not_clamped() {
    // Zero-signature legacy envelope still detects as Legacy;
    // sanitization is what rejects it.
    let zero_sig = [0u8, 1, 0, 1];
    assert_eq!(
        detect_transaction_version(&zero_sig),
        Ok(DetectedVersion::Legacy)
    );
    assert_eq!(
        sanitize_transaction(&zero_sig),
        Err(SanitizeError::NoSignatures)
    );
    // Oversized v1-prefixed input detects as V1; sanitize rejects.
    let oversized = vec![0x81u8; 4_097];
    assert_eq!(
        detect_transaction_version(&oversized),
        Ok(DetectedVersion::V1)
    );
    assert_eq!(
        sanitize_v1_transaction(&oversized),
        Err(V1Error::Oversized { len: 4_097 })
    );

    // `effective_*` substitutes absent values only; encode is
    // where an out-of-range present heap size is rejected.
    let config = TransactionConfigV1 {
        heap_size: Some(1_000),
        ..Default::default()
    };
    assert_eq!(config.effective_heap_size(), 1_000);
    assert_eq!(config.effective_compute_unit_limit(), 0);
    let payer = sign_message(&[1; 32], b"").1;
    assert_eq!(
        encode_v1_message(
            &HeaderV1 {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            &config,
            &[9; 32],
            &[payer, [2; 32], SYSTEM_PROGRAM_ID],
            &[InstructionV1 {
                program_account_index: 2,
                account_indices: vec![0, 1],
                data: vec![],
            }],
        ),
        Err(V1Error::InvalidHeapSize { heap_size: 1_000 })
    );
}

#[test]
fn eng14_compute_resolve_rejects_forged_requested() {
    let counts = DefaultInstructionCounts::default();
    // Default (nothing requested) still resolves.
    assert!(resolve(RequestedComputeBudget::default(), counts).is_ok());
    // Collected shape still resolves.
    let limit = encode_set_compute_unit_limit(200_000);
    let price = encode_set_compute_unit_price(1_000);
    let other = [7u8; 32];
    let junk = [42u8];
    let resolved = collect_and_resolve(
        [
            (&COMPUTE_BUDGET_PROGRAM_ID, limit.as_slice()),
            (&COMPUTE_BUDGET_PROGRAM_ID, price.as_slice()),
            (&other, junk.as_slice()),
        ],
        counts,
    )
    .unwrap();
    assert_eq!(resolved.compute_unit_limit, 200_000);
    assert_eq!(resolved.requested.compute_budget_instruction_count, 2);

    let forged = [
        // Field present but count says no Compute Budget ix.
        RequestedComputeBudget {
            compute_unit_limit: Some((0, 200_000)),
            ..Default::default()
        },
        // Count claims a second Compute Budget ix that set no field.
        RequestedComputeBudget {
            compute_unit_limit: Some((0, 200_000)),
            compute_budget_instruction_count: 2,
            non_compute_budget_instruction_count: 1,
            ..Default::default()
        },
        // Two fields claim the same instruction index.
        RequestedComputeBudget {
            compute_unit_limit: Some((0, 200_000)),
            compute_unit_price_micro_lamports: Some((0, 1_000)),
            compute_budget_instruction_count: 2,
            ..Default::default()
        },
        // Index past the total instruction count.
        RequestedComputeBudget {
            compute_unit_limit: Some((5, 200_000)),
            compute_budget_instruction_count: 1,
            non_compute_budget_instruction_count: 1,
            ..Default::default()
        },
    ];
    for requested in forged {
        assert!(
            matches!(
                resolve(requested, counts),
                Err(ComputeBudgetError::InconsistentRequested { .. })
            ),
            "forged {requested:?} must reject"
        );
    }
    // Inconsistency wins over value validation (invalid heap).
    let forged_bad_heap = RequestedComputeBudget {
        heap_frame_bytes: Some((0, 1)),
        ..Default::default()
    };
    assert!(matches!(
        resolve(forged_bad_heap, counts),
        Err(ComputeBudgetError::InconsistentRequested { .. })
    ));
}

#[test]
fn eng14_blockhash_restore_duplicate_scope_is_retained_window() {
    let hash_of = |i: u64| {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&i.to_le_bytes());
        hash[8] = 0xAB;
        hash
    };
    // 301 entries: entry 0 is evicted on restore. Its hash equals
    // the newest entry's hash; only the retained copy counts.
    let mut entries: Vec<BlockhashEntry> = (0..=300u64)
        .map(|i| BlockhashEntry {
            slot: i,
            block_height: i,
            blockhash: hash_of(i),
        })
        .collect();
    entries[0].blockhash = hash_of(300);
    let queue = BlockhashQueue::from_entries(300, entries).unwrap();
    assert_eq!(queue.len(), 300);
    assert_eq!(queue.age_of(&hash_of(300)).unwrap().age, 0);
    assert!(queue.validate_recent(&hash_of(300)).is_ok());
    assert_eq!(queue.age_of(&hash_of(0)), None);

    // Duplicate inside the retained window still rejects.
    let mut entries: Vec<BlockhashEntry> = (0..300u64)
        .map(|i| BlockhashEntry {
            slot: i,
            block_height: i,
            blockhash: hash_of(i),
        })
        .collect();
    entries[299].blockhash = hash_of(298);
    assert_eq!(
        BlockhashQueue::from_entries(299, entries),
        Err(LifetimeError::DuplicateBlockhash)
    );
}
