//! Wire/auth: `wire_bytes` binding.
//!
//! Gap: `is_consistent_with_signed_bytes` bound the structured
//! fields to `message.message_bytes`, but not the `wire_bytes`
//! copy. Public fields meant a caller could sanitize + authorize a
//! genuine transaction, then swap `wire_bytes` for a different
//! (even validly signed) transaction, and the authorized value
//! would carry wire bytes that were never authorized — the copy
//! that gets forwarded, persisted, or replayed diverging from the
//! instructions that were checked and from `tx_id`.
//!
//! Fix: consistency now also requires `wire_bytes` to be exactly
//! the canonical encoding of the signatures plus the signed
//! message bytes (legacy/v0 and v1), so `auth::authorize`,
//! `auth_batch`, and the pipeline's v1 gate (which calls the same
//! check) all reject a transplanted, truncated, extended, or
//! non-canonically prefixed wire copy.

use shc_core::auth::{AuthError, authorize, authorize_batch, sign_message};
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, SanitizedTransaction,
    encode_legacy_message, encode_transaction, encode_v0_message, sanitize_transaction,
    system_transfer_data,
};
use shc_core::wire_v1::{
    HeaderV1, InstructionV1, TransactionConfigV1, TransactionV1, encode_v1_message,
    encode_v1_transaction, sanitize_v1_transaction,
};

fn header(required: u8, readonly_signed: u8, readonly_unsigned: u8) -> MessageHeader {
    MessageHeader {
        num_required_signatures: required,
        num_readonly_signed_accounts: readonly_signed,
        num_readonly_unsigned_accounts: readonly_unsigned,
    }
}

/// Signed legacy transfer from payer seed 1 to `recipient`.
fn legacy_tx(recipient: [u8; 32]) -> SanitizedTransaction {
    let payer = sign_message(&[1; 32], b"").1;
    let message = encode_legacy_message(
        &header(1, 0, 1),
        &[payer, recipient, SYSTEM_PROGRAM_ID],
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
fn cont2_17_legacy_wire_transplant_rejected() {
    let tx = legacy_tx([2; 32]);
    assert!(tx.is_consistent_with_signed_bytes());
    assert!(authorize(tx.clone()).is_ok());

    // A different, validly signed transaction by the same payer
    // (different recipient). Structured fields and signatures stay
    // genuine; only the wire copy is transplanted.
    let other = legacy_tx([3; 32]);
    assert!(authorize(other.clone()).is_ok());
    let mut transplanted = tx.clone();
    transplanted.wire_bytes = other.wire_bytes.clone();
    assert!(!transplanted.is_consistent_with_signed_bytes());
    assert_eq!(
        authorize(transplanted.clone()).unwrap_err(),
        AuthError::InconsistentSignedBytes
    );
    // Batch path agrees, and the genuine neighbour still passes.
    let results = authorize_batch(vec![tx.clone(), transplanted], 2);
    assert!(results[0].is_ok());
    assert_eq!(
        results[1].as_ref().unwrap_err(),
        &AuthError::InconsistentSignedBytes
    );

    // Restoring the exact canonical wire copy authorizes again:
    // the binding rejects divergence, not manual construction.
    let mut restored = other;
    restored.wire_bytes = encode_transaction(&restored.signatures, &restored.message.message_bytes);
    assert!(authorize(restored).is_ok());
}

#[test]
fn cont2_17_legacy_wire_mutations_rejected() {
    let tx = legacy_tx([2; 32]);

    let mut cases: Vec<(&str, SanitizedTransaction)> = Vec::new();

    let mut empty = tx.clone();
    empty.wire_bytes = Vec::new();
    cases.push(("empty wire", empty));

    let mut truncated = tx.clone();
    truncated.wire_bytes.pop();
    cases.push(("truncated wire", truncated));

    let mut trailing = tx.clone();
    trailing.wire_bytes.push(0);
    cases.push(("trailing byte", trailing));

    // Signature byte flipped only in the wire copy; the structured
    // signature still verifies over the message.
    let mut sig_flip = tx.clone();
    sig_flip.wire_bytes[1] ^= 0x01;
    cases.push(("wire signature byte flipped", sig_flip));

    // Message byte flipped only in the wire copy (last byte is
    // instruction data).
    let mut msg_flip = tx.clone();
    let last = msg_flip.wire_bytes.len() - 1;
    msg_flip.wire_bytes[last] ^= 0x01;
    cases.push(("wire message byte flipped", msg_flip));

    // Non-canonical shortvec signature count (1 in two bytes):
    // same signatures and message, non-canonical wire prefix.
    let mut noncanonical = tx.clone();
    let mut wire = vec![0x81, 0x00];
    wire.extend_from_slice(&tx.wire_bytes[1..]);
    noncanonical.wire_bytes = wire;
    cases.push(("non-canonical count prefix", noncanonical));

    for (name, case) in cases {
        assert!(!case.is_consistent_with_signed_bytes(), "{name}");
        assert_eq!(
            authorize(case).unwrap_err(),
            AuthError::InconsistentSignedBytes,
            "{name}"
        );
    }
}

#[test]
fn cont2_17_v0_and_multi_signer_wire_binding() {
    // v0 with a lookup: wire tamper in the lookup tail rejects.
    let payer = sign_message(&[1; 32], b"").1;
    let message = encode_v0_message(
        &header(1, 0, 1),
        &[payer, SYSTEM_PROGRAM_ID],
        &[9; 32],
        &[CompiledInstruction {
            program_id_index: 1,
            account_indices: vec![0, 2],
            data: system_transfer_data(5),
        }],
        &[AddressLookup {
            account_key: [10; 32],
            writable_indices: vec![0],
            readonly_indices: vec![],
        }],
    );
    let signature = sign_message(&[1; 32], &message).0;
    let tx = sanitize_transaction(&encode_transaction(&[signature], &message)).unwrap();
    assert!(authorize(tx.clone()).is_ok());
    let mut tampered = tx;
    let last = tampered.wire_bytes.len() - 1;
    tampered.wire_bytes[last] ^= 0x01;
    assert_eq!(
        authorize(tampered).unwrap_err(),
        AuthError::InconsistentSignedBytes
    );

    // Two signers: flipping a byte of the second signature in the
    // wire copy only (offset 1 + 64) rejects, even though both
    // structured signatures verify.
    let payer2 = sign_message(&[2; 32], b"").1;
    let message = encode_legacy_message(
        &header(2, 0, 1),
        &[payer, payer2, SYSTEM_PROGRAM_ID],
        &[9; 32],
        &[CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(7),
        }],
    );
    let signatures = [
        sign_message(&[1; 32], &message).0,
        sign_message(&[2; 32], &message).0,
    ];
    let tx = sanitize_transaction(&encode_transaction(&signatures, &message)).unwrap();
    assert!(authorize(tx.clone()).is_ok());
    let mut tampered = tx;
    tampered.wire_bytes[1 + 64] ^= 0x01;
    assert!(!tampered.is_consistent_with_signed_bytes());
    assert_eq!(
        authorize(tampered).unwrap_err(),
        AuthError::InconsistentSignedBytes
    );
}

/// Signed v1 transfer from payer seed 1 to `recipient`.
fn v1_tx(recipient: [u8; 32]) -> TransactionV1 {
    let payer = sign_message(&[1; 32], b"").1;
    let message = encode_v1_message(
        &HeaderV1 {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        &TransactionConfigV1 {
            compute_unit_limit: Some(10_000),
            ..Default::default()
        },
        &[9; 32],
        &[payer, recipient, SYSTEM_PROGRAM_ID],
        &[InstructionV1 {
            program_account_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(1_000),
        }],
    )
    .unwrap();
    let signature = sign_message(&[1; 32], &message).0;
    sanitize_v1_transaction(&encode_v1_transaction(&message, &[signature])).unwrap()
}

#[test]
fn cont2_17_v1_wire_binding() {
    let tx = v1_tx([2; 32]);
    assert!(tx.is_consistent_with_signed_bytes());

    // Transplant: another validly signed v1 transaction's wire.
    let other = v1_tx([3; 32]);
    assert!(other.is_consistent_with_signed_bytes());
    let mut transplanted = tx.clone();
    transplanted.wire_bytes = other.wire_bytes.clone();
    assert!(!transplanted.is_consistent_with_signed_bytes());

    let mut cases: Vec<(&str, TransactionV1)> = Vec::new();

    let mut empty = tx.clone();
    empty.wire_bytes = Vec::new();
    cases.push(("empty wire", empty));

    let mut truncated = tx.clone();
    truncated.wire_bytes.pop();
    cases.push(("truncated wire", truncated));

    let mut trailing = tx.clone();
    trailing.wire_bytes.push(0);
    cases.push(("trailing byte", trailing));

    // Signature byte flipped only in the wire tail; the structured
    // signature still verifies over the message.
    let mut sig_flip = tx.clone();
    let last = sig_flip.wire_bytes.len() - 1;
    sig_flip.wire_bytes[last] ^= 0x01;
    cases.push(("wire signature byte flipped", sig_flip));

    // Message byte flipped only in the wire copy.
    let mut msg_flip = tx.clone();
    msg_flip.wire_bytes[10] ^= 0x01;
    cases.push(("wire message byte flipped", msg_flip));

    for (name, case) in cases {
        assert!(!case.is_consistent_with_signed_bytes(), "{name}");
    }

    // Exact canonical re-encoding is consistent again.
    let mut restored = tx;
    restored.wire_bytes =
        encode_v1_transaction(&restored.message.message_bytes, &restored.signatures);
    assert!(restored.is_consistent_with_signed_bytes());
}
