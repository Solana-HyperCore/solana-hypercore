#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Adversarial integration tests for strictness-preserving batch
//! authorization (`shc_core::auth_batch`).
//!
//! Oracle throughout: sequential `authorize` / `verify_signature`
//! (i.e. `verify_strict`) on the same inputs. The batch paths must
//! match the oracle exactly — verdicts, error variants, error
//! indices, and ordering — for every worker count, including with
//! one bad signature among many, duplicates, and malleated
//! copies. Nothing here may accept what strict rejects.

use shc_core::auth::{AuthError, authorize, authorize_batch, sign_message, verify_signature};
use shc_core::auth_batch::{
    GatedBatchPath, PreScreenReject, SignatureCheck, authorize_batch_balanced,
    authorize_batch_strict, authorize_batch_strict_report, prescreen_strict,
    verify_signatures_gated_batch, verify_signatures_parallel, verify_signatures_strict_batch,
    verify_signatures_strict_batch_report,
};
use shc_core::types::AccountId;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, MessageVersion, SanitizedMessage, SanitizedTransaction,
    encode_legacy_message, encode_transaction,
};

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

fn public_key(n: u8) -> AccountId {
    sign_message(&seed(n), b"").1
}

/// Legacy transaction whose required signers are `signer_seeds` in
/// order, plus one readonly unsigned program account. Every
/// signer signs the encoded message bytes.
fn build_tx(signer_seeds: &[u8]) -> SanitizedTransaction {
    let account_keys: Vec<AccountId> = signer_seeds
        .iter()
        .map(|&n| public_key(n))
        .chain(std::iter::once([0xEE; 32]))
        .collect();
    build_tx_with_keys(signer_seeds, account_keys)
}

fn build_tx_with_keys(signer_seeds: &[u8], account_keys: Vec<AccountId>) -> SanitizedTransaction {
    let header = MessageHeader {
        num_required_signatures: signer_seeds.len() as u8,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let instructions = vec![CompiledInstruction {
        program_id_index: (account_keys.len() - 1) as u8,
        account_indices: vec![0],
        data: vec![1, 2, 3],
    }];
    let recent_blockhash = [7u8; 32];
    let message_bytes =
        encode_legacy_message(&header, &account_keys, &recent_blockhash, &instructions);
    let signatures: Vec<[u8; 64]> = signer_seeds
        .iter()
        .map(|&n| sign_message(&seed(n), &message_bytes).0)
        .collect();
    let wire_bytes = encode_transaction(&signatures, &message_bytes);
    SanitizedTransaction {
        signatures,
        message: SanitizedMessage {
            header,
            account_keys,
            recent_blockhash,
            instructions,
            address_lookups: Vec::new(),
            message_bytes,
            version: MessageVersion::Legacy,
        },
        wire_bytes,
    }
}

/// Distinct-signer transaction from a 64-bit id (seed space larger
/// than one byte, for large batches).
fn build_tx_id(id: u64) -> SanitizedTransaction {
    let mut seed_bytes = [0u8; 32];
    seed_bytes[..8].copy_from_slice(&id.to_le_bytes());
    seed_bytes[8] = 0xA7;
    let (_, key) = sign_message(&seed_bytes, b"");
    let account_keys = vec![key, [0xEE; 32]];
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let instructions = vec![CompiledInstruction {
        program_id_index: 1,
        account_indices: vec![0],
        data: vec![9],
    }];
    let mut recent_blockhash = [0u8; 32];
    recent_blockhash[..8].copy_from_slice(&id.to_le_bytes());
    let message_bytes =
        encode_legacy_message(&header, &account_keys, &recent_blockhash, &instructions);
    let (signature, _) = sign_message(&seed_bytes, &message_bytes);
    let signatures = vec![signature];
    let wire_bytes = encode_transaction(&signatures, &message_bytes);
    SanitizedTransaction {
        signatures,
        message: SanitizedMessage {
            header,
            account_keys,
            recent_blockhash,
            instructions,
            address_lookups: Vec::new(),
            message_bytes,
            version: MessageVersion::Legacy,
        },
        wire_bytes,
    }
}

/// `s + L` malleation of a valid signature (non-canonical `s`).
fn malleate(signature: &[u8; 64]) -> [u8; 64] {
    const L_LE: [u8; 32] = [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut malleated = *signature;
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = malleated[32 + i] as u16 + L_LE[i] as u16 + carry;
        malleated[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "s + L must fit in 32 bytes for a valid s");
    malleated
}

fn summarize(
    results: Vec<Result<shc_core::auth::AuthorizedTransaction, AuthError>>,
) -> Vec<Result<Vec<AccountId>, AuthError>> {
    results
        .into_iter()
        .map(|r| r.map(|a| a.signers().to_vec()))
        .collect()
}

fn identity_encoding() -> AccountId {
    let mut bytes = [0u8; 32];
    bytes[0] = 1;
    bytes
}

#[test]
fn one_bad_among_many_identified_neighbors_ok() {
    for bad_index in [0usize, 1, 137, 255] {
        let make_batch = || {
            let mut batch: Vec<SanitizedTransaction> = (0..256u64).map(build_tx_id).collect();
            batch[bad_index].signatures[0][17] ^= 0x40;
            batch
        };
        for workers in [1usize, 2, 4, 8] {
            let report = authorize_batch_strict_report(make_batch(), workers);
            assert_eq!(report.results.len(), 256);
            assert_eq!(report.stats.presented_checks, 256);
            assert_eq!(report.stats.unique_checks, 256);
            assert_eq!(report.stats.duplicate_checks_reused, 0);
            for (index, result) in report.results.into_iter().enumerate() {
                if index == bad_index {
                    assert_eq!(
                        result.unwrap_err(),
                        AuthError::InvalidSignature { index: 0 },
                        "bad={bad_index} workers={workers}"
                    );
                } else {
                    assert!(result.is_ok(), "index {index} bad={bad_index}");
                }
            }
        }
    }
}

#[test]
fn duplicate_transactions_verified_once_malleated_copy_isolated() {
    let valid = build_tx(&[42]);
    let mut batch: Vec<SanitizedTransaction> = (0..128).map(|_| valid.clone()).collect();
    let mut malleated = valid.clone();
    malleated.signatures[0] = malleate(&malleated.signatures[0]);
    batch.push(malleated);
    batch.push(valid.clone());

    let report = authorize_batch_strict_report(batch, 4);
    assert_eq!(report.stats.presented_checks, 130);
    assert_eq!(report.stats.unique_checks, 2, "valid + malleated only");
    assert_eq!(report.stats.duplicate_checks_reused, 128);
    for (index, result) in report.results.into_iter().enumerate() {
        if index == 128 {
            assert_eq!(
                result.unwrap_err(),
                AuthError::InvalidSignature { index: 0 },
                "malleated copy must not ride the duplicate verdict"
            );
        } else {
            assert!(result.is_ok(), "index {index}");
        }
    }
}

#[test]
fn duplicate_signer_and_structural_rejections_do_no_crypto() {
    let key = public_key(7);
    let duplicate_signer = build_tx_with_keys(&[7, 7], vec![key, key, [0xEE; 32]]);
    let mut missing = build_tx(&[8, 9]);
    missing.signatures.pop();
    let mut zero_signers = build_tx(&[10]);
    zero_signers.message.header.num_required_signatures = 0;
    zero_signers.signatures.clear();

    let mut batch = vec![duplicate_signer, missing, zero_signers];
    for id in 0..64u64 {
        batch.push(build_tx_id(id));
    }
    let report = authorize_batch_strict_report(batch, 4);
    // Only the 64 sound transactions reach cryptographic checking.
    assert_eq!(report.stats.presented_checks, 64);
    assert_eq!(
        report.results[0].as_ref().unwrap_err(),
        &AuthError::DuplicateSigner
    );
    assert_eq!(
        report.results[1].as_ref().unwrap_err(),
        &AuthError::MissingSignature { index: 1 }
    );
    assert_eq!(
        report.results[2].as_ref().unwrap_err(),
        &AuthError::FeePayerNotSigner
    );
    assert!(report.results[3..].iter().all(|r| r.is_ok()));
}

#[test]
fn multi_signer_first_failure_precedence_preserved() {
    // Signer 1 has an unparseable key, signer 2 is malleated:
    // the first failing signer (1, InvalidPublicKey) must win
    // even though all checks are verified in the batch.
    let invalid_key = (0u32..10_000)
        .map(|i| {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&i.to_le_bytes());
            key[4] = 0xA5;
            key
        })
        .find(|key| {
            let (signature, _) = sign_message(&seed(1), b"probe");
            prescreen_strict(key, &signature) == Err(PreScreenReject::InvalidPublicKey)
        })
        .expect("some 32-byte strings are not valid public keys");

    let mut tx = build_tx_with_keys(
        &[1, 2, 3],
        vec![public_key(1), invalid_key, public_key(3), [0xEE; 32]],
    );
    tx.signatures[2] = malleate(&tx.signatures[2]);
    let sequential = authorize(tx.clone()).unwrap_err();
    assert_eq!(sequential, AuthError::InvalidPublicKey { index: 1 });
    for workers in [1usize, 4] {
        let results = authorize_batch_strict(vec![tx.clone()], workers);
        assert_eq!(results[0].as_ref().unwrap_err(), &sequential);
    }

    // Signer 0 malleated, signer 1 unparseable key:
    // InvalidSignature{0} wins.
    let mut tx = build_tx_with_keys(&[1, 2], vec![public_key(1), invalid_key, [0xEE; 32]]);
    tx.signatures[0] = malleate(&tx.signatures[0]);
    assert_eq!(
        authorize(tx.clone()).unwrap_err(),
        AuthError::InvalidSignature { index: 0 }
    );
    let results = authorize_batch_strict(vec![tx], 4);
    assert_eq!(
        results[0].as_ref().unwrap_err(),
        &AuthError::InvalidSignature { index: 0 }
    );

    // All-zero signature with unparseable key: authorize reports
    // InvalidSignature (zero check precedes key parsing); the
    // batch must keep that precedence.
    let mut tx = build_tx_with_keys(&[1], vec![invalid_key, [0xEE; 32]]);
    tx.signatures[0] = [0u8; 64];
    assert_eq!(
        authorize(tx.clone()).unwrap_err(),
        AuthError::InvalidSignature { index: 0 }
    );
    let results = authorize_batch_strict(vec![tx], 4);
    assert_eq!(
        results[0].as_ref().unwrap_err(),
        &AuthError::InvalidSignature { index: 0 }
    );
}

#[test]
fn prescreen_rejects_every_strict_reject_class() {
    let (signature, key) = sign_message(&seed(3), b"prescreen");
    assert!(prescreen_strict(&key, &signature).is_ok());
    assert!(verify_signature(&key, &signature, b"prescreen"));

    // All-zero.
    assert_eq!(
        prescreen_strict(&key, &[0u8; 64]),
        Err(PreScreenReject::ZeroSignature)
    );
    // Malleated s + L, and s == L exactly.
    assert_eq!(
        prescreen_strict(&key, &malleate(&signature)),
        Err(PreScreenReject::NonCanonicalScalar)
    );
    let mut s_equals_l = signature;
    s_equals_l[32..].copy_from_slice(&[
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ]);
    assert_eq!(
        prescreen_strict(&key, &s_equals_l),
        Err(PreScreenReject::NonCanonicalScalar)
    );
    assert!(!verify_signature(&key, &s_equals_l, b"prescreen"));

    // Weak (identity) signer key.
    assert_eq!(
        prescreen_strict(&identity_encoding(), &signature),
        Err(PreScreenReject::WeakPublicKey)
    );
    // Small-order R (identity encoding).
    let mut small_r = signature;
    small_r[..32].copy_from_slice(&identity_encoding());
    assert_eq!(
        prescreen_strict(&key, &small_r),
        Err(PreScreenReject::SmallOrderR)
    );
    assert!(!verify_signature(&key, &small_r, b"prescreen"));

    // Non-canonical R encoding: y = 1 + p (identity point, y
    // written above the field modulus). Strict rejects it
    // byte-for-byte; the screen must reject it too.
    let mut noncanonical_r = signature;
    noncanonical_r[..32].copy_from_slice(&{
        let mut bytes = [0xFFu8; 32];
        bytes[0] = 0xEE;
        bytes[31] = 0x7F;
        bytes
    });
    assert_eq!(
        prescreen_strict(&key, &noncanonical_r),
        Err(PreScreenReject::NonCanonicalR)
    );
    assert!(!verify_signature(&key, &noncanonical_r, b"prescreen"));

    // Unparseable R and unparseable key, found by scanning with
    // the screen itself (deterministic).
    let invalid_r = (0u32..10_000)
        .map(|i| {
            let mut candidate = signature;
            candidate[..4].copy_from_slice(&i.to_le_bytes());
            candidate[4] = 0x5A;
            candidate
        })
        .find(|candidate| prescreen_strict(&key, candidate) == Err(PreScreenReject::InvalidR))
        .expect("some R encodings do not decompress");
    assert!(!verify_signature(&key, &invalid_r, b"prescreen"));
}

#[test]
fn small_order_candidate_encodings_all_rejected() {
    // Canonical and non-canonical encodings of small-order
    // points (the usual blacklist families). Whatever the exact
    // reject reason, neither the screen nor strict verification
    // may accept any of them as key or as R.
    let (signature, key) = sign_message(&seed(5), b"small-order");
    let mut candidates: Vec<AccountId> = Vec::new();
    for first in [0x00u8, 0x01, 0xEC, 0xED, 0xEE] {
        for top in [0x00u8, 0x7F, 0x80, 0xFF] {
            let mut bytes = [0u8; 32];
            bytes[0] = first;
            if first >= 0xEC {
                bytes[1..31].copy_from_slice(&[0xFF; 30]);
            }
            bytes[31] = top;
            candidates.push(bytes);
        }
    }
    for candidate in candidates {
        assert!(
            prescreen_strict(&candidate, &signature).is_err(),
            "key candidate {candidate:?} must be screened out"
        );
        assert!(!verify_signature(&candidate, &signature, b"small-order"));
        let mut as_r = signature;
        as_r[..32].copy_from_slice(&candidate);
        assert!(
            prescreen_strict(&key, &as_r).is_err(),
            "R candidate {candidate:?} must be screened out"
        );
        assert!(!verify_signature(&key, &as_r, b"small-order"));
    }
}

#[test]
fn gated_batch_fallback_identifies_every_invalid() {
    let mut signatures = Vec::new();
    let mut keys = Vec::new();
    let messages: Vec<Vec<u8>> = (0..64).map(|i| format!("gated-{i}").into_bytes()).collect();
    for (i, message) in messages.iter().enumerate() {
        let (signature, key) = sign_message(&seed(i as u8), message);
        signatures.push(signature);
        keys.push(key);
    }
    signatures[10][3] ^= 1; // equation failure, passes screen
    signatures[20] = malleate(&signatures[20]); // screen: scalar
    keys[30] = identity_encoding(); // screen: weak key
    signatures[40][..32].copy_from_slice(&identity_encoding()); // screen: small R
    signatures[50] = [0u8; 64]; // screen: zero

    let checks: Vec<SignatureCheck<'_>> = signatures
        .iter()
        .zip(&keys)
        .zip(&messages)
        .map(|((&signature, &key), message)| SignatureCheck {
            key,
            signature,
            message,
        })
        .collect();
    let oracle: Vec<bool> = checks
        .iter()
        .map(|c| verify_signature(&c.key, &c.signature, c.message))
        .collect();

    for workers in [1usize, 4] {
        let report = verify_signatures_gated_batch(&checks, workers);
        assert_eq!(report.path, GatedBatchPath::IndividualFallback);
        assert_eq!(report.verdicts, oracle);
        assert_eq!(report.invalid_indices, vec![10, 20, 30, 40, 50]);
        assert_eq!(report.prescreen_rejects[10], None);
        assert_eq!(
            report.prescreen_rejects[20],
            Some(PreScreenReject::NonCanonicalScalar)
        );
        assert_eq!(
            report.prescreen_rejects[30],
            Some(PreScreenReject::WeakPublicKey)
        );
        assert_eq!(
            report.prescreen_rejects[40],
            Some(PreScreenReject::SmallOrderR)
        );
        assert_eq!(
            report.prescreen_rejects[50],
            Some(PreScreenReject::ZeroSignature)
        );
    }
}

#[test]
fn raw_strict_batch_duplicates_and_malleated_copy() {
    let (signature, key) = sign_message(&seed(8), b"dup-raw");
    let mut checks: Vec<SignatureCheck<'_>> = (0..96)
        .map(|_| SignatureCheck {
            key,
            signature,
            message: b"dup-raw",
        })
        .collect();
    checks[41].signature = malleate(&signature);
    // Same signature, different message: a different check.
    checks[42].message = b"dup-raw-other";

    let report = verify_signatures_strict_batch_report(&checks, 4);
    assert_eq!(report.stats.presented_checks, 96);
    assert_eq!(report.stats.unique_checks, 3);
    assert_eq!(report.invalid_indices, vec![41, 42]);
    assert_eq!(report.verdicts.iter().filter(|&&ok| ok).count(), 94);
    assert_eq!(verify_signatures_strict_batch(&checks, 1), report.verdicts);
    assert_eq!(verify_signatures_parallel(&checks, 4), report.verdicts);
}

#[test]
fn same_key_and_signature_over_many_messages_not_conflated() {
    // Dedup keys on (key, signature) with exact message
    // comparison on a hit; >64 distinct messages under one
    // key+signature exercise the capped overflow path. Only
    // the original message may verify.
    let (signature, key) = sign_message(&seed(8), b"original");
    let messages: Vec<Vec<u8>> = (0..200)
        .map(|i| {
            if i == 150 {
                b"original".to_vec()
            } else {
                format!("other-{i}").into_bytes()
            }
        })
        .collect();
    let checks: Vec<SignatureCheck<'_>> = messages
        .iter()
        .map(|message| SignatureCheck {
            key,
            signature,
            message,
        })
        .collect();
    let report = verify_signatures_strict_batch_report(&checks, 4);
    assert_eq!(report.verdicts.iter().filter(|&&ok| ok).count(), 1);
    assert!(report.verdicts[150]);
    assert_eq!(report.invalid_indices.len(), 199);
}

#[test]
fn strict_batch_equals_sequential_on_mutated_sweep() {
    // Deterministic mutated sweep: every 7th corrupted, every
    // 11th malleated, every 13th zeroed, every 17th weak-key,
    // every 19th duplicate-signer, multi-signer mixed in.
    let make_batch = || {
        let mut batch: Vec<SanitizedTransaction> = Vec::new();
        for i in 0..300u64 {
            let mut tx = if i % 5 == 0 {
                build_tx(&[(i % 200) as u8, ((i + 1) % 200) as u8])
            } else {
                build_tx_id(i)
            };
            if i % 19 == 18 {
                tx = build_tx(&[77, 77]);
            } else if i % 17 == 16 {
                tx.message.account_keys[0] = identity_encoding();
            } else if i % 13 == 12 {
                tx.signatures[0] = [0u8; 64];
            } else if i % 11 == 10 {
                tx.signatures[0] = malleate(&tx.signatures[0]);
            } else if i % 7 == 6 {
                tx.signatures[0][9] ^= 0x02;
            }
            batch.push(tx);
        }
        batch
    };
    let sequential = summarize(make_batch().into_iter().map(authorize).collect());
    assert!(sequential.iter().any(|r| r.is_ok()));
    assert!(sequential.iter().any(|r| r.is_err()));
    for workers in [0usize, 1, 2, 4, 16] {
        assert_eq!(
            summarize(authorize_batch_strict(make_batch(), workers)),
            sequential,
            "strict workers={workers}"
        );
        assert_eq!(
            summarize(authorize_batch_balanced(make_batch(), workers)),
            sequential,
            "balanced workers={workers}"
        );
    }
    // authorize_batch keeps workers==0-means-1 semantics.
    assert_eq!(
        summarize(authorize_batch(make_batch(), 0)),
        sequential,
        "authorize_batch workers=0"
    );
    assert_eq!(
        summarize(authorize_batch(make_batch(), 4)),
        sequential,
        "authorize_batch workers=4"
    );
}

#[test]
fn empty_and_singleton_batches() {
    assert!(authorize_batch_strict(Vec::new(), 4).is_empty());
    assert!(authorize_batch_strict(Vec::new(), 0).is_empty());
    assert_eq!(authorize_batch_strict(vec![build_tx(&[1])], 4).len(), 1);
    assert!(verify_signatures_strict_batch(&[], 4).is_empty());
    let report = verify_signatures_gated_batch(&[], 4);
    assert!(report.verdicts.is_empty());
    assert!(report.invalid_indices.is_empty());
}
