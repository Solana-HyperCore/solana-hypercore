//! Ed25519 transaction authorization (admission).
//!
//! A sanitized transaction is authorized only when every required signer
//! in its message header has a valid Ed25519 signature over the exact
//! serialized message bytes (`message.message_bytes`), the
//! fee payer is the first required signer, and no signer key repeats.
//! Verification uses the established `ed25519-dalek` library only — no
//! custom cryptography — and always `verify_strict`, which additionally
//! rejects small-order (weak) public keys and malleable signature
//! encodings that plain RFC 8032 verification can accept.
//!
//! Post-quantum signatures are **not** admission authorization here: no
//! PQ proof is checked by this module, and a PQ signature or proof
//! produced elsewhere never substitutes for the Ed25519 signatures
//! required above. Unknown or unverifiable authorization is rejected,
//! never treated as safe.
//!
//! This module assumes the wire layer's sanitization invariants (for
//! example that `signer_keys()` is a valid slice of the account keys);
//! it checks authorization, not wire well-formedness.

use crate::types::AccountId;
use crate::wire::SanitizedTransaction;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::HashSet;
use std::fmt;

/// Why a transaction was not authorized.
///
/// Checks run in this order: signature count, fee payer, duplicate
/// signers, signed-bytes consistency, then per-signer
/// key/signature verification in signer order.
/// The first failure is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthError {
    /// The number of signatures does not equal the number of required
    /// signers (too few or too many). `index` is the first position at
    /// which the two lists diverge, i.e. `min(signatures, signers)`.
    MissingSignature { index: usize },
    /// The same account key appears more than once among required
    /// signers, so one key would be counted as two authorizations.
    DuplicateSigner,
    /// Signature `index` is the all-zero signature or does not verify
    /// (strictly) for signer `index` over the message bytes. A weak /
    /// small-order signer key also lands here, because it parses as a
    /// key but `verify_strict` rejects it.
    InvalidSignature { index: usize },
    /// There is no required signer, or the fee payer is not the first
    /// required signer.
    FeePayerNotSigner,
    /// Signer key `index` is not a valid Ed25519 public key encoding
    /// (not a decompressible curve point).
    InvalidPublicKey { index: usize },
    /// Structured message fields are not exactly the
    /// parse of the signed message bytes (mutated after sanitize or
    /// a signature transplanted onto different instructions), or
    /// `wire_bytes` is not exactly the canonical
    /// encoding of the signatures plus the signed message bytes.
    InconsistentSignedBytes,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::MissingSignature { index } => {
                write!(f, "missing or extra signature at index {index}")
            }
            AuthError::DuplicateSigner => write!(f, "duplicate signer"),
            AuthError::InvalidSignature { index } => {
                write!(f, "invalid signature at index {index}")
            }
            AuthError::FeePayerNotSigner => {
                write!(f, "fee payer is not the first required signer")
            }
            AuthError::InvalidPublicKey { index } => {
                write!(f, "invalid public key at index {index}")
            }
            AuthError::InconsistentSignedBytes => {
                write!(f, "structured message does not match signed bytes")
            }
        }
    }
}

impl std::error::Error for AuthError {}

/// A transaction whose required Ed25519 signatures all verified.
///
/// Fields are crate-private so external callers cannot
/// forge an authorized value; only [`authorize`] / [`authorize_batch`]
/// construct it, after binding structured fields to the signed bytes.
/// `signers()[0]` is the fee payer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedTransaction {
    pub(crate) tx: SanitizedTransaction,
    pub(crate) signers: Vec<AccountId>,
}

impl AuthorizedTransaction {
    pub fn tx(&self) -> &SanitizedTransaction {
        &self.tx
    }
    pub fn signers(&self) -> &[AccountId] {
        &self.signers
    }
    pub fn into_parts(self) -> (SanitizedTransaction, Vec<AccountId>) {
        (self.tx, self.signers)
    }
}

/// Verify one Ed25519 signature strictly. Returns `false` for the
/// all-zero signature, an unparseable public key, a weak key, a
/// malleable encoding, or any signature that does not verify for `key`
/// over exactly `message`.
pub fn verify_signature(key: &AccountId, signature: &[u8; 64], message: &[u8]) -> bool {
    if signature == &[0u8; 64] {
        return false;
    }
    // Reject-only screen before key parsing. A
    // non-canonical scalar (`s >= L`, e.g. the `s + L` malleation)
    // is rejected by `verify_strict` itself, so returning `false`
    // here decides identically while skipping the curve-point
    // decompression on malleated-signature spam. This bool API has
    // no error-variant precedence to preserve (unlike
    // `verify_signer`, which still parses the key first).
    if !crate::auth_batch::scalar_is_canonical(signature) {
        return false;
    }
    let Ok(verifying_key) = VerifyingKey::from_bytes(key) else {
        return false;
    };
    verifying_key
        .verify_strict(message, &Signature::from_bytes(signature))
        .is_ok()
}

/// Per-signer check for [`authorize`], distinguishing an unparseable
/// signer key from a bad signature. The all-zero signature is reported
/// as [`AuthError::InvalidSignature`] before the key is parsed.
fn verify_signer(
    index: usize,
    key: &AccountId,
    signature: &[u8; 64],
    message: &[u8],
) -> Result<(), AuthError> {
    if signature == &[0u8; 64] {
        return Err(AuthError::InvalidSignature { index });
    }
    let verifying_key =
        VerifyingKey::from_bytes(key).map_err(|_| AuthError::InvalidPublicKey { index })?;
    verifying_key
        .verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| AuthError::InvalidSignature { index })
}

/// Authorize one sanitized transaction.
///
/// Requires, in order: exactly one signature per required signer; at
/// least one required signer with the fee payer first; no duplicate
/// signer keys; structured fields exactly matching the signed
/// bytes; and a strict Ed25519 verification of signature `i`
/// under signer key `i` over `tx.message.message_bytes` for every `i`.
pub fn authorize(tx: SanitizedTransaction) -> Result<AuthorizedTransaction, AuthError> {
    // Structural checks first, allocation-free on the common path:
    // the signer list is only copied out once every signature has
    // verified, and duplicate detection scans the (wire-capped,
    // typically 1) signer slice directly instead of building a
    // hash set per transaction. A hash set is used only for
    // implausibly many signers, where the quadratic scan would
    // itself become the denial-of-service surface. Error order
    // and variants are unchanged: signature count, fee payer,
    // duplicate signers, then per-signer verification in order.
    let signer_keys = tx.message.signer_keys();
    if tx.signatures.len() != signer_keys.len() {
        return Err(AuthError::MissingSignature {
            index: tx.signatures.len().min(signer_keys.len()),
        });
    }
    if signer_keys.is_empty() || tx.message.fee_payer() != signer_keys[0] {
        return Err(AuthError::FeePayerNotSigner);
    }
    if has_duplicate_signer(signer_keys) {
        return Err(AuthError::DuplicateSigner);
    }
    if !tx.message_matches_signed_bytes() {
        return Err(AuthError::InconsistentSignedBytes);
    }

    for (index, (key, signature)) in signer_keys.iter().zip(tx.signatures.iter()).enumerate() {
        verify_signer(index, key, signature, &tx.message.message_bytes)?;
    }
    // Wire-bytes binding after signature verification: a mutated
    // structured signature reports InvalidSignature, while a
    // transplanted wire copy of an otherwise valid transaction
    // still never authorizes.
    if !tx.wire_bytes_match_signed_parts() {
        return Err(AuthError::InconsistentSignedBytes);
    }

    let signers = signer_keys.to_vec();
    Ok(AuthorizedTransaction { tx, signers })
}

/// Whether any signer key repeats. Exact duplicate detection;
/// only the algorithm (scan vs hash set) depends on signer count.
pub(crate) fn has_duplicate_signer(signer_keys: &[AccountId]) -> bool {
    const SCAN_LIMIT: usize = 16;
    if signer_keys.len() <= SCAN_LIMIT {
        signer_keys
            .iter()
            .enumerate()
            .any(|(index, key)| signer_keys[..index].contains(key))
    } else {
        let mut seen: HashSet<&AccountId> = HashSet::with_capacity(signer_keys.len());
        signer_keys.iter().any(|key| !seen.insert(key))
    }
}

/// Authorize a batch, preserving input order in the output.
///
/// Delegates to [`crate::auth_batch::authorize_batch_strict`]:
/// cost-weighted grains pulled dynamically by scoped threads
/// (never one thread per transaction), exact-duplicate signature
/// checks verified once, and a bounded per-worker verifying-key
/// cache. Every verdict is still decided by `verify_strict`
/// (see that module for the strictness proof); results are
/// identical to calling [`authorize`] sequentially in order,
/// including error variants and indices. `workers == 0` means 1
/// here (unlike the `auth_batch` entry points, where 0 means
/// available parallelism), and more workers than transactions
/// is capped.
pub fn authorize_batch(
    txs: Vec<SanitizedTransaction>,
    workers: usize,
) -> Vec<Result<AuthorizedTransaction, AuthError>> {
    crate::auth_batch::authorize_batch_strict(txs, workers.max(1))
}

/// Sign `message` with the Ed25519 key derived from `seed`, returning
/// `(signature, public_key)`.
///
/// Test/bench/fixture helper only — production signing belongs in the
/// wallet or client that owns the key. `seed` is secret material:
/// handling, storing, and zeroizing it is entirely the caller's
/// responsibility, and this function makes no attempt to protect it.
pub fn sign_message(seed: &[u8; 32], message: &[u8]) -> ([u8; 64], AccountId) {
    let signing_key = SigningKey::from_bytes(seed);
    let signature = signing_key.sign(message);
    (signature.to_bytes(), signing_key.verifying_key().to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{
        CompiledInstruction, MessageHeader, MessageVersion, SanitizedMessage,
        encode_legacy_message, encode_transaction,
    };

    fn seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn public_key(n: u8) -> AccountId {
        sign_message(&seed(n), b"").1
    }

    /// Build a legacy sanitized transaction whose required signers are
    /// `signer_seeds` (in order), followed by one readonly unsigned
    /// program account, with one instruction invoking that program.
    /// Every signer signs the encoded message bytes.
    fn build_tx(signer_seeds: &[u8]) -> SanitizedTransaction {
        let account_keys: Vec<AccountId> = signer_seeds
            .iter()
            .map(|&n| public_key(n))
            .chain(std::iter::once([0xEE; 32]))
            .collect();
        build_tx_with_keys(signer_seeds, account_keys)
    }

    fn build_tx_with_keys(
        signer_seeds: &[u8],
        account_keys: Vec<AccountId>,
    ) -> SanitizedTransaction {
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

    #[test]
    fn valid_single_signer() {
        let authorized = authorize(build_tx(&[1])).expect("valid tx must authorize");
        assert_eq!(authorized.signers, vec![public_key(1)]);
        assert_eq!(authorized.tx.message.fee_payer(), public_key(1));
    }

    #[test]
    fn valid_multi_signer_preserves_order() {
        let authorized = authorize(build_tx(&[1, 2, 3])).expect("valid tx must authorize");
        assert_eq!(
            authorized.signers,
            vec![public_key(1), public_key(2), public_key(3)]
        );
    }

    #[test]
    fn verify_signature_direct() {
        let (signature, key) = sign_message(&seed(9), b"hello");
        assert!(verify_signature(&key, &signature, b"hello"));
        assert!(!verify_signature(&key, &signature, b"hellp"));
        assert!(!verify_signature(&public_key(10), &signature, b"hello"));
        // Deterministic: same seed + message, same signature and key.
        assert_eq!(sign_message(&seed(9), b"hello"), (signature, key));
    }

    #[test]
    fn invalid_signature_rejected() {
        let mut tx = build_tx(&[1, 2]);
        tx.signatures[1][0] ^= 1;
        assert_eq!(
            authorize(tx).unwrap_err(),
            AuthError::InvalidSignature { index: 1 }
        );
    }

    #[test]
    fn signature_over_wrong_message_rejected() {
        // Signatures are over the original message; tampering with the
        // message bytes afterwards must invalidate them.
        let mut tx = build_tx(&[1]);
        tx.message.message_bytes.push(0);
        // Tampered bytes no longer parse to the structured
        // message, rejected before signature verification.
        assert_eq!(
            authorize(tx).unwrap_err(),
            AuthError::InconsistentSignedBytes
        );
    }

    #[test]
    fn missing_and_extra_signatures_rejected() {
        let mut tx = build_tx(&[1, 2]);
        tx.signatures.pop();
        assert_eq!(
            authorize(tx).unwrap_err(),
            AuthError::MissingSignature { index: 1 }
        );

        let mut tx = build_tx(&[1]);
        let extra = tx.signatures[0];
        tx.signatures.push(extra);
        assert_eq!(
            authorize(tx).unwrap_err(),
            AuthError::MissingSignature { index: 1 }
        );
    }

    #[test]
    fn duplicate_signer_rejected() {
        // Same key twice as required signer, both signatures valid:
        // still rejected, one key is not two authorizations.
        let key = public_key(1);
        let tx = build_tx_with_keys(&[1, 1], vec![key, key, [0xEE; 32]]);
        assert_eq!(authorize(tx).unwrap_err(), AuthError::DuplicateSigner);
    }

    #[test]
    fn fee_payer_not_signer_rejected() {
        // Manual struct: account keys exist (so a fee payer account is
        // present) but the header requires zero signatures, so the fee
        // payer is not a required signer.
        let mut tx = build_tx(&[1]);
        tx.message.header.num_required_signatures = 0;
        tx.signatures.clear();
        assert_eq!(authorize(tx).unwrap_err(), AuthError::FeePayerNotSigner);
    }

    #[test]
    fn zero_signature_rejected() {
        let (_, key) = sign_message(&seed(1), b"msg");
        assert!(!verify_signature(&key, &[0u8; 64], b"msg"));

        let mut tx = build_tx(&[1]);
        tx.signatures[0] = [0u8; 64];
        assert_eq!(
            authorize(tx).unwrap_err(),
            AuthError::InvalidSignature { index: 0 }
        );
    }

    #[test]
    fn invalid_public_key_rejected() {
        // Find a deterministic byte string that is not a valid
        // Ed25519 public key encoding, per the library itself.
        let invalid = (0u32..10_000)
            .map(|i| {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&i.to_le_bytes());
                key[4] = 0xA5;
                key
            })
            .find(|key| VerifyingKey::from_bytes(key).is_err())
            .expect("some 32-byte strings are not valid public keys");

        assert!(!verify_signature(&invalid, &[1u8; 64], b"msg"));

        let mut tx = build_tx_with_keys(&[1], vec![invalid, [0xEE; 32]]);
        tx.signatures[0] = [1u8; 64];
        assert_eq!(
            authorize(tx).unwrap_err(),
            AuthError::InvalidPublicKey { index: 0 }
        );
    }

    #[test]
    fn malleated_signature_rejected() {
        // Canonical malleability form: s' = s + L (group order) in the
        // signature's s component. s' is not reduced mod L, so strict
        // verification rejects it. Honest label: ed25519-dalek's plain
        // verify also rejects non-reduced s, so this test proves the
        // malleated encoding is rejected by our path, not that only
        // verify_strict catches it.
        const L_LE: [u8; 32] = [
            0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9,
            0xDE, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let (signature, key) = sign_message(&seed(4), b"malleable");
        let mut malleated = signature;
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = malleated[32 + i] as u16 + L_LE[i] as u16 + carry;
            malleated[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "s + L must fit in 32 bytes for a valid s");
        assert_ne!(malleated, signature);
        assert!(verify_signature(&key, &signature, b"malleable"));
        assert!(!verify_signature(&key, &malleated, b"malleable"));

        // High-bit tamper of s is likewise non-canonical and rejected.
        let mut tampered = signature;
        tampered[63] |= 0x80;
        assert!(!verify_signature(&key, &tampered, b"malleable"));

        let mut tx = build_tx(&[4]);
        // Recompute the malleated form for this tx's own signature.
        let mut tx_malleated = tx.signatures[0];
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = tx_malleated[32 + i] as u16 + L_LE[i] as u16 + carry;
            tx_malleated[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        tx.signatures[0] = tx_malleated;
        assert_eq!(
            authorize(tx).unwrap_err(),
            AuthError::InvalidSignature { index: 0 }
        );
    }

    fn make_batch() -> Vec<SanitizedTransaction> {
        let mut invalid = build_tx(&[21]);
        invalid.signatures[0][10] ^= 0xFF;
        let mut missing = build_tx(&[22, 23]);
        missing.signatures.pop();
        vec![
            build_tx(&[11]),
            build_tx(&[12, 13]),
            invalid,
            build_tx(&[14]),
            missing,
            build_tx(&[15, 16, 17]),
            build_tx(&[18]),
            build_tx(&[19]),
        ]
    }

    fn summarize(
        results: Vec<Result<AuthorizedTransaction, AuthError>>,
    ) -> Vec<Result<Vec<AccountId>, AuthError>> {
        results.into_iter().map(|r| r.map(|a| a.signers)).collect()
    }

    #[test]
    fn batch_parallel_equals_sequential_and_preserves_order() {
        let sequential = summarize(make_batch().into_iter().map(authorize).collect());
        // Expected shape, in input order.
        assert_eq!(sequential[0], Ok(vec![public_key(11)]));
        assert_eq!(sequential[1], Ok(vec![public_key(12), public_key(13)]));
        assert_eq!(sequential[2], Err(AuthError::InvalidSignature { index: 0 }));
        assert_eq!(sequential[4], Err(AuthError::MissingSignature { index: 1 }));
        assert_eq!(
            sequential[5],
            Ok(vec![public_key(15), public_key(16), public_key(17)])
        );

        assert_eq!(summarize(authorize_batch(make_batch(), 4)), sequential);
        assert_eq!(summarize(authorize_batch(make_batch(), 0)), sequential);
        assert_eq!(summarize(authorize_batch(make_batch(), 1)), sequential);
        assert_eq!(summarize(authorize_batch(make_batch(), 64)), sequential);
    }

    #[test]
    fn audit3_a01_mutated_structured_fields_rejected() {
        // Signature is genuine over message_bytes, but instruction
        // data was mutated after sanitize: must not authorize.
        let mut tx = build_tx(&[1]);
        tx.message.instructions[0].data = vec![9, 9, 9];
        assert_eq!(
            authorize(tx).unwrap_err(),
            AuthError::InconsistentSignedBytes
        );
        // Transplant: benign signed bytes + different account keys.
        let mut tx = build_tx(&[1]);
        tx.message.account_keys[1] = [0xAA; 32];
        assert_eq!(
            authorize(tx).unwrap_err(),
            AuthError::InconsistentSignedBytes
        );
        // Batch path agrees.
        let mut tx = build_tx(&[1]);
        tx.message.recent_blockhash = [8u8; 32];
        assert_eq!(
            authorize_batch(vec![tx], 2)[0].as_ref().unwrap_err(),
            &AuthError::InconsistentSignedBytes
        );
    }

    #[test]
    fn batch_empty() {
        assert!(authorize_batch(Vec::new(), 0).is_empty());
        assert!(authorize_batch(Vec::new(), 8).is_empty());
    }

    #[test]
    fn auth_error_display_and_std_error() {
        let cases = [
            (AuthError::MissingSignature { index: 2 }, "index 2"),
            (AuthError::DuplicateSigner, "duplicate"),
            (AuthError::InvalidSignature { index: 3 }, "index 3"),
            (AuthError::FeePayerNotSigner, "fee payer"),
            (AuthError::InvalidPublicKey { index: 1 }, "index 1"),
            (AuthError::InconsistentSignedBytes, "signed bytes"),
        ];
        for (error, needle) in cases {
            assert!(error.to_string().contains(needle), "{error}");
            let boxed: Box<dyn std::error::Error> = Box::new(error);
            assert!(boxed.to_string().contains(needle));
        }
    }
}
