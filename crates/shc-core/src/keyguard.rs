//! Keyguard: isolated signer for the validator identity and authorized
//! voter keys, fail-closed.
//!
//! In simple words: the validator process holds **no secret keys**. It
//! asks a separate keyguard process, over a Unix socket, "sign this
//! vote for slot N on block hash H". The keyguard checks the request
//! against a fixed policy, remembers what it already signed, and only
//! then signs. If anything is wrong — wrong purpose, wrong chain,
//! wrong validator, a second different block at the same slot, a
//! replayed nonce, corrupt state, a failed state write — it refuses
//! and produces no signature. There is no fallback to in-process
//! signing anywhere in this module.
//!
//! # What the keyguard will and will not sign
//!
//! * Only [`KeyPurpose::Identity`] and [`KeyPurpose::Vote`]. Withdraw,
//!   stake-staker, stake-withdrawer, and work requests are refused
//!   always, including crafted raw wire frames naming those purposes:
//!   cold keys never enter this process, so there is nothing here
//!   that could sign with them even if the validator is compromised.
//! * Only structured requests, never an opaque digest. The digest to
//!   be signed is recomputed by the server from the declared fields
//!   (purpose, genesis, validator, subject account, slot, expiry,
//!   nonce, block hash) via [`structured_digest`]; a request whose
//!   digest does not match its own declared fields is refused. This
//!   is why the client deliberately does **not** implement the
//!   digest-based [`crate::key_isolation::Signer`] trait: that trait
//!   would reintroduce opaque-hash signing. (Consequence:
//!   [`crate::key_isolation::GuardedSigner`] cannot wrap this client;
//!   the keyguard enforces its own audit counters, monotonicity, and
//!   policy server-side instead.)
//! * Only for the one genesis hash, validator identity, and vote
//!   account fixed in [`KeyguardPolicy`] at server start. The identity
//!   key must be the validator identity; the voter key must differ
//!   from the identity, the vote account, and itself across purposes.
//!   Operators running voter == identity must rotate to a distinct
//!   authorized voter before using the keyguard — purpose separation
//!   is not optional here.
//!
//! # Double-sign protection
//!
//! Per purpose the server remembers the last signed slot, block hash,
//! digest, and nonce. A different block hash at an already-signed
//! slot (equivocation), a lower slot (rollback), or a non-increasing
//! nonce (replay) is refused. An exact repeat of the last request
//! returns the same signature (Ed25519 is deterministic), so a crash
//! between signing and delivery is safely retryable; the same slot
//! and block hash under a fresh nonce is also allowed, because it is
//! the same vote, not a conflicting one. Slot and nonce jumps are
//! capped by policy so one bad request cannot lock the validator out
//! forever by jumping to `u64::MAX`.
//!
//! That memory must survive restarts, or a restarted keyguard could
//! double-sign. So the record comes **before the signature exists**:
//! the server writes the new state through its
//! [`KeyguardStateStore`] first and only computes and returns the
//! signature after the write succeeds. If the write fails, no
//! signature is computed or leaves the process, the durable state
//! does not advance, and the request is kept as a *withheld record*
//! in memory: a conflicting block at that slot, a rollback, or a
//! nonce replay is refused exactly as if it had been signed,
//! because a store can fail *after* partially applying the write
//! (a rename whose directory fsync then fails), so the record may
//! already be on disk and an exact repeat after restart would be
//! answered from it. Only an exact repeat — which re-persists
//! before signing — or a later request whose own record persists
//! successfully clears the withheld record. Every persist merges
//! withheld records for *both* purposes in, so a successful vote
//! persist can never overwrite a partially applied identity
//! record (or vice versa) and reopen double-signing after a
//! restart; the merge makes the withheld record durable instead.
//! [`FileStateStore`]
//! writes atomically (temp file, fsync, rename, directory fsync),
//! checksums the state, binds it to the genesis/validator/key set,
//! and refuses to start from a corrupt, truncated, or foreign state
//! file — it never silently resets to empty. Starting with no state
//! file requires the explicit [`StateInit::InitializeNew`]; the
//! default [`StateInit::RequireExisting`] treats a missing state
//! file as a refusal, because a deleted state file is exactly how a
//! double-sign after restart would happen.
//!
//! # Isolation boundary and its honest limits
//!
//! Run [`serve_unix_listener`] in a dedicated process (ideally a
//! dedicated uid) whose only job is this module; the validator holds
//! only [`KeyguardClient`], which contains no secret material. The
//! socket lives in a directory with no access for others
//! ([`SocketAccess::OwnerOnly`]: `0700` directory, `0600` socket;
//! [`SocketAccess::GroupShared`]: group-traversable directory with no
//! other-access, `0660` socket, group set by the operator via a
//! setgid directory — this crate has no `chown`). Filesystem
//! permissions are the peer authentication: any process running as
//! the socket owner (or group, in group mode) can *request*
//! signatures within policy. The keyguard therefore limits a
//! compromised validator to policy-shaped, non-conflicting,
//! non-withdrawal signatures and makes key extraction impossible; it
//! cannot make an online hot key safe against a fully compromised
//! host, and it does not claim to. There is no peer-credential
//! (`SO_PEERCRED`) check because this crate takes no `libc`
//! dependency; uid separation plus directory permissions are the
//! boundary, and deployment review must verify them. State and
//! socket directories are additionally owner-checked:
//! the state directory and file must belong to the keyguard's
//! effective uid, the socket directory to the keyguard uid (or
//! root, for a group-shared directory an admin provisioned), and
//! every ancestor directory must be owned by that uid or root and
//! not group/world-writable unless sticky — otherwise another
//! local user who owns or can write an ancestor could rename the
//! real directory away and substitute a rolled-back state file
//! or a fake socket, reopening double-signing against stake.
//!
//! # What this is not
//!
//! No CLI/binary wiring yet (the serve loop is library code a thin
//! binary will call), no HSM/PKCS#11, no TLS/remote signer, no vote
//! transaction construction or parsing — the block hash and slot are
//! declared fields the digest commits to, and binding that digest to
//! a canonical vote transaction remains the voting path's job. Until
//! that path exists and is proven, this module protects keys; it does
//! not by itself cast a vote or join a cluster.

use crate::auth::sign_message;
use crate::hash::{hash_domain, sha256};
use crate::identity_workflow::check_keypair_file_bound;
use crate::key_isolation::{
    BoundContext, IsolationLevel, KeyMetadata, KeyPurpose, MAX_BOUND_SLOT, is_valid_public_key,
    signing_message_bound, verify_purpose_signature_bound,
};
use crate::types::AccountId;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Wire magic, first 6 bytes of every frame.
pub const KEYGUARD_MAGIC: &[u8; 6] = b"SHCKG1";
/// Wire protocol version.
pub const KEYGUARD_WIRE_VERSION: u8 = 1;
/// Fixed request frame length in bytes. Frames are fixed-size on
/// purpose: no length prefix to lie about, no partial-frame signing.
pub const KEYGUARD_REQUEST_LEN: usize = 6 + 1 + 1 + 1 + 1 + 32 + 32 + 32 + 8 + 8 + 8 + 32 + 32;
/// Fixed response frame length in bytes.
pub const KEYGUARD_RESPONSE_LEN: usize = 6 + 1 + 1 + 1 + 1 + 2 + 32 + 32 + 32 + 64;
/// Hard ceiling on `expiry_slot - slot` a policy may allow
/// (one epoch of slots); a signature valid arbitrarily far into the
/// future is a pre-signed blank cheque.
pub const MAX_SLOT_WINDOW: u64 = 432_000;
/// Hard ceiling on the slot any request may name, including the
/// first request a fresh keyguard ever signs. The per-request jump
/// cap alone cannot stop a first request at `u64::MAX`, which
/// would lock the validator out forever (every real slot is then
/// a rollback). 2^32 slots is decades of 400 ms slots.
pub const MAX_SIGNABLE_SLOT: u64 = MAX_BOUND_SLOT;
/// Hard ceiling on requests served on one connection before the
/// server closes it; bounds a stuck or hostile peer's hold on the
/// single-threaded serve loop.
pub const MAX_REQUESTS_PER_CONNECTION: usize = 10_000;
/// Default client/server socket timeout.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);

const KIND_HELLO: u8 = 1;
const KIND_SIGN: u8 = 2;
const STATUS_OK: u8 = 0;
const STATUS_REFUSED: u8 = 1;

fn purpose_code(purpose: KeyPurpose) -> u8 {
    match purpose {
        KeyPurpose::Identity => 1,
        KeyPurpose::Vote => 2,
        KeyPurpose::Withdraw => 3,
        KeyPurpose::StakeStaker => 4,
        KeyPurpose::StakeWithdrawer => 5,
        KeyPurpose::Work => 6,
    }
}

fn purpose_from_code(code: u8) -> Option<KeyPurpose> {
    match code {
        1 => Some(KeyPurpose::Identity),
        2 => Some(KeyPurpose::Vote),
        3 => Some(KeyPurpose::Withdraw),
        4 => Some(KeyPurpose::StakeStaker),
        5 => Some(KeyPurpose::StakeWithdrawer),
        6 => Some(KeyPurpose::Work),
        _ => None,
    }
}

/// Why the keyguard refused, or why a client call failed. Every
/// variant is fail-closed: no signature was produced or accepted.
/// Messages never contain secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyguardError {
    /// Purpose other than identity/vote (withdraw, stake, work), or
    /// a purpose this keyguard does not hold. Cold-key refusal.
    PurposeRefused { purpose: KeyPurpose },
    /// Genesis hash is zero or not the policy genesis.
    GenesisMismatch,
    /// Validator field is zero or not the policy validator identity.
    ValidatorMismatch,
    /// Subject account wrong for the purpose (vote requests must
    /// name the policy vote account; identity requests the validator).
    SubjectMismatch,
    /// Block/subject hash is all zero: it commits to nothing.
    ZeroBlockHash,
    /// `expiry_slot < slot`, or the window exceeds policy.
    InvalidSlotWindow { slot: u64, expiry_slot: u64 },
    /// Digest does not equal the digest recomputed from the declared
    /// fields: an opaque-hash signing attempt.
    DigestMismatch,
    /// Different block hash at an already-signed slot.
    DoubleSignRefused { purpose: KeyPurpose, slot: u64 },
    /// Slot below the last signed slot for this purpose.
    SlotRollback { last_slot: u64, supplied_slot: u64 },
    /// Slot jump above the policy cap.
    SlotJumpTooLarge { last_slot: u64, supplied_slot: u64 },
    /// Nonce not strictly increasing, or jump above the policy cap.
    NonceRefused {
        last_nonce: u64,
        supplied_nonce: u64,
    },
    /// Policy or key set invalid at server construction.
    InvalidPolicy,
    /// State file missing where existing state was required, already
    /// present where fresh initialization was requested, corrupt,
    /// truncated, checksummed-wrong, or bound to a different
    /// genesis/validator/key set. Startup refuses; state is never
    /// silently reset.
    StateUnavailable,
    /// Persisting new state failed; the signature was withheld and
    /// in-memory state did not advance.
    StatePersistFailed,
    /// Transport failure, timeout, malformed frame, or a response
    /// that does not match the request (wrong key/purpose/chain or a
    /// signature that does not verify). The client is poisoned after
    /// this and must reconnect; it never retries on a desynced stream.
    ChannelUnavailable,
    /// Keypair file failed the permission/binding checks, was
    /// malformed, or its public half did not match the derived or
    /// expected public key. Contents are never echoed.
    KeyFileRefused,
}

impl KeyguardError {
    /// Stable wire code. Codes are part of the protocol; never reuse.
    pub fn code(self) -> u16 {
        match self {
            KeyguardError::PurposeRefused { .. } => 1,
            KeyguardError::GenesisMismatch => 2,
            KeyguardError::ValidatorMismatch => 3,
            KeyguardError::SubjectMismatch => 4,
            KeyguardError::ZeroBlockHash => 5,
            KeyguardError::InvalidSlotWindow { .. } => 6,
            KeyguardError::DigestMismatch => 7,
            KeyguardError::DoubleSignRefused { .. } => 8,
            KeyguardError::SlotRollback { .. } => 9,
            KeyguardError::SlotJumpTooLarge { .. } => 10,
            KeyguardError::NonceRefused { .. } => 11,
            KeyguardError::InvalidPolicy => 12,
            KeyguardError::StateUnavailable => 13,
            KeyguardError::StatePersistFailed => 14,
            KeyguardError::ChannelUnavailable => 15,
            KeyguardError::KeyFileRefused => 16,
        }
    }

    fn from_code(code: u16, purpose: KeyPurpose) -> KeyguardError {
        match code {
            1 => KeyguardError::PurposeRefused { purpose },
            2 => KeyguardError::GenesisMismatch,
            3 => KeyguardError::ValidatorMismatch,
            4 => KeyguardError::SubjectMismatch,
            5 => KeyguardError::ZeroBlockHash,
            6 => KeyguardError::InvalidSlotWindow {
                slot: 0,
                expiry_slot: 0,
            },
            7 => KeyguardError::DigestMismatch,
            8 => KeyguardError::DoubleSignRefused { purpose, slot: 0 },
            9 => KeyguardError::SlotRollback {
                last_slot: 0,
                supplied_slot: 0,
            },
            10 => KeyguardError::SlotJumpTooLarge {
                last_slot: 0,
                supplied_slot: 0,
            },
            11 => KeyguardError::NonceRefused {
                last_nonce: 0,
                supplied_nonce: 0,
            },
            12 => KeyguardError::InvalidPolicy,
            13 => KeyguardError::StateUnavailable,
            14 => KeyguardError::StatePersistFailed,
            16 => KeyguardError::KeyFileRefused,
            // Unknown codes, including a future server's, fail closed
            // as channel errors rather than being guessed at.
            _ => KeyguardError::ChannelUnavailable,
        }
    }
}

impl fmt::Display for KeyguardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyguardError::PurposeRefused { purpose } => write!(
                f,
                "keyguard refuses purpose {purpose}: only identity and vote keys live here"
            ),
            KeyguardError::GenesisMismatch => {
                write!(f, "genesis hash does not match keyguard policy")
            }
            KeyguardError::ValidatorMismatch => {
                write!(f, "validator does not match keyguard policy")
            }
            KeyguardError::SubjectMismatch => {
                write!(
                    f,
                    "subject account does not match keyguard policy for this purpose"
                )
            }
            KeyguardError::ZeroBlockHash => write!(f, "block hash is all zero"),
            KeyguardError::InvalidSlotWindow { slot, expiry_slot } => {
                write!(f, "invalid slot window: slot {slot}, expiry {expiry_slot}")
            }
            KeyguardError::DigestMismatch => write!(
                f,
                "digest does not match declared fields; opaque-hash signing refused"
            ),
            KeyguardError::DoubleSignRefused { purpose, slot } => write!(
                f,
                "double-sign refused: {purpose} already signed a different block at slot {slot}"
            ),
            KeyguardError::SlotRollback {
                last_slot,
                supplied_slot,
            } => write!(
                f,
                "slot rollback refused: last signed {last_slot}, supplied {supplied_slot}"
            ),
            KeyguardError::SlotJumpTooLarge {
                last_slot,
                supplied_slot,
            } => write!(
                f,
                "slot jump refused: last signed {last_slot}, supplied {supplied_slot}"
            ),
            KeyguardError::NonceRefused {
                last_nonce,
                supplied_nonce,
            } => write!(
                f,
                "nonce refused: last {last_nonce}, supplied {supplied_nonce}"
            ),
            KeyguardError::InvalidPolicy => write!(f, "invalid keyguard policy or key set"),
            KeyguardError::StateUnavailable => write!(
                f,
                "keyguard state unavailable, corrupt, or bound to another key set; refusing to start"
            ),
            KeyguardError::StatePersistFailed => {
                write!(f, "keyguard state persist failed; signature withheld")
            }
            KeyguardError::ChannelUnavailable => {
                write!(
                    f,
                    "keyguard channel unavailable or desynchronized; refusing"
                )
            }
            KeyguardError::KeyFileRefused => {
                write!(
                    f,
                    "keypair file refused (permissions, format, or public-key mismatch)"
                )
            }
        }
    }
}

impl std::error::Error for KeyguardError {}

/// Fixed server policy. Set once at keyguard start from operator
/// configuration; requests cannot widen it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyguardPolicy {
    /// The only chain this keyguard signs for.
    pub genesis_hash: [u8; 32],
    /// Validator identity public key. Must equal the identity key.
    pub validator_identity: AccountId,
    /// Vote account the authorized voter votes for.
    pub vote_account: AccountId,
    /// Maximum `expiry_slot - slot` per request (1..=[`MAX_SLOT_WINDOW`]).
    pub max_slot_window: u64,
    /// Maximum slot advance over the last signed slot per request.
    pub max_slot_jump: u64,
    /// Maximum nonce advance over the last nonce per request; also
    /// caps the first nonce.
    pub max_nonce_jump: u64,
}

impl KeyguardPolicy {
    /// Conservative defaults for the jump/window caps: one epoch of
    /// slot window, and jump caps large enough for a validator that
    /// was offline for an epoch but far below lockout-by-`u64::MAX`.
    pub fn new(
        genesis_hash: [u8; 32],
        validator_identity: AccountId,
        vote_account: AccountId,
    ) -> Self {
        Self {
            genesis_hash,
            validator_identity,
            vote_account,
            max_slot_window: MAX_SLOT_WINDOW,
            max_slot_jump: MAX_SLOT_WINDOW,
            max_nonce_jump: 1_000_000,
        }
    }

    fn validate(&self) -> Result<(), KeyguardError> {
        if self.genesis_hash == [0u8; 32]
            || !is_valid_public_key(&self.validator_identity)
            || !is_valid_public_key(&self.vote_account)
            || self.validator_identity == self.vote_account
            || self.max_slot_window == 0
            || self.max_slot_window > MAX_SLOT_WINDOW
            || self.max_slot_jump == 0
            || self.max_slot_jump > MAX_SLOT_WINDOW * 4
            || self.max_nonce_jump == 0
            || self.max_nonce_jump > 100_000_000
        {
            return Err(KeyguardError::InvalidPolicy);
        }
        Ok(())
    }
}

/// One structured signing request. Every field is declared and bound
/// into [`structured_digest`]; there is no free-form message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyguardRequest {
    /// Identity or vote. Anything else is refused.
    pub purpose: KeyPurpose,
    /// Chain the signature is for.
    pub genesis_hash: [u8; 32],
    /// Validator identity the signature is for.
    pub validator: AccountId,
    /// Vote account for vote requests; validator identity for
    /// identity requests.
    pub subject: AccountId,
    /// Slot being voted on / attested.
    pub slot: u64,
    /// Last slot the signature is valid at (`>= slot`, window-capped).
    pub expiry_slot: u64,
    /// Strictly increasing per purpose (exact repeats excepted).
    pub nonce: u64,
    /// Block hash voted on, or subject hash attested by identity.
    /// Must be non-zero.
    pub block_hash: [u8; 32],
    /// Must equal [`structured_digest`] of the fields above.
    pub digest: [u8; 32],
}

impl KeyguardRequest {
    /// Build a request with the digest computed from its fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        purpose: KeyPurpose,
        genesis_hash: [u8; 32],
        validator: AccountId,
        subject: AccountId,
        slot: u64,
        expiry_slot: u64,
        nonce: u64,
        block_hash: [u8; 32],
    ) -> Self {
        let digest = structured_digest(
            purpose,
            &genesis_hash,
            &validator,
            &subject,
            slot,
            expiry_slot,
            nonce,
            &block_hash,
        );
        Self {
            purpose,
            genesis_hash,
            validator,
            subject,
            slot,
            expiry_slot,
            nonce,
            block_hash,
            digest,
        }
    }

    fn bound_context(&self) -> BoundContext {
        BoundContext {
            genesis_hash: self.genesis_hash,
            validator: self.validator,
            slot: self.slot,
            expiry_slot: self.expiry_slot,
            nonce: self.nonce,
        }
    }
}

/// The digest the keyguard signs for a structured request: a
/// domain-separated hash committing to every declared field, so
/// changing any field — purpose, chain, validator, subject, slot,
/// expiry, nonce, block hash — changes the digest and invalidates a
/// signature made for the original fields.
#[allow(clippy::too_many_arguments)]
pub fn structured_digest(
    purpose: KeyPurpose,
    genesis_hash: &[u8; 32],
    validator: &AccountId,
    subject: &AccountId,
    slot: u64,
    expiry_slot: u64,
    nonce: u64,
    block_hash: &[u8; 32],
) -> [u8; 32] {
    hash_domain(
        b"shc-keyguard-structured-v1",
        &[
            &[purpose_code(purpose)],
            genesis_hash,
            validator,
            subject,
            &slot.to_le_bytes(),
            &expiry_slot.to_le_bytes(),
            &nonce.to_le_bytes(),
            block_hash,
        ],
    )
}

/// Verify a keyguard signature for `request` under `public_key`:
/// the request's digest must match its declared fields, and the
/// signature must verify over the purpose/genesis/validator/slot/
/// expiry/nonce-bound frame for that digest. Use
/// [`verify_keyguard_signature_at_slot`] when a current slot is known.
pub fn verify_keyguard_signature(
    public_key: &AccountId,
    request: &KeyguardRequest,
    signature: &[u8; 64],
) -> bool {
    matches!(request.purpose, KeyPurpose::Identity | KeyPurpose::Vote)
        // Mirror the server's shape policy at verification time: a
        // zero block hash commits to nothing and a zero subject
        // names no account, so even a signature minted by a key
        // holder outside this server must not verify for them.
        && request.block_hash != [0u8; 32]
        && request.subject != [0u8; 32]
        && request.digest
            == structured_digest(
                request.purpose,
                &request.genesis_hash,
                &request.validator,
                &request.subject,
                request.slot,
                request.expiry_slot,
                request.nonce,
                &request.block_hash,
            )
        && verify_purpose_signature_bound(
            public_key,
            request.purpose,
            &request.digest,
            &request.genesis_hash,
            &request.validator,
            request.slot,
            request.expiry_slot,
            request.nonce,
            signature,
        )
}

/// [`verify_keyguard_signature`] plus `current_slot` inside
/// `[slot, expiry_slot]`. Prefer this; the plain verifier accepts an
/// expired signature because it never sees the current slot.
pub fn verify_keyguard_signature_at_slot(
    public_key: &AccountId,
    request: &KeyguardRequest,
    current_slot: u64,
    signature: &[u8; 64],
) -> bool {
    request.slot <= current_slot
        && current_slot <= request.expiry_slot
        && verify_keyguard_signature(public_key, request, signature)
}

/// Last signed request for one purpose: the double-sign memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastSigned {
    pub slot: u64,
    pub expiry_slot: u64,
    pub nonce: u64,
    pub block_hash: [u8; 32],
    pub digest: [u8; 32],
}

/// Durable keyguard state. Bound to one genesis/validator/key set;
/// a state file from another key set is refused at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyguardState {
    pub genesis_hash: [u8; 32],
    pub validator_identity: AccountId,
    pub identity_public_key: AccountId,
    pub vote_public_key: AccountId,
    pub vote_account: AccountId,
    pub last_identity: Option<LastSigned>,
    pub last_vote: Option<LastSigned>,
}

impl KeyguardState {
    fn fresh(
        policy: &KeyguardPolicy,
        identity_public_key: AccountId,
        vote_public_key: AccountId,
    ) -> Self {
        Self {
            genesis_hash: policy.genesis_hash,
            validator_identity: policy.validator_identity,
            identity_public_key,
            vote_public_key,
            vote_account: policy.vote_account,
            last_identity: None,
            last_vote: None,
        }
    }

    fn binding_matches(
        &self,
        policy: &KeyguardPolicy,
        identity_public_key: &AccountId,
        vote_public_key: &AccountId,
    ) -> bool {
        self.genesis_hash == policy.genesis_hash
            && self.validator_identity == policy.validator_identity
            && self.vote_account == policy.vote_account
            && &self.identity_public_key == identity_public_key
            && &self.vote_public_key == vote_public_key
    }

    fn last(&self, purpose: KeyPurpose) -> Option<LastSigned> {
        match purpose {
            KeyPurpose::Identity => self.last_identity,
            KeyPurpose::Vote => self.last_vote,
            _ => None,
        }
    }

    fn set_last(&mut self, purpose: KeyPurpose, last: LastSigned) {
        match purpose {
            KeyPurpose::Identity => self.last_identity = Some(last),
            KeyPurpose::Vote => self.last_vote = Some(last),
            _ => {}
        }
    }
}

const STATE_MAGIC: &[u8; 8] = b"SHCKGST1";
const STATE_LEN: usize = 8 + 32 * 5 + 2 * (1 + 8 + 8 + 8 + 32 + 32) + 32;

fn encode_last(out: &mut Vec<u8>, last: Option<LastSigned>) {
    match last {
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 8 + 8 + 8 + 32 + 32]);
        }
        Some(last) => {
            out.push(1);
            out.extend_from_slice(&last.slot.to_le_bytes());
            out.extend_from_slice(&last.expiry_slot.to_le_bytes());
            out.extend_from_slice(&last.nonce.to_le_bytes());
            out.extend_from_slice(&last.block_hash);
            out.extend_from_slice(&last.digest);
        }
    }
}

fn encode_state(state: &KeyguardState) -> Vec<u8> {
    let mut out = Vec::with_capacity(STATE_LEN);
    out.extend_from_slice(STATE_MAGIC);
    out.extend_from_slice(&state.genesis_hash);
    out.extend_from_slice(&state.validator_identity);
    out.extend_from_slice(&state.identity_public_key);
    out.extend_from_slice(&state.vote_public_key);
    out.extend_from_slice(&state.vote_account);
    encode_last(&mut out, state.last_identity);
    encode_last(&mut out, state.last_vote);
    let checksum = sha256(&out);
    out.extend_from_slice(&checksum);
    debug_assert_eq!(out.len(), STATE_LEN);
    out
}

/// Invariants every loaded state must satisfy, whatever store it
/// came from: the key relationships the server enforces at
/// construction, and each recorded last-signed entry must be a
/// request this keyguard could actually have signed — slot at or
/// below the ceiling, window within the hard cap, and digest
/// recomputing from the declared fields for that purpose. The
/// state checksum is unkeyed, so a checksummed-but-crafted state
/// (foreign digest, `u64::MAX` slot lockout, forever window) must
/// fail closed here rather than be trusted as double-sign memory.
fn validate_state_invariants(state: &KeyguardState) -> Result<(), KeyguardError> {
    if state.genesis_hash == [0u8; 32]
        || !is_valid_public_key(&state.validator_identity)
        || !is_valid_public_key(&state.identity_public_key)
        || !is_valid_public_key(&state.vote_public_key)
        || !is_valid_public_key(&state.vote_account)
        || state.identity_public_key != state.validator_identity
        || state.vote_public_key == state.validator_identity
        || state.vote_public_key == state.vote_account
        || state.identity_public_key == state.vote_account
    {
        return Err(KeyguardError::StateUnavailable);
    }
    for (purpose, subject, last) in [
        (
            KeyPurpose::Identity,
            state.validator_identity,
            state.last_identity,
        ),
        (KeyPurpose::Vote, state.vote_account, state.last_vote),
    ] {
        if let Some(last) = last
            && (last.slot > MAX_SIGNABLE_SLOT
                || last.expiry_slot < last.slot
                || last.expiry_slot - last.slot > MAX_SLOT_WINDOW
                || last.block_hash == [0u8; 32]
                || last.digest
                    != structured_digest(
                        purpose,
                        &state.genesis_hash,
                        &state.validator_identity,
                        &subject,
                        last.slot,
                        last.expiry_slot,
                        last.nonce,
                        &last.block_hash,
                    ))
        {
            return Err(KeyguardError::StateUnavailable);
        }
    }
    Ok(())
}

fn decode_state(bytes: &[u8]) -> Result<KeyguardState, KeyguardError> {
    if bytes.len() != STATE_LEN || &bytes[..8] != STATE_MAGIC {
        return Err(KeyguardError::StateUnavailable);
    }
    let (body, checksum) = bytes.split_at(STATE_LEN - 32);
    if sha256(body) != checksum {
        return Err(KeyguardError::StateUnavailable);
    }
    let mut off = 8usize;
    let mut take32 = || {
        let mut v = [0u8; 32];
        v.copy_from_slice(&body[off..off + 32]);
        off += 32;
        v
    };
    let genesis_hash = take32();
    let validator_identity = take32();
    let identity_public_key = take32();
    let vote_public_key = take32();
    let vote_account = take32();
    let take_last = |off: &mut usize| -> Result<Option<LastSigned>, KeyguardError> {
        let present = body[*off];
        *off += 1;
        let slot = u64::from_le_bytes(body[*off..*off + 8].try_into().unwrap());
        let expiry_slot = u64::from_le_bytes(body[*off + 8..*off + 16].try_into().unwrap());
        let nonce = u64::from_le_bytes(body[*off + 16..*off + 24].try_into().unwrap());
        let mut block_hash = [0u8; 32];
        block_hash.copy_from_slice(&body[*off + 24..*off + 56]);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&body[*off + 56..*off + 88]);
        *off += 88;
        match present {
            0 => {
                // Absent must be all-zero padding, not smuggled data.
                if slot != 0
                    || expiry_slot != 0
                    || nonce != 0
                    || block_hash != [0u8; 32]
                    || digest != [0u8; 32]
                {
                    return Err(KeyguardError::StateUnavailable);
                }
                Ok(None)
            }
            1 => {
                if expiry_slot < slot || block_hash == [0u8; 32] || digest == [0u8; 32] {
                    return Err(KeyguardError::StateUnavailable);
                }
                Ok(Some(LastSigned {
                    slot,
                    expiry_slot,
                    nonce,
                    block_hash,
                    digest,
                }))
            }
            _ => Err(KeyguardError::StateUnavailable),
        }
    };
    let last_identity = take_last(&mut off)?;
    let last_vote = take_last(&mut off)?;
    if off != body.len() {
        return Err(KeyguardError::StateUnavailable);
    }
    let state = KeyguardState {
        genesis_hash,
        validator_identity,
        identity_public_key,
        vote_public_key,
        vote_account,
        last_identity,
        last_vote,
    };
    validate_state_invariants(&state)?;
    Ok(state)
}

/// Where double-sign state lives. The server persists through this
/// trait **before computing** each signature; a store that cannot
/// make the write durable must return an error, and no signature
/// is computed. An error may still have partially applied the
/// write (see the module docs): the server's withheld record
/// covers that case, so a store must never report success for a
/// write that is not durable, but need not guarantee atomicity on
/// the error path.
pub trait KeyguardStateStore {
    /// Load state at startup. `fresh` is the empty state for this
    /// key set, to be used only when the store's initialization mode
    /// explicitly allows starting empty.
    fn load(&mut self, fresh: KeyguardState) -> Result<KeyguardState, KeyguardError>;
    /// Durably persist `state`, or return an error. Success must
    /// mean the state survives a crash; error means the server
    /// withholds the signature and keeps a withheld record.
    fn persist(&mut self, state: &KeyguardState) -> Result<(), KeyguardError>;
}

/// In-memory store for tests and fixtures only. **Insecure for
/// production**: a restart loses double-sign memory, which is the
/// exact failure [`FileStateStore`] exists to prevent.
#[derive(Debug, Default)]
pub struct InMemoryStateStore {
    state: Option<KeyguardState>,
}

impl InMemoryStateStore {
    pub const INSECURE_FOR_PRODUCTION: bool = true;
    pub fn new() -> Self {
        Self { state: None }
    }
}

impl KeyguardStateStore for InMemoryStateStore {
    fn load(&mut self, fresh: KeyguardState) -> Result<KeyguardState, KeyguardError> {
        Ok(self.state.unwrap_or(fresh))
    }
    fn persist(&mut self, state: &KeyguardState) -> Result<(), KeyguardError> {
        self.state = Some(*state);
        Ok(())
    }
}

/// How a [`FileStateStore`] may start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateInit {
    /// State file must already exist and decode. A missing file is a
    /// refusal, never a silent reset. This is the production mode.
    RequireExisting,
    /// Create state only if no file exists yet (first-ever start,
    /// operator-explicit). If a file already exists this refuses
    /// rather than overwriting it, so re-running first-start setup
    /// cannot erase double-sign memory.
    InitializeNew,
}

/// File-backed state store: atomic replace, fsync before rename and
/// of the containing directory after, `0600` state file, checksum
/// and key-set binding verified on load. The state directory must
/// not be group/world-writable (checked on load and persist), or
/// another local user could roll the state file back and reopen
/// double-signing.
#[derive(Debug)]
pub struct FileStateStore {
    path: PathBuf,
    init: StateInit,
}

/// Effective uid from `/proc/self/status` (Linux). `None` where
/// unavailable: ownership checks then fail closed rather than
/// skipping (class).
#[cfg(unix)]
fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // real, effective, saved, fs — effective is second.
            return rest.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}

/// Every ancestor above `canonical_dir` must be owned by the
/// effective uid or root and not group/world-writable unless
/// sticky (a sticky directory like `/tmp` still prevents
/// non-owners renaming entries inside it). An ancestor another
/// user owns or can write lets them rename the real state/socket
/// directory away and substitute their own — state rollback
/// (double-sign) or a fake socket — however strict the leaf
/// directory's own mode is.
#[cfg(unix)]
fn check_ancestors(canonical_dir: &Path) -> Result<(), KeyguardError> {
    use std::os::unix::fs::MetadataExt;
    let euid = effective_uid().ok_or(KeyguardError::StateUnavailable)?;
    for ancestor in canonical_dir.ancestors().skip(1) {
        let meta = std::fs::metadata(ancestor).map_err(|_| KeyguardError::StateUnavailable)?;
        let mode = meta.mode();
        if !meta.is_dir()
            || (meta.uid() != euid && meta.uid() != 0)
            || (mode & 0o022 != 0 && mode & 0o1000 == 0)
        {
            return Err(KeyguardError::StateUnavailable);
        }
    }
    Ok(())
}

impl FileStateStore {
    pub fn new(path: impl Into<PathBuf>, init: StateInit) -> Self {
        Self {
            path: path.into(),
            init,
        }
    }

    fn check_dir(&self) -> Result<PathBuf, KeyguardError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let canonical =
            std::fs::canonicalize(&parent).map_err(|_| KeyguardError::StateUnavailable)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta =
                std::fs::metadata(&canonical).map_err(|_| KeyguardError::StateUnavailable)?;
            // The directory must be ours: a mode-clean directory
            // owned by another user still lets that owner replace
            // the state file (rollback = double-sign).
            let euid = effective_uid().ok_or(KeyguardError::StateUnavailable)?;
            if !meta.is_dir() || meta.mode() & 0o022 != 0 || meta.uid() != euid {
                return Err(KeyguardError::StateUnavailable);
            }
            check_ancestors(&canonical)?;
        }
        #[cfg(not(unix))]
        {
            return Err(KeyguardError::StateUnavailable);
        }
        Ok(canonical)
    }

    fn read_existing(&self, dir: &Path) -> Result<Option<KeyguardState>, KeyguardError> {
        // Open through the checked canonical directory, not the
        // configured path: a symlinked parent swapped after
        // check_dir must not redirect the read.
        let file_name = self
            .path
            .file_name()
            .ok_or(KeyguardError::StateUnavailable)?;
        let path = dir.join(file_name);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(KeyguardError::StateUnavailable),
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != STATE_LEN as u64 {
            return Err(KeyguardError::StateUnavailable);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let euid = effective_uid().ok_or(KeyguardError::StateUnavailable)?;
            if meta.mode() & 0o077 != 0 || meta.nlink() > 1 || meta.uid() != euid {
                return Err(KeyguardError::StateUnavailable);
            }
        }
        // Bounded read: the length check above is a snapshot, and a
        // file swapped for a huge one between check and read must
        // not turn startup into an unbounded allocation.
        let mut bytes = Vec::with_capacity(STATE_LEN + 1);
        std::fs::File::open(&path)
            .and_then(|file| file.take(STATE_LEN as u64 + 1).read_to_end(&mut bytes))
            .map_err(|_| KeyguardError::StateUnavailable)?;
        Ok(Some(decode_state(&bytes)?))
    }
}

impl KeyguardStateStore for FileStateStore {
    fn load(&mut self, fresh: KeyguardState) -> Result<KeyguardState, KeyguardError> {
        let dir = self.check_dir()?;
        match (self.init, self.read_existing(&dir)?) {
            (_, Some(state)) if self.init == StateInit::RequireExisting => Ok(state),
            (StateInit::InitializeNew, None) => {
                // Persist the fresh state immediately, so a crash
                // before the first signature still leaves an existing
                // state file for RequireExisting restarts.
                self.persist(&fresh)?;
                Ok(fresh)
            }
            // Missing under RequireExisting, or already-present under
            // InitializeNew: both refuse rather than guess.
            _ => Err(KeyguardError::StateUnavailable),
        }
    }

    fn persist(&mut self, state: &KeyguardState) -> Result<(), KeyguardError> {
        let dir = self
            .check_dir()
            .map_err(|_| KeyguardError::StatePersistFailed)?;
        let file_name = self
            .path
            .file_name()
            .ok_or(KeyguardError::StatePersistFailed)?;
        // Temp file in the same directory (same filesystem, so the
        // rename is atomic), created 0600 and refusing to follow a
        // pre-planted symlink via O_EXCL semantics of create_new.
        // The name carries a per-process counter as well as the
        // pid, and a name collision retries with the next counter
        // (bounded): a stale temp left by a crash, planted files
        // at predictable temp names, or a second store in this
        // process must not make every later persist fail forever.
        static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        // On failure remove only a temp file this call created: if
        // create_new refused because a file already sits at the
        // temp name, that file is not ours to delete.
        let (tmp, mut tmp_file) = {
            let mut opened = None;
            for _ in 0..128 {
                let candidate = dir.join(format!(
                    ".{}.tmp-{}-{}",
                    file_name.to_string_lossy(),
                    std::process::id(),
                    TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                ));
                match opts.open(&candidate) {
                    Ok(file) => {
                        opened = Some((candidate, file));
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(_) => return Err(KeyguardError::StatePersistFailed),
                }
            }
            opened.ok_or(KeyguardError::StatePersistFailed)?
        };
        if tmp_file
            .write_all(&encode_state(state))
            .and_then(|_| tmp_file.sync_all())
            .is_err()
        {
            drop(tmp_file);
            let _ = std::fs::remove_file(&tmp);
            return Err(KeyguardError::StatePersistFailed);
        }
        drop(tmp_file);
        let target = dir.join(file_name);
        if std::fs::rename(&tmp, &target).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(KeyguardError::StatePersistFailed);
        }
        // Directory fsync makes the rename itself durable; without
        // it a power loss could resurrect the previous state file.
        match std::fs::File::open(&dir).and_then(|d| d.sync_all()) {
            Ok(()) => Ok(()),
            Err(_) => Err(KeyguardError::StatePersistFailed),
        }
    }
}

/// Cumulative server counters. Counts only — no digests, no secrets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyguardCounts {
    pub approved: u64,
    /// Exact repeats answered idempotently from persisted state.
    pub approved_idempotent_repeat: u64,
    pub refused: u64,
    pub refused_double_sign: u64,
    pub refused_purpose: u64,
    pub persist_failures: u64,
}

/// The keyguard server. Holds the identity and authorized-voter
/// seeds — this type must only exist in the isolated keyguard
/// process, never in the validator process. Seeds are write-only:
/// no accessor, redacted `Debug`, not `Clone`, best-effort zeroized
/// on drop (this crate forbids `unsafe`, so no volatile guarantee).
pub struct KeyguardServer<S: KeyguardStateStore> {
    policy: KeyguardPolicy,
    identity_seed: [u8; 32],
    vote_seed: [u8; 32],
    identity_public_key: AccountId,
    vote_public_key: AccountId,
    /// Last state known durable in the store.
    state: KeyguardState,
    /// Withheld records: requests whose persist failed, so no
    /// signature was computed, but whose record may already be
    /// partially applied in the store. They block conflicting
    /// requests exactly like durable records until an exact repeat
    /// re-persists or a later record for the purpose persists.
    pending_identity: Option<LastSigned>,
    pending_vote: Option<LastSigned>,
    store: S,
    counts: KeyguardCounts,
}

impl<S: KeyguardStateStore> KeyguardServer<S> {
    /// Construct from policy, the two hot-key seeds, and a state
    /// store. Refuses an invalid policy, zero seeds, an identity key
    /// that is not the validator identity, a voter key equal to the
    /// identity or vote account, and state that is unavailable,
    /// corrupt, or bound to another genesis/validator/key set.
    pub fn new(
        policy: KeyguardPolicy,
        mut identity_seed: [u8; 32],
        mut vote_seed: [u8; 32],
        mut store: S,
    ) -> Result<Self, KeyguardError> {
        // Every refusal path zeroizes the seed copies this call
        // owns (best-effort, as in Drop): a rejected construction
        // must not leave hot-key material sitting in a dead stack
        // frame for a later core dump to find.
        let scrub = |identity_seed: &mut [u8; 32], vote_seed: &mut [u8; 32]| {
            identity_seed.fill(0);
            vote_seed.fill(0);
            std::hint::black_box(&*identity_seed);
            std::hint::black_box(&*vote_seed);
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        };
        if let Err(error) = policy.validate() {
            scrub(&mut identity_seed, &mut vote_seed);
            return Err(error);
        }
        if identity_seed == [0u8; 32] || vote_seed == [0u8; 32] {
            scrub(&mut identity_seed, &mut vote_seed);
            return Err(KeyguardError::InvalidPolicy);
        }
        let identity_public_key = sign_message(&identity_seed, b"").1;
        let vote_public_key = sign_message(&vote_seed, b"").1;
        if identity_public_key != policy.validator_identity
            || vote_public_key == policy.validator_identity
            || vote_public_key == policy.vote_account
            || identity_public_key == policy.vote_account
        {
            scrub(&mut identity_seed, &mut vote_seed);
            return Err(KeyguardError::InvalidPolicy);
        }
        let fresh = KeyguardState::fresh(&policy, identity_public_key, vote_public_key);
        let state = match store.load(fresh) {
            Ok(state) => state,
            Err(error) => {
                scrub(&mut identity_seed, &mut vote_seed);
                return Err(error);
            }
        };
        if !state.binding_matches(&policy, &identity_public_key, &vote_public_key) {
            scrub(&mut identity_seed, &mut vote_seed);
            return Err(KeyguardError::StateUnavailable);
        }
        // Whatever the store, loaded memory must be memory this
        // keyguard could have written (see validate_state_invariants).
        if let Err(error) = validate_state_invariants(&state) {
            scrub(&mut identity_seed, &mut vote_seed);
            return Err(error);
        }
        Ok(Self {
            policy,
            identity_seed,
            vote_seed,
            identity_public_key,
            vote_public_key,
            state,
            pending_identity: None,
            pending_vote: None,
            store,
            counts: KeyguardCounts::default(),
        })
    }

    pub fn policy(&self) -> &KeyguardPolicy {
        &self.policy
    }

    pub fn identity_public_key(&self) -> AccountId {
        self.identity_public_key
    }

    pub fn vote_public_key(&self) -> AccountId {
        self.vote_public_key
    }

    /// Public metadata for one held key, or `None` for a purpose
    /// this keyguard does not hold (including withdraw).
    pub fn metadata(&self, purpose: KeyPurpose) -> Option<KeyMetadata> {
        let public_key = match purpose {
            KeyPurpose::Identity => self.identity_public_key,
            KeyPurpose::Vote => self.vote_public_key,
            _ => return None,
        };
        Some(KeyMetadata {
            public_key,
            purpose,
            isolation: IsolationLevel::IsolatedExternal,
        })
    }

    pub fn counts(&self) -> KeyguardCounts {
        self.counts
    }

    /// Current durable double-sign state (public material only).
    /// A withheld record from a failed persist is not in here; see
    /// [`Self::pending_record`].
    pub fn state(&self) -> KeyguardState {
        self.state
    }

    /// Withheld record for `purpose`: a request whose persist
    /// failed, so no signature was computed, but which still
    /// blocks conflicting requests because the store may have
    /// partially applied it. `None` for purposes this keyguard
    /// does not hold, and when no persist is outstanding.
    pub fn pending_record(&self, purpose: KeyPurpose) -> Option<LastSigned> {
        match purpose {
            KeyPurpose::Identity => self.pending_identity,
            KeyPurpose::Vote => self.pending_vote,
            _ => None,
        }
    }

    fn set_pending(&mut self, purpose: KeyPurpose, pending: Option<LastSigned>) {
        match purpose {
            KeyPurpose::Identity => self.pending_identity = pending,
            KeyPurpose::Vote => self.pending_vote = pending,
            _ => {}
        }
    }

    /// State to persist for `record`, with every withheld record
    /// merged in. A withheld record may already be partially
    /// applied in the store; persisting a state built only from
    /// the durable state plus the current purpose would overwrite
    /// (clobber) the *other* purpose's withheld record on disk,
    /// and a restart after that successful persist would lose its
    /// double-sign memory entirely. Merging makes the withheld
    /// record durable instead, so a successful persist clears
    /// both pendings: everything they blocked is now in `state`.
    fn state_with_withheld(&self, purpose: KeyPurpose, record: LastSigned) -> KeyguardState {
        let mut next_state = self.state;
        if let Some(pending) = self.pending_identity {
            next_state.set_last(KeyPurpose::Identity, pending);
        }
        if let Some(pending) = self.pending_vote {
            next_state.set_last(KeyPurpose::Vote, pending);
        }
        next_state.set_last(purpose, record);
        next_state
    }

    fn clear_pending(&mut self) {
        self.pending_identity = None;
        self.pending_vote = None;
    }

    fn refuse<T>(&mut self, error: KeyguardError) -> Result<T, KeyguardError> {
        self.counts.refused = self.counts.refused.saturating_add(1);
        match error {
            KeyguardError::DoubleSignRefused { .. } | KeyguardError::SlotRollback { .. } => {
                self.counts.refused_double_sign = self.counts.refused_double_sign.saturating_add(1);
            }
            KeyguardError::PurposeRefused { .. } => {
                self.counts.refused_purpose = self.counts.refused_purpose.saturating_add(1);
            }
            KeyguardError::StatePersistFailed => {
                self.counts.persist_failures = self.counts.persist_failures.saturating_add(1);
            }
            _ => {}
        }
        Err(error)
    }

    /// Validate and sign one structured request, or refuse. This is
    /// the whole policy in one place; the wire layer calls it and
    /// adds no decisions of its own.
    pub fn handle_request(&mut self, request: &KeyguardRequest) -> Result<[u8; 64], KeyguardError> {
        match self.try_handle(request) {
            Ok((signature, idempotent)) => {
                self.counts.approved = self.counts.approved.saturating_add(1);
                if idempotent {
                    self.counts.approved_idempotent_repeat =
                        self.counts.approved_idempotent_repeat.saturating_add(1);
                }
                Ok(signature)
            }
            Err(error) => self.refuse(error),
        }
    }

    fn try_handle(&mut self, request: &KeyguardRequest) -> Result<([u8; 64], bool), KeyguardError> {
        // Cold purposes are refused before any other check: this
        // process holds no withdraw/stake/work key to sign with.
        if !matches!(request.purpose, KeyPurpose::Identity | KeyPurpose::Vote) {
            return Err(KeyguardError::PurposeRefused {
                purpose: request.purpose,
            });
        }
        if request.genesis_hash != self.policy.genesis_hash {
            return Err(KeyguardError::GenesisMismatch);
        }
        if request.validator != self.policy.validator_identity {
            return Err(KeyguardError::ValidatorMismatch);
        }
        let expected_subject = match request.purpose {
            KeyPurpose::Vote => self.policy.vote_account,
            _ => self.policy.validator_identity,
        };
        if request.subject != expected_subject {
            return Err(KeyguardError::SubjectMismatch);
        }
        if request.block_hash == [0u8; 32] {
            return Err(KeyguardError::ZeroBlockHash);
        }
        if request.expiry_slot < request.slot
            || request.expiry_slot - request.slot > self.policy.max_slot_window
        {
            return Err(KeyguardError::InvalidSlotWindow {
                slot: request.slot,
                expiry_slot: request.expiry_slot,
            });
        }
        let expected_digest = structured_digest(
            request.purpose,
            &request.genesis_hash,
            &request.validator,
            &request.subject,
            request.slot,
            request.expiry_slot,
            request.nonce,
            &request.block_hash,
        );
        if request.digest != expected_digest {
            return Err(KeyguardError::DigestMismatch);
        }

        // Effective memory: a withheld record from a failed persist
        // blocks conflicting requests exactly like a durable one,
        // because the store may have partially applied it.
        let pending = self.pending_record(request.purpose);
        let last = pending.or_else(|| self.state.last(request.purpose));
        // Absolute slot ceiling, including the first request ever:
        // the jump cap below has no last slot to measure from.
        if request.slot > MAX_SIGNABLE_SLOT {
            return Err(KeyguardError::SlotJumpTooLarge {
                last_slot: last.map(|last| last.slot).unwrap_or(0),
                supplied_slot: request.slot,
            });
        }
        let record = LastSigned {
            slot: request.slot,
            expiry_slot: request.expiry_slot,
            nonce: request.nonce,
            block_hash: request.block_hash,
            digest: request.digest,
        };
        if let Some(last) = last {
            if last == record {
                if pending.is_none() {
                    // Exact repeat of the last signed request: its
                    // record was persisted before that signature
                    // was computed, so answering again cannot
                    // create a conflicting signature.
                    return Ok((self.sign(request), true));
                }
                // Exact repeat of a withheld record: the record
                // must be durable before the first signature for
                // it is computed, so re-persist first. On failure
                // the withheld record stays and nothing is signed.
                let next_state = self.state_with_withheld(request.purpose, record);
                self.store
                    .persist(&next_state)
                    .map_err(|_| KeyguardError::StatePersistFailed)?;
                self.state = next_state;
                self.clear_pending();
                return Ok((self.sign(request), false));
            }
            if request.slot < last.slot {
                return Err(KeyguardError::SlotRollback {
                    last_slot: last.slot,
                    supplied_slot: request.slot,
                });
            }
            if request.slot == last.slot && request.block_hash != last.block_hash {
                return Err(KeyguardError::DoubleSignRefused {
                    purpose: request.purpose,
                    slot: request.slot,
                });
            }
            if request.slot - last.slot > self.policy.max_slot_jump {
                return Err(KeyguardError::SlotJumpTooLarge {
                    last_slot: last.slot,
                    supplied_slot: request.slot,
                });
            }
            if request.nonce <= last.nonce
                || request.nonce - last.nonce > self.policy.max_nonce_jump
            {
                return Err(KeyguardError::NonceRefused {
                    last_nonce: last.nonce,
                    supplied_nonce: request.nonce,
                });
            }
        } else if request.nonce > self.policy.max_nonce_jump {
            return Err(KeyguardError::NonceRefused {
                last_nonce: 0,
                supplied_nonce: request.nonce,
            });
        }

        // Record-before-sign: the new double-sign state must be
        // durable before the signature is even computed, so no
        // crash, core dump, or partial persist can leave a usable
        // signature whose record was never written. On failure no
        // signature exists, durable state does not advance, and
        // the request becomes a withheld record (above) because
        // the store may have partially applied the write.
        let next_state = self.state_with_withheld(request.purpose, record);
        if self.store.persist(&next_state).is_err() {
            self.set_pending(request.purpose, Some(record));
            return Err(KeyguardError::StatePersistFailed);
        }
        self.state = next_state;
        self.clear_pending();
        Ok((self.sign(request), false))
    }

    fn sign(&self, request: &KeyguardRequest) -> [u8; 64] {
        let seed = match request.purpose {
            KeyPurpose::Vote => &self.vote_seed,
            // try_handle refuses every purpose but identity/vote
            // before signing; identity is the only other case.
            _ => &self.identity_seed,
        };
        let context = request.bound_context();
        let message = signing_message_bound(
            request.purpose,
            &request.digest,
            &context.genesis_hash,
            &context.validator,
            context.slot,
            context.expiry_slot,
            context.nonce,
        );
        sign_message(seed, &message).0
    }
}

impl<S: KeyguardStateStore> fmt::Debug for KeyguardServer<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyguardServer")
            .field("policy", &self.policy)
            .field("identity_public_key", &self.identity_public_key)
            .field("vote_public_key", &self.vote_public_key)
            .field("identity_seed", &"<redacted>")
            .field("vote_seed", &"<redacted>")
            .field("counts", &self.counts)
            .finish()
    }
}

impl<S: KeyguardStateStore> Drop for KeyguardServer<S> {
    fn drop(&mut self) {
        self.identity_seed.fill(0);
        self.vote_seed.fill(0);
        std::hint::black_box(&self.identity_seed);
        std::hint::black_box(&self.vote_seed);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

// ---- Wire protocol -------------------------------------------------
//
// Fixed-size frames, little-endian integers, no length prefixes.
//
// Request (KEYGUARD_REQUEST_LEN):
//   magic[6] version[1] kind[1] purpose[1] reserved[1]
//   genesis[32] validator[32] subject[32]
//   slot[8] expiry_slot[8] nonce[8] block_hash[32] digest[32]
// Response (KEYGUARD_RESPONSE_LEN):
//   magic[6] version[1] status[1] purpose[1] reserved[1] error_code[2]
//   public_key[32] genesis[32] validator[32] signature[64]
//
// Reserved bytes must be zero; a non-zero reserved byte is a
// protocol violation and the connection is closed after refusal.

fn encode_request(kind: u8, request: &KeyguardRequest) -> [u8; KEYGUARD_REQUEST_LEN] {
    let mut out = [0u8; KEYGUARD_REQUEST_LEN];
    out[..6].copy_from_slice(KEYGUARD_MAGIC);
    out[6] = KEYGUARD_WIRE_VERSION;
    out[7] = kind;
    out[8] = purpose_code(request.purpose);
    out[10..42].copy_from_slice(&request.genesis_hash);
    out[42..74].copy_from_slice(&request.validator);
    out[74..106].copy_from_slice(&request.subject);
    out[106..114].copy_from_slice(&request.slot.to_le_bytes());
    out[114..122].copy_from_slice(&request.expiry_slot.to_le_bytes());
    out[122..130].copy_from_slice(&request.nonce.to_le_bytes());
    out[130..162].copy_from_slice(&request.block_hash);
    out[162..194].copy_from_slice(&request.digest);
    out
}

fn decode_request(
    frame: &[u8; KEYGUARD_REQUEST_LEN],
) -> Result<(u8, KeyguardRequest), KeyguardError> {
    if &frame[..6] != KEYGUARD_MAGIC
        || frame[6] != KEYGUARD_WIRE_VERSION
        || frame[9] != 0
        || !matches!(frame[7], KIND_HELLO | KIND_SIGN)
    {
        return Err(KeyguardError::ChannelUnavailable);
    }
    let purpose = purpose_from_code(frame[8]).ok_or(KeyguardError::ChannelUnavailable)?;
    let take32 = |off: usize| {
        let mut v = [0u8; 32];
        v.copy_from_slice(&frame[off..off + 32]);
        v
    };
    let take64 = |off: usize| u64::from_le_bytes(frame[off..off + 8].try_into().unwrap());
    Ok((
        frame[7],
        KeyguardRequest {
            purpose,
            genesis_hash: take32(10),
            validator: take32(42),
            subject: take32(74),
            slot: take64(106),
            expiry_slot: take64(114),
            nonce: take64(122),
            block_hash: take32(130),
            digest: take32(162),
        },
    ))
}

struct WireResponse {
    ok: bool,
    purpose: KeyPurpose,
    error_code: u16,
    public_key: AccountId,
    genesis_hash: [u8; 32],
    validator: AccountId,
    signature: [u8; 64],
}

fn encode_response(response: &WireResponse) -> [u8; KEYGUARD_RESPONSE_LEN] {
    let mut out = [0u8; KEYGUARD_RESPONSE_LEN];
    out[..6].copy_from_slice(KEYGUARD_MAGIC);
    out[6] = KEYGUARD_WIRE_VERSION;
    out[7] = if response.ok {
        STATUS_OK
    } else {
        STATUS_REFUSED
    };
    out[8] = purpose_code(response.purpose);
    out[10..12].copy_from_slice(&response.error_code.to_le_bytes());
    out[12..44].copy_from_slice(&response.public_key);
    out[44..76].copy_from_slice(&response.genesis_hash);
    out[76..108].copy_from_slice(&response.validator);
    out[108..172].copy_from_slice(&response.signature);
    out
}

fn decode_response(frame: &[u8; KEYGUARD_RESPONSE_LEN]) -> Result<WireResponse, KeyguardError> {
    if &frame[..6] != KEYGUARD_MAGIC
        || frame[6] != KEYGUARD_WIRE_VERSION
        || frame[9] != 0
        || !matches!(frame[7], STATUS_OK | STATUS_REFUSED)
    {
        return Err(KeyguardError::ChannelUnavailable);
    }
    let purpose = purpose_from_code(frame[8]).ok_or(KeyguardError::ChannelUnavailable)?;
    let take32 = |off: usize| {
        let mut v = [0u8; 32];
        v.copy_from_slice(&frame[off..off + 32]);
        v
    };
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&frame[108..172]);
    Ok(WireResponse {
        ok: frame[7] == STATUS_OK,
        purpose,
        error_code: u16::from_le_bytes(frame[10..12].try_into().unwrap()),
        public_key: take32(12),
        genesis_hash: take32(44),
        validator: take32(76),
        signature,
    })
}

/// Serve one connection until clean EOF, protocol violation, or the
/// per-connection request cap. Well-formed requests refused by
/// policy get a refusal response and the connection stays open;
/// malformed frames get a refusal (when the purpose byte is at
/// least decodable) and the connection closes, because stream
/// synchronization can no longer be trusted. Returns the number of
/// requests handled. The serve loop is deliberately sequential:
/// concurrent connections would need locking around double-sign
/// state, and vote signing is not a throughput path.
pub fn serve_connection<S: KeyguardStateStore, T: Read + Write>(
    server: &mut KeyguardServer<S>,
    stream: &mut T,
) -> usize {
    let mut handled = 0usize;
    loop {
        if handled >= MAX_REQUESTS_PER_CONNECTION {
            return handled;
        }
        let mut frame = [0u8; KEYGUARD_REQUEST_LEN];
        // Read the first byte separately so clean EOF between frames
        // is distinguishable from a truncated frame.
        match stream.read(&mut frame[..1]) {
            Ok(0) => return handled,
            Ok(_) => {}
            Err(_) => return handled,
        }
        if stream.read_exact(&mut frame[1..]).is_err() {
            return handled;
        }
        handled += 1;
        let (kind, request) = match decode_request(&frame) {
            Ok(decoded) => decoded,
            Err(_) => {
                // Best-effort refusal, then close: desync.
                if let Some(purpose) = purpose_from_code(frame[8]) {
                    let response = WireResponse {
                        ok: false,
                        purpose,
                        error_code: KeyguardError::ChannelUnavailable.code(),
                        public_key: [0u8; 32],
                        genesis_hash: server.policy.genesis_hash,
                        validator: server.policy.validator_identity,
                        signature: [0u8; 64],
                    };
                    let _ = stream.write_all(&encode_response(&response));
                    let _ = stream.flush();
                }
                return handled;
            }
        };
        let response = match kind {
            KIND_HELLO => match server.metadata(request.purpose) {
                Some(metadata) => WireResponse {
                    ok: true,
                    purpose: request.purpose,
                    error_code: 0,
                    public_key: metadata.public_key,
                    genesis_hash: server.policy.genesis_hash,
                    validator: server.policy.validator_identity,
                    signature: [0u8; 64],
                },
                None => {
                    server.counts.refused = server.counts.refused.saturating_add(1);
                    server.counts.refused_purpose = server.counts.refused_purpose.saturating_add(1);
                    WireResponse {
                        ok: false,
                        purpose: request.purpose,
                        error_code: KeyguardError::PurposeRefused {
                            purpose: request.purpose,
                        }
                        .code(),
                        public_key: [0u8; 32],
                        genesis_hash: server.policy.genesis_hash,
                        validator: server.policy.validator_identity,
                        signature: [0u8; 64],
                    }
                }
            },
            _ => {
                let public_key = server
                    .metadata(request.purpose)
                    .map(|m| m.public_key)
                    .unwrap_or([0u8; 32]);
                match server.handle_request(&request) {
                    Ok(signature) => WireResponse {
                        ok: true,
                        purpose: request.purpose,
                        error_code: 0,
                        public_key,
                        genesis_hash: server.policy.genesis_hash,
                        validator: server.policy.validator_identity,
                        signature,
                    },
                    Err(error) => WireResponse {
                        ok: false,
                        purpose: request.purpose,
                        error_code: error.code(),
                        public_key,
                        genesis_hash: server.policy.genesis_hash,
                        validator: server.policy.validator_identity,
                        signature: [0u8; 64],
                    },
                }
            }
        };
        if stream.write_all(&encode_response(&response)).is_err() || stream.flush().is_err() {
            return handled;
        }
    }
}

/// Who may connect to the keyguard socket, enforced through
/// directory and socket permission bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketAccess {
    /// Directory `0700`, socket `0600`: only the keyguard uid.
    /// The validator must run as the same uid, or use
    /// [`SocketAccess::GroupShared`].
    OwnerOnly,
    /// Directory group-traversable with no other-access, socket
    /// `0660`. The operator sets the directory group (setgid
    /// directory) to the validator's group; this crate cannot
    /// `chown`, so group ownership is deployment-verified.
    GroupShared,
}

#[cfg(unix)]
fn check_socket_dir(path: &Path, access: SocketAccess) -> Result<PathBuf, KeyguardError> {
    use std::os::unix::fs::MetadataExt;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(KeyguardError::ChannelUnavailable)?;
    // Refuse a symlinked socket path outright, and canonicalize the
    // directory so symlinked parents cannot hide a world-accessible
    // real directory.
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(KeyguardError::ChannelUnavailable);
    }
    let canonical = std::fs::canonicalize(parent).map_err(|_| KeyguardError::ChannelUnavailable)?;
    let meta = std::fs::metadata(&canonical).map_err(|_| KeyguardError::ChannelUnavailable)?;
    if !meta.is_dir() {
        return Err(KeyguardError::ChannelUnavailable);
    }
    let mode = meta.mode() & 0o7777;
    let ok = match access {
        SocketAccess::OwnerOnly => mode & 0o077 == 0,
        SocketAccess::GroupShared => mode & 0o007 == 0 && mode & 0o010 != 0 && mode & 0o002 == 0,
    };
    // Owner check: a mode-clean directory owned by another
    // user lets that owner replace the socket. OwnerOnly must be
    // the keyguard uid itself; a group-shared directory may be
    // root-provisioned (setgid) for the validator group.
    let euid = effective_uid().ok_or(KeyguardError::ChannelUnavailable)?;
    let owner_ok = match access {
        SocketAccess::OwnerOnly => meta.uid() == euid,
        SocketAccess::GroupShared => meta.uid() == euid || meta.uid() == 0,
    };
    if !ok || !owner_ok {
        return Err(KeyguardError::ChannelUnavailable);
    }
    check_ancestors(&canonical).map_err(|_| KeyguardError::ChannelUnavailable)?;
    Ok(canonical)
}

/// Bind the keyguard Unix socket, refusing an existing path (never
/// unlink-and-steal another process's socket), a symlinked path, or
/// a directory whose permissions exceed `access`. The socket mode is
/// set immediately after bind; the containing directory's
/// permissions cover the brief window before that.
#[cfg(unix)]
pub fn bind_keyguard_unix(
    path: &Path,
    access: SocketAccess,
) -> Result<std::os::unix::net::UnixListener, KeyguardError> {
    use std::os::unix::fs::PermissionsExt;
    let dir = check_socket_dir(path, access)?;
    // Bind through the checked canonical directory, not the
    // configured path, so a symlinked parent swapped after the
    // check cannot redirect the socket into an unchecked place.
    let file_name = path.file_name().ok_or(KeyguardError::ChannelUnavailable)?;
    let bind_path = dir.join(file_name);
    let listener = std::os::unix::net::UnixListener::bind(&bind_path)
        .map_err(|_| KeyguardError::ChannelUnavailable)?;
    let mode = match access {
        SocketAccess::OwnerOnly => 0o600,
        SocketAccess::GroupShared => 0o660,
    };
    std::fs::set_permissions(&bind_path, std::fs::Permissions::from_mode(mode))
        .map_err(|_| KeyguardError::ChannelUnavailable)?;
    Ok(listener)
}

/// Unix stream wrapper enforcing a per-frame read deadline: a
/// whole fixed-size request frame must arrive within the timeout
/// of the read that starts it. A plain per-read socket timeout is
/// not enough — a peer trickling one byte just inside each timeout
/// could hold the sequential serve loop for
/// `KEYGUARD_REQUEST_LEN` timeouts per frame. Frames are
/// fixed-size and the serve loop reads exactly one frame at a
/// time, so counting read bytes identifies frame boundaries.
#[cfg(unix)]
struct FrameDeadlineStream<'a> {
    stream: &'a mut std::os::unix::net::UnixStream,
    timeout: Duration,
    bytes_in_frame: usize,
    deadline: Option<std::time::Instant>,
}

#[cfg(unix)]
impl Read for FrameDeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let now = std::time::Instant::now();
        let deadline = *self.deadline.get_or_insert(now + self.timeout);
        let remaining = deadline
            .checked_duration_since(now)
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
        self.stream.set_read_timeout(Some(remaining))?;
        let read = self.stream.read(buf)?;
        if read == 0 {
            // Clean EOF between frames, or a truncated frame the
            // serve loop will refuse; either way no deadline runs.
            self.bytes_in_frame = 0;
            self.deadline = None;
            return Ok(0);
        }
        self.bytes_in_frame += read;
        if self.bytes_in_frame >= KEYGUARD_REQUEST_LEN {
            self.bytes_in_frame %= KEYGUARD_REQUEST_LEN;
            // A completed frame ends its deadline. Bytes already
            // read into the next frame start that frame's deadline
            // now; no bytes into it means the next read starts it.
            self.deadline =
                (self.bytes_in_frame > 0).then(|| std::time::Instant::now() + self.timeout);
        }
        Ok(read)
    }
}

#[cfg(unix)]
impl Write for FrameDeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Accept and serve connections sequentially until `max_connections`
/// have been served (`None` serves forever). Sequential serving is
/// part of the double-sign argument: requests are totally ordered
/// by this loop. Each connection gets [`DEFAULT_IO_TIMEOUT`] as
/// its per-frame read deadline and write timeout, so a silent or
/// trickling peer cannot hold the loop beyond one timeout.
#[cfg(unix)]
pub fn serve_unix_listener<S: KeyguardStateStore>(
    listener: &std::os::unix::net::UnixListener,
    server: &mut KeyguardServer<S>,
    max_connections: Option<usize>,
) -> usize {
    serve_unix_listener_with_io_timeout(listener, server, max_connections, DEFAULT_IO_TIMEOUT)
}

/// [`serve_unix_listener`] with an operator-chosen per-frame read
/// deadline / write timeout. The timeout must be non-zero and at
/// most [`DEFAULT_IO_TIMEOUT`] — a longer deadline only lengthens
/// how long one peer can hold the sequential loop — otherwise no
/// connection is served at all (fail closed, returns 0).
#[cfg(unix)]
pub fn serve_unix_listener_with_io_timeout<S: KeyguardStateStore>(
    listener: &std::os::unix::net::UnixListener,
    server: &mut KeyguardServer<S>,
    max_connections: Option<usize>,
    io_timeout: Duration,
) -> usize {
    if io_timeout.is_zero() || io_timeout > DEFAULT_IO_TIMEOUT {
        return 0;
    }
    let mut served = 0usize;
    loop {
        if let Some(max) = max_connections
            && served >= max
        {
            return served;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_write_timeout(Some(io_timeout));
                let mut framed = FrameDeadlineStream {
                    stream: &mut stream,
                    timeout: io_timeout,
                    bytes_in_frame: 0,
                    deadline: None,
                };
                serve_connection(server, &mut framed);
                served += 1;
            }
            Err(_) => return served,
        }
    }
}

/// Client configuration: exactly one purpose/key per client, with
/// the expected public key, genesis, validator, and vote account
/// pinned by the operator. The hello handshake and every response
/// are checked against these pins; a keyguard answering for another
/// key or chain is refused, not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyguardClientConfig {
    pub purpose: KeyPurpose,
    pub expected_public_key: AccountId,
    pub genesis_hash: [u8; 32],
    pub validator_identity: AccountId,
    pub vote_account: AccountId,
}

/// Validator-side client. Holds no secret material — only the
/// stream, the pinned configuration, and a poison flag. After any
/// transport or protocol failure the client refuses further requests
/// and must be replaced by a fresh connection; it never retries on a
/// stream whose framing may have desynchronized.
pub struct KeyguardClient<T: Read + Write> {
    stream: T,
    config: KeyguardClientConfig,
    poisoned: bool,
}

impl<T: Read + Write> KeyguardClient<T> {
    /// Wrap an already-connected stream and run the hello handshake:
    /// the server must report exactly the pinned purpose, public
    /// key, genesis, and validator, or construction fails closed.
    pub fn connect(mut stream: T, config: KeyguardClientConfig) -> Result<Self, KeyguardError> {
        // Pin validation mirrors the server's purpose separation,
        // so a mis-pinned client fails here instead of trusting a
        // hello from a key set the server would never construct:
        // the identity key is the validator, the voter key differs
        // from both the validator and the vote account, and the
        // vote account differs from the validator.
        let separation_ok = config.validator_identity != config.vote_account
            && match config.purpose {
                KeyPurpose::Identity => config.expected_public_key == config.validator_identity,
                KeyPurpose::Vote => {
                    config.expected_public_key != config.validator_identity
                        && config.expected_public_key != config.vote_account
                }
                _ => false,
            };
        if !separation_ok
            || !is_valid_public_key(&config.expected_public_key)
            || config.genesis_hash == [0u8; 32]
            || !is_valid_public_key(&config.validator_identity)
            || !is_valid_public_key(&config.vote_account)
        {
            return Err(KeyguardError::InvalidPolicy);
        }
        let hello = KeyguardRequest {
            purpose: config.purpose,
            genesis_hash: [0u8; 32],
            validator: [0u8; 32],
            subject: [0u8; 32],
            slot: 0,
            expiry_slot: 0,
            nonce: 0,
            block_hash: [0u8; 32],
            digest: [0u8; 32],
        };
        let response = Self::round_trip(&mut stream, KIND_HELLO, &hello)?;
        if !response.ok
            || response.error_code != 0
            || response.purpose != config.purpose
            || response.public_key != config.expected_public_key
            || response.genesis_hash != config.genesis_hash
            || response.validator != config.validator_identity
            || response.signature != [0u8; 64]
        {
            return Err(KeyguardError::ChannelUnavailable);
        }
        Ok(Self {
            stream,
            config,
            poisoned: false,
        })
    }

    fn round_trip(
        stream: &mut T,
        kind: u8,
        request: &KeyguardRequest,
    ) -> Result<WireResponse, KeyguardError> {
        stream
            .write_all(&encode_request(kind, request))
            .and_then(|_| stream.flush())
            .map_err(|_| KeyguardError::ChannelUnavailable)?;
        let mut frame = [0u8; KEYGUARD_RESPONSE_LEN];
        stream
            .read_exact(&mut frame)
            .map_err(|_| KeyguardError::ChannelUnavailable)?;
        decode_response(&frame)
    }

    /// Public metadata for the pinned key. Isolation is declared
    /// `IsolatedExternal`; deployment review must establish that the
    /// socket really leads to a separate keyguard process.
    pub fn metadata(&self) -> KeyMetadata {
        KeyMetadata {
            public_key: self.config.expected_public_key,
            purpose: self.config.purpose,
            isolation: IsolationLevel::IsolatedExternal,
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Sign one structured request. The request must match this
    /// client's pinned purpose/genesis/validator/subject; the
    /// response must echo the pinned key/chain/validator and carry
    /// a signature that verifies for the request, or the client
    /// poisons itself and refuses.
    pub fn sign(&mut self, request: &KeyguardRequest) -> Result<[u8; 64], KeyguardError> {
        if self.poisoned {
            return Err(KeyguardError::ChannelUnavailable);
        }
        let expected_subject = match self.config.purpose {
            KeyPurpose::Vote => self.config.vote_account,
            _ => self.config.validator_identity,
        };
        // Caller bug, caught before anything reaches the wire; the
        // stream is still synchronized, so no poisoning. Report the
        // exact mismatch, not a generic subject error an operator
        // would chase in the wrong place.
        if request.purpose != self.config.purpose {
            return Err(KeyguardError::PurposeRefused {
                purpose: request.purpose,
            });
        }
        if request.genesis_hash != self.config.genesis_hash {
            return Err(KeyguardError::GenesisMismatch);
        }
        if request.validator != self.config.validator_identity {
            return Err(KeyguardError::ValidatorMismatch);
        }
        if request.subject != expected_subject {
            return Err(KeyguardError::SubjectMismatch);
        }
        let response = match Self::round_trip(&mut self.stream, KIND_SIGN, request) {
            Ok(response) => response,
            Err(error) => {
                self.poisoned = true;
                return Err(error);
            }
        };
        if response.purpose != self.config.purpose
            || response.public_key != self.config.expected_public_key
            || response.genesis_hash != self.config.genesis_hash
            || response.validator != self.config.validator_identity
        {
            self.poisoned = true;
            return Err(KeyguardError::ChannelUnavailable);
        }
        if !response.ok {
            // A refusal must carry no signature and a known error
            // code. Anything else is a desynchronized or foreign
            // peer: poison rather than guess at its meaning.
            if response.signature != [0u8; 64] || !(1..=16).contains(&response.error_code) {
                self.poisoned = true;
                return Err(KeyguardError::ChannelUnavailable);
            }
            // A policy refusal is a synchronized, well-formed answer.
            return Err(KeyguardError::from_code(
                response.error_code,
                self.config.purpose,
            ));
        }
        if response.error_code != 0
            || !verify_keyguard_signature(
                &self.config.expected_public_key,
                request,
                &response.signature,
            )
        {
            self.poisoned = true;
            return Err(KeyguardError::ChannelUnavailable);
        }
        Ok(response.signature)
    }

    /// Convenience: sign a vote for `block_hash` at `slot`. Only on
    /// a vote-purpose client.
    pub fn sign_vote(
        &mut self,
        block_hash: [u8; 32],
        slot: u64,
        expiry_slot: u64,
        nonce: u64,
    ) -> Result<[u8; 64], KeyguardError> {
        if self.config.purpose != KeyPurpose::Vote {
            return Err(KeyguardError::PurposeRefused {
                purpose: self.config.purpose,
            });
        }
        let request = KeyguardRequest::new(
            KeyPurpose::Vote,
            self.config.genesis_hash,
            self.config.validator_identity,
            self.config.vote_account,
            slot,
            expiry_slot,
            nonce,
            block_hash,
        );
        self.sign(&request)
    }

    /// Convenience: sign an identity attestation over `subject_hash`
    /// at `slot`. Only on an identity-purpose client.
    pub fn sign_identity(
        &mut self,
        subject_hash: [u8; 32],
        slot: u64,
        expiry_slot: u64,
        nonce: u64,
    ) -> Result<[u8; 64], KeyguardError> {
        if self.config.purpose != KeyPurpose::Identity {
            return Err(KeyguardError::PurposeRefused {
                purpose: self.config.purpose,
            });
        }
        let request = KeyguardRequest::new(
            KeyPurpose::Identity,
            self.config.genesis_hash,
            self.config.validator_identity,
            self.config.validator_identity,
            slot,
            expiry_slot,
            nonce,
            subject_hash,
        );
        self.sign(&request)
    }
}

impl<T: Read + Write> fmt::Debug for KeyguardClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyguardClient")
            .field("config", &self.config)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

/// Connect to a keyguard Unix socket: refuses a symlinked path, a
/// non-socket path, or a socket with any other-access permission
/// bits, then runs the pinned hello handshake.
#[cfg(unix)]
pub fn connect_keyguard_unix(
    path: &Path,
    config: KeyguardClientConfig,
) -> Result<KeyguardClient<std::os::unix::net::UnixStream>, KeyguardError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(path).map_err(|_| KeyguardError::ChannelUnavailable)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() || meta.mode() & 0o007 != 0 {
        return Err(KeyguardError::ChannelUnavailable);
    }
    // The containing directory must not let an unrelated user
    // swap the socket between this check and connect: no world
    // write unless sticky (group write is the group-shared
    // deployment model; the group is the validator's own), and
    // ancestors owner-checked as on the server
    // side. The socket's own owner is deliberately not pinned to
    // the client uid — in group-shared deployments it belongs to
    // the keyguard uid; the hello pins + signature verification
    // are what authenticate the peer.
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or(KeyguardError::ChannelUnavailable)?;
    let canonical = std::fs::canonicalize(parent).map_err(|_| KeyguardError::ChannelUnavailable)?;
    let dir_meta = std::fs::metadata(&canonical).map_err(|_| KeyguardError::ChannelUnavailable)?;
    if !dir_meta.is_dir() || (dir_meta.mode() & 0o002 != 0 && dir_meta.mode() & 0o1000 == 0) {
        return Err(KeyguardError::ChannelUnavailable);
    }
    check_ancestors(&canonical).map_err(|_| KeyguardError::ChannelUnavailable)?;
    let stream = std::os::unix::net::UnixStream::connect(path)
        .map_err(|_| KeyguardError::ChannelUnavailable)?;
    stream
        .set_read_timeout(Some(DEFAULT_IO_TIMEOUT))
        .map_err(|_| KeyguardError::ChannelUnavailable)?;
    stream
        .set_write_timeout(Some(DEFAULT_IO_TIMEOUT))
        .map_err(|_| KeyguardError::ChannelUnavailable)?;
    KeyguardClient::connect(stream, config)
}

/// Load a Solana-format keypair file (JSON array of 64 bytes:
/// seed ‖ public key) for the keyguard server process. This is the
/// one place secret file contents are read, and it must only run in
/// the isolated keyguard process — never in the validator.
///
/// Fail-closed checks: the identity-workflow bound file check
/// (`0600`/`0400`, owner, no symlink/hardlink, outside any git
/// worktree, ancestors not replaceable) before and after reading,
/// an 8 KiB size cap, strict JSON-array parsing (exactly 64 decimal
/// bytes, nothing else), the file's public half must equal the
/// public key derived from the seed half, and when
/// `expected_public_key` is given it must match too. Errors never
/// echo file contents.
pub fn load_keypair_seed_file(
    path: &Path,
    expected_public_key: Option<AccountId>,
) -> Result<[u8; 32], KeyguardError> {
    let bound = check_keypair_file_bound(path).map_err(|_| KeyguardError::KeyFileRefused)?;
    if bound.len > 8_192 {
        return Err(KeyguardError::KeyFileRefused);
    }
    // Bounded read: the size check above is a snapshot, and a file
    // swapped for a huge one before the read must not turn key
    // loading into an unbounded allocation (the recheck below
    // then refuses the swap in any case).
    let mut contents = Vec::with_capacity(8_193);
    std::fs::File::open(path)
        .and_then(|file| file.take(8_193).read_to_end(&mut contents))
        .map_err(|_| KeyguardError::KeyFileRefused)?;
    let result = if contents.len() > 8_192 {
        Err(KeyguardError::KeyFileRefused)
    } else {
        parse_keypair_bytes(&contents, expected_public_key)
    };
    contents.fill(0);
    std::hint::black_box(&contents);
    // The file must not have been swapped while we read it.
    bound.recheck().map_err(|_| KeyguardError::KeyFileRefused)?;
    result
}

fn parse_keypair_bytes(
    contents: &[u8],
    expected_public_key: Option<AccountId>,
) -> Result<[u8; 32], KeyguardError> {
    let text = std::str::from_utf8(contents).map_err(|_| KeyguardError::KeyFileRefused)?;
    let inner = text
        .trim()
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .ok_or(KeyguardError::KeyFileRefused)?;
    let mut bytes = [0u8; 64];
    let mut count = 0usize;
    for token in inner.split(',') {
        if count >= 64 {
            return Err(KeyguardError::KeyFileRefused);
        }
        let token = token.trim();
        if token.is_empty()
            || token.len() > 3
            || !token.bytes().all(|b| b.is_ascii_digit())
            || (token.len() > 1 && token.starts_with('0'))
        {
            return Err(KeyguardError::KeyFileRefused);
        }
        let value: u16 = token.parse().map_err(|_| KeyguardError::KeyFileRefused)?;
        if value > 255 {
            return Err(KeyguardError::KeyFileRefused);
        }
        bytes[count] = value as u8;
        count += 1;
    }
    if count != 64 {
        bytes.fill(0);
        return Err(KeyguardError::KeyFileRefused);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes[..32]);
    let derived = sign_message(&seed, b"").1;
    let ok = seed != [0u8; 32]
        && derived == bytes[32..]
        && expected_public_key.is_none_or(|expected| expected == derived);
    bytes.fill(0);
    if !ok {
        seed.fill(0);
        return Err(KeyguardError::KeyFileRefused);
    }
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pubkey(seed: u8) -> AccountId {
        sign_message(&[seed; 32], b"").1
    }

    #[test]
    fn frame_lengths_are_fixed() {
        assert_eq!(KEYGUARD_REQUEST_LEN, 194);
        assert_eq!(KEYGUARD_RESPONSE_LEN, 172);
    }

    #[test]
    fn request_frame_round_trips_and_rejects_tampering() {
        let request = KeyguardRequest::new(
            KeyPurpose::Vote,
            [9u8; 32],
            pubkey(1),
            pubkey(2),
            100,
            200,
            7,
            [3u8; 32],
        );
        let frame = encode_request(KIND_SIGN, &request);
        let (kind, decoded) = decode_request(&frame).unwrap();
        assert_eq!(kind, KIND_SIGN);
        assert_eq!(decoded, request);
        for offset in [0usize, 6, 7, 8, 9] {
            let mut bad = frame;
            bad[offset] ^= 0xFF;
            assert!(decode_request(&bad).is_err(), "offset {offset}");
        }
    }

    #[test]
    fn structured_digest_binds_every_field() {
        let base = KeyguardRequest::new(
            KeyPurpose::Vote,
            [9u8; 32],
            pubkey(1),
            pubkey(2),
            100,
            200,
            7,
            [3u8; 32],
        );
        let variants = [
            KeyguardRequest::new(
                KeyPurpose::Identity,
                [9u8; 32],
                pubkey(1),
                pubkey(2),
                100,
                200,
                7,
                [3u8; 32],
            ),
            KeyguardRequest::new(
                KeyPurpose::Vote,
                [8u8; 32],
                pubkey(1),
                pubkey(2),
                100,
                200,
                7,
                [3u8; 32],
            ),
            KeyguardRequest::new(
                KeyPurpose::Vote,
                [9u8; 32],
                pubkey(4),
                pubkey(2),
                100,
                200,
                7,
                [3u8; 32],
            ),
            KeyguardRequest::new(
                KeyPurpose::Vote,
                [9u8; 32],
                pubkey(1),
                pubkey(4),
                100,
                200,
                7,
                [3u8; 32],
            ),
            KeyguardRequest::new(
                KeyPurpose::Vote,
                [9u8; 32],
                pubkey(1),
                pubkey(2),
                101,
                200,
                7,
                [3u8; 32],
            ),
            KeyguardRequest::new(
                KeyPurpose::Vote,
                [9u8; 32],
                pubkey(1),
                pubkey(2),
                100,
                201,
                7,
                [3u8; 32],
            ),
            KeyguardRequest::new(
                KeyPurpose::Vote,
                [9u8; 32],
                pubkey(1),
                pubkey(2),
                100,
                200,
                8,
                [3u8; 32],
            ),
            KeyguardRequest::new(
                KeyPurpose::Vote,
                [9u8; 32],
                pubkey(1),
                pubkey(2),
                100,
                200,
                7,
                [4u8; 32],
            ),
        ];
        for variant in variants {
            assert_ne!(variant.digest, base.digest);
        }
    }

    #[test]
    fn state_codec_round_trips_and_rejects_corruption() {
        let policy = KeyguardPolicy::new([9u8; 32], pubkey(1), pubkey(2));
        let mut state = KeyguardState::fresh(&policy, pubkey(1), pubkey(3));
        state.last_vote = Some(LastSigned {
            slot: 100,
            expiry_slot: 200,
            nonce: 7,
            block_hash: [3u8; 32],
            digest: structured_digest(
                KeyPurpose::Vote,
                &[9u8; 32],
                &pubkey(1),
                &pubkey(2),
                100,
                200,
                7,
                &[3u8; 32],
            ),
        });
        let encoded = encode_state(&state);
        assert_eq!(encoded.len(), STATE_LEN);
        assert_eq!(decode_state(&encoded).unwrap(), state);
        for offset in [0usize, 20, 100, STATE_LEN - 1] {
            let mut bad = encoded.clone();
            bad[offset] ^= 1;
            assert_eq!(
                decode_state(&bad),
                Err(KeyguardError::StateUnavailable),
                "offset {offset}"
            );
        }
        assert_eq!(
            decode_state(&encoded[..STATE_LEN - 1]),
            Err(KeyguardError::StateUnavailable)
        );
    }

    #[test]
    fn keypair_parser_is_strict() {
        let seed = [5u8; 32];
        let public = sign_message(&seed, b"").1;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&seed);
        bytes.extend_from_slice(&public);
        let json = format!(
            "[{}]",
            bytes
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_eq!(
            parse_keypair_bytes(json.as_bytes(), Some(public)).unwrap(),
            seed
        );
        assert!(parse_keypair_bytes(json.as_bytes(), Some(pubkey(6))).is_err());
        // Trailing garbage, floats, negatives, wrong count, leading zeros.
        for bad in [
            format!("{json} extra"),
            "[1.0]".to_string(),
            "[-1]".to_string(),
            "[01]".to_string(),
            "[256]".to_string(),
            "[]".to_string(),
        ] {
            assert!(parse_keypair_bytes(bad.as_bytes(), None).is_err(), "{bad}");
        }
    }
}
