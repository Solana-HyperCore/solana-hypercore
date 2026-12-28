//! Key isolation / HSM interface model.
//!
//! The validator process should never hold production secret key bytes.
//! It holds only a [`Signer`] boundary: it presents a 32-byte digest and
//! a declared [`KeyPurpose`], and receives signature bytes back. Where
//! the secret actually lives — an HSM, a separate signing process, a
//! remote signer — is behind that boundary and is not this module's
//! concern. This module models the boundary, the purpose separation,
//! and the guardrails around it; it does not implement an HSM client,
//! a wire protocol to one, or any cryptography of its own. Signing and
//! verification reuse [`crate::auth`] (established Ed25519 via
//! `ed25519-dalek`); the only bytes this module constructs are a
//! domain-separation frame around the digest (see [`signing_message`]).
//!
//! # Purpose separation
//!
//! Identity, vote, and withdraw keys are different keys with different
//! blast radii: a compromised hot vote key must not be able to move
//! funds, and the withdraw key should almost never sign. Every signer
//! is bound to exactly one purpose in its [`KeyMetadata`], a request
//! naming a different purpose is rejected before any signing happens,
//! and the purpose is also bound into the signed bytes, so a signature
//! produced for one purpose does not verify for another even if a
//! caller bypasses this API. [`validate_purpose_separation`] rejects a
//! key set that reuses one public key for two purposes or registers
//! two keys for the same purpose.
//!
//! # Guardrails
//!
//! Production callers should wrap any signer in [`GuardedSigner`],
//! which adds, deterministically and without reading a wall clock
//! (callers pass a logical millisecond timestamp):
//!
//! * an audit log of every signing request — approved and rejected —
//!   with cumulative counts and a bounded number of retained entries;
//! * a sliding-window rate limit on approved signatures;
//! * an optional lifetime cap on approved signatures.
//!
//! # What this is not
//!
//! [`InProcessTestSigner`] keeps a secret seed in process memory. It
//! exists for tests and fixtures only and is labelled
//! insecure-for-production in its name, its metadata, and a constant.
//! [`IsolatedSignerStub`] holds no secret and always refuses: it is
//! the placeholder for a real external channel (HSM / separate
//! process) that does not exist yet, and it fails closed rather than
//! falling back to in-process signing. No type in this module exposes
//! secret bytes through any accessor, `Debug`, or serialization —
//! there is deliberately no way to read a seed back out.

use crate::auth::{sign_message, verify_signature};
use crate::types::AccountId;
use std::collections::VecDeque;
use std::fmt;

/// Domain-separation prefix bound into every signed message, so these
/// signatures cannot be replayed as signatures over some other
/// protocol's bytes that happen to end with the same digest.
const DOMAIN: &[u8] = b"shc-key-isolation-v1:";

/// Maximum number of key metadata entries [`validate_purpose_separation`]
/// will check; a validator has a handful of keys, and the bound keeps
/// the pairwise check trivially cheap.
pub const MAX_KEYS: usize = 64;

/// Hard ceiling on retained audit entries (memory bound; each entry
/// is heap state a request flood can force the guard to hold).
pub const MAX_AUDIT_CAPACITY: usize = 65_536;
/// Hard ceiling on approved signatures per rate window (bounds the
/// retained approval-timestamp deque).
pub const MAX_SIGNATURES_PER_WINDOW: u32 = 100_000;
/// Hard ceiling on distinct bound-signing contexts (genesis /
/// validator / purpose triples) whose nonces the guard retains.
/// Without it, requests naming ever-new genesis hashes would grow
/// guard memory without bound; existing contexts keep working.
pub const MAX_BOUND_CONTEXTS: usize = 1_024;
/// Hard ceiling on `expiry_slot - slot` for a bound signature (one
/// epoch of slots, matching the keyguard). Without it one request
/// could mint a signature valid arbitrarily far into the future: a
/// pre-signed blank cheque that outlives every nonce guard restart.
pub const MAX_BOUND_SLOT_WINDOW: u64 = 432_000;
/// Hard ceiling on the slot a bound signature may name. A first
/// request at `u64::MAX` would otherwise lock its context out
/// forever (every real slot is then a rollback/replay); 2^32 slots
/// is decades of 400 ms slots, far beyond any real current slot.
pub const MAX_BOUND_SLOT: u64 = 1 << 32;
/// Hard ceiling on how far a bound-signing nonce may jump in one
/// request, including the first nonce in a context. Without it one
/// request at `u64::MAX` permanently locks the context: no later
/// nonce can strictly increase past it.
pub const MAX_BOUND_NONCE_JUMP: u64 = 1_000_000;
/// Largest logical millisecond timestamp the guard accepts
/// (9999-12-31 in epoch milliseconds; monotonic clocks are far
/// below it). A first approved request dated `u64::MAX` would
/// otherwise poison the guard clock permanently: every real
/// timestamp after it is a "clock regression".
pub const MAX_SIGNER_NOW_MS: u64 = 253_402_300_799_999;

/// What a key is for. One key, one purpose, for its whole life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyPurpose {
    /// Node / validator identity (e.g. gossip, block production
    /// attribution). Hot, online.
    Identity,
    /// Consensus votes. Hot, online, signs frequently.
    Vote,
    /// Withdrawal authority over funds. Cold, signs rarely; the key
    /// whose compromise costs money directly.
    Withdraw,
    /// Stake-account staker authority (delegate/deactivate/split).
    /// Warm: can redirect delegation but cannot withdraw funds.
    /// Without this purpose the identity workflow's
    /// seven-key plan could not be represented in signer metadata,
    /// so stake authorities escaped purpose-separation checks.
    StakeStaker,
    /// Stake-account withdrawer authority. Cold, like
    /// [`KeyPurpose::Withdraw`] but a different key: collapsing the
    /// vote-account and stake-account cold keys into one is exactly
    /// the reuse purpose separation exists to refuse.
    StakeWithdrawer,
    /// Small-operator work key. Hot, online; signs work-proof
    /// receipts/commitments/reveals only, never votes and never
    /// moves funds. Without this purpose the work key
    /// could not be represented in signer metadata at all, so an
    /// operator had to mislabel it (e.g. as Identity or Vote) and
    /// purpose-separation checks could not refuse reusing a
    /// validator key as the work key or vice versa.
    Work,
}

impl KeyPurpose {
    /// Stable tag bound into the signed bytes. Changing a tag
    /// invalidates previously produced signatures for that purpose,
    /// which is the point: tags are part of the domain separation.
    fn tag(self) -> &'static [u8] {
        match self {
            KeyPurpose::Identity => b"identity:",
            KeyPurpose::Vote => b"vote:",
            KeyPurpose::Withdraw => b"withdraw:",
            KeyPurpose::StakeStaker => b"stake-staker:",
            KeyPurpose::StakeWithdrawer => b"stake-withdrawer:",
            KeyPurpose::Work => b"work:",
        }
    }
}

impl fmt::Display for KeyPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyPurpose::Identity => write!(f, "identity"),
            KeyPurpose::Vote => write!(f, "vote"),
            KeyPurpose::Withdraw => write!(f, "withdraw"),
            KeyPurpose::StakeStaker => write!(f, "stake-staker"),
            KeyPurpose::StakeWithdrawer => write!(f, "stake-withdrawer"),
            KeyPurpose::Work => write!(f, "work"),
        }
    }
}

/// Where the secret behind a signer lives. This is metadata for
/// operators and policy checks; it is not proof — a signer claiming
/// [`IsolationLevel::IsolatedExternal`] is trusted to actually be
/// isolated, which only deployment review can establish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IsolationLevel {
    /// Secret seed held in this process's memory. Tests/fixtures only.
    InProcessTestOnly,
    /// Secret held outside this process (HSM, separate signing
    /// process, remote signer); this process sees only signatures.
    IsolatedExternal,
    /// No external channel exists; signer always refuses.
    /// Never claim production isolation for this level.
    StubNonFunctional,
}

/// Public metadata for one key. Contains no secret material and is
/// safe to log, publish, and compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyMetadata {
    /// Ed25519 public key. Also serves as the key's identifier.
    pub public_key: AccountId,
    /// The only purpose this key may sign for.
    pub purpose: KeyPurpose,
    /// Where the secret lives (see [`IsolationLevel`]).
    pub isolation: IsolationLevel,
}

impl KeyMetadata {
    /// Whether this key's secret is held in-process. Such keys must
    /// never be used in production; policy code can refuse to start
    /// when this is true outside tests.
    pub fn is_insecure_for_production(&self) -> bool {
        matches!(
            self.isolation,
            IsolationLevel::InProcessTestOnly | IsolationLevel::StubNonFunctional
        )
    }

    /// Whether this key may be used in production at all: only a
    /// genuinely isolated external signer qualifies. The stub holds
    /// no secret (so it leaks nothing) but cannot sign, so it is
    /// not production-ready either; both non-external levels fail
    /// closed here.
    pub fn is_production_ready(&self) -> bool {
        matches!(self.isolation, IsolationLevel::IsolatedExternal)
    }
}

/// Why a signing request (or key-set validation) was rejected.
/// Rejection is always fail-closed: no signature is produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignError {
    /// The request named a purpose other than the key's bound purpose.
    PurposeMismatch {
        /// The key's bound purpose.
        key_purpose: KeyPurpose,
        /// The purpose the request asked for.
        requested: KeyPurpose,
    },
    /// The sliding-window rate limit on approved signatures is full.
    RateLimitExceeded {
        /// Configured maximum approved signatures per window.
        max_per_window: u32,
        /// Configured window length in milliseconds.
        window_ms: u64,
    },
    /// The lifetime cap on approved signatures has been reached.
    TotalCapExceeded {
        /// Configured lifetime maximum of approved signatures.
        max_total: u64,
    },
    /// The signer has no external channel to an isolated secret
    /// (see [`IsolatedSignerStub`]) and refuses to sign in-process.
    ExternalChannelUnavailable,
    /// The caller-supplied logical timestamp went backwards. Rate
    /// limiting on a regressing clock would be meaningless, so the
    /// request is rejected rather than guessed at.
    ClockRegression {
        /// Last timestamp the guard accepted.
        last_seen_ms: u64,
        /// The regressed timestamp supplied.
        supplied_ms: u64,
    },
    /// A guard configuration that can never sign (zero rate, zero
    /// window, zero audit capacity, or a zero total cap).
    InvalidConfig,
    /// Two keys in a set claim the same purpose.
    DuplicatePurpose {
        purpose: KeyPurpose,
    },
    /// One public key is registered for two different purposes,
    /// defeating purpose separation.
    KeyReusedAcrossPurposes {
        public_key: AccountId,
    },
    /// More than [`MAX_KEYS`] keys were presented for validation.
    TooManyKeys {
        count: usize,
    },
    /// An all-zero public key was presented: it identifies no real
    /// key and must not enter a key set or production policy.
    InvalidPublicKey,
    /// A key in a production key set is not isolated externally
    /// (in-process test key or non-functional stub).
    NotProductionIsolated {
        purpose: KeyPurpose,
    },
    /// Bound-signing nonce did not strictly increase: replay or
    /// reordering of a context-bound signature request.
    NonceReplay {
        last_nonce: u64,
        supplied_nonce: u64,
    },
    /// Bound-signing slot window is empty, wider than
    /// [`MAX_BOUND_SLOT_WINDOW`], or names a slot above
    /// [`MAX_BOUND_SLOT`].
    InvalidSlotWindow {
        slot: u64,
        expiry_slot: u64,
    },
    /// The signer does not implement context-bound signing. The
    /// default trait method fails closed with this rather than
    /// silently producing an unbound (replayable) signature.
    BoundSigningUnsupported,
    /// Inner signer returned bytes that do not verify under its
    /// public key over the framed message. Refused and
    /// audited as rejected; consumes no quota/nonce.
    InvalidSignatureReturned,
    InvalidBoundContext,
    UnboundSigningRefused,
    MissingPurpose {
        purpose: KeyPurpose,
    },
    /// Guard already tracks [`MAX_BOUND_CONTEXTS`] bound contexts;
    /// a new context is refused rather than growing memory.
    BoundContextCapacityExceeded,
    /// Key rotation refused: same key, wrong purpose, invalid key,
    /// or an isolation downgrade (see `GuardedSigner::rotate_inner`).
    KeyRotationRefused,
    /// Caller-supplied logical timestamp above
    /// [`MAX_SIGNER_NOW_MS`]: absurd for epoch or monotonic
    /// milliseconds, and accepting it would poison the guard clock.
    InvalidTimestamp {
        /// The absurd timestamp supplied.
        supplied_ms: u64,
    },
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignError::PurposeMismatch {
                key_purpose,
                requested,
            } => write!(
                f,
                "purpose mismatch: key is for {key_purpose}, request asked for {requested}"
            ),
            SignError::RateLimitExceeded {
                max_per_window,
                window_ms,
            } => write!(
                f,
                "rate limit exceeded: {max_per_window} signatures per {window_ms} ms"
            ),
            SignError::TotalCapExceeded { max_total } => {
                write!(f, "total signature cap exceeded: {max_total}")
            }
            SignError::ExternalChannelUnavailable => {
                write!(f, "external signing channel unavailable; refusing to sign")
            }
            SignError::ClockRegression {
                last_seen_ms,
                supplied_ms,
            } => write!(
                f,
                "clock regression: last seen {last_seen_ms} ms, supplied {supplied_ms} ms"
            ),
            SignError::InvalidConfig => write!(f, "invalid signer guard configuration"),
            SignError::DuplicatePurpose { purpose } => {
                write!(f, "duplicate key for purpose {purpose}")
            }
            SignError::KeyReusedAcrossPurposes { .. } => {
                write!(f, "same public key registered for multiple purposes")
            }
            SignError::TooManyKeys { count } => {
                write!(f, "too many keys: {count} > {MAX_KEYS}")
            }
            SignError::InvalidPublicKey => write!(f, "invalid (all-zero) public key"),
            SignError::NotProductionIsolated { purpose } => {
                write!(f, "key for {purpose} is not isolated externally")
            }
            SignError::NonceReplay {
                last_nonce,
                supplied_nonce,
            } => write!(
                f,
                "bound-signing nonce replay: last {last_nonce}, supplied {supplied_nonce}"
            ),
            SignError::InvalidSlotWindow { slot, expiry_slot } => write!(
                f,
                "invalid slot window: slot {slot} after expiry {expiry_slot}"
            ),
            SignError::BoundSigningUnsupported => {
                write!(f, "context-bound signing not supported by this signer")
            }
            SignError::InvalidBoundContext => write!(
                f,
                "bound context genesis/validator invalid or not authorized for this signer"
            ),
            SignError::UnboundSigningRefused => write!(
                f,
                "unbound signing refused; use context-bound signing or explicit test/research flag"
            ),
            SignError::MissingPurpose { purpose } => {
                write!(f, "production key set missing purpose {purpose}")
            }
            SignError::BoundContextCapacityExceeded => {
                write!(f, "bound-signing context capacity exceeded")
            }
            SignError::KeyRotationRefused => write!(f, "key rotation refused"),
            SignError::InvalidTimestamp { supplied_ms } => write!(
                f,
                "invalid signer timestamp {supplied_ms} ms: above the accepted ceiling"
            ),
            SignError::InvalidSignatureReturned => {
                write!(
                    f,
                    "inner signer returned a signature that does not verify; refusing to approve"
                )
            }
        }
    }
}

impl std::error::Error for SignError {}

/// The exact bytes signed for `(purpose, digest)`: domain prefix,
/// purpose tag, then the digest. Binding the purpose into the bytes
/// means purpose separation holds at verification time too, not only
/// at this API. This is framing, not cryptography.
pub fn signing_message(purpose: KeyPurpose, digest: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(DOMAIN.len() + purpose.tag().len() + digest.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(purpose.tag());
    message.extend_from_slice(digest);
    message
}

/// Verify a signature produced through this module: strict Ed25519
/// verification (via [`crate::auth`]) of `signature` under
/// `public_key` over the purpose-bound frame for `digest`. A signature
/// made for a different purpose or digest does not verify.
/// Context-bound signing message: binds genesis, validator,
/// slot/expiry, and nonce so a signature cannot replay across
/// chains, validators, or time.
pub fn signing_message_bound(
    purpose: KeyPurpose,
    digest: &[u8; 32],
    genesis_hash: &[u8; 32],
    validator: &AccountId,
    slot: u64,
    expiry_slot: u64,
    nonce: u64,
) -> Vec<u8> {
    let mut message = signing_message(purpose, digest);
    message.extend_from_slice(b"/bound/v1");
    message.extend_from_slice(genesis_hash);
    message.extend_from_slice(validator);
    message.extend_from_slice(&slot.to_le_bytes());
    message.extend_from_slice(&expiry_slot.to_le_bytes());
    message.extend_from_slice(&nonce.to_le_bytes());
    message
}

/// Whether a bound slot window is signable at all: non-empty, at
/// most [`MAX_BOUND_SLOT_WINDOW`] wide, and naming a slot at or
/// below [`MAX_BOUND_SLOT`]. Enforced identically by the guard,
/// the signers in this module, and bound verification, so a
/// signature minted outside the guard over an absurd window does
/// not verify through this module either.
pub fn is_valid_bound_slot_window(slot: u64, expiry_slot: u64) -> bool {
    slot <= MAX_BOUND_SLOT && expiry_slot >= slot && expiry_slot - slot <= MAX_BOUND_SLOT_WINDOW
}

pub fn verify_purpose_signature_bound(
    public_key: &AccountId,
    purpose: KeyPurpose,
    digest: &[u8; 32],
    genesis_hash: &[u8; 32],
    validator: &AccountId,
    slot: u64,
    expiry_slot: u64,
    nonce: u64,
    signature: &[u8; 64],
) -> bool {
    is_valid_bound_slot_window(slot, expiry_slot)
        && *genesis_hash != [0u8; 32]
        && *validator != [0u8; 32]
        // Same weak/invalid-key refusal as the unbound verifier:
        // a small-order signer key identifies no real secret
        // holder, whatever bytes are presented as a signature.
        && is_valid_public_key(public_key)
        && verify_signature(
            public_key,
            signature,
            &signing_message_bound(
                purpose,
                digest,
                genesis_hash,
                validator,
                slot,
                expiry_slot,
                nonce,
            ),
        )
}

/// [`verify_purpose_signature_bound`] plus the check callers most
/// often forget: `current_slot` must lie inside `[slot, expiry_slot]`.
/// Prefer this; the bound verifier alone accepts an expired
/// signature, because it never sees the current slot.
#[allow(clippy::too_many_arguments)]
pub fn verify_purpose_signature_bound_at_slot(
    public_key: &AccountId,
    purpose: KeyPurpose,
    digest: &[u8; 32],
    genesis_hash: &[u8; 32],
    validator: &AccountId,
    slot: u64,
    expiry_slot: u64,
    nonce: u64,
    current_slot: u64,
    signature: &[u8; 64],
) -> bool {
    slot <= current_slot
        && current_slot <= expiry_slot
        && verify_purpose_signature_bound(
            public_key,
            purpose,
            digest,
            genesis_hash,
            validator,
            slot,
            expiry_slot,
            nonce,
            signature,
        )
}

pub fn verify_purpose_signature(
    public_key: &AccountId,
    purpose: KeyPurpose,
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    is_valid_public_key(public_key)
        && verify_signature(public_key, signature, &signing_message(purpose, digest))
}

/// A usable Ed25519 public key: decodes to a curve point and is not
/// small-order/weak (weak keys admit signature forgery tricks and
/// identify no real secret holder).
pub fn is_valid_public_key(public_key: &AccountId) -> bool {
    match ed25519_dalek::VerifyingKey::from_bytes(public_key) {
        Ok(vk) => !vk.is_weak(),
        Err(_) => false,
    }
}

/// Context bound into a bound signature: chain, validator, slot
/// window, and a strictly increasing nonce (enforced by
/// [`GuardedSigner`]). A bound signature cannot replay across
/// chains, validators, or slot windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BoundContext {
    /// Genesis hash of the chain the signature is for.
    pub genesis_hash: [u8; 32],
    /// Validator identity the signature is for.
    pub validator: AccountId,
    /// First slot the signature is valid at.
    pub slot: u64,
    /// Last slot the signature is valid at (`>= slot`).
    pub expiry_slot: u64,
    /// Strictly increasing per guarded signer; reuse is replay.
    pub nonce: u64,
}

/// The signer boundary. Implementations may hold a secret (tests
/// only), hold none and refuse (stub), or — in future work outside
/// this module — forward the framed message to an HSM or separate
/// process and return its signature.
///
/// Contract for every implementation:
///
/// * reject a `purpose` other than `metadata().purpose` with
///   [`SignError::PurposeMismatch`], before signing anything;
/// * sign exactly [`signing_message`]`(purpose, digest)`, so
///   [`verify_purpose_signature`] accepts the result;
/// * never expose secret bytes through any method or `Debug`.
pub trait Signer {
    /// Public metadata for the key behind this signer.
    fn metadata(&self) -> &KeyMetadata;

    /// Sign `digest` for `purpose`, returning the 64 signature bytes.
    fn sign_digest(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
    ) -> Result<[u8; 64], SignError>;

    /// Sign `digest` bound to `context` (see [`signing_message_bound`]).
    /// The default fails closed: an implementation that cannot bind
    /// context must never silently return an unbound signature for a
    /// bound request. External signers override this to forward the
    /// bound frame to their channel.
    fn sign_digest_bound(
        &mut self,
        purpose: KeyPurpose,
        _digest: &[u8; 32],
        _context: &BoundContext,
    ) -> Result<[u8; 64], SignError> {
        if purpose != self.metadata().purpose {
            return Err(SignError::PurposeMismatch {
                key_purpose: self.metadata().purpose,
                requested: purpose,
            });
        }
        Err(SignError::BoundSigningUnsupported)
    }
}

/// In-process test signer. **Insecure for production**: the secret
/// seed lives in this process's memory, where any memory disclosure
/// or core dump exposes it. Exists so tests and fixtures can exercise
/// the [`Signer`] boundary without an external channel.
///
/// The seed is write-only: it enters through [`Self::new`], is never
/// returned by any accessor, is redacted in `Debug`, and the type is
/// deliberately not `Clone`, so the secret cannot be duplicated
/// through this API. On drop the seed is overwritten on a
/// best-effort basis (overwrite plus `black_box`/fence; the
/// crate forbids `unsafe`, so no volatile-write guarantee);
/// copies made by callers or inside signing are not covered.
/// Another reason this is test-only.
pub struct InProcessTestSigner {
    metadata: KeyMetadata,
    seed: [u8; 32],
}

impl InProcessTestSigner {
    /// Always `true`. Named so call sites and policy checks cannot
    /// mistake this signer for a production one.
    pub const INSECURE_FOR_PRODUCTION: bool = true;

    /// Create a test signer for `purpose` from a secret `seed`. The
    /// public key is derived via [`crate::auth`]; the seed itself is
    /// stored privately and never exposed again.
    pub fn new(seed: [u8; 32], purpose: KeyPurpose) -> Self {
        // The all-zero seed is a publicly known secret; even a test
        // signer must not silently become a known-key signer.
        assert!(seed != [0u8; 32], "test signer seed must not be all-zero");
        let (_, public_key) = sign_message(&seed, b"");
        Self {
            metadata: KeyMetadata {
                public_key,
                purpose,
                isolation: IsolationLevel::InProcessTestOnly,
            },
            seed,
        }
    }
}

impl fmt::Debug for InProcessTestSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InProcessTestSigner")
            .field("metadata", &self.metadata)
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl Drop for InProcessTestSigner {
    fn drop(&mut self) {
        // Best-effort zeroization within this crate's
        // `#![forbid(unsafe_code)]`: overwrite, then black-box the
        // seed so the writes are observable and not elided as dead.
        self.seed.fill(0);
        std::hint::black_box(&self.seed);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Signer for InProcessTestSigner {
    fn metadata(&self) -> &KeyMetadata {
        &self.metadata
    }

    fn sign_digest(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
    ) -> Result<[u8; 64], SignError> {
        if purpose != self.metadata.purpose {
            return Err(SignError::PurposeMismatch {
                key_purpose: self.metadata.purpose,
                requested: purpose,
            });
        }
        let (signature, _) = sign_message(&self.seed, &signing_message(purpose, digest));
        Ok(signature)
    }

    fn sign_digest_bound(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
        context: &BoundContext,
    ) -> Result<[u8; 64], SignError> {
        if purpose != self.metadata.purpose {
            return Err(SignError::PurposeMismatch {
                key_purpose: self.metadata.purpose,
                requested: purpose,
            });
        }
        if context.genesis_hash == [0u8; 32] || context.validator == [0u8; 32] {
            return Err(SignError::InvalidBoundContext);
        }
        if !is_valid_bound_slot_window(context.slot, context.expiry_slot) {
            return Err(SignError::InvalidSlotWindow {
                slot: context.slot,
                expiry_slot: context.expiry_slot,
            });
        }
        let message = signing_message_bound(
            purpose,
            digest,
            &context.genesis_hash,
            &context.validator,
            context.slot,
            context.expiry_slot,
            context.nonce,
        );
        let (signature, _) = sign_message(&self.seed, &message);
        Ok(signature)
    }
}

/// Placeholder for an isolated signer (HSM / separate process /
/// remote signer) whose external channel does not exist yet. Holds
/// only public metadata — no secret — and **always refuses** with
/// [`SignError::ExternalChannelUnavailable`] rather than falling back
/// to in-process signing. When a real channel is built, it replaces
/// this stub behind the same [`Signer`] trait; until then, any code
/// path that needs an isolated signature fails closed and visibly.
pub struct IsolatedSignerStub {
    metadata: KeyMetadata,
}

impl IsolatedSignerStub {
    /// A stub for the key `public_key` bound to `purpose`, with no
    /// external channel configured.
    pub fn without_channel(public_key: AccountId, purpose: KeyPurpose) -> Self {
        Self {
            metadata: KeyMetadata {
                public_key,
                purpose,
                isolation: IsolationLevel::StubNonFunctional,
            },
        }
    }
}

impl fmt::Debug for IsolatedSignerStub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IsolatedSignerStub")
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl Signer for IsolatedSignerStub {
    fn metadata(&self) -> &KeyMetadata {
        &self.metadata
    }

    fn sign_digest(
        &mut self,
        purpose: KeyPurpose,
        _digest: &[u8; 32],
    ) -> Result<[u8; 64], SignError> {
        if purpose != self.metadata.purpose {
            return Err(SignError::PurposeMismatch {
                key_purpose: self.metadata.purpose,
                requested: purpose,
            });
        }
        Err(SignError::ExternalChannelUnavailable)
    }

    fn sign_digest_bound(
        &mut self,
        purpose: KeyPurpose,
        _digest: &[u8; 32],
        context: &BoundContext,
    ) -> Result<[u8; 64], SignError> {
        if purpose != self.metadata.purpose {
            return Err(SignError::PurposeMismatch {
                key_purpose: self.metadata.purpose,
                requested: purpose,
            });
        }
        if context.genesis_hash == [0u8; 32] || context.validator == [0u8; 32] {
            return Err(SignError::InvalidBoundContext);
        }
        if !is_valid_bound_slot_window(context.slot, context.expiry_slot) {
            return Err(SignError::InvalidSlotWindow {
                slot: context.slot,
                expiry_slot: context.expiry_slot,
            });
        }
        Err(SignError::ExternalChannelUnavailable)
    }
}

/// Check a set of keys for purpose separation: at most one key per
/// purpose, and no public key registered under two purposes. An empty
/// set is valid (a node may legitimately hold no withdraw key).
pub fn validate_purpose_separation(keys: &[KeyMetadata]) -> Result<(), SignError> {
    if keys.len() > MAX_KEYS {
        return Err(SignError::TooManyKeys { count: keys.len() });
    }
    if keys.iter().any(|key| !is_valid_public_key(&key.public_key)) {
        return Err(SignError::InvalidPublicKey);
    }
    for (i, a) in keys.iter().enumerate() {
        for b in &keys[i + 1..] {
            if a.public_key == b.public_key && a.purpose != b.purpose {
                return Err(SignError::KeyReusedAcrossPurposes {
                    public_key: a.public_key,
                });
            }
            if a.purpose == b.purpose {
                return Err(SignError::DuplicatePurpose { purpose: a.purpose });
            }
        }
    }
    Ok(())
}

/// Production policy gate: purpose separation plus every key
/// genuinely isolated externally. In-process test keys and the
/// non-functional stub are rejected, so a validator cannot start
/// in production holding (or pretending to hold) its keys here.
/// The identity/vote/withdraw purposes are required; stake and
/// work purposes are optional here (a node may hold no stake or
/// small-operator work keys) but any present must also be
/// isolated, and
/// `crate::devnet_join_gate` requires the full five-purpose set
/// bound to the identity workflow's planned keys. Note this checks
/// declared metadata; deployment review must still establish that
/// an `IsolatedExternal` signer really is.
pub fn validate_production_key_set(keys: &[KeyMetadata]) -> Result<(), SignError> {
    validate_purpose_separation(keys)?;
    for key in keys {
        if !key.is_production_ready() {
            return Err(SignError::NotProductionIsolated {
                purpose: key.purpose,
            });
        }
    }
    // Full purpose set required.
    for purpose in [KeyPurpose::Identity, KeyPurpose::Vote, KeyPurpose::Withdraw] {
        if !keys.iter().any(|k| k.purpose == purpose) {
            return Err(SignError::MissingPurpose { purpose });
        }
    }
    Ok(())
}

/// Stake-complete production policy gate (stake-first):
/// [`validate_production_key_set`] plus the two stake authorities
/// — [`KeyPurpose::StakeStaker`] and
/// [`KeyPurpose::StakeWithdrawer`] — required, distinct, and
/// isolated like every other key. The base gate leaves stake
/// purposes optional for a node holding no stake keys; a
/// validator with stake at risk must use this gate, so its cold
/// stake-withdrawer key can never be silently absent, collapsed
/// into the vote-account withdraw key, or held in-process while
/// the set still reports production-ready. The work purpose
/// remains optional (small-operator key, not validator stake).
pub fn validate_production_key_set_with_stake(keys: &[KeyMetadata]) -> Result<(), SignError> {
    validate_production_key_set(keys)?;
    for purpose in [KeyPurpose::StakeStaker, KeyPurpose::StakeWithdrawer] {
        if !keys.iter().any(|k| k.purpose == purpose) {
            return Err(SignError::MissingPurpose { purpose });
        }
    }
    Ok(())
}

/// Outcome of one audited signing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditOutcome {
    /// A signature was produced.
    Approved,
    /// The guarded key was rotated (see `GuardedSigner::rotate_inner`);
    /// the entry's public key is the *new* key, digest is zero.
    KeyRotated,
    /// Rejected before signing; carries the reason.
    Rejected(SignError),
}

/// One audit-log entry. Contains no secret material: the digest is a
/// hash of public message bytes, and the signature itself is not
/// recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEntry {
    /// Monotonic sequence number, starting at 1, never reused even
    /// after old entries are evicted from the bounded log.
    pub seq: u64,
    /// Caller-supplied logical timestamp of the request, in ms.
    pub at_ms: u64,
    /// Public key of the signer the request was made to.
    pub public_key: AccountId,
    /// Purpose the request asked for (may differ from the key's).
    pub requested_purpose: KeyPurpose,
    /// Digest the request asked to sign.
    pub digest: [u8; 32],
    /// Whether a signature was produced, and if not, why.
    pub outcome: AuditOutcome,
    /// Bound context (genesis/validator/slot/expiry/nonce) for
    /// context-bound requests, so the log proves what was
    /// authorized; `None` for unbound requests.
    pub bound_context: Option<BoundContext>,
}

/// Cumulative audit counts. Unlike retained entries, counts are never
/// evicted, so totals stay exact for the guard's whole lifetime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditCounts {
    /// Every request the guard has seen.
    pub total_requests: u64,
    /// Requests that produced a signature.
    pub approved: u64,
    /// Requests rejected for purpose mismatch.
    pub rejected_purpose_mismatch: u64,
    /// Requests rejected by the rate limit or total cap.
    pub rejected_limit: u64,
    /// Requests rejected because the signer itself refused (e.g. no
    /// external channel) or the clock regressed.
    pub rejected_other: u64,
    /// Audit entries evicted from the bounded retained log. Counts
    /// stay exact; a rising eviction count under a rejection flood
    /// is the visible signal that retained evidence is being
    /// churned (sequence-number gaps show the same thing).
    pub audit_evicted: u64,
    /// Successful key rotations through this guard.
    pub key_rotations: u64,
}

impl AuditCounts {
    /// Total rejected requests across all reasons.
    pub fn rejected(&self) -> u64 {
        self.rejected_purpose_mismatch
            .saturating_add(self.rejected_limit)
            .saturating_add(self.rejected_other)
    }
}

/// Guard configuration for [`GuardedSigner`]. All limits apply to
/// *approved* signatures; rejected requests are audited and counted
/// but do not consume signing quota (a purpose-mismatch probe must
/// not be able to lock out legitimate signing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardConfig {
    /// Maximum approved signatures within any `window_ms` sliding
    /// window. Must be non-zero.
    pub max_signatures_per_window: u32,
    /// Sliding-window length in milliseconds. Must be non-zero.
    pub window_ms: u64,
    /// Optional lifetime cap on approved signatures. `Some(0)` is
    /// invalid; use `None` for no lifetime cap.
    pub max_total_signatures: Option<u64>,
    /// Maximum audit entries retained; older entries are evicted
    /// (counts are kept). Must be non-zero.
    pub audit_capacity: usize,
    /// Explicit test/research opt-in for unbound signing.
    pub allow_unbound_signing: bool,
    /// Authorized validator identity; None means validator
    /// must equal signer public key.
    pub authorized_validator: Option<AccountId>,
}

impl GuardConfig {
    fn validate(&self) -> Result<(), SignError> {
        if self.max_signatures_per_window == 0
            || self.max_signatures_per_window > MAX_SIGNATURES_PER_WINDOW
            || self.window_ms == 0
            || self.window_ms > 86_400_000
            || self.max_total_signatures == Some(0)
            || self.audit_capacity == 0
            || self.audit_capacity > MAX_AUDIT_CAPACITY
            // A weak/small-order authorized validator identifies
            // no real secret holder: bound contexts naming
            // it must be refused at config time, not honoured.
            || self
                .authorized_validator
                .is_some_and(|validator| !is_valid_public_key(&validator))
        {
            return Err(SignError::InvalidConfig);
        }
        Ok(())
    }
}

/// Durable guard state for restart/rewrap: guard state was
/// per-instance in-memory, so rewrapping or restarting reset the
/// bound-nonce replay guard, the rate window, the clock, and the
/// lifetime cap.
///
/// [`GuardedSigner::snapshot_guard_state`] exports exactly the
/// state that must survive; [`GuardedSigner::restore`] rebuilds a
/// guard from it after validating internal consistency. The
/// snapshot is **unauthenticated public data**: it contains no
/// secret, but a caller who stores it where an attacker can roll
/// it back reopens replay exactly as rolling back any replay
/// store would. Persist it with the same integrity/rollback
/// protection as keyguard state (owner-only directory, atomic
/// replace, never silently reset to empty on a missing/corrupt
/// snapshot — refuse to start instead). Validation here catches
/// corruption and mismatched signer/config; it cannot detect a
/// forged-but-consistent snapshot, and does not claim to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardStateSnapshot {
    /// Signer this state belongs to; restore refuses another key.
    pub signer_public_key: AccountId,
    /// Purpose this state belongs to; restore refuses another.
    pub signer_purpose: KeyPurpose,
    /// Cumulative audit counts (never evicted).
    pub counts: AuditCounts,
    /// Next audit sequence number to assign.
    pub next_seq: u64,
    /// Timestamp of the last approved signature, if any.
    pub last_seen_ms: Option<u64>,
    /// Approved-signature timestamps still in the rate window,
    /// non-decreasing.
    pub approved_at_ms: Vec<u64>,
    /// Last bound nonce per `(genesis, validator, purpose)`
    /// context, in canonical (sorted) order.
    pub bound_nonces: Vec<([u8; 32], AccountId, KeyPurpose, u64)>,
    /// Audit entries retained when the snapshot was taken. The
    /// entries themselves are not restored; restore folds this
    /// into `counts.audit_evicted` so the loss stays visible.
    pub audit_retained: usize,
}

/// A signer wrapped with audit logging, a sliding-window rate limit,
/// and an optional lifetime cap. This is the type production call
/// sites should hold; the inner signer is reachable only for its
/// public metadata, never for signing around the guard.
pub struct GuardedSigner<S: Signer> {
    inner: S,
    config: GuardConfig,
    audit: VecDeque<AuditEntry>,
    counts: AuditCounts,
    next_seq: u64,
    /// Timestamps of approved signatures still inside the window.
    approved_at: VecDeque<u64>,
    /// Timestamp of the last *approved* signature. Rejected
    /// requests never advance it: a future-dated purpose-mismatch
    /// probe must not poison the clock and lock out legitimate
    /// signing as a permanent "clock regression".
    last_seen_ms: Option<u64>,
    /// Last nonce accepted for context-bound signing.
    last_bound_nonce: std::collections::BTreeMap<([u8; 32], AccountId, KeyPurpose), u64>,
}

impl<S: Signer> GuardedSigner<S> {
    /// Wrap `inner` with `config`. Rejects a configuration that could
    /// never sign.
    pub fn new(inner: S, config: GuardConfig) -> Result<Self, SignError> {
        config.validate()?;
        if !is_valid_public_key(&inner.metadata().public_key) {
            return Err(SignError::InvalidPublicKey);
        }
        Ok(Self {
            inner,
            config,
            audit: VecDeque::new(),
            counts: AuditCounts::default(),
            next_seq: 1,
            approved_at: VecDeque::new(),
            last_seen_ms: None,
            last_bound_nonce: std::collections::BTreeMap::new(),
        })
    }

    /// Public metadata of the wrapped key.
    pub fn metadata(&self) -> &KeyMetadata {
        self.inner.metadata()
    }

    /// Cumulative audit counts (never evicted).
    pub fn counts(&self) -> AuditCounts {
        self.counts
    }

    /// Retained audit entries, oldest first. Bounded by
    /// `config.audit_capacity`; use [`Self::counts`] for lifetime
    /// totals.
    pub fn audit_log(&self) -> impl Iterator<Item = &AuditEntry> {
        self.audit.iter()
    }

    /// Number of audit entries currently retained.
    pub fn audit_len(&self) -> usize {
        self.audit.len()
    }

    /// Export the guard state that must survive a restart or
    /// rewrap (see [`GuardStateSnapshot`]). Callers persist this
    /// after every approved signature — or at least before
    /// shutdown — and [`Self::restore`] it on start; constructing
    /// a fresh guard instead resets replay/rate/cap state and is
    /// only correct for a genuinely new key.
    pub fn snapshot_guard_state(&self) -> GuardStateSnapshot {
        GuardStateSnapshot {
            signer_public_key: self.inner.metadata().public_key,
            signer_purpose: self.inner.metadata().purpose,
            counts: self.counts,
            next_seq: self.next_seq,
            last_seen_ms: self.last_seen_ms,
            approved_at_ms: self.approved_at.iter().copied().collect(),
            bound_nonces: self
                .last_bound_nonce
                .iter()
                .map(|((genesis, validator, purpose), nonce)| {
                    (*genesis, *validator, *purpose, *nonce)
                })
                .collect(),
            audit_retained: self.audit.len(),
        }
    }

    /// Rebuild a guard around `inner` from a persisted
    /// [`GuardStateSnapshot`], carrying over counts, audit
    /// sequence, clock, rate window, lifetime-cap consumption,
    /// and bound-nonce replay state. Refuses (fail closed, no
    /// guard constructed) a snapshot bound to a different
    /// key/purpose, an invalid config, or internally inconsistent
    /// state: duplicate/oversized nonce contexts, zero
    /// genesis/validator, a rate window larger than the config
    /// allows, non-monotonic or absurd timestamps, a clock that
    /// disagrees with the window, or counts/sequence that do not
    /// reconcile. The retained audit entries are not restored;
    /// their count is folded into `audit_evicted`.
    pub fn restore(
        inner: S,
        config: GuardConfig,
        snapshot: GuardStateSnapshot,
    ) -> Result<Self, SignError> {
        let mut guard = Self::new(inner, config)?;
        let metadata = *guard.inner.metadata();
        let counts = snapshot.counts;
        let reconciles = counts.approved.checked_add(counts.rejected())
            == Some(counts.total_requests)
            && counts
                .total_requests
                .checked_add(counts.key_rotations)
                .and_then(|entries| entries.checked_add(1))
                .is_some_and(|next| next == snapshot.next_seq || snapshot.next_seq == u64::MAX)
            && snapshot.next_seq >= 1;
        let window_ok = snapshot.approved_at_ms.len() <= config.max_signatures_per_window as usize
            && snapshot
                .approved_at_ms
                .iter()
                .all(|&at| at <= MAX_SIGNER_NOW_MS)
            && snapshot
                .approved_at_ms
                .windows(2)
                .all(|pair| pair[0] <= pair[1])
            && (counts.approved == 0) == snapshot.approved_at_ms.is_empty()
            && snapshot.last_seen_ms == snapshot.approved_at_ms.last().copied();
        let mut contexts = std::collections::BTreeMap::new();
        let mut contexts_ok = snapshot.bound_nonces.len() <= MAX_BOUND_CONTEXTS;
        for (genesis, validator, purpose, nonce) in snapshot.bound_nonces {
            if genesis == [0u8; 32]
                || !is_valid_public_key(&validator)
                || contexts
                    .insert((genesis, validator, purpose), nonce)
                    .is_some()
            {
                contexts_ok = false;
                break;
            }
        }
        if snapshot.signer_public_key != metadata.public_key
            || snapshot.signer_purpose != metadata.purpose
            || !reconciles
            || !window_ok
            || !contexts_ok
            || snapshot.audit_retained > config.audit_capacity
        {
            return Err(SignError::InvalidConfig);
        }
        guard.counts = counts;
        guard.counts.audit_evicted = guard
            .counts
            .audit_evicted
            .saturating_add(snapshot.audit_retained as u64);
        guard.next_seq = snapshot.next_seq;
        guard.last_seen_ms = snapshot.last_seen_ms;
        guard.approved_at = snapshot.approved_at_ms.into_iter().collect();
        guard.last_bound_nonce = contexts;
        Ok(guard)
    }

    /// Rotate the guarded key to `new_inner`, returning the old
    /// signer for disposal. Audit log, counts, rate window, clock,
    /// lifetime cap consumption, and bound-nonce replay state all
    /// carry over: rotation must never reset guardrails (a fresh
    /// guard would). Refused, with the old key left in place, when
    /// the purpose differs, the public key is unchanged or invalid,
    /// `now_ms` regresses, or isolation would downgrade — an
    /// externally isolated key may only rotate to another external
    /// key, and a stub (signing disabled) may not rotate into an
    /// in-process test key. Rotating *to* a stub is allowed as a
    /// kill switch: signing then fails closed. A refused rotation
    /// is audited as a rejected request under the still-current
    /// key; it consumes no quota, clock, or nonce.
    ///
    /// Note: with `authorized_validator: None`, bound contexts must
    /// name the signer key itself, so after rotation they must name
    /// the new key; set an explicit authorized validator when the
    /// validator identity differs from the signing key.
    pub fn rotate_inner(&mut self, new_inner: S, now_ms: u64) -> Result<S, SignError> {
        let old = *self.inner.metadata();
        let new = *new_inner.metadata();
        // Downgrade = secret moves into this process where it was
        // not before. Rotating to the stub exposes nothing and is
        // the kill switch, so it is always allowed.
        let downgrade = matches!(
            (old.isolation, new.isolation),
            (
                IsolationLevel::IsolatedExternal | IsolationLevel::StubNonFunctional,
                IsolationLevel::InProcessTestOnly
            )
        );
        let refusal = if now_ms > MAX_SIGNER_NOW_MS {
            Some(SignError::InvalidTimestamp {
                supplied_ms: now_ms,
            })
        } else if let Some(last) = self.last_seen_ms
            && now_ms < last
        {
            Some(SignError::ClockRegression {
                last_seen_ms: last,
                supplied_ms: now_ms,
            })
        } else if new.purpose != old.purpose {
            Some(SignError::PurposeMismatch {
                key_purpose: old.purpose,
                requested: new.purpose,
            })
        } else if downgrade
            || new.public_key == old.public_key
            || !is_valid_public_key(&new.public_key)
        {
            Some(SignError::KeyRotationRefused)
        } else {
            None
        };
        if let Some(error) = refusal {
            // A refused rotation — above all a refused isolation
            // downgrade — is exactly the attempt an audit log
            // exists to show; it must not vanish silently. The
            // entry names the still-current key (record reads the
            // inner metadata, and the inner is unchanged), counts
            // as a rejected request so total = approved + rejected
            // keeps holding, and consumes no quota, clock, or
            // nonce. `new_inner` is dropped here, zeroizing a
            // test signer's seed on the way out.
            self.record(
                now_ms,
                new.purpose,
                &[0u8; 32],
                AuditOutcome::Rejected(error),
                None,
            );
            return Err(error);
        }
        let old_inner = std::mem::replace(&mut self.inner, new_inner);
        self.record(
            now_ms,
            old.purpose,
            &[0u8; 32],
            AuditOutcome::KeyRotated,
            None,
        );
        Ok(old_inner)
    }

    fn record(
        &mut self,
        at_ms: u64,
        requested_purpose: KeyPurpose,
        digest: &[u8; 32],
        outcome: AuditOutcome,
        bound_context: Option<BoundContext>,
    ) {
        // A rotation is audited but is not a signing request, so it
        // must not disturb total = approved + rejected accounting.
        if outcome != AuditOutcome::KeyRotated {
            self.counts.total_requests = self.counts.total_requests.saturating_add(1);
        }
        match outcome {
            AuditOutcome::KeyRotated => {
                self.counts.key_rotations = self.counts.key_rotations.saturating_add(1)
            }
            AuditOutcome::Approved => self.counts.approved = self.counts.approved.saturating_add(1),
            AuditOutcome::Rejected(SignError::PurposeMismatch { .. }) => {
                self.counts.rejected_purpose_mismatch =
                    self.counts.rejected_purpose_mismatch.saturating_add(1)
            }
            AuditOutcome::Rejected(
                SignError::RateLimitExceeded { .. } | SignError::TotalCapExceeded { .. },
            ) => self.counts.rejected_limit = self.counts.rejected_limit.saturating_add(1),
            AuditOutcome::Rejected(_) => {
                self.counts.rejected_other = self.counts.rejected_other.saturating_add(1)
            }
        }
        if self.audit.len() == self.config.audit_capacity {
            self.audit.pop_front();
            self.counts.audit_evicted = self.counts.audit_evicted.saturating_add(1);
        }
        self.audit.push_back(AuditEntry {
            seq: self.next_seq,
            at_ms,
            public_key: self.inner.metadata().public_key,
            requested_purpose,
            digest: *digest,
            outcome,
            bound_context,
        });
        // Saturates rather than wrapping/panicking after u64::MAX
        // requests; sequence numbers then repeat at the ceiling,
        // which the saturated counts make visible.
        self.next_seq = self.next_seq.saturating_add(1);
    }

    /// Request a signature over `digest` for `purpose` at logical
    /// time `now_ms` (milliseconds; must be non-decreasing versus
    /// the last *approved* signature). Every call is audited,
    /// approved or not. `now_ms` must be the caller's own monotonic
    /// clock, never a peer-supplied value.
    ///
    /// Check order: clock regression, purpose mismatch, lifetime
    /// cap, rate limit, then the inner signer (which re-checks
    /// purpose). Only an approved signature consumes rate/total
    /// quota or advances the clock.
    pub fn sign_digest_at(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
        now_ms: u64,
    ) -> Result<[u8; 64], SignError> {
        self.sign_audited(purpose, digest, None, now_ms)
    }

    /// Request a context-bound signature (see [`BoundContext`]):
    /// same guardrails as [`Self::sign_digest_at`], plus the slot
    /// window must be non-empty and `context.nonce` must strictly
    /// increase across approved bound signatures, so a captured
    /// request cannot be replayed through this guard. A rejected
    /// request does not consume its nonce. The audit entry records
    /// the digest and outcome; the context itself is not retained.
    pub fn sign_digest_bound_at(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
        context: &BoundContext,
        now_ms: u64,
    ) -> Result<[u8; 64], SignError> {
        self.sign_audited(purpose, digest, Some(context), now_ms)
    }

    fn sign_audited(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
        context: Option<&BoundContext>,
        now_ms: u64,
    ) -> Result<[u8; 64], SignError> {
        let result = self.try_sign(purpose, digest, context, now_ms);
        let outcome = match &result {
            Ok(_) => AuditOutcome::Approved,
            Err(e) => AuditOutcome::Rejected(*e),
        };
        self.record(now_ms, purpose, digest, outcome, context.copied());
        result
    }

    /// Approved signatures still inside the window at `now_ms`,
    /// computed without mutating `approved_at`: a future-dated
    /// request that the inner signer then refuses must not prune
    /// the window and reset the rate limit for real time.
    /// `approved_at` is non-decreasing (only approved signatures
    /// append, at non-decreasing times), so this binary-searches.
    fn in_window_count(&self, now_ms: u64) -> usize {
        // Aged out: now - t >= window, i.e. t <= now - window.
        // When now < window nothing can have aged out.
        let Some(cutoff) = now_ms.checked_sub(self.config.window_ms) else {
            return self.approved_at.len();
        };
        let (mut lo, mut hi) = (0usize, self.approved_at.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.approved_at[mid] <= cutoff {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        self.approved_at.len() - lo
    }

    fn try_sign(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
        context: Option<&BoundContext>,
        now_ms: u64,
    ) -> Result<[u8; 64], SignError> {
        if let Some(last) = self.last_seen_ms
            && now_ms < last
        {
            return Err(SignError::ClockRegression {
                last_seen_ms: last,
                supplied_ms: now_ms,
            });
        }
        let key_purpose = self.inner.metadata().purpose;
        if purpose != key_purpose {
            return Err(SignError::PurposeMismatch {
                key_purpose,
                requested: purpose,
            });
        }
        // An absurd timestamp must never become the guard clock:
        // approved at `u64::MAX`, every real request after it would
        // be a permanent clock regression. Checked after purpose so
        // a purpose-mismatch probe is still reported as one.
        if now_ms > MAX_SIGNER_NOW_MS {
            return Err(SignError::InvalidTimestamp {
                supplied_ms: now_ms,
            });
        }
        if context.is_none() && !self.config.allow_unbound_signing {
            return Err(SignError::UnboundSigningRefused);
        }
        if let Some(context) = context {
            if context.genesis_hash == [0u8; 32]
                || context.validator == [0u8; 32]
                || context.validator
                    != self
                        .config
                        .authorized_validator
                        .unwrap_or(self.inner.metadata().public_key)
            {
                return Err(SignError::InvalidBoundContext);
            }
            if !is_valid_bound_slot_window(context.slot, context.expiry_slot) {
                return Err(SignError::InvalidSlotWindow {
                    slot: context.slot,
                    expiry_slot: context.expiry_slot,
                });
            }
            let context_key = (context.genesis_hash, context.validator, purpose);
            if let Some(last_nonce) = self.last_bound_nonce.get(&context_key).copied() {
                // Replay, or a jump so large it locks the context
                // out (at `u64::MAX` no nonce can ever follow).
                if context.nonce <= last_nonce || context.nonce - last_nonce > MAX_BOUND_NONCE_JUMP
                {
                    return Err(SignError::NonceReplay {
                        last_nonce,
                        supplied_nonce: context.nonce,
                    });
                }
            } else if context.nonce > MAX_BOUND_NONCE_JUMP {
                return Err(SignError::NonceReplay {
                    last_nonce: 0,
                    supplied_nonce: context.nonce,
                });
            } else if self.last_bound_nonce.len() >= MAX_BOUND_CONTEXTS {
                return Err(SignError::BoundContextCapacityExceeded);
            }
        }
        if let Some(max_total) = self.config.max_total_signatures
            && self.counts.approved >= max_total
        {
            return Err(SignError::TotalCapExceeded { max_total });
        }
        if self.in_window_count(now_ms) >= self.config.max_signatures_per_window as usize {
            return Err(SignError::RateLimitExceeded {
                max_per_window: self.config.max_signatures_per_window,
                window_ms: self.config.window_ms,
            });
        }
        let signature = match context {
            Some(context) => self.inner.sign_digest_bound(purpose, digest, context)?,
            None => self.inner.sign_digest(purpose, digest)?,
        };
        // Verify-then-approve. Garbage / wrong-message
        // signatures from a buggy or malicious channel are rejected
        // and consume no quota, clock, or nonce.
        let public_key = self.inner.metadata().public_key;
        let verified = match context {
            Some(context) => verify_purpose_signature_bound(
                &public_key,
                purpose,
                digest,
                &context.genesis_hash,
                &context.validator,
                context.slot,
                context.expiry_slot,
                context.nonce,
                &signature,
            ),
            None => verify_purpose_signature(&public_key, purpose, digest, &signature),
        };
        if !verified {
            return Err(SignError::InvalidSignatureReturned);
        }
        // Approved: only now commit clock, nonce, and window state.
        while let Some(&t) = self.approved_at.front() {
            if now_ms.saturating_sub(t) >= self.config.window_ms {
                self.approved_at.pop_front();
            } else {
                break;
            }
        }
        self.approved_at.push_back(now_ms);
        self.last_seen_ms = Some(now_ms);
        if let Some(context) = context {
            self.last_bound_nonce.insert(
                (context.genesis_hash, context.validator, purpose),
                context.nonce,
            );
        }
        Ok(signature)
    }
}

impl<S: Signer + fmt::Debug> fmt::Debug for GuardedSigner<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedSigner")
            .field("inner", &self.inner)
            .field("config", &self.config)
            .field("counts", &self.counts)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn config() -> GuardConfig {
        GuardConfig {
            max_signatures_per_window: 3,
            window_ms: 1_000,
            max_total_signatures: None,
            audit_capacity: 16,
            allow_unbound_signing: true,
            authorized_validator: None,
        }
    }

    fn guarded_vote() -> GuardedSigner<InProcessTestSigner> {
        GuardedSigner::new(
            InProcessTestSigner::new([7u8; 32], KeyPurpose::Vote),
            config(),
        )
        .expect("valid config")
    }

    #[test]
    fn test_signer_signs_and_verifies_for_its_purpose() {
        let mut signer = InProcessTestSigner::new([1u8; 32], KeyPurpose::Identity);
        const { assert!(InProcessTestSigner::INSECURE_FOR_PRODUCTION) };
        assert!(signer.metadata().is_insecure_for_production());
        let sig = signer
            .sign_digest(KeyPurpose::Identity, &digest(9))
            .expect("own purpose signs");
        assert!(verify_purpose_signature(
            &signer.metadata().public_key,
            KeyPurpose::Identity,
            &digest(9),
            &sig
        ));
        // Purpose and digest are bound into the signed bytes.
        assert!(!verify_purpose_signature(
            &signer.metadata().public_key,
            KeyPurpose::Vote,
            &digest(9),
            &sig
        ));
        assert!(!verify_purpose_signature(
            &signer.metadata().public_key,
            KeyPurpose::Identity,
            &digest(8),
            &sig
        ));
    }

    #[test]
    fn purpose_mismatch_rejected_direct_and_guarded() {
        let mut signer = InProcessTestSigner::new([2u8; 32], KeyPurpose::Vote);
        assert_eq!(
            signer.sign_digest(KeyPurpose::Withdraw, &digest(1)),
            Err(SignError::PurposeMismatch {
                key_purpose: KeyPurpose::Vote,
                requested: KeyPurpose::Withdraw,
            })
        );

        let mut guarded = guarded_vote();
        assert_eq!(
            guarded.sign_digest_at(KeyPurpose::Withdraw, &digest(1), 0),
            Err(SignError::PurposeMismatch {
                key_purpose: KeyPurpose::Vote,
                requested: KeyPurpose::Withdraw,
            })
        );
        // The mismatch is audited and consumes no signing quota: the
        // full rate allowance is still available afterwards.
        assert_eq!(guarded.counts().rejected_purpose_mismatch, 1);
        for i in 0..3 {
            guarded
                .sign_digest_at(KeyPurpose::Vote, &digest(i), 0)
                .expect("quota untouched by mismatch");
        }
    }

    #[test]
    fn rate_cap_enforced_and_window_slides() {
        let mut guarded = guarded_vote();
        for i in 0..3u8 {
            guarded
                .sign_digest_at(KeyPurpose::Vote, &digest(i), 100)
                .expect("within rate cap");
        }
        assert_eq!(
            guarded.sign_digest_at(KeyPurpose::Vote, &digest(9), 100),
            Err(SignError::RateLimitExceeded {
                max_per_window: 3,
                window_ms: 1_000,
            })
        );
        // Still full just before the oldest approvals age out.
        assert!(matches!(
            guarded.sign_digest_at(KeyPurpose::Vote, &digest(9), 1_099),
            Err(SignError::RateLimitExceeded { .. })
        ));
        // At t = 100 + window the approvals at t=100 have aged out.
        guarded
            .sign_digest_at(KeyPurpose::Vote, &digest(9), 1_100)
            .expect("window slid");
        assert_eq!(guarded.counts().approved, 4);
        assert_eq!(guarded.counts().rejected_limit, 2);
    }

    #[test]
    fn total_cap_enforced() {
        let mut cfg = config();
        cfg.max_total_signatures = Some(2);
        cfg.max_signatures_per_window = 100;
        let mut guarded = GuardedSigner::new(
            InProcessTestSigner::new([3u8; 32], KeyPurpose::Withdraw),
            cfg,
        )
        .expect("valid config");
        guarded
            .sign_digest_at(KeyPurpose::Withdraw, &digest(1), 0)
            .unwrap();
        guarded
            .sign_digest_at(KeyPurpose::Withdraw, &digest(2), 10_000)
            .unwrap();
        assert_eq!(
            guarded.sign_digest_at(KeyPurpose::Withdraw, &digest(3), 20_000),
            Err(SignError::TotalCapExceeded { max_total: 2 })
        );
    }

    #[test]
    fn audit_counts_and_bounded_log() {
        let mut cfg = config();
        cfg.audit_capacity = 4;
        cfg.max_signatures_per_window = 100;
        let mut guarded =
            GuardedSigner::new(InProcessTestSigner::new([4u8; 32], KeyPurpose::Vote), cfg)
                .expect("valid config");
        // 3 approved, 2 purpose mismatches, 1 clock regression.
        for i in 0..3u8 {
            guarded
                .sign_digest_at(KeyPurpose::Vote, &digest(i), 500)
                .unwrap();
        }
        for _ in 0..2 {
            let _ = guarded.sign_digest_at(KeyPurpose::Identity, &digest(0), 500);
        }
        let _ = guarded.sign_digest_at(KeyPurpose::Vote, &digest(0), 499);

        let counts = guarded.counts();
        assert_eq!(counts.total_requests, 6);
        assert_eq!(counts.approved, 3);
        assert_eq!(counts.rejected_purpose_mismatch, 2);
        assert_eq!(counts.rejected_limit, 0);
        assert_eq!(counts.rejected_other, 1);
        assert_eq!(counts.rejected(), 3);
        assert_eq!(counts.approved + counts.rejected(), counts.total_requests);

        // Log is bounded to capacity; seq numbers keep climbing past
        // evicted entries, so gaps are visible rather than silent.
        assert_eq!(guarded.audit_len(), 4);
        let seqs: Vec<u64> = guarded.audit_log().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![3, 4, 5, 6]);
        let last = guarded.audit_log().last().unwrap();
        assert_eq!(
            last.outcome,
            AuditOutcome::Rejected(SignError::ClockRegression {
                last_seen_ms: 500,
                supplied_ms: 499,
            })
        );
    }

    #[test]
    fn isolated_stub_refuses_without_channel() {
        let mut stub = IsolatedSignerStub::without_channel([9u8; 32], KeyPurpose::Withdraw);
        // Holds no secret, but cannot sign: not production-ready,
        // and policy must refuse it exactly like a test key.
        assert!(stub.metadata().is_insecure_for_production());
        assert!(!stub.metadata().is_production_ready());
        assert_eq!(
            stub.sign_digest(KeyPurpose::Withdraw, &digest(1)),
            Err(SignError::ExternalChannelUnavailable)
        );
        // Purpose is checked even though it can never sign.
        assert!(matches!(
            stub.sign_digest(KeyPurpose::Vote, &digest(1)),
            Err(SignError::PurposeMismatch { .. })
        ));

        // Through the guard, refusal is audited and consumes no quota.
        let mut guarded = GuardedSigner::new(stub, config()).expect("valid config");
        for t in 0..5u64 {
            assert_eq!(
                guarded.sign_digest_at(KeyPurpose::Withdraw, &digest(1), t),
                Err(SignError::ExternalChannelUnavailable)
            );
        }
        assert_eq!(guarded.counts().approved, 0);
        assert_eq!(guarded.counts().rejected_other, 5);
    }

    #[test]
    fn purpose_separation_validation() {
        let identity = InProcessTestSigner::new([1u8; 32], KeyPurpose::Identity);
        let vote = InProcessTestSigner::new([2u8; 32], KeyPurpose::Vote);
        let withdraw = IsolatedSignerStub::without_channel([9u8; 32], KeyPurpose::Withdraw);
        let keys = [*identity.metadata(), *vote.metadata(), *withdraw.metadata()];
        assert_eq!(validate_purpose_separation(&keys), Ok(()));
        assert_eq!(validate_purpose_separation(&[]), Ok(()));

        // Same public key under a second purpose defeats separation.
        let reused = KeyMetadata {
            purpose: KeyPurpose::Withdraw,
            ..*vote.metadata()
        };
        assert_eq!(
            validate_purpose_separation(&[*vote.metadata(), reused]),
            Err(SignError::KeyReusedAcrossPurposes {
                public_key: vote.metadata().public_key,
            })
        );

        // Two distinct keys for one purpose is also rejected.
        let other_vote = InProcessTestSigner::new([5u8; 32], KeyPurpose::Vote);
        assert_eq!(
            validate_purpose_separation(&[*vote.metadata(), *other_vote.metadata()]),
            Err(SignError::DuplicatePurpose {
                purpose: KeyPurpose::Vote,
            })
        );
    }

    #[test]
    fn invalid_config_rejected() {
        let signer = || InProcessTestSigner::new([6u8; 32], KeyPurpose::Vote);
        for bad in [
            GuardConfig {
                max_signatures_per_window: 0,
                ..config()
            },
            GuardConfig {
                window_ms: 0,
                ..config()
            },
            GuardConfig {
                max_total_signatures: Some(0),
                ..config()
            },
            GuardConfig {
                audit_capacity: 0,
                ..config()
            },
        ] {
            assert!(matches!(
                GuardedSigner::new(signer(), bad),
                Err(SignError::InvalidConfig)
            ));
        }
    }

    #[test]
    fn debug_never_shows_secret() {
        let signer = InProcessTestSigner::new([0xABu8; 32], KeyPurpose::Vote);
        let text = format!("{signer:?}");
        assert!(text.contains("<redacted>"), "{text}");
        // The seed byte repeated (171) must not appear as an array dump.
        assert!(!text.contains("171, 171"), "{text}");
    }
}
