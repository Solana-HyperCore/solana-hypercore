//! Work-proof receipts and challenge selection for small operators.
//!
//! In simple words: before this module, a work receipt was an
//! unsigned claim. Example: operator 7 submits "I replayed chunk 42,
//! root is R" — anyone could write that sentence naming operator 7,
//! copy root R from a peer, or resubmit the same claim next epoch,
//! and the checker could not tell who actually said it. This module
//! hardens the *claim*: the receipt is signed by the operator's
//! registered hot work key, bound to one epoch, one chunk, and one
//! challenge derived from a seed that was committed before
//! registration closed and revealed after. A copied, replayed,
//! transplanted, or equivocating receipt is classified and earns
//! nothing; two different signed roots for the same chunk are kept
//! as equivocation evidence.
//!
//! # What a verified receipt proves — and what it does not
//!
//! Proven by [`verify_receipts`] (given the caller inputs below):
//! the holder of the registered work key signed exactly these
//! fields; the challenge matches the revealed seed for this
//! operator+epoch+chunk; the claimed root equals the
//! caller-supplied canonical root; the checker observed it inside
//! the response window; it is not a duplicate, a nonce reuse, or
//! one side of an equivocation in the same batch.
//!
//! **Not proven:** that the operator actually re-executed anything.
//! An operator who learns the canonical root from a peer inside the
//! response window can sign it without doing the work. A signature
//! makes the claim *attributable*, not *true*. Closing that gap
//! needs a proof-of-re-execution / commit-reveal / spot-recheck
//! design that does not exist here (must-prove, see
//! `docs/ARCHITECTURE.md`). Credit therefore
//! remains accounting only: no token, no payout promise, no vote,
//! no equal-validator status.
//!
//! # Challenge selection is a deterministic model, not a VRF
//!
//! There is no VRF implementation in this crate's dependencies, and
//! this module invents none: an Ed25519 signature is not a VRF, and
//! hashing one to fake a VRF would be custom cryptography, which
//! this project forbids. [`select_challenged_chunks`] is therefore
//! labelled a **deterministic challenge-derivation model**: ranks
//! are domain-separated SHA-256 digests of
//! `(seed, epoch, operator, chunk)`. Anyone who knows the seed can
//! recompute every assignment — that is the point for checking, and
//! also the limit: an actor who can choose operator ids *after*
//! seeing the seed can grind ids until its challenged set avoids
//! work it cannot do (a test measures this). The seed lifecycle
//! model ([`SeedCommitment`]) therefore requires commitment before
//! registration closes and reveal after, so ids are fixed before
//! the seed is known. Commit-reveal still does not stop the seed
//! committer grinding seeds before committing, or withholding the
//! reveal (abort bias). A true VRF (e.g. ECVRF, RFC 9381) or a
//! threshold/beacon seed source is a must-prove replacement, with
//! its dependency and audit decision made explicitly, not smuggled
//! in here.
//!
//! # Cryptography boundary (established crypto only)
//!
//! This file is std-only and implements **no cryptography**: no
//! hash, no signature scheme, no randomness. Callers inject
//! [`DigestFn`] (must be the crate's domain-separated SHA-256,
//! `crate::hash::hash_domain`) and [`SignatureVerifierFn`] (must be
//! strict Ed25519 verification via the established `ed25519-dalek`
//! library, `crate::auth::verify_signature`). The only bytes this
//! module constructs are canonical encodings (domain string plus
//! length-prefixed fields) for those established primitives to
//! digest/sign. Passing a weaker function voids every guarantee
//! above; the integration test
//! `crates/shc-core/tests/small_operator_work_proof.rs` wires the
//! real primitives and proves the end-to-end behaviour. Unit tests
//! in this file use labelled test doubles for the two functions and
//! prove only the classification logic.
//!
//! Caller trust points, named: the canonical roots, the registry
//! snapshot (which work key belongs to which bonded identity —
//! custody design in the doc above, not implemented here), the
//! observed submission slot (checker-observed, never self-reported
//! in the receipt), and the seed commitment record.
//!
//! # Fixes and the exact remaining blockers
//!
//! Internal (2026-12-16) found that plain
//! [`verify_receipts`] enforced neither the challenged set, nor a
//! per-operator quota, nor a replication cap, and that its
//! stateless batches let duplicates/equivocation replay across
//! batches. The credit-bearing path is therefore
//! [`verify_receipts_with_assignment`] (challenged set + quota +
//! replication cap enforced) driven through [`ReceiptLedger`]
//! (cross-batch duplicate/equivocation/quota/replication state for
//! one epoch). Plain [`verify_receipts`] is kept only as a labelled
//! unenforced classifier ([`UNENFORCED_ASSIGNMENT_LABEL`],
//! `assignment_enforced == false` in its report): its `verified`
//! count must never feed credit. Adding the policy to
//! [`VerifyContext`] instead would break every struct literal
//! constructing one, so enforcement is an additive entry point.
//!
//! Two Criticals cannot be fixed in this module and are labelled,
//! not hidden: copying the canonical root still verifies
//! ([`COPY_ROOT_LIMIT_LABEL`] — proof of re-execution does not
//! exist), and the registry snapshot is still self-declared claims
//! ([`IDENTITY_BINDING_BLOCKER_LABEL`] — no custody system binds
//! bond ↔ operator ↔ work key). Replication therefore counts
//! bonded *identities*, never independent actors or machines.
//!
//! Closes the arithmetic half of those Criticals inside
//! this module: bound credit (private-input response committed
//! before disclosure, revealed after) makes copying the public
//! root / another operator's commitment or reveal / any public
//! derivation this module can name earn exactly zero, and the
//! identity-cost entry points
//! ([`verify_bound_credit_with_identity_cost`],
//! [`BoundCreditLedger::verify_batch_with_identity_cost`]) derive
//! credited-slot quotas from bonded cost so a Sybil split never
//! multiplies total credit and under-bonded identities earn zero.
//! What remains is custody, not arithmetic: bond existence/lock
//! and private-input generation are caller-verified must-prove
//! inputs ([`IDENTITY_COST_CREDIT_LABEL`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Domain-separated digest: `(domain, parts) -> 32-byte digest`.
/// Must be `crate::hash::hash_domain` (SHA-256, FIPS 180-4).
pub type DigestFn<'a> = dyn Fn(&[u8], &[&[u8]]) -> [u8; 32] + 'a;

/// Strict signature verification: `(public_key, signature, message)`.
/// Must be `crate::auth::verify_signature` (Ed25519 `verify_strict`
/// via `ed25519-dalek`). A permissive verifier voids attribution.
pub type SignatureVerifierFn<'a> = dyn Fn(&[u8; 32], &[u8; 64], &[u8]) -> bool + 'a;

/// Receipt format version. Any other version is rejected.
pub const WORK_PROOF_RECEIPT_VERSION: u16 = 1;
/// Bounds so adversarial batches cannot force unbounded work.
/// Stated assumptions, mirroring the identity/receipt simulations.
pub const MAX_WORK_PROOF_CHUNKS: u64 = 100_000;
/// See [`MAX_WORK_PROOF_CHUNKS`]. Signature verification is the
/// expensive step, so the per-batch receipt bound is tighter.
pub const MAX_RECEIPTS_PER_BATCH: usize = 10_000;
/// See [`MAX_WORK_PROOF_CHUNKS`].
pub const MAX_REGISTRY_ENTRIES: usize = 10_000;
/// Bound on challenged `(operator, chunk)` pairs in one
/// [`AssignmentPolicy`], so a caller-supplied assignment cannot
/// force unbounded set construction.
pub const MAX_CHALLENGED_PAIRS: usize = 1_000_000;
/// Bound on distinct signature-valid receipts one [`ReceiptLedger`]
/// remembers for its epoch. State is epoch-scoped; a batch that
/// would exceed this is refused whole (resource bound) rather than
/// silently forgetting seen receipts, which would reopen replay.
pub const MAX_LEDGER_SIGNATURE_VALID_RECEIPTS: usize = 1_000_000;

/// Honest label for the unenforced classifier: plain
/// [`verify_receipts`] checks signatures/roots/window only.
pub const UNENFORCED_ASSIGNMENT_LABEL: &str = "assignment unenforced: challenged set, quota, and replication cap NOT checked; \
     verified count must not feed credit — use verify_receipts_with_assignment via ReceiptLedger";

/// Exact Critical blocker: a verified receipt
/// proves signing the canonical root in-window, not re-execution.
pub const COPY_ROOT_LIMIT_LABEL: &str = "copied canonical root still verifies: execution is NOT proven and replication counts \
     identities, not independent execution; proof-of-re-execution/spot-recheck does not exist here";

/// Exact Critical blocker: registry entries
/// are claims until custody binds bond, operator, and work key.
pub const IDENTITY_BINDING_BLOCKER_LABEL: &str = "registry is self-declared claims: no custody/proof system binds bond <-> operator_id <-> \
     work_pubkey, so weight/credit are model-only until that binding is verified externally";

const SEED_COMMIT_DOMAIN: &[u8] = b"shc.small-operator.seed-commit.v1";
const CHALLENGE_ID_DOMAIN: &[u8] = b"shc.small-operator.challenge-id.v1";
const CHALLENGE_RANK_DOMAIN: &[u8] = b"shc.small-operator.challenge-rank.v1";
const RECEIPT_DIGEST_DOMAIN: &[u8] = b"shc.small-operator.work-proof-receipt.v1";
const RECEIPT_SIGNING_DOMAIN: &[u8] = b"shc.small-operator.work-proof-receipt.sign.v1";

// ---------------------------------------------------------------------
// Seed lifecycle: commit before registration closes, reveal after.
// ---------------------------------------------------------------------

/// Record that a seed was committed for `epoch`. The commitment is
/// `hash(domain, epoch, seed)`; the seed itself stays secret until
/// reveal. `committed_slot <= registration_close_slot` must hold,
/// so the seed was fixed before the operator set was final.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedCommitment {
    pub epoch: u64,
    pub commitment: [u8; 32],
    pub committed_slot: u64,
    pub registration_close_slot: u64,
}

/// A seed whose reveal checked out against its commitment and whose
/// lifecycle ordering held. Fields are private, so
/// construction is only via [`verify_seed_reveal`] as documented;
/// accessors expose the evidence read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevealedSeed {
    epoch: u64,
    seed: [u8; 32],
    revealed_slot: u64,
}

impl RevealedSeed {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }
    pub fn revealed_slot(&self) -> u64 {
        self.revealed_slot
    }
}

/// Why a seed reveal or challenge selection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeError {
    InvalidConfig(&'static str),
    ZeroSeed,
    ZeroCommitment,
    /// Commitment recorded after registration closed: the seed
    /// could have been ground against the final operator set.
    CommittedAfterRegistrationClose,
    /// Reveal at or before registration close: operators could
    /// still choose/grind ids with the seed known.
    RevealedBeforeRegistrationClose,
    /// Revealed seed does not hash to the commitment.
    RevealMismatch,
    EpochMismatch {
        commitment_epoch: u64,
        reveal_epoch: u64,
    },
}

impl fmt::Display for ChallengeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(w) => write!(f, "invalid challenge config: {w}"),
            Self::ZeroSeed => write!(f, "seed must be non-zero"),
            Self::ZeroCommitment => write!(f, "seed commitment must be non-zero"),
            Self::CommittedAfterRegistrationClose => {
                write!(f, "seed committed after registration closed")
            }
            Self::RevealedBeforeRegistrationClose => {
                write!(f, "seed revealed before registration closed")
            }
            Self::RevealMismatch => write!(f, "revealed seed does not match commitment"),
            Self::EpochMismatch {
                commitment_epoch,
                reveal_epoch,
            } => write!(
                f,
                "seed commitment epoch {commitment_epoch} != reveal epoch {reveal_epoch}"
            ),
        }
    }
}

impl std::error::Error for ChallengeError {}

/// Commitment digest for `(epoch, seed)`. Binding the epoch stops a
/// seed committed for one epoch being replayed as another epoch's.
pub fn seed_commitment_digest(hash: &DigestFn, epoch: u64, seed: &[u8; 32]) -> [u8; 32] {
    hash(SEED_COMMIT_DOMAIN, &[&epoch.to_be_bytes(), seed])
}

/// Check a seed reveal: non-zero seed/commitment, commitment at or
/// before registration close, reveal strictly after close, digest
/// match. This proves the seed was *fixed* before the operator set
/// was final and *unknown* (to anyone but the committer) until
/// after. It does not prove the committer did not grind seeds
/// before committing or cannot abort by withholding the reveal;
/// both are named limits of the model, not solved here.
pub fn verify_seed_reveal(
    hash: &DigestFn,
    commitment: &SeedCommitment,
    reveal_epoch: u64,
    seed: [u8; 32],
    revealed_slot: u64,
) -> Result<RevealedSeed, ChallengeError> {
    if seed == [0u8; 32] {
        return Err(ChallengeError::ZeroSeed);
    }
    if commitment.commitment == [0u8; 32] {
        return Err(ChallengeError::ZeroCommitment);
    }
    if commitment.epoch != reveal_epoch {
        return Err(ChallengeError::EpochMismatch {
            commitment_epoch: commitment.epoch,
            reveal_epoch,
        });
    }
    if commitment.committed_slot > commitment.registration_close_slot {
        return Err(ChallengeError::CommittedAfterRegistrationClose);
    }
    if revealed_slot <= commitment.registration_close_slot {
        return Err(ChallengeError::RevealedBeforeRegistrationClose);
    }
    if seed_commitment_digest(hash, commitment.epoch, &seed) != commitment.commitment {
        return Err(ChallengeError::RevealMismatch);
    }
    Ok(RevealedSeed {
        epoch: commitment.epoch,
        seed,
        revealed_slot,
    })
}

// ---------------------------------------------------------------------
// Deterministic challenge derivation (model, not a VRF).
// ---------------------------------------------------------------------

/// Challenge parameters for one epoch. `challenges_per_operator` is
/// the caller's quota decision (e.g. from identity weight in
/// `small_operator::identity`); this module only derives *which*
/// chunks, deterministically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeParams {
    pub epoch: u64,
    pub num_chunks: u64,
    pub challenges_per_operator: u64,
    /// Slot challenges are issued (at/after seed reveal).
    pub issued_slot: u64,
    /// Response window: a receipt observed in
    /// `(issued_slot, issued_slot + response_window_slots]` is in
    /// window. Must be non-zero.
    pub response_window_slots: u64,
}

impl ChallengeParams {
    pub fn deadline_slot(&self) -> Option<u64> {
        self.issued_slot.checked_add(self.response_window_slots)
    }

    fn validate(&self) -> Result<(), ChallengeError> {
        let invalid = ChallengeError::InvalidConfig;
        if self.num_chunks == 0 || self.num_chunks > MAX_WORK_PROOF_CHUNKS {
            return Err(invalid("num_chunks outside 1..=MAX_WORK_PROOF_CHUNKS"));
        }
        if self.challenges_per_operator == 0 || self.challenges_per_operator > self.num_chunks {
            return Err(invalid("challenges_per_operator outside 1..=num_chunks"));
        }
        if self.response_window_slots == 0 || self.deadline_slot().is_none() {
            return Err(invalid("response window must be non-zero and not overflow"));
        }
        Ok(())
    }
}

/// One derived challenge: this operator must answer for this chunk,
/// in window, quoting this challenge id in its signed receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    pub operator_id: u64,
    pub epoch: u64,
    pub chunk_id: u64,
    pub challenge_id: [u8; 32],
    pub issued_slot: u64,
    pub deadline_slot: u64,
}

/// Challenge id binding `(seed, epoch, operator, chunk)`. A receipt
/// quoting another operator's, epoch's, or chunk's challenge id
/// fails verification: challenges cannot be transplanted.
pub fn derive_challenge_id(
    hash: &DigestFn,
    seed: &[u8; 32],
    epoch: u64,
    operator_id: u64,
    chunk_id: u64,
) -> [u8; 32] {
    hash(
        CHALLENGE_ID_DOMAIN,
        &[
            seed,
            &epoch.to_be_bytes(),
            &operator_id.to_be_bytes(),
            &chunk_id.to_be_bytes(),
        ],
    )
}

/// The challenged chunk set for one operator: the
/// `challenges_per_operator` chunks with the lowest
/// `hash(seed, epoch, operator, chunk)` ranks (chunk id breaks
/// ties), returned sorted by chunk id. Deterministic and
/// recomputable by anyone holding the revealed seed — a model of
/// unpredictable selection only while the seed is secret and
/// registration is already closed (see module docs; not a VRF).
pub fn select_challenged_chunks(
    hash: &DigestFn,
    revealed: &RevealedSeed,
    params: &ChallengeParams,
    operator_id: u64,
) -> Result<Vec<Challenge>, ChallengeError> {
    params.validate()?;
    if operator_id == 0 {
        return Err(ChallengeError::InvalidConfig(
            "operator_id must be non-zero",
        ));
    }
    if revealed.epoch != params.epoch {
        return Err(ChallengeError::EpochMismatch {
            commitment_epoch: revealed.epoch,
            reveal_epoch: params.epoch,
        });
    }
    if params.issued_slot < revealed.revealed_slot {
        return Err(ChallengeError::InvalidConfig(
            "challenges cannot be issued before the seed reveal",
        ));
    }
    let deadline_slot = params.deadline_slot().expect("validated");
    let mut ranked: Vec<([u8; 32], u64)> = (0..params.num_chunks)
        .map(|chunk_id| {
            (
                hash(
                    CHALLENGE_RANK_DOMAIN,
                    &[
                        &revealed.seed,
                        &params.epoch.to_be_bytes(),
                        &operator_id.to_be_bytes(),
                        &chunk_id.to_be_bytes(),
                    ],
                ),
                chunk_id,
            )
        })
        .collect();
    ranked.sort();
    let mut challenges: Vec<Challenge> = ranked
        .into_iter()
        .take(params.challenges_per_operator as usize)
        .map(|(_, chunk_id)| Challenge {
            operator_id,
            epoch: params.epoch,
            chunk_id,
            challenge_id: derive_challenge_id(
                hash,
                &revealed.seed,
                params.epoch,
                operator_id,
                chunk_id,
            ),
            issued_slot: params.issued_slot,
            deadline_slot,
        })
        .collect();
    challenges.sort_by_key(|c| c.chunk_id);
    Ok(challenges)
}

// ---------------------------------------------------------------------
// Work-key registry snapshot (custody binding is caller-supplied).
// ---------------------------------------------------------------------

/// One registered hot work key. The registry snapshot is a caller
/// trust point: this module checks its internal consistency, not
/// that the key is really bound to a locked bond (custody design
/// doc; not implemented — [`IDENTITY_BINDING_BLOCKER_LABEL`]). The
/// work key is hot and low-value by design: it can sign receipts,
/// never move a bond.
///
/// Snapshot order is treated as authenticated registration order
/// for collision resolution: the first valid entry for an operator
/// id / work pubkey wins and later colliding or malformed entries
/// are skipped (counted in the report), never rejecting the whole
/// snapshot. Without authenticated ordering an
/// attacker who gets a colliding entry recorded *first* can still
/// displace the victim — that ordering proof is part of the
/// identity-binding blocker above, not solved here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkKeyRegistration {
    pub operator_id: u64,
    pub work_pubkey: [u8; 32],
    /// Epoch the key was registered. Must be before the receipt
    /// epoch, mirroring identity registration closing early.
    pub registered_epoch: u64,
    /// First epoch the key is no longer valid, if revoked/rotated.
    pub revoked_epoch: Option<u64>,
}

/// Why a verification batch was refused whole (config/resource
/// bounds only). Per-receipt and per-registry-entry problems are
/// classified/skipped in the report instead, so one bad record
/// cannot zero out every honest operator.
/// The duplicate/zero variants are retained for API compatibility;
/// registry sanitization no longer returns them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkProofError {
    InvalidConfig(&'static str),
    DuplicateOperatorId(u64),
    /// Same work key registered to two operators: copied identity.
    DuplicateWorkPubkey,
    ZeroOperatorId,
    ZeroWorkPubkey,
    /// Revocation at or before registration is a broken snapshot.
    InvalidRevocationEpoch(u64),
}

impl fmt::Display for WorkProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(w) => write!(f, "invalid work-proof config: {w}"),
            Self::DuplicateOperatorId(id) => write!(f, "duplicate operator id {id} in registry"),
            Self::DuplicateWorkPubkey => {
                write!(f, "work pubkey registered to two operators")
            }
            Self::ZeroOperatorId => write!(f, "operator id must be non-zero"),
            Self::ZeroWorkPubkey => write!(f, "work pubkey must be non-zero"),
            Self::InvalidRevocationEpoch(id) => {
                write!(
                    f,
                    "operator {id} revoked at or before its registration epoch"
                )
            }
        }
    }
}

impl std::error::Error for WorkProofError {}

/// Sanitize a registry snapshot: first valid entry per operator
/// id / work pubkey wins (input order = authenticated registration
/// order, see [`WorkKeyRegistration`]); zero, duplicate, and
/// broken-revocation entries are skipped and counted, never
/// rejecting the whole snapshot. Only the size bound refuses
/// whole, as a resource limit on caller-supplied config.
fn sanitize_registry(
    registry: &[WorkKeyRegistration],
    epoch: u64,
) -> Result<(BTreeMap<u64, WorkKeyRegistration>, u64), WorkProofError> {
    if registry.len() > MAX_REGISTRY_ENTRIES {
        return Err(WorkProofError::InvalidConfig(
            "registry exceeds MAX_REGISTRY_ENTRIES",
        ));
    }
    // Entries valid for this epoch claim operator/pubkey
    // first; a revoked/not-yet-valid first entry (key history) must
    // not block a later rotated valid key. Invalid entries only
    // fill unclaimed operators so verdicts stay KeyRevoked /
    // KeyRegisteredTooLate instead of UnknownOperator.
    let valid_for_epoch = |entry: &WorkKeyRegistration| {
        entry.operator_id != 0
            && entry.work_pubkey != [0u8; 32]
            && !entry
                .revoked_epoch
                .is_some_and(|revoked| revoked <= entry.registered_epoch)
            && entry.registered_epoch < epoch
            && !entry.revoked_epoch.is_some_and(|revoked| epoch >= revoked)
    };
    let mut keys: BTreeMap<u64, WorkKeyRegistration> = BTreeMap::new();
    let mut pubkeys = BTreeSet::new();
    let mut skipped = 0u64;
    for pass_valid in [true, false] {
        for entry in registry {
            if valid_for_epoch(entry) != pass_valid {
                continue;
            }
            let broken_revocation = entry
                .revoked_epoch
                .is_some_and(|revoked| revoked <= entry.registered_epoch);
            if entry.operator_id == 0
                || entry.work_pubkey == [0u8; 32]
                || broken_revocation
                || keys.contains_key(&entry.operator_id)
                || pubkeys.contains(&entry.work_pubkey)
            {
                skipped += 1;
                continue;
            }
            pubkeys.insert(entry.work_pubkey);
            keys.insert(entry.operator_id, *entry);
        }
    }
    Ok((keys, skipped))
}

// ---------------------------------------------------------------------
// Signed work-proof receipts.
// ---------------------------------------------------------------------

/// One signed work claim for one challenged chunk. Every field is
/// inside the signature (see [`WorkProofReceipt::signing_bytes`]),
/// so no field can be altered or transplanted after signing.
/// There is deliberately no self-reported submission time: the
/// checker supplies the observed slot in [`ReceiptSubmission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkProofReceipt {
    pub version: u16,
    pub operator_id: u64,
    pub epoch: u64,
    pub chunk_id: u64,
    /// Must equal `derive_challenge_id(seed, epoch, operator, chunk)`.
    pub challenge_id: [u8; 32],
    /// Claimed root for the chunk; must equal the canonical root.
    pub claimed_root: [u8; 32],
    /// Must equal the chunk size exactly (no inflated/partial claim).
    pub txs_verified: u64,
    /// Per-operator nonce. Reusing a nonce for different content is
    /// equivocation evidence; exact resubmission is a duplicate.
    pub nonce: u64,
    pub signature: [u8; 64],
}

impl WorkProofReceipt {
    /// Canonical bytes the work key signs: domain string, then each
    /// field length-prefixed big-endian. Encoding only — the
    /// signature itself is established Ed25519, produced by the
    /// operator's signer and checked via [`SignatureVerifierFn`].
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        let mut field = |bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
        };
        field(RECEIPT_SIGNING_DOMAIN);
        field(&self.version.to_be_bytes());
        field(&self.operator_id.to_be_bytes());
        field(&self.epoch.to_be_bytes());
        field(&self.chunk_id.to_be_bytes());
        field(&self.challenge_id);
        field(&self.claimed_root);
        field(&self.txs_verified.to_be_bytes());
        field(&self.nonce.to_be_bytes());
        out
    }

    /// Digest identifying this exact receipt (signature included),
    /// for duplicate detection and equivocation evidence records.
    pub fn digest(&self, hash: &DigestFn) -> [u8; 32] {
        hash(
            RECEIPT_DIGEST_DOMAIN,
            &[&self.signing_bytes(), &self.signature],
        )
    }
}

/// A receipt as observed by the checker. `observed_slot` is when
/// the checker saw it — the only slot the deadline check trusts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptSubmission {
    pub receipt: WorkProofReceipt,
    pub observed_slot: u64,
}

/// Caller-supplied verification context. `canonical_roots` must
/// have exactly `num_chunks` entries and come from a source the
/// caller trusts independently of the operators being checked.
#[derive(Debug, Clone, Copy)]
pub struct VerifyContext<'a> {
    pub epoch: u64,
    /// The credit path takes a commitment-verified
    /// [`RevealedSeed`], not a raw caller-invented seed, so
    /// commit-before-registration-close is a property of the API.
    /// `epoch` must equal `revealed.epoch()` (validated).
    pub revealed: &'a RevealedSeed,
    pub num_chunks: u64,
    pub txs_per_chunk: u64,
    pub issued_slot: u64,
    pub deadline_slot: u64,
    pub canonical_roots: &'a [[u8; 32]],
}

impl VerifyContext<'_> {
    pub fn seed(&self) -> [u8; 32] {
        self.revealed.seed()
    }
}

/// Assignment enforcement for the credit-bearing path (
/// finding 3): the exact challenged `(operator_id, chunk_id)`
/// pairs for this epoch (derive them with
/// [`select_challenged_chunks`] per operator and flatten with
/// [`challenged_pairs`]), the per-operator verified quota, and
/// the per-chunk replication cap. A correctly signed receipt for
/// an unchallenged chunk earns nothing
/// ([`ReceiptRejection::UnchallengedChunk`]); verified receipts
/// beyond quota/cap earn nothing
/// ([`ReceiptRejection::QuotaExceeded`] /
/// [`ReceiptRejection::ReplicationCapExceeded`]), selected in
/// seed-rank order so input order and low operator ids confer no
/// advantage. Duplicate or out-of-range pairs are ignored (they
/// can never match a valid receipt), not whole-set errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignmentPolicy<'a> {
    pub challenged: &'a [(u64, u64)],
    /// Maximum verified receipts per operator this epoch (the
    /// caller's weight-derived quota; must be non-zero).
    pub max_verified_per_operator: u64,
    /// Maximum verified distinct operators per chunk (must be
    /// non-zero). Counts identities, not independent execution
    /// ([`COPY_ROOT_LIMIT_LABEL`]).
    pub replication_cap: u64,
}

impl AssignmentPolicy<'_> {
    fn validate(&self) -> Result<(), WorkProofError> {
        if self.max_verified_per_operator == 0 {
            return Err(WorkProofError::InvalidConfig(
                "max_verified_per_operator must be non-zero",
            ));
        }
        if self.replication_cap == 0 {
            return Err(WorkProofError::InvalidConfig(
                "replication_cap must be non-zero",
            ));
        }
        if self.challenged.len() > MAX_CHALLENGED_PAIRS {
            return Err(WorkProofError::InvalidConfig(
                "challenged pairs exceed MAX_CHALLENGED_PAIRS",
            ));
        }
        Ok(())
    }
}

/// Flatten derived challenges into [`AssignmentPolicy`] pairs.
pub fn challenged_pairs(challenges: &[Challenge]) -> Vec<(u64, u64)> {
    challenges
        .iter()
        .map(|c| (c.operator_id, c.chunk_id))
        .collect()
}

/// Why one receipt earned nothing. Exactly one reason per rejected
/// receipt, in the deterministic check order of [`verify_receipts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptRejection {
    UnsupportedVersion(u16),
    ZeroOperatorId,
    ZeroChallengeId,
    ZeroClaimedRoot,
    ZeroSignature,
    EpochMismatch,
    ChunkOutOfRange,
    WrongTxCount,
    /// Observed at/before issue or after the deadline. A late
    /// receipt may be honest work; it is still not in-window proof.
    OutsideResponseWindow,
    UnknownOperator,
    /// Key registered in/after the receipt epoch (registration must
    /// close before the epoch it answers for).
    KeyRegisteredTooLate,
    KeyRevoked,
    /// Challenge id is not this operator+epoch+chunk's challenge:
    /// copied, transplanted, or from another seed/epoch.
    ChallengeMismatch,
    /// Signature does not verify under the registered work key.
    /// Checked *before* the root, so a forgery
    /// naming a victim is always this, never attributable evidence,
    /// and must never feed slashing.
    InvalidSignature,
    /// Claimed root is not the canonical root **and the signature
    /// verified first**: attributable false-claim evidence, recorded
    /// in full in the report's `signed_root_mismatches`. Never
    /// credited. An unsigned/garbage-signature fake root is
    /// [`Self::InvalidSignature`] instead, so honest operators
    /// cannot be framed by forged fake-root receipts.
    RootMismatch,
    /// Correctly signed canonical-root receipt for a chunk this
    /// operator was not challenged on (assignment-enforced path
    /// only). Self-selected work earns nothing.
    UnchallengedChunk,
    /// Verified-eligible receipt beyond the operator's epoch quota
    /// (assignment-enforced path / ledger only).
    QuotaExceeded,
    /// Verified-eligible receipt beyond the chunk's replication
    /// cap (assignment-enforced path / ledger only).
    ReplicationCapExceeded,
    /// Byte-identical resubmission of an already-counted receipt.
    DuplicateReceipt,
    /// Same operator+chunk already verified with the same root
    /// (different nonce): one credit per operator per chunk.
    DuplicateWork,
    /// Same operator+nonce, different signed content, or two
    /// different signed roots for one chunk. Both sides rejected;
    /// see `equivocations` in the report.
    Equivocation,
    /// Receipt was otherwise valid but the bound-credit layer
    /// rejected it (copy/late/missing commitment, wrong private
    /// response, unassigned expected response, ...). The exact
    /// reason is the `BoundRejection` in the bound report; this
    /// variant only keeps the embedded receipt report from
    /// counting it as verified/creditable.
    BoundCreditRejected,
}

impl ReceiptRejection {
    /// True when this verdict was reached only after the signature
    /// verified under the registered work key, so the receipt is
    /// attributable to that key holder. Every other rejection is
    /// either a forgery or was never signature-checked and must
    /// never feed slashing or nonce-poisoning state.
    pub fn signature_was_verified(&self) -> bool {
        matches!(
            self,
            Self::RootMismatch
                | Self::UnchallengedChunk
                | Self::QuotaExceeded
                | Self::ReplicationCapExceeded
                | Self::DuplicateReceipt
                | Self::DuplicateWork
                | Self::Equivocation
                | Self::BoundCreditRejected
        )
    }

    /// True only for slashable-offence evidence classes: a signed
    /// fake root or signed equivocation. Custody/slashing itself
    /// does not exist here, and hot-key compromise disputes remain
    /// an open design blocker before any slash could be real.
    pub fn is_attributable_evidence(&self) -> bool {
        matches!(self, Self::RootMismatch | Self::Equivocation)
    }
}

/// Per-receipt verdict, in input order. Decisions (which duplicate
/// counts, equivocation pairing) are canonical-order based, so
/// shuffling the input cannot change who gets credit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptVerdict {
    pub receipt_digest: [u8; 32],
    pub operator_id: u64,
    pub chunk_id: u64,
    pub rejection: Option<ReceiptRejection>,
}

impl ReceiptVerdict {
    pub fn verified(&self) -> bool {
        self.rejection.is_none()
    }
}

/// Attributable equivocation: one operator signed conflicting
/// receipts. This is evidence a custody/slashing layer *could*
/// adjudicate; nothing here slashes or pays anyone. The full
/// signed receipts are carried (not only digests) so a third party
/// can re-verify signatures without trusting a receipt server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationEvidence {
    pub operator_id: u64,
    /// Chunks named by the conflicting signed receipts, sorted.
    pub chunk_ids: Vec<u64>,
    /// Digests of the conflicting signed receipts, sorted.
    pub receipt_digests: Vec<[u8; 32]>,
    /// The conflicting signed receipts themselves, sorted by digest.
    pub receipts: Vec<WorkProofReceipt>,
}

/// Attributable signed fake root: signature verified, root is not
/// canonical. Self-checking evidence (re-verify `receipt` under
/// the registered key, compare `claimed_root` to
/// `canonical_root`); a forgery can never produce this record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedRootMismatchEvidence {
    pub operator_id: u64,
    pub chunk_id: u64,
    pub canonical_root: [u8; 32],
    pub receipt_digest: [u8; 32],
    pub receipt: WorkProofReceipt,
}

/// Whole-batch outcome. `verified` receipts are attributable,
/// in-window, canonical-root claims — still not proof the work was
/// executed ([`COPY_ROOT_LIMIT_LABEL`]). Only a report with
/// `assignment_enforced == true` (from
/// [`verify_receipts_with_assignment`] / [`ReceiptLedger`]) may
/// feed credit; the plain classifier's count is unenforced
/// ([`UNENFORCED_ASSIGNMENT_LABEL`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptReport {
    pub submitted: u64,
    pub verified: u64,
    /// Distinct chunks with at least one verified receipt in this
    /// batch.
    pub verified_unique_chunks: u64,
    /// True iff challenged set + quota + replication cap were
    /// enforced for this report.
    pub assignment_enforced: bool,
    /// Registry entries skipped as zero/duplicate/broken instead
    /// of rejecting the whole snapshot.
    pub registry_entries_skipped: u64,
    pub verdicts: Vec<ReceiptVerdict>,
    pub equivocations: Vec<EquivocationEvidence>,
    /// Signed fake-root evidence records, canonical order.
    pub signed_root_mismatches: Vec<SignedRootMismatchEvidence>,
}

impl ReceiptReport {
    pub fn rejected(&self, reason: ReceiptRejection) -> u64 {
        self.verdicts
            .iter()
            .filter(|v| v.rejection == Some(reason))
            .count() as u64
    }
}

/// Seed-rank used to select among quota/replication contenders:
/// deterministic, input-order independent, and not biased toward
/// low operator ids. Same rank derivation as
/// challenge selection; ids are fixed before seed reveal in the
/// lifecycle model, so the rank cannot be ground after the fact
/// without breaking that ordering (a named model limit).
fn selection_rank(
    hash: &DigestFn,
    seed: &[u8; 32],
    epoch: u64,
    operator_id: u64,
    chunk_id: u64,
) -> [u8; 32] {
    hash(
        CHALLENGE_RANK_DOMAIN,
        &[
            seed,
            &epoch.to_be_bytes(),
            &operator_id.to_be_bytes(),
            &chunk_id.to_be_bytes(),
        ],
    )
}

/// Verify one batch of receipt submissions **without** assignment
/// enforcement. Labelled unenforced classifier only
/// ([`UNENFORCED_ASSIGNMENT_LABEL`]): challenged set, quota, and
/// replication cap are NOT checked, so `verified` can exceed all
/// three and must never feed credit. Credit-bearing callers must
/// use [`verify_receipts_with_assignment`] through
/// [`ReceiptLedger`]. Kept because adding policy fields to
/// [`VerifyContext`] would break every struct literal building one.
pub fn verify_receipts(
    hash: &DigestFn,
    verify_signature: &SignatureVerifierFn,
    context: &VerifyContext,
    registry: &[WorkKeyRegistration],
    submissions: &[ReceiptSubmission],
) -> Result<ReceiptReport, WorkProofError> {
    verify_receipts_inner(hash, verify_signature, context, None, registry, submissions)
}

/// Verify one batch **with** assignment enforcement (
/// finding 3): only challenged `(operator, chunk)` pairs can
/// verify, at most `policy.max_verified_per_operator` verified
/// receipts per operator, and at most `policy.replication_cap`
/// verified distinct operators per chunk. Stateless across
/// batches: drive it through [`ReceiptLedger`] so duplicates,
/// equivocation, quota, and replication also hold across batches
/// (finding 6).
pub fn verify_receipts_with_assignment(
    hash: &DigestFn,
    verify_signature: &SignatureVerifierFn,
    context: &VerifyContext,
    policy: &AssignmentPolicy,
    registry: &[WorkKeyRegistration],
    submissions: &[ReceiptSubmission],
) -> Result<ReceiptReport, WorkProofError> {
    verify_receipts_inner(
        hash,
        verify_signature,
        context,
        Some(policy),
        registry,
        submissions,
    )
}

/// Shared verification core.
///
/// Check order per receipt: version/zero fields, epoch, chunk
/// range, exact tx count, observed window, registry membership
/// and key validity window, challenge binding, **strict signature,
/// then canonical root** (signature first, so
/// a signed fake root is attributable
/// [`ReceiptRejection::RootMismatch`] evidence while a forgery is
/// [`ReceiptRejection::InvalidSignature`] and can never frame an
/// operator; the batch bound caps the signature work this costs).
/// Assignment membership then applies to otherwise-valid receipts,
/// followed by batch rules among signature-valid receipts:
/// equivocation (same nonce different signed content, or same
/// chunk different signed roots — including signed fake-root and
/// unchallenged receipts, which keep their own rejection reason
/// but join the evidence), exact duplicates, duplicate work, and
/// finally quota/replication selection in seed-rank order. All
/// decisions are canonical-order based, so shuffling the input
/// cannot change who gets credit.
fn verify_receipts_inner(
    hash: &DigestFn,
    verify_signature: &SignatureVerifierFn,
    context: &VerifyContext,
    policy: Option<&AssignmentPolicy>,
    registry: &[WorkKeyRegistration],
    submissions: &[ReceiptSubmission],
) -> Result<ReceiptReport, WorkProofError> {
    let invalid = WorkProofError::InvalidConfig;
    if context.num_chunks == 0 || context.num_chunks > MAX_WORK_PROOF_CHUNKS {
        return Err(invalid("num_chunks outside 1..=MAX_WORK_PROOF_CHUNKS"));
    }
    if context.txs_per_chunk == 0 {
        return Err(invalid("txs_per_chunk must be non-zero"));
    }
    if context.seed() == [0u8; 32] || context.epoch != context.revealed.epoch() {
        return Err(invalid("seed must be non-zero"));
    }
    if context.issued_slot < context.revealed.revealed_slot() {
        return Err(invalid("issued_slot before seed reveal (D4-43)"));
    }
    if context.deadline_slot <= context.issued_slot {
        return Err(invalid("deadline_slot must be after issued_slot"));
    }
    if context.canonical_roots.len() as u64 != context.num_chunks {
        return Err(invalid("canonical_roots length must equal num_chunks"));
    }
    if submissions.len() > MAX_RECEIPTS_PER_BATCH {
        return Err(invalid("batch exceeds MAX_RECEIPTS_PER_BATCH"));
    }
    if let Some(policy) = policy {
        policy.validate()?;
    }
    let challenged: Option<BTreeSet<(u64, u64)>> = policy.map(|p| {
        p.challenged
            .iter()
            .copied()
            .filter(|&(operator_id, chunk_id)| operator_id != 0 && chunk_id < context.num_chunks)
            .collect()
    });
    let (keys, registry_entries_skipped) = sanitize_registry(registry, context.epoch)?;

    let digests: Vec<[u8; 32]> = submissions.iter().map(|s| s.receipt.digest(hash)).collect();
    let mut rejections: Vec<Option<ReceiptRejection>> = vec![None; submissions.len()];

    for (i, submission) in submissions.iter().enumerate() {
        let r = &submission.receipt;
        let rejection = if r.version != WORK_PROOF_RECEIPT_VERSION {
            Some(ReceiptRejection::UnsupportedVersion(r.version))
        } else if r.operator_id == 0 {
            Some(ReceiptRejection::ZeroOperatorId)
        } else if r.challenge_id == [0u8; 32] {
            Some(ReceiptRejection::ZeroChallengeId)
        } else if r.claimed_root == [0u8; 32] {
            Some(ReceiptRejection::ZeroClaimedRoot)
        } else if r.signature == [0u8; 64] {
            Some(ReceiptRejection::ZeroSignature)
        } else if r.epoch != context.epoch {
            Some(ReceiptRejection::EpochMismatch)
        } else if r.chunk_id >= context.num_chunks {
            Some(ReceiptRejection::ChunkOutOfRange)
        } else if r.txs_verified != context.txs_per_chunk {
            Some(ReceiptRejection::WrongTxCount)
        } else if submission.observed_slot <= context.issued_slot
            || submission.observed_slot > context.deadline_slot
        {
            Some(ReceiptRejection::OutsideResponseWindow)
        } else if !keys.contains_key(&r.operator_id) {
            Some(ReceiptRejection::UnknownOperator)
        } else {
            let entry = &keys[&r.operator_id];
            if entry.registered_epoch >= r.epoch {
                Some(ReceiptRejection::KeyRegisteredTooLate)
            } else if entry
                .revoked_epoch
                .is_some_and(|revoked| r.epoch >= revoked)
            {
                Some(ReceiptRejection::KeyRevoked)
            } else if r.challenge_id
                != derive_challenge_id(hash, &context.seed(), r.epoch, r.operator_id, r.chunk_id)
            {
                Some(ReceiptRejection::ChallengeMismatch)
            } else if !verify_signature(&entry.work_pubkey, &r.signature, &r.signing_bytes()) {
                // Signature BEFORE root: forgeries are never
                // attributable fake-root evidence (finding 7).
                Some(ReceiptRejection::InvalidSignature)
            } else if r.claimed_root != context.canonical_roots[r.chunk_id as usize] {
                Some(ReceiptRejection::RootMismatch)
            } else {
                None
            }
        };
        rejections[i] = rejection;
    }

    // Signed fake-root evidence, canonical order, full receipts.
    let mut signed_root_mismatches: Vec<SignedRootMismatchEvidence> = submissions
        .iter()
        .enumerate()
        .filter(|(i, _)| rejections[*i] == Some(ReceiptRejection::RootMismatch))
        .map(|(i, s)| SignedRootMismatchEvidence {
            operator_id: s.receipt.operator_id,
            chunk_id: s.receipt.chunk_id,
            canonical_root: context.canonical_roots[s.receipt.chunk_id as usize],
            receipt_digest: digests[i],
            receipt: s.receipt,
        })
        .collect();
    signed_root_mismatches.sort_by_key(|e| (e.operator_id, e.chunk_id, e.receipt_digest));
    signed_root_mismatches.dedup_by_key(|e| e.receipt_digest);

    // Assignment membership for otherwise-valid receipts.
    if let Some(challenged) = &challenged {
        for (i, submission) in submissions.iter().enumerate() {
            let r = &submission.receipt;
            if rejections[i].is_none() && !challenged.contains(&(r.operator_id, r.chunk_id)) {
                rejections[i] = Some(ReceiptRejection::UnchallengedChunk);
            }
        }
    }

    // Equivocation among ALL signature-valid receipts (verified
    // candidates, signed fake roots, unchallenged): same
    // (operator, nonce) with different content, or same
    // (operator, chunk) with different signed roots.
    let signature_valid: Vec<usize> = (0..submissions.len())
        .filter(|&i| {
            rejections[i].is_none() || rejections[i].is_some_and(|r| r.signature_was_verified())
        })
        .collect();
    let mut equivocating: BTreeSet<usize> = BTreeSet::new();
    let mut by_nonce: BTreeMap<(u64, u64), Vec<usize>> = BTreeMap::new();
    let mut by_chunk: BTreeMap<(u64, u64), Vec<usize>> = BTreeMap::new();
    for &i in &signature_valid {
        let r = &submissions[i].receipt;
        by_nonce
            .entry((r.operator_id, r.nonce))
            .or_default()
            .push(i);
        by_chunk
            .entry((r.operator_id, r.chunk_id))
            .or_default()
            .push(i);
    }
    for group in by_nonce.values() {
        let distinct: BTreeSet<[u8; 32]> = group.iter().map(|&i| digests[i]).collect();
        if distinct.len() > 1 {
            equivocating.extend(group.iter().copied());
        }
    }
    for group in by_chunk.values() {
        let roots: BTreeSet<[u8; 32]> = group
            .iter()
            .map(|&i| submissions[i].receipt.claimed_root)
            .collect();
        if roots.len() > 1 {
            equivocating.extend(group.iter().copied());
        }
    }
    // Evidence grouped by operator; full receipts sorted by digest.
    // A signed fake root keeps RootMismatch as its verdict reason
    // (it is already attributable evidence) but joins equivocation
    // evidence; every other equivocating receipt is rejected as
    // Equivocation.
    let mut evidence: BTreeMap<u64, BTreeMap<[u8; 32], WorkProofReceipt>> = BTreeMap::new();
    for &i in &equivocating {
        if rejections[i] != Some(ReceiptRejection::RootMismatch) {
            rejections[i] = Some(ReceiptRejection::Equivocation);
        }
        let r = submissions[i].receipt;
        evidence
            .entry(r.operator_id)
            .or_default()
            .insert(digests[i], r);
    }
    let equivocations: Vec<EquivocationEvidence> = evidence
        .into_iter()
        .map(|(operator_id, by_digest)| EquivocationEvidence {
            operator_id,
            chunk_ids: by_digest
                .values()
                .map(|r| r.chunk_id)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            receipt_digests: by_digest.keys().copied().collect(),
            receipts: by_digest.into_values().collect(),
        })
        .collect();

    // Duplicates among remaining candidates, canonical order:
    // exact resubmission, then same operator+chunk.
    let mut candidates: Vec<usize> = (0..submissions.len())
        .filter(|&i| rejections[i].is_none())
        .collect();
    candidates.sort_by_key(|&i| {
        let r = &submissions[i].receipt;
        (r.operator_id, r.chunk_id, r.nonce, digests[i])
    });
    let mut seen_digests = BTreeSet::new();
    let mut seen_work = BTreeSet::new();
    for &i in &candidates {
        let r = &submissions[i].receipt;
        if !seen_digests.insert(digests[i]) {
            rejections[i] = Some(ReceiptRejection::DuplicateReceipt);
        } else if !seen_work.insert((r.operator_id, r.chunk_id)) {
            rejections[i] = Some(ReceiptRejection::DuplicateWork);
        }
    }

    // Quota + replication selection in seed-rank order.
    if let Some(policy) = policy {
        let mut contenders: Vec<usize> = (0..submissions.len())
            .filter(|&i| rejections[i].is_none())
            .collect();
        contenders.sort_by_key(|&i| {
            let r = &submissions[i].receipt;
            (
                selection_rank(
                    hash,
                    &context.seed(),
                    context.epoch,
                    r.operator_id,
                    r.chunk_id,
                ),
                r.operator_id,
                r.chunk_id,
                r.nonce,
                digests[i],
            )
        });
        let mut per_operator: BTreeMap<u64, u64> = BTreeMap::new();
        let mut per_chunk: BTreeMap<u64, u64> = BTreeMap::new();
        for &i in &contenders {
            let r = &submissions[i].receipt;
            let operator_count = per_operator.entry(r.operator_id).or_insert(0);
            if *operator_count >= policy.max_verified_per_operator {
                rejections[i] = Some(ReceiptRejection::QuotaExceeded);
                continue;
            }
            let chunk_count = per_chunk.entry(r.chunk_id).or_insert(0);
            if *chunk_count >= policy.replication_cap {
                rejections[i] = Some(ReceiptRejection::ReplicationCapExceeded);
                continue;
            }
            *operator_count += 1;
            *chunk_count += 1;
        }
    }

    let verdicts: Vec<ReceiptVerdict> = submissions
        .iter()
        .enumerate()
        .map(|(i, s)| ReceiptVerdict {
            receipt_digest: digests[i],
            operator_id: s.receipt.operator_id,
            chunk_id: s.receipt.chunk_id,
            rejection: rejections[i],
        })
        .collect();
    let verified_chunks: BTreeSet<u64> = verdicts
        .iter()
        .filter(|v| v.verified())
        .map(|v| v.chunk_id)
        .collect();
    Ok(ReceiptReport {
        submitted: submissions.len() as u64,
        verified: verdicts.iter().filter(|v| v.verified()).count() as u64,
        verified_unique_chunks: verified_chunks.len() as u64,
        assignment_enforced: policy.is_some(),
        registry_entries_skipped,
        verdicts,
        equivocations,
        signed_root_mismatches,
    })
}

/// Stateful cross-batch guard for one epoch:
/// owns seen signature-valid receipt digests, credited
/// `(operator, chunk)` work, `(operator, nonce)` history,
/// per-operator verified counts, and per-chunk credited operator
/// sets, so replaying a receipt, splitting equivocation across
/// batches, or exceeding quota/replication across batches earns
/// nothing in later batches. Assignment enforcement is mandatory
/// here — there is no unenforced ledger path.
///
/// Exact limits: state is in-memory and single-checker; persisting
/// it across restarts and gossiping equivocation evidence between
/// checkers are not implemented, so a restarted/second checker
/// without this state can still double-credit. A receipt credited
/// in an earlier batch is not retroactively un-credited when a
/// later batch proves equivocation: the operator is marked
/// equivocated, later receipts earn nothing, evidence is emitted,
/// and credit must only be finalized after the epoch's evidence
/// window by a layer that can claw back. Forged receipts never
/// enter the state, so they cannot poison a victim's nonce.
/// Registry/identity binding and copy-root limits still apply
/// ([`IDENTITY_BINDING_BLOCKER_LABEL`], [`COPY_ROOT_LIMIT_LABEL`]).
#[derive(Debug)]
pub struct ReceiptLedger {
    epoch: u64,
    seen_digests: BTreeSet<[u8; 32]>,
    credited_work: BTreeSet<(u64, u64)>,
    nonce_receipts: BTreeMap<(u64, u64), WorkProofReceipt>,
    /// First signed root per (operator, chunk) across batches.
    chunk_roots: BTreeMap<(u64, u64), WorkProofReceipt>,
    operator_verified: BTreeMap<u64, u64>,
    chunk_operators: BTreeMap<u64, BTreeSet<u64>>,
    equivocated_operators: BTreeSet<u64>,
    /// Hash of context/policy/registry bound on first batch.
    binding: Option<[u8; 32]>,
}

fn ledger_binding(
    hash: &DigestFn,
    context: &VerifyContext,
    policy: &AssignmentPolicy,
    registry: &[WorkKeyRegistration],
    extra: &[[u8; 32]],
) -> [u8; 32] {
    // Hash-chain binding, NOT an XOR combine. XOR let
    // duplicate entries cancel in pairs (challenged
    // [(1,0),(1,0)] bound identically to [(2,0),(2,0)]), and it
    // ignored order where order is semantic: canonical roots are
    // per-chunk-index and registry order decides first-wins
    // collisions, so swapping either between batches went
    // undetected and the substituted policy/registry could credit
    // work the first batch never assigned. Roots and registry are
    // therefore chained in given order with their index; the
    // challenged set and `extra` (order-insensitive multisets)
    // are sorted first, duplicates retained, then chained.
    let mut acc = hash(
        b"shc.small-operator.ledger-binding.v3",
        &[
            &context.epoch.to_be_bytes(),
            &context.seed(),
            &context.num_chunks.to_be_bytes(),
            &context.txs_per_chunk.to_be_bytes(),
            &context.issued_slot.to_be_bytes(),
            &context.deadline_slot.to_be_bytes(),
            &policy.max_verified_per_operator.to_be_bytes(),
            &policy.replication_cap.to_be_bytes(),
            &(context.canonical_roots.len() as u64).to_be_bytes(),
            &(policy.challenged.len() as u64).to_be_bytes(),
            &(registry.len() as u64).to_be_bytes(),
            &(extra.len() as u64).to_be_bytes(),
        ],
    );
    let mut chain = |domain: &[u8], digest: [u8; 32]| {
        acc = hash(domain, &[&acc, &digest]);
    };
    for (index, root) in context.canonical_roots.iter().enumerate() {
        let digest = hash(b"root", &[&(index as u64).to_be_bytes(), root]);
        chain(b"shc.small-operator.ledger-binding.root.v3", digest);
    }
    let mut challenged: Vec<(u64, u64)> = policy.challenged.to_vec();
    challenged.sort_unstable();
    for (op, chunk) in challenged {
        let digest = hash(b"challenged", &[&op.to_be_bytes(), &chunk.to_be_bytes()]);
        chain(b"shc.small-operator.ledger-binding.challenged.v3", digest);
    }
    for (index, e) in registry.iter().enumerate() {
        let digest = hash(
            b"registry",
            &[
                &(index as u64).to_be_bytes(),
                &e.operator_id.to_be_bytes(),
                &e.work_pubkey,
                &e.registered_epoch.to_be_bytes(),
                &e.revoked_epoch.unwrap_or(u64::MAX).to_be_bytes(),
            ],
        );
        chain(b"shc.small-operator.ledger-binding.registry.v3", digest);
    }
    let mut extra_sorted: Vec<[u8; 32]> = extra.to_vec();
    extra_sorted.sort_unstable();
    for e in extra_sorted {
        let digest = hash(b"extra", &[&e]);
        chain(b"shc.small-operator.ledger-binding.extra.v3", digest);
    }
    acc
}

impl ReceiptLedger {
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            seen_digests: BTreeSet::new(),
            credited_work: BTreeSet::new(),
            nonce_receipts: BTreeMap::new(),
            chunk_roots: BTreeMap::new(),
            operator_verified: BTreeMap::new(),
            chunk_operators: BTreeMap::new(),
            equivocated_operators: BTreeSet::new(),
            binding: None,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Distinct signature-valid receipts remembered this epoch.
    pub fn signature_valid_seen(&self) -> u64 {
        self.seen_digests.len() as u64
    }

    /// Credited `(operator, chunk)` pairs so far this epoch.
    pub fn credited_receipts(&self) -> u64 {
        self.credited_work.len() as u64
    }

    pub fn is_equivocated(&self, operator_id: u64) -> bool {
        self.equivocated_operators.contains(&operator_id)
    }

    /// Credited `(operator, chunk)` pairs excluding every operator
    /// later proven equivocating. This — not the per-batch
    /// `verified` counts — is the only set a credit layer may
    /// finalize after the epoch evidence window: equivocation
    /// proven in a later batch retroactively removes the operator's
    /// earlier credited work here.
    pub fn final_credited_work(&self) -> Vec<(u64, u64)> {
        self.credited_work
            .iter()
            .copied()
            .filter(|(operator_id, _)| !self.equivocated_operators.contains(operator_id))
            .collect()
    }

    /// Verify one batch with assignment enforcement plus this
    /// ledger's cross-batch state, updating the state with every
    /// signature-valid receipt in the batch.
    pub fn verify_batch(
        &mut self,
        hash: &DigestFn,
        verify_signature: &SignatureVerifierFn,
        context: &VerifyContext,
        policy: &AssignmentPolicy,
        registry: &[WorkKeyRegistration],
        submissions: &[ReceiptSubmission],
    ) -> Result<ReceiptReport, WorkProofError> {
        if context.epoch != self.epoch {
            return Err(WorkProofError::InvalidConfig(
                "ledger epoch does not match context epoch",
            ));
        }
        let binding = ledger_binding(hash, context, policy, registry, &[]);
        if self.binding.is_some_and(|bound| bound != binding) {
            return Err(WorkProofError::InvalidConfig(
                "ledger policy/context/registry binding changed between batches (D-17)",
            ));
        }
        let mut report = verify_receipts_with_assignment(
            hash,
            verify_signature,
            context,
            policy,
            registry,
            submissions,
        )?;

        // Signature-valid indices: verified, or rejected only after
        // the signature checked out. Forgery/structural rejections
        // never touch ledger state (no nonce poisoning).
        let signature_valid: Vec<usize> = (0..submissions.len())
            .filter(|&i| {
                report.verdicts[i].rejection.is_none()
                    || report.verdicts[i]
                        .rejection
                        .is_some_and(|r| r.signature_was_verified())
            })
            .collect();
        let new_digests: BTreeSet<[u8; 32]> = signature_valid
            .iter()
            .map(|&i| report.verdicts[i].receipt_digest)
            .filter(|d| !self.seen_digests.contains(d))
            .collect();
        if self.seen_digests.len() + new_digests.len() > MAX_LEDGER_SIGNATURE_VALID_RECEIPTS {
            return Err(WorkProofError::InvalidConfig(
                "ledger signature-valid receipt bound exceeded for epoch",
            ));
        }

        // Cross-batch conflicts: same (operator, nonce) different
        // content, OR same (operator, chunk) different signed root
        // under any nonce, including fake-root receipts.
        let mut cross_batch_conflicts: BTreeMap<usize, WorkProofReceipt> = BTreeMap::new();
        for &i in &signature_valid {
            let r = &submissions[i].receipt;
            if let Some(stored) = self.nonce_receipts.get(&(r.operator_id, r.nonce))
                && stored.digest(hash) != report.verdicts[i].receipt_digest
            {
                cross_batch_conflicts.insert(i, *stored);
            }
            if let Some(stored) = self.chunk_roots.get(&(r.operator_id, r.chunk_id))
                && stored.claimed_root != r.claimed_root
            {
                cross_batch_conflicts.entry(i).or_insert(*stored);
            }
        }

        // Apply cross-batch rules to in-batch-verified receipts in
        // seed-rank order (same selection order as the batch core).
        let mut candidates: Vec<usize> = (0..submissions.len())
            .filter(|&i| report.verdicts[i].verified())
            .collect();
        candidates.sort_by_key(|&i| {
            let r = &submissions[i].receipt;
            (
                selection_rank(
                    hash,
                    &context.seed(),
                    context.epoch,
                    r.operator_id,
                    r.chunk_id,
                ),
                r.operator_id,
                r.chunk_id,
                r.nonce,
                report.verdicts[i].receipt_digest,
            )
        });
        for &i in &candidates {
            let r = submissions[i].receipt;
            let digest = report.verdicts[i].receipt_digest;
            let rejection = if self.equivocated_operators.contains(&r.operator_id)
                || cross_batch_conflicts.contains_key(&i)
            {
                Some(ReceiptRejection::Equivocation)
            } else if self.seen_digests.contains(&digest) {
                Some(ReceiptRejection::DuplicateReceipt)
            } else if self.credited_work.contains(&(r.operator_id, r.chunk_id)) {
                Some(ReceiptRejection::DuplicateWork)
            } else if self
                .operator_verified
                .get(&r.operator_id)
                .copied()
                .unwrap_or(0)
                >= policy.max_verified_per_operator
            {
                Some(ReceiptRejection::QuotaExceeded)
            } else if self
                .chunk_operators
                .get(&r.chunk_id)
                .map(|ops| ops.len() as u64)
                .unwrap_or(0)
                >= policy.replication_cap
            {
                Some(ReceiptRejection::ReplicationCapExceeded)
            } else {
                None
            };
            match rejection {
                Some(reason) => report.verdicts[i].rejection = Some(reason),
                None => {
                    self.credited_work.insert((r.operator_id, r.chunk_id));
                    *self.operator_verified.entry(r.operator_id).or_insert(0) += 1;
                    self.chunk_operators
                        .entry(r.chunk_id)
                        .or_default()
                        .insert(r.operator_id);
                }
            }
        }

        // Merge cross-batch equivocation evidence (stored + new
        // signed receipts) into the report, grouped by operator.
        if !cross_batch_conflicts.is_empty() {
            let mut by_operator: BTreeMap<u64, BTreeMap<[u8; 32], WorkProofReceipt>> =
                BTreeMap::new();
            for evidence in report.equivocations.drain(..) {
                let entry = by_operator.entry(evidence.operator_id).or_default();
                for receipt in evidence.receipts {
                    entry.insert(receipt.digest(hash), receipt);
                }
            }
            for (&i, stored) in &cross_batch_conflicts {
                let r = submissions[i].receipt;
                let entry = by_operator.entry(r.operator_id).or_default();
                entry.insert(stored.digest(hash), *stored);
                entry.insert(report.verdicts[i].receipt_digest, r);
            }
            report.equivocations = by_operator
                .into_iter()
                .map(|(operator_id, by_digest)| EquivocationEvidence {
                    operator_id,
                    chunk_ids: by_digest
                        .values()
                        .map(|r| r.chunk_id)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect(),
                    receipt_digests: by_digest.keys().copied().collect(),
                    receipts: by_digest.into_values().collect(),
                })
                .collect();
        }

        // Record state: seen digests, first signed receipt per
        // nonce, equivocated operators. Canonical order so the
        // stored nonce receipt does not depend on input order.
        let mut ordered = signature_valid.clone();
        ordered.sort_by_key(|&i| {
            let r = &submissions[i].receipt;
            (
                r.operator_id,
                r.chunk_id,
                r.nonce,
                report.verdicts[i].receipt_digest,
            )
        });
        for &i in &ordered {
            let r = submissions[i].receipt;
            self.seen_digests.insert(report.verdicts[i].receipt_digest);
            self.nonce_receipts
                .entry((r.operator_id, r.nonce))
                .or_insert(r);
            self.chunk_roots
                .entry((r.operator_id, r.chunk_id))
                .or_insert(r);
            if cross_batch_conflicts.contains_key(&i)
                || report.verdicts[i].rejection == Some(ReceiptRejection::Equivocation)
            {
                self.equivocated_operators.insert(r.operator_id);
            }
        }
        // In-batch equivocation evidence marks the operator
        // even when verdicts stayed RootMismatch.
        for evidence in &report.equivocations {
            self.equivocated_operators.insert(evidence.operator_id);
        }
        self.binding = Some(binding);
        // Equivocated operators free quota/replication
        // slots for later batches (recompute counters from final
        // credited set), so griefing cannot permanently fill a cap.
        self.operator_verified.clear();
        self.chunk_operators.clear();
        for &(operator_id, chunk_id) in &self.credited_work {
            if self.equivocated_operators.contains(&operator_id) {
                continue;
            }
            *self.operator_verified.entry(operator_id).or_insert(0) += 1;
            self.chunk_operators
                .entry(chunk_id)
                .or_default()
                .insert(operator_id);
        }

        report.verified = report.verdicts.iter().filter(|v| v.verified()).count() as u64;
        report.verified_unique_chunks = report
            .verdicts
            .iter()
            .filter(|v| v.verified())
            .map(|v| v.chunk_id)
            .collect::<BTreeSet<_>>()
            .len() as u64;
        Ok(report)
    }
}

// ---------------------------------------------------------------------
// Bound credit: private-input response + commit-reveal (
// Critical 2, copy-the-root). This is the ONLY credit-bearing path
// in this module; the receipt paths above remain attributable-claim
// classifiers whose verified count must not feed credit alone.
//
// Why the public root can never be the credited answer: the
// canonical root of a historical chunk is public before the
// challenge is issued, so signing it (even inside a window, even
// committed early) proves only copying. The credited answer here
// is therefore an operator+challenge-specific *response root* for
// a private-input challenge (example: replay the assigned chunk
// from a checker-chosen intermediate state, or execute a
// checker-chosen tx subset/order, and report the resulting root).
// The checker computes the expected response per assigned
// (operator, chunk) pair independently; this module enforces that
// the expected response is not the public canonical root and is
// not shared with another operator for the same chunk, that a
// signed commitment to it was checker-observed in
// (issued_slot, commit_deadline_slot] with
// commit_deadline_slot < root_disclosure_slot, and that the signed
// reveal (response + salt, opening the commitment) was
// checker-observed in [root_disclosure_slot, deadline_slot].
// Copying the canonical root, copying another operator's
// commitment/reveal, committing after disclosure, revealing early,
// equivocating commitments, or answering unassigned work all earn
// exactly zero, and bound-ineligible receipts never occupy quota
// or replication-cap slots (selection runs after bound filtering).
//
// Exact remaining trust points / blockers, not hidden: (1) the
// private-input challenge generation and expected-response
// computation do not exist in this crate — the caller supplies
// expected responses, and if a caller supplies a response a copier
// can obtain without executing (e.g. from a public RPC), this
// module cannot detect it; it only refuses the degenerate cases
// it can see (public root, shared response). (2) Commitment and
// reveal *observation slots* are checker-observed inputs; a
// checker that backdates observations defeats the timing, so a
// live system needs an append-only, timestamped commitment log
// (must-prove). (3) Registry/identity custody is still unbound
// ([`IDENTITY_BINDING_BLOCKER_LABEL`]); drive this through the
// verified-identity gate in `small_operator::identity`. Credit is
// accounting only: no token, no payout promise, no vote.
// ---------------------------------------------------------------------

/// Label that must accompany any credit figure from the bound
/// path, stating its conditions and its exact blockers.
pub const BOUND_CREDIT_LABEL: &str = "bound credit only: assigned private-input response committed before disclosure \
     and revealed after; public-root copy, batch-public values (work pubkey, receipt \
     digest/signature, reveal salt/response/signature/digest, commitment signing-bytes \
     digest) and adjacent-epoch challenge/rank/seed-commitment derivations as response, \
     batch-public values as salt, low-entropy salt or expected response, \
     late/copied commitment, and \
     unassigned work earn zero; \
     uniform-quota entry points do NOT bound a funded Sybil split (use the identity-cost \
     variants, which derive quotas from bonded identity cost in-module, or the operator-quotas \
     variants with verified-identity weight quotas); private-input generation, \
     expected-response computation, timestamped commitment log, and identity custody are \
     caller/must-prove; batches with known_operators x num_chunks above the \
     public-derivation enumeration bound are refused fail-closed, credit is accounting \
     only with no token or payout promise";

/// Bounds so adversarial commitment/reveal batches cannot force
/// unbounded work (mirrors [`MAX_RECEIPTS_PER_BATCH`]).
pub const MAX_BOUND_COMMITMENTS: usize = 10_000;
/// See [`MAX_BOUND_COMMITMENTS`].
pub const MAX_BOUND_REVEALS: usize = 10_000;
/// Bound on expected-response entries in one policy.
pub const MAX_EXPECTED_RESPONSES: usize = 1_000_000;

const ROOT_COMMIT_DOMAIN: &[u8] = b"shc.small-operator.root-commit.v1";
const ROOT_COMMIT_SIGN_DOMAIN: &[u8] = b"shc.small-operator.root-commit.sign.v1";
const BOUND_REVEAL_SIGN_DOMAIN: &[u8] = b"shc.small-operator.bound-reveal.sign.v1";
const BOUND_REVEAL_DIGEST_DOMAIN: &[u8] = b"shc.small-operator.bound-reveal.v1";

/// Policy for bound credit: assignment enforcement plus the
/// commit/disclose/reveal schedule and the checker-computed
/// expected private-input response per assigned pair.
/// `expected_responses` entries are `(operator_id, chunk_id,
/// response_root)`; an assigned pair with no entry, an entry equal
/// to the chunk's public canonical root, an entry shared with
/// another operator for the same chunk, or conflicting entries for
/// one pair can never earn credit (fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundChallengePolicy<'a> {
    pub assignment: AssignmentPolicy<'a>,
    /// Last slot a commitment may be checker-observed. Must satisfy
    /// `issued_slot < commit_deadline_slot < root_disclosure_slot`.
    pub commit_deadline_slot: u64,
    /// First slot a reveal may be checker-observed; the response
    /// becomes public no earlier than this slot. Must be
    /// `<= deadline_slot` of the verify context.
    pub root_disclosure_slot: u64,
    pub expected_responses: &'a [(u64, u64, [u8; 32])],
}

impl BoundChallengePolicy<'_> {
    fn validate(&self, context: &VerifyContext) -> Result<(), WorkProofError> {
        self.assignment.validate()?;
        let invalid = WorkProofError::InvalidConfig;
        if self.commit_deadline_slot <= context.issued_slot {
            return Err(invalid("commit_deadline_slot must be after issued_slot"));
        }
        if self.root_disclosure_slot <= self.commit_deadline_slot {
            return Err(invalid(
                "root_disclosure_slot must be after commit_deadline_slot",
            ));
        }
        if self.root_disclosure_slot > context.deadline_slot {
            return Err(invalid(
                "root_disclosure_slot must be at or before deadline_slot",
            ));
        }
        if self.expected_responses.len() > MAX_EXPECTED_RESPONSES {
            return Err(invalid("expected_responses exceed MAX_EXPECTED_RESPONSES"));
        }
        Ok(())
    }
}

/// Commitment digest binding operator, epoch, chunk, challenge,
/// schedule, response root, and salt. Copying another operator's
/// commitment bytes cannot open under a different operator, and a
/// commitment made for one schedule cannot be transplanted to
/// another. Encoding only; `hash` must be the established
/// domain-separated SHA-256 (see module docs).
#[allow(clippy::too_many_arguments)]
pub fn root_commitment_digest(
    hash: &DigestFn,
    operator_id: u64,
    epoch: u64,
    chunk_id: u64,
    challenge_id: &[u8; 32],
    commit_deadline_slot: u64,
    root_disclosure_slot: u64,
    response_root: &[u8; 32],
    salt: &[u8; 32],
) -> [u8; 32] {
    hash(
        ROOT_COMMIT_DOMAIN,
        &[
            &operator_id.to_be_bytes(),
            &epoch.to_be_bytes(),
            &chunk_id.to_be_bytes(),
            challenge_id,
            &commit_deadline_slot.to_be_bytes(),
            &root_disclosure_slot.to_be_bytes(),
            response_root,
            salt,
        ],
    )
}

/// One signed root commitment. The signature (registered work key)
/// is mandatory: an unsigned/forged commitment naming a victim is
/// ignored, so it can neither credit nor equivocate the victim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootCommitment {
    pub operator_id: u64,
    pub epoch: u64,
    pub chunk_id: u64,
    pub challenge_id: [u8; 32],
    pub commitment: [u8; 32],
    pub signature: [u8; 64],
}

impl RootCommitment {
    /// Canonical bytes the work key signs for this commitment.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(192);
        let mut field = |bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
        };
        field(ROOT_COMMIT_SIGN_DOMAIN);
        field(&self.operator_id.to_be_bytes());
        field(&self.epoch.to_be_bytes());
        field(&self.chunk_id.to_be_bytes());
        field(&self.challenge_id);
        field(&self.commitment);
        out
    }
}

/// A commitment as checker-observed. `observed_slot` is the only
/// slot the timing check trusts; it is never self-reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootCommitmentSubmission {
    pub commitment: RootCommitment,
    pub observed_slot: u64,
}

/// Canonical bytes the work key signs for a bound reveal, binding
/// operator, epoch, chunk, challenge, schedule, response, salt,
/// and the exact receipt being revealed with.
#[allow(clippy::too_many_arguments)]
pub fn bound_reveal_signing_bytes(
    operator_id: u64,
    epoch: u64,
    chunk_id: u64,
    challenge_id: &[u8; 32],
    commit_deadline_slot: u64,
    root_disclosure_slot: u64,
    response_root: &[u8; 32],
    salt: &[u8; 32],
    receipt_digest: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(320);
    let mut field = |bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    field(BOUND_REVEAL_SIGN_DOMAIN);
    field(&operator_id.to_be_bytes());
    field(&epoch.to_be_bytes());
    field(&chunk_id.to_be_bytes());
    field(challenge_id);
    field(&commit_deadline_slot.to_be_bytes());
    field(&root_disclosure_slot.to_be_bytes());
    field(response_root);
    field(salt);
    field(receipt_digest);
    out
}

/// One bound reveal: the signed work-proof receipt (canonical-root
/// claim, assignment-checked) plus the private-input response and
/// salt opening the earlier commitment, itself signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundReveal {
    pub submission: ReceiptSubmission,
    pub response_root: [u8; 32],
    pub salt: [u8; 32],
    pub signature: [u8; 64],
}

impl BoundReveal {
    fn digest(&self, hash: &DigestFn, policy: &BoundChallengePolicy) -> [u8; 32] {
        let r = &self.submission.receipt;
        let bytes = bound_reveal_signing_bytes(
            r.operator_id,
            r.epoch,
            r.chunk_id,
            &r.challenge_id,
            policy.commit_deadline_slot,
            policy.root_disclosure_slot,
            &self.response_root,
            &self.salt,
            &r.digest(hash),
        );
        hash(BOUND_REVEAL_DIGEST_DOMAIN, &[&bytes, &self.signature])
    }
}

/// Why one bound reveal earned exactly zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundRejection {
    /// The underlying receipt failed assignment-enforced checking
    /// (includes unchallenged/unassigned work, bad signature,
    /// copied/transplanted challenge, out-of-window, duplicate,
    /// equivocation).
    Receipt(ReceiptRejection),
    /// No expected private-input response for this assigned pair:
    /// unassigned or unprovisioned work earns zero.
    NoExpectedResponse,
    /// Conflicting expected responses supplied for one pair.
    AmbiguousExpectedResponse,
    /// Expected response is publicly known/derivable (any chunk's
    /// canonical root, the revealed seed, a challenge id / rank /
    /// seed-commitment derivation for this or an adjacent epoch, or
    /// a batch-public reveal/commitment value such as a sibling
    /// reveal's salt, signature half, or digest) or
    /// predictable-shaped (low-entropy pattern a copier can guess
    /// and commit before the deadline with no execution):
    /// copying/guessing it would prove nothing, so the pair can
    /// never earn credit.
    PublicRootResponse,
    /// The same expected response was provisioned for another
    /// `(operator, chunk)` pair: one execution (or one leak)
    /// satisfies both, so both earn zero.
    SharedExpectedResponse,
    /// Reveal observed before the disclosure slot.
    RevealTooEarly,
    ZeroSalt,
    /// Salt equals a public value (response root, challenge id,
    /// seed, work pubkey, receipt digest/signature, ...) or is
    /// low-entropy shaped (see `value_is_predictable`): the
    /// commitment hides nothing against a dictionary search over
    /// candidate responses, so a copier could recover the answer
    /// and commit it before the deadline.
    PredictableSalt,
    ZeroResponseRoot,
    /// Response is not the expected private-input response. This
    /// is where a copied canonical root dies.
    ResponseMismatch,
    InvalidRevealSignature,
    /// No signed commitment for this operator+chunk was observed.
    MissingCommitment,
    /// A signed commitment exists but was observed after the
    /// commit deadline (e.g. copied after disclosure).
    LateCommitment,
    /// Commitment observed at/before challenge issue.
    EarlyCommitment,
    /// Two different signed timely commitments for one pair: both
    /// sides earn zero.
    CommitmentEquivocation,
    /// Timely commitment does not open to the revealed
    /// response+salt (includes a copied commitment).
    CommitmentMismatch,
    /// Cross-batch replay / already credited (ledger path only).
    AlreadyCredited,
}

impl BoundRejection {
    /// True when the rejection is attributable to the registered
    /// work-key holder (signed receipt/reveal/commitment), as
    /// opposed to a forgery or checker-side provisioning gap.
    /// Only attributable classes may ever feed a custody/slashing
    /// layer, which does not exist here.
    pub fn is_attributable(&self) -> bool {
        match self {
            Self::Receipt(reason) => reason.signature_was_verified(),
            Self::ResponseMismatch
            | Self::CommitmentEquivocation
            | Self::CommitmentMismatch
            | Self::LateCommitment
            // An early commitment is a verified signed
            // commitment exactly like a late one; classifying only
            // the late side attributable let the same signed
            // offence escape evidence handling by arriving early.
            | Self::EarlyCommitment
            | Self::PredictableSalt
            | Self::RevealTooEarly => true,
            _ => false,
        }
    }
}

/// Per-reveal bound verdict, in input order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundVerdict {
    pub operator_id: u64,
    pub chunk_id: u64,
    pub rejection: Option<BoundRejection>,
}

impl BoundVerdict {
    pub fn credited(&self) -> bool {
        self.rejection.is_none()
    }
}

/// Whole-batch bound-credit outcome. `credited` is the only count
/// that may feed credit, and only together with
/// [`BOUND_CREDIT_LABEL`] and the verified-identity caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundCreditReport {
    pub submitted: u64,
    pub credited: u64,
    /// Signed, timely, assigned commitments accepted as openings
    /// candidates (distinct pairs).
    pub commitment_pairs_accepted: u64,
    /// Commitment submissions ignored (forged, unassigned, wrong
    /// challenge/epoch, zero fields, duplicate-identical).
    pub commitments_ignored: u64,
    pub verdicts: Vec<BoundVerdict>,
    /// Underlying assignment-enforced receipt report, with quota /
    /// replication selection applied only after bound filtering:
    /// its `verified` count equals `credited` here.
    pub receipt_report: ReceiptReport,
}

impl BoundCreditReport {
    pub fn rejected(&self, reason: BoundRejection) -> u64 {
        self.verdicts
            .iter()
            .filter(|v| v.rejection == Some(reason))
            .count() as u64
    }

    /// Credited `(operator_id, chunk_id)` pairs, sorted.
    pub fn credited_pairs(&self) -> Vec<(u64, u64)> {
        let mut pairs: Vec<(u64, u64)> = self
            .verdicts
            .iter()
            .filter(|v| v.credited())
            .map(|v| (v.operator_id, v.chunk_id))
            .collect();
        pairs.sort_unstable();
        pairs
    }
}

/// Verify one batch of bound reveals with assignment, quota,
/// replication cap, private-input response, and commit-reveal
/// timing all enforced. **Uniform quota:** every challenged
/// identity gets the same quota, so a funded split into k
/// minimum-bond identities multiplies credited slots by k; this
/// entry point alone does not bound Sybil share. Credit-bearing
/// callers must use [`verify_bound_credit_with_operator_quotas`]
/// with weight-derived quotas. Stateless across batches: drive it
/// through [`BoundCreditLedger`] so replay/equivocation/quota
/// also hold across batches, and finalize credit only after the
/// epoch evidence window.
pub fn verify_bound_credit(
    hash: &DigestFn,
    verify_signature: &SignatureVerifierFn,
    context: &VerifyContext,
    policy: &BoundChallengePolicy,
    registry: &[WorkKeyRegistration],
    commitments: &[RootCommitmentSubmission],
    reveals: &[BoundReveal],
) -> Result<BoundCreditReport, WorkProofError> {
    verify_bound_credit_inner(
        hash,
        verify_signature,
        context,
        policy,
        registry,
        commitments,
        reveals,
        None,
    )
}

/// Bound credit with per-operator credited-slot quotas (from the
/// verified-identity layer, weight-derived): an operator's
/// effective quota is `min(policy quota, operator quota)`, an
/// operator absent from `operator_quotas` has quota zero (fail
/// closed — an unbonded/unverified identity earns nothing even if
/// challenged), and duplicate entries take the minimum so
/// repeating an operator cannot raise its quota. Without this, the
/// uniform policy quota lets a minimum-bond identity occupy as
/// many credited/replication slots as a large-bond one.
#[allow(clippy::too_many_arguments)]
pub fn verify_bound_credit_with_operator_quotas(
    hash: &DigestFn,
    verify_signature: &SignatureVerifierFn,
    context: &VerifyContext,
    policy: &BoundChallengePolicy,
    registry: &[WorkKeyRegistration],
    commitments: &[RootCommitmentSubmission],
    reveals: &[BoundReveal],
    operator_quotas: &[(u64, u64)],
) -> Result<BoundCreditReport, WorkProofError> {
    if operator_quotas.len() > MAX_REGISTRY_ENTRIES {
        return Err(WorkProofError::InvalidConfig(
            "operator_quotas exceed MAX_REGISTRY_ENTRIES",
        ));
    }
    let mut quotas: BTreeMap<u64, u64> = BTreeMap::new();
    for &(operator_id, quota) in operator_quotas {
        if operator_id == 0 {
            continue;
        }
        let entry = quotas.entry(operator_id).or_insert(quota);
        *entry = (*entry).min(quota);
    }
    verify_bound_credit_inner(
        hash,
        verify_signature,
        context,
        policy,
        registry,
        commitments,
        reveals,
        Some(&quotas),
    )
}

// ---------------------------------------------------------------------
// Identity-cost gate: quotas derived from bonded cost
// inside this module, not supplied as bare numbers by the caller.
//
// Why: `verify_bound_credit_with_operator_quotas` bounds a Sybil
// split only if the caller computed weight quotas correctly; the
// uniform entry points do not bound it at all (one actor split
// into k minimum-bond identities multiplies credited slots by k).
// Here the credited-slot quota is arithmetic this module enforces:
//
//   quota(operator) = floor(bond_units / bond_units_per_credit_slot)
//                     if bond_units >= min_bond_units, else 0
//
// Floors are subadditive: for any split of a bond budget B into
// pieces, sum(quota(piece)) <= quota(B), and pieces below the
// minimum bond earn exactly zero. Example: min bond 1,000, 500
// units per slot: one 2,000-unit identity has quota 4; splitting
// into two 1,000-unit identities gives 2 + 2 = 4, never more;
// splitting into four 500-unit identities gives 0. Creating an
// identity is therefore never free and never multiplies credit;
// total credited slots are bounded by total bonded cost, and
// every replication slot is backed by a distinct bond (below).
//
// Exact limits, not hidden: a claim is still a claim. This gate
// enforces the arithmetic and the binding of a claim to the
// registered work key, registration epoch, and lock horizon; it
// does not prove the bond exists or is locked. That custody proof
// (bond <-> operator <-> work key) remains the caller/must-prove
// blocker in [`IDENTITY_BINDING_BLOCKER_LABEL`]: claims must come
// from the verified-identity layer, in authenticated registration
// order (first valid claim wins a bond id / operator, mirroring
// the registry snapshot rule), or the gate bounds nothing.
// ---------------------------------------------------------------------

/// Label that must accompany credit figures from the identity-cost
/// entry points.
pub const IDENTITY_COST_CREDIT_LABEL: &str = "identity-cost bound credit: credited-slot quota = floor(bond / units-per-slot) \
     above a minimum bond, so splitting one bond budget into Sybil identities never raises total \
     credited slots and under-minimum identities earn zero; each credited replication slot is \
     backed by a distinct bond id bound to the registered work key; bond existence/lock custody \
     is still caller-verified (claims are not proof), credit is accounting only";

/// Identity-cost parameters for the gate. Abstract units; no unit
/// is a token or has a promised price.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityCostGate {
    /// Minimum bond per identity. Below this, quota is zero: the
    /// per-identity fixed cost that makes a split lose credit.
    pub min_bond_units: u64,
    /// Bond units that fund one credited slot per epoch:
    /// `quota = floor(bond_units / bond_units_per_credit_slot)`.
    pub bond_units_per_credit_slot: u64,
    /// Bond must stay locked through at least this epoch
    /// (inclusive), covering reveal and the evidence/dispute
    /// window, so a bond cannot back an identity for credit and
    /// exit before equivocation evidence lands. The dispute epoch
    /// (credit epoch + 1) is always required, even if this is
    /// lower: a lower value is raised, never honoured.
    pub required_lock_until_epoch: u64,
}

impl IdentityCostGate {
    fn validate(&self) -> Result<(), WorkProofError> {
        if self.min_bond_units == 0 {
            return Err(WorkProofError::InvalidConfig(
                "min_bond_units must be non-zero, or identities are free",
            ));
        }
        if self.bond_units_per_credit_slot == 0 {
            return Err(WorkProofError::InvalidConfig(
                "bond_units_per_credit_slot must be non-zero",
            ));
        }
        Ok(())
    }
}

/// One bonded-identity claim, from the verified-identity layer, in
/// authenticated registration order. Untrusted as a *claim*: the
/// gate checks it against the work-key registry snapshot, but bond
/// custody itself is caller-verified (see section header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityCostClaim {
    pub operator_id: u64,
    /// Commitment id of the locked bond. The same bond must never
    /// back two identities: the first valid claim wins it and a
    /// copied claim naming another operator earns zero.
    pub bond_id: u64,
    pub bond_units: u64,
    /// Must equal the operator's registered work pubkey in the
    /// registry snapshot, so a funded identity's cost claim cannot
    /// be transplanted onto another operator/key.
    pub work_pubkey: [u8; 32],
    /// Epoch the identity+bond were committed. Must be before the
    /// credit epoch (registration closes before the seed reveal).
    pub registered_epoch: u64,
    /// Epoch through which the bond stays locked (inclusive).
    pub lock_until_epoch: u64,
}

/// Derive per-operator credited-slot quotas from identity-cost
/// claims for `epoch`. Fail closed, per claim: zero operator/bond
/// id, bond below the minimum, registration in/after the epoch,
/// lock expiring before the required horizon, a work pubkey that
/// does not match the operator's valid registered key, a bond id
/// already claimed by an earlier valid claim, or a second claim
/// for an operator that already has a valid claim all earn quota
/// zero for that claim, without zeroing honest operators. Only
/// positive quotas are returned, sorted by operator; an operator
/// absent from the result has quota zero. The summed quota of any
/// split of one bond budget never exceeds the unsplit quota.
pub fn identity_cost_quotas(
    gate: &IdentityCostGate,
    epoch: u64,
    registry: &[WorkKeyRegistration],
    claims: &[IdentityCostClaim],
) -> Result<Vec<(u64, u64)>, WorkProofError> {
    gate.validate()?;
    if claims.len() > MAX_REGISTRY_ENTRIES {
        return Err(WorkProofError::InvalidConfig(
            "identity cost claims exceed MAX_REGISTRY_ENTRIES",
        ));
    }
    let (keys, _) = sanitize_registry(registry, epoch)?;
    // The dispute epoch is a hard floor, not a caller
    // option. A bond locked only through the credit epoch could
    // exit before equivocation evidence lands, exactly what
    // `verify_identity_set` forbids with its >= 2 lock epochs
    // (assignment + dispute). A caller-supplied horizon below
    // epoch+1 therefore funds nothing extra; it is raised, never
    // honoured as an early exit.
    let required_lock_until = gate.required_lock_until_epoch.max(epoch.saturating_add(1));
    let mut quotas: BTreeMap<u64, u64> = BTreeMap::new();
    let mut claimed_bonds: BTreeSet<u64> = BTreeSet::new();
    for claim in claims {
        if claim.operator_id == 0
            || claim.bond_id == 0
            || claim.bond_units < gate.min_bond_units
            || claim.registered_epoch >= epoch
            || claim.lock_until_epoch < required_lock_until
            || quotas.contains_key(&claim.operator_id)
            || claimed_bonds.contains(&claim.bond_id)
        {
            continue;
        }
        // Bind the claim to the registered work key, valid for
        // this epoch: a copied/transplanted cost claim, or one
        // naming a revoked/late key, funds nothing.
        let bound = keys.get(&claim.operator_id).is_some_and(|entry| {
            entry.work_pubkey == claim.work_pubkey
                && entry.work_pubkey != [0u8; 32]
                && entry.registered_epoch < epoch
                && !entry.revoked_epoch.is_some_and(|revoked| epoch >= revoked)
        });
        if !bound {
            continue;
        }
        let quota = claim.bond_units / gate.bond_units_per_credit_slot;
        if quota == 0 {
            continue;
        }
        // Only a claim that actually earns quota burns the bond id
        // and the operator slot, so an ineligible front-runner
        // cannot burn a victim's bond or operator id.
        claimed_bonds.insert(claim.bond_id);
        quotas.insert(claim.operator_id, quota);
    }
    Ok(quotas.into_iter().collect())
}

/// Bound credit with identity-cost quotas derived in-module
/// ([`identity_cost_quotas`]): copy-the-root / copied commitment /
/// copied reveal earn zero exactly as in [`verify_bound_credit`],
/// and a Sybil split cannot multiply credited slots beyond what
/// its total bonded cost funds. An operator with no valid claim
/// (unbonded, under-minimum, copied bond, transplanted key claim,
/// short lock) earns exactly zero even if challenged and even if
/// it did the work. Stateless across batches: drive it through
/// [`BoundCreditLedger::verify_batch_with_identity_cost`].
#[allow(clippy::too_many_arguments)]
pub fn verify_bound_credit_with_identity_cost(
    hash: &DigestFn,
    verify_signature: &SignatureVerifierFn,
    context: &VerifyContext,
    policy: &BoundChallengePolicy,
    registry: &[WorkKeyRegistration],
    commitments: &[RootCommitmentSubmission],
    reveals: &[BoundReveal],
    gate: &IdentityCostGate,
    claims: &[IdentityCostClaim],
) -> Result<BoundCreditReport, WorkProofError> {
    let quotas: BTreeMap<u64, u64> = identity_cost_quotas(gate, context.epoch, registry, claims)?
        .into_iter()
        .collect();
    verify_bound_credit_inner(
        hash,
        verify_signature,
        context,
        policy,
        registry,
        commitments,
        reveals,
        Some(&quotas),
    )
}

/// Heuristic predictable-value refusal (salt
/// expected response). A commitment only hides the response until
/// disclosure if the salt cannot be guessed: with a guessable
/// salt, a copier who sees the timely commitment can
/// dictionary-search candidate responses, recover the answer, and
/// commit it under its own identity before the commit deadline —
/// credit for copying, no execution. Symmetrically, an expected
/// response with a guessable shape needs no execution at all: a
/// copier commits the patterned value itself before the deadline
/// and reveals it after disclosure. Entropy of a single value
/// cannot be measured, so this refuses only shapes a CSPRNG salt
/// or a real private-input response digest essentially never has:
/// at most 8 non-zero bytes (small-integer / zero-padded values),
/// at most 4 distinct byte values, a repetition period of 16 bytes
/// or less (a doubled 16-byte half is guessable structure,
/// not 32 bytes of entropy; *every* period up to 16, not
/// only the divisors 1/2/4/8/16 — a period-5 or period-7 pattern
/// carries at most 40/56 bits and slipped past the divisor list),
/// or a constant-difference byte sequence of any step (
/// `i * step` patterns slipped past the old +/-1-only check).
/// Honest operators must use a
/// fresh CSPRNG salt per commitment and checkers must provision
/// digest-shaped expected responses; this heuristic is a floor,
/// not a proof of entropy.
fn value_is_predictable(value: &[u8; 32]) -> bool {
    let nonzero = value.iter().filter(|&&b| b != 0).count();
    if nonzero <= 8 {
        return true;
    }
    let mut seen = [false; 256];
    for &b in value {
        seen[b as usize] = true;
    }
    if seen.iter().filter(|&&s| s).count() <= 4 {
        return true;
    }
    // Every period up to 16, not only divisors of 32. A
    // period-p pattern is fully determined by p bytes, so p <= 16
    // means at most half the value is free — and for small
    // non-divisor periods (5, 7, 9, ...) far less than that.
    if (1usize..=16).any(|period| {
        value
            .iter()
            .enumerate()
            .all(|(i, &b)| b == value[i % period])
    }) {
        return true;
    }
    // Constant difference of any step (step 0 is the period-1 case
    // above; +/-1 was the old, narrower check).
    let step = value[1].wrapping_sub(value[0]);
    value.windows(2).all(|w| w[1].wrapping_sub(w[0]) == step)
}

#[allow(clippy::too_many_arguments)]
fn verify_bound_credit_inner(
    hash: &DigestFn,
    verify_signature: &SignatureVerifierFn,
    context: &VerifyContext,
    policy: &BoundChallengePolicy,
    registry: &[WorkKeyRegistration],
    commitments: &[RootCommitmentSubmission],
    reveals: &[BoundReveal],
    operator_quotas: Option<&BTreeMap<u64, u64>>,
) -> Result<BoundCreditReport, WorkProofError> {
    policy.validate(context)?;
    let invalid = WorkProofError::InvalidConfig;
    if commitments.len() > MAX_BOUND_COMMITMENTS {
        return Err(invalid("commitments exceed MAX_BOUND_COMMITMENTS"));
    }
    if reveals.len() > MAX_BOUND_REVEALS {
        return Err(invalid("reveals exceed MAX_BOUND_REVEALS"));
    }
    let challenged: BTreeSet<(u64, u64)> = policy
        .assignment
        .challenged
        .iter()
        .copied()
        .filter(|&(operator_id, chunk_id)| operator_id != 0 && chunk_id < context.num_chunks)
        .collect();
    let (keys, _) = sanitize_registry(registry, context.epoch)?;

    // Expected responses: fail closed on ambiguity, public-root
    // answers, and answers shared across operators for one chunk.
    let mut expected: BTreeMap<(u64, u64), [u8; 32]> = BTreeMap::new();
    let mut ambiguous: BTreeSet<(u64, u64)> = BTreeSet::new();
    // Owners keyed by response alone: the same expected response
    // provisioned for any other pair (another operator, or the
    // same operator on another chunk) means one execution/leak
    // satisfies both pairs.
    let mut response_owners: BTreeMap<[u8; 32], BTreeSet<(u64, u64)>> = BTreeMap::new();
    for &(operator_id, chunk_id, response) in policy.expected_responses {
        if operator_id == 0 || chunk_id >= context.num_chunks || response == [0u8; 32] {
            continue;
        }
        response_owners
            .entry(response)
            .or_default()
            .insert((operator_id, chunk_id));
        match expected.get(&(operator_id, chunk_id)) {
            Some(existing) if *existing != response => {
                ambiguous.insert((operator_id, chunk_id));
            }
            Some(_) => {}
            None => {
                expected.insert((operator_id, chunk_id), response);
            }
        }
    }
    let shared: BTreeSet<(u64, u64)> = expected
        .iter()
        .filter(|&(pair, response)| {
            response_owners
                .get(response)
                .is_some_and(|owners| owners.len() > 1 && owners.contains(pair))
        })
        .map(|(&pair, _)| pair)
        .collect();
    // Publicly known values can never be a private-input answer:
    // every chunk's canonical root, the revealed seed, its seed
    // commitment digest, and every challenged pair's challenge id
    // and selection rank. Checking only the pair's own
    // challenge id let an expected response equal to *another*
    // pair's challenge id (publicly derivable from the revealed
    // seed before the commit deadline) earn credit for copying a
    // public value, no execution. This still cannot detect an
    // arbitrary public derivation the caller invents (named trust
    // point in the section header); it refuses every public value
    // this module itself derives for the challenged set.
    let mut public_values: BTreeSet<[u8; 32]> = context
        .canonical_roots
        .iter()
        .copied()
        .chain(std::iter::once(context.seed()))
        .chain(std::iter::once(seed_commitment_digest(
            hash,
            context.epoch,
            &context.seed(),
        )))
        .collect();
    // (anti-replay): the same seed under an adjacent epoch is
    // just as computable before the commit deadline — last epoch's
    // public derivations must not become this epoch's "private"
    // answer, and next epoch's must not be pre-committed either.
    for adjacent_epoch in [context.epoch.checked_sub(1), context.epoch.checked_add(1)]
        .into_iter()
        .flatten()
    {
        public_values.insert(seed_commitment_digest(
            hash,
            adjacent_epoch,
            &context.seed(),
        ));
    }
    for &(operator_id, chunk_id) in &challenged {
        public_values.insert(derive_challenge_id(
            hash,
            &context.seed(),
            context.epoch,
            operator_id,
            chunk_id,
        ));
        public_values.insert(selection_rank(
            hash,
            &context.seed(),
            context.epoch,
            operator_id,
            chunk_id,
        ));
    }
    // The same public derivations for every provisioned
    // expected-response pair, challenged or not. A challenge id /
    // rank for an unchallenged pair is just as computable from the
    // revealed seed before the commit deadline, so provisioning it
    // as an "expected private response" would credit a pure copy.
    // Pairs are deduplicated first; the work is bounded by
    // MAX_EXPECTED_RESPONSES, as the challenged loop above is
    // bounded by MAX_CHALLENGED_PAIRS.
    let expected_pairs: BTreeSet<(u64, u64)> = policy
        .expected_responses
        .iter()
        .map(|&(operator_id, chunk_id, _)| (operator_id, chunk_id))
        .filter(|&(operator_id, chunk_id)| operator_id != 0 && chunk_id < context.num_chunks)
        .collect();
    for &(operator_id, chunk_id) in &expected_pairs {
        if challenged.contains(&(operator_id, chunk_id)) {
            continue;
        }
        public_values.insert(derive_challenge_id(
            hash,
            &context.seed(),
            context.epoch,
            operator_id,
            chunk_id,
        ));
        public_values.insert(selection_rank(
            hash,
            &context.seed(),
            context.epoch,
            operator_id,
            chunk_id,
        ));
    }
    // Widen to every (known operator, chunk) derivation
    // when the product is bounded by the same work cap as the
    // challenged set: a challenge id / rank for a registered
    // operator on an unchallenged chunk is equally computable
    // from the revealed seed.
    // Beyond the cap this expansion was silently
    // skipped, so at larger scale (e.g. 11 operators x 100_000
    // chunks) an expected response equal to a publicly derivable
    // challenge id for an unchallenged pair earned credit for
    // copying a public value. The credit path now fails closed:
    // a batch whose known-operator x chunk product exceeds the
    // enumeration bound is refused, never credited unchecked.
    // Exact scale limit: known_operators * num_chunks must be
    // <= MAX_CHALLENGED_PAIRS. A derivation naming an operator
    // this module has never seen cannot be enumerated at all and
    // remains part of the named caller trust point: expected
    // responses must be private-input outputs, never public
    // derivations.
    let known_operators: BTreeSet<u64> = keys
        .keys()
        .copied()
        .chain(expected_pairs.iter().map(|&(operator_id, _)| operator_id))
        .chain(challenged.iter().map(|&(operator_id, _)| operator_id))
        .collect();
    if (known_operators.len() as u128) * (context.num_chunks as u128) > MAX_CHALLENGED_PAIRS as u128
    {
        return Err(invalid(
            "known operators x num_chunks exceeds public-derivation enumeration bound;              refusing bound credit rather than crediting a copyable public value unchecked",
        ));
    }
    {
        // Adjacent-epoch challenge/rank derivations for every
        // known (operator, chunk) pair, challenged or not — a
        // replayed last-epoch challenge id (public since that
        // epoch's reveal) or a precomputed next-epoch one earns
        // zero as an expected response. Work stays bounded by the
        // same enumeration cap above (at most three epochs of
        // derivations per pair).
        let adjacent_epochs: Vec<u64> =
            [context.epoch.checked_sub(1), context.epoch.checked_add(1)]
                .into_iter()
                .flatten()
                .collect();
        for &operator_id in &known_operators {
            for chunk_id in 0..context.num_chunks {
                for &adjacent_epoch in &adjacent_epochs {
                    public_values.insert(derive_challenge_id(
                        hash,
                        &context.seed(),
                        adjacent_epoch,
                        operator_id,
                        chunk_id,
                    ));
                    public_values.insert(selection_rank(
                        hash,
                        &context.seed(),
                        adjacent_epoch,
                        operator_id,
                        chunk_id,
                    ));
                }
                if challenged.contains(&(operator_id, chunk_id))
                    || expected_pairs.contains(&(operator_id, chunk_id))
                {
                    continue;
                }
                public_values.insert(derive_challenge_id(
                    hash,
                    &context.seed(),
                    context.epoch,
                    operator_id,
                    chunk_id,
                ));
                public_values.insert(selection_rank(
                    hash,
                    &context.seed(),
                    context.epoch,
                    operator_id,
                    chunk_id,
                ));
            }
        }
    }
    // A submitted commitment digest is public the moment
    // it is observed inside the commit window. If an expected
    // response equalled one, a copier could commit that public
    // value (own salt, own signature) before the deadline and
    // reveal it after disclosure without executing anything.
    // Refuse the degenerate provisioning. A griefer cannot abuse
    // this to zero an honest pair without already knowing its
    // private expected response, in which case it is not private.
    for submission in commitments {
        public_values.insert(submission.commitment.commitment);
    }
    // Batch-public values the operator knows before the
    // commit deadline without executing anything. A registered
    // work pubkey is public by design; a submitted receipt's
    // digest and signature halves are computable by its signer
    // from public fields (canonical root, challenge id) plus a
    // self-chosen nonce, before committing; a submitted
    // commitment's signature halves likewise. Provisioning any of
    // these as an "expected private response" would credit a pure
    // copy, and using one as a salt hides nothing. Refuse the
    // degenerate provisioning, exactly as for commitment digests
    // above (a griefer cannot zero an honest pair this way
    // without already knowing its private expected response).
    for entry in registry {
        public_values.insert(entry.work_pubkey);
    }
    for reveal in reveals {
        let receipt = &reveal.submission.receipt;
        public_values.insert(receipt.digest(hash));
        let mut half = [0u8; 32];
        half.copy_from_slice(&receipt.signature[..32]);
        public_values.insert(half);
        half.copy_from_slice(&receipt.signature[32..]);
        public_values.insert(half);
    }
    for submission in commitments {
        let mut half = [0u8; 32];
        half.copy_from_slice(&submission.commitment.signature[..32]);
        public_values.insert(half);
        half.copy_from_slice(&submission.commitment.signature[32..]);
        public_values.insert(half);
        // The commitment's signed bytes are public once
        // observed; their digest is computable by the signer (and
        // any Sybil sibling sharing its state) before the commit
        // deadline, so it cannot be a private expected response
        // or a hiding salt either.
        public_values.insert(hash(
            b"shc.small-operator.root-commit-signing-bytes.v1",
            &[&submission.commitment.signing_bytes()],
        ));
    }
    // Reveal-public expected-response check runs as a second
    // pass after per-reveal verdicts below (see there): only
    // bound-eligible sibling reveals count as sources, so a copied
    // or forged reveal cannot grief an honest pair.

    // Commitments: only signed, assigned, correctly challenged
    // records count. Forged records are ignored, never framing.
    let mut timely: BTreeMap<(u64, u64), BTreeSet<[u8; 32]>> = BTreeMap::new();
    let mut late_pairs: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut early_pairs: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut commitments_ignored = 0u64;
    for submission in commitments {
        let c = &submission.commitment;
        let pair = (c.operator_id, c.chunk_id);
        let valid = c.operator_id != 0
            && c.epoch == context.epoch
            && c.chunk_id < context.num_chunks
            && c.commitment != [0u8; 32]
            && c.signature != [0u8; 64]
            && challenged.contains(&pair)
            && c.challenge_id
                == derive_challenge_id(hash, &context.seed(), c.epoch, c.operator_id, c.chunk_id)
            && keys.get(&c.operator_id).is_some_and(|entry| {
                entry.registered_epoch < context.epoch
                    && !entry
                        .revoked_epoch
                        .is_some_and(|revoked| context.epoch >= revoked)
                    && verify_signature(&entry.work_pubkey, &c.signature, &c.signing_bytes())
            });
        if !valid {
            commitments_ignored += 1;
            continue;
        }
        if submission.observed_slot <= context.issued_slot {
            early_pairs.insert(pair);
        } else if submission.observed_slot > policy.commit_deadline_slot {
            late_pairs.insert(pair);
        } else if !timely.entry(pair).or_default().insert(c.commitment) {
            commitments_ignored += 1; // identical duplicate
        }
    }
    let commitment_pairs_accepted =
        timely.values().filter(|digests| digests.len() == 1).count() as u64;

    // Base receipts with quota/cap deferred (inflated here, applied
    // below after bound filtering) so a copier cannot occupy a
    // quota/replication slot ahead of an honest operator.
    let deferred = AssignmentPolicy {
        challenged: policy.assignment.challenged,
        max_verified_per_operator: u64::MAX,
        replication_cap: u64::MAX,
    };
    let submissions: Vec<ReceiptSubmission> = reveals.iter().map(|r| r.submission).collect();
    let mut receipt_report = verify_receipts_with_assignment(
        hash,
        verify_signature,
        context,
        &deferred,
        registry,
        &submissions,
    )?;

    let mut rejections: Vec<Option<BoundRejection>> = vec![None; reveals.len()];
    for (i, reveal) in reveals.iter().enumerate() {
        let r = &reveal.submission.receipt;
        let pair = (r.operator_id, r.chunk_id);
        let rejection = if let Some(reason) = receipt_report.verdicts[i].rejection {
            Some(BoundRejection::Receipt(reason))
        } else if ambiguous.contains(&pair) {
            Some(BoundRejection::AmbiguousExpectedResponse)
        } else if !expected.contains_key(&pair) {
            Some(BoundRejection::NoExpectedResponse)
        } else if public_values.contains(&expected[&pair])
            || value_is_predictable(&expected[&pair])
            || expected[&pair]
                == derive_challenge_id(hash, &context.seed(), r.epoch, r.operator_id, r.chunk_id)
        {
            Some(BoundRejection::PublicRootResponse)
        } else if shared.contains(&pair) {
            Some(BoundRejection::SharedExpectedResponse)
        } else if !keys.get(&r.operator_id).is_some_and(|entry| {
            verify_signature(
                &entry.work_pubkey,
                &reveal.signature,
                &bound_reveal_signing_bytes(
                    r.operator_id,
                    r.epoch,
                    r.chunk_id,
                    &r.challenge_id,
                    policy.commit_deadline_slot,
                    policy.root_disclosure_slot,
                    &reveal.response_root,
                    &reveal.salt,
                    &receipt_report.verdicts[i].receipt_digest,
                ),
            )
        }) {
            Some(BoundRejection::InvalidRevealSignature)
        } else if reveal.submission.observed_slot < policy.root_disclosure_slot {
            // Attributable only now that reveal signature verified.
            Some(BoundRejection::RevealTooEarly)
        } else if reveal.salt == [0u8; 32] {
            Some(BoundRejection::ZeroSalt)
        } else if reveal.salt == reveal.response_root
            || reveal.salt == r.challenge_id
            || reveal.salt == context.seed()
            || public_values.contains(&reveal.salt)
            || value_is_predictable(&reveal.salt)
        {
            Some(BoundRejection::PredictableSalt)
        } else if reveal.response_root == [0u8; 32] {
            Some(BoundRejection::ZeroResponseRoot)
        } else if reveal.response_root != expected[&pair] {
            Some(BoundRejection::ResponseMismatch)
        } else {
            match timely.get(&pair) {
                Some(digests) if digests.len() > 1 => Some(BoundRejection::CommitmentEquivocation),
                Some(digests) => {
                    let opening = root_commitment_digest(
                        hash,
                        r.operator_id,
                        r.epoch,
                        r.chunk_id,
                        &r.challenge_id,
                        policy.commit_deadline_slot,
                        policy.root_disclosure_slot,
                        &reveal.response_root,
                        &reveal.salt,
                    );
                    if digests.contains(&opening) {
                        None
                    } else {
                        Some(BoundRejection::CommitmentMismatch)
                    }
                }
                None if late_pairs.contains(&pair) => Some(BoundRejection::LateCommitment),
                None if early_pairs.contains(&pair) => Some(BoundRejection::EarlyCommitment),
                None => Some(BoundRejection::MissingCommitment),
            }
        };
        rejections[i] = rejection;
    }

    // (anti-copy / Sybil sibling): reveal-public values were
    // the one batch-public class not refused as an expected
    // response. A sibling identity of the same actor knows its
    // other identity's salt, response, reveal signature, and
    // reveal digest before the commit deadline (it chose/signed
    // them), so provisioning any of them as this pair's "private"
    // answer would credit a copy with no execution. Sources are
    // only reveals already bound-eligible above (signed receipt +
    // reveal, timely commitment opening to response+salt, expected
    // response matched): their salt/signature were fixed before
    // disclosure, so a copied/forged reveal assembled after
    // disclosure cannot grief an honest pair by echoing its
    // response as a "salt", and an honest reveal's own
    // salt/response never self-triggers (same pair excluded;
    // salt reuse across pairs is not itself rejected, as the
    // commit-before-disclosure schedule already governs it).
    {
        let mut source_pairs: BTreeMap<[u8; 32], BTreeSet<(u64, u64)>> = BTreeMap::new();
        for (i, reveal) in reveals.iter().enumerate() {
            if rejections[i].is_some() {
                continue;
            }
            let r = &reveal.submission.receipt;
            let pair = (r.operator_id, r.chunk_id);
            let mut half = [0u8; 32];
            let mut values = vec![
                reveal.salt,
                reveal.response_root,
                reveal.digest(hash, policy),
            ];
            half.copy_from_slice(&reveal.signature[..32]);
            values.push(half);
            half.copy_from_slice(&reveal.signature[32..]);
            values.push(half);
            for value in values {
                source_pairs.entry(value).or_default().insert(pair);
            }
        }
        for (i, reveal) in reveals.iter().enumerate() {
            if rejections[i].is_some() {
                continue;
            }
            let r = &reveal.submission.receipt;
            let pair = (r.operator_id, r.chunk_id);
            if source_pairs
                .get(&expected[&pair])
                .is_some_and(|pairs| pairs.iter().any(|&source| source != pair))
            {
                rejections[i] = Some(BoundRejection::PublicRootResponse);
            }
        }
    }

    // Quota + replication selection among bound-eligible reveals
    // only, in seed-rank order (same order as the receipt core).
    let mut contenders: Vec<usize> = (0..reveals.len())
        .filter(|&i| rejections[i].is_none())
        .collect();
    contenders.sort_by_key(|&i| {
        let r = &reveals[i].submission.receipt;
        (
            selection_rank(
                hash,
                &context.seed(),
                context.epoch,
                r.operator_id,
                r.chunk_id,
            ),
            r.operator_id,
            r.chunk_id,
            r.nonce,
            receipt_report.verdicts[i].receipt_digest,
        )
    });
    let mut per_operator: BTreeMap<u64, u64> = BTreeMap::new();
    let mut per_chunk: BTreeMap<u64, u64> = BTreeMap::new();
    for &i in &contenders {
        let r = &reveals[i].submission.receipt;
        let operator_count = per_operator.entry(r.operator_id).or_insert(0);
        let effective_quota = match operator_quotas {
            Some(quotas) => policy
                .assignment
                .max_verified_per_operator
                .min(quotas.get(&r.operator_id).copied().unwrap_or(0)),
            None => policy.assignment.max_verified_per_operator,
        };
        if *operator_count >= effective_quota {
            rejections[i] = Some(BoundRejection::Receipt(ReceiptRejection::QuotaExceeded));
            continue;
        }
        let chunk_count = per_chunk.entry(r.chunk_id).or_insert(0);
        if *chunk_count >= policy.assignment.replication_cap {
            rejections[i] = Some(BoundRejection::Receipt(
                ReceiptRejection::ReplicationCapExceeded,
            ));
            continue;
        }
        *operator_count += 1;
        *chunk_count += 1;
    }

    // Keep the embedded receipt report consistent: bound-rejected
    // receipts are not verified there either.
    for (i, rejection) in rejections.iter().enumerate() {
        if let Some(reason) = rejection
            && receipt_report.verdicts[i].rejection.is_none()
        {
            receipt_report.verdicts[i].rejection = Some(match reason {
                BoundRejection::Receipt(inner) => *inner,
                // Bound-layer rejection of an otherwise valid
                // receipt; the bound verdict carries the exact
                // reason.
                _ => ReceiptRejection::BoundCreditRejected,
            });
        }
    }
    receipt_report.verified = receipt_report
        .verdicts
        .iter()
        .filter(|v| v.verified())
        .count() as u64;
    receipt_report.verified_unique_chunks = receipt_report
        .verdicts
        .iter()
        .filter(|v| v.verified())
        .map(|v| v.chunk_id)
        .collect::<BTreeSet<_>>()
        .len() as u64;

    let verdicts: Vec<BoundVerdict> = reveals
        .iter()
        .enumerate()
        .map(|(i, reveal)| BoundVerdict {
            operator_id: reveal.submission.receipt.operator_id,
            chunk_id: reveal.submission.receipt.chunk_id,
            rejection: rejections[i],
        })
        .collect();
    Ok(BoundCreditReport {
        submitted: reveals.len() as u64,
        credited: verdicts.iter().filter(|v| v.credited()).count() as u64,
        commitment_pairs_accepted,
        commitments_ignored,
        verdicts,
        receipt_report,
    })
}

/// Stateful cross-batch bound-credit guard for one epoch: credited
/// pairs, reveal digests, per-operator/chunk credited counts, and
/// first timely commitment per pair are remembered, so replaying a
/// reveal, re-crediting a pair, exceeding quota/cap, or presenting
/// a different commitment in a later batch earns zero. In-memory
/// and single-checker (same persistence/gossip blocker as
/// [`ReceiptLedger`]); credit already reported in an earlier batch
/// is not retroactively clawed back here, so finalize only after
/// the epoch evidence window.
#[derive(Debug)]
pub struct BoundCreditLedger {
    epoch: u64,
    credited_pairs: BTreeSet<(u64, u64)>,
    seen_reveal_digests: BTreeSet<[u8; 32]>,
    operator_credited: BTreeMap<u64, u64>,
    chunk_operators: BTreeMap<u64, BTreeSet<u64>>,
    first_commitment: BTreeMap<(u64, u64), [u8; 32]>,
    equivocated_pairs: BTreeSet<(u64, u64)>,
    nonce_receipts: BTreeMap<(u64, u64), WorkProofReceipt>,
    chunk_roots: BTreeMap<(u64, u64), WorkProofReceipt>,
    equivocated_operators: BTreeSet<u64>,
    binding: Option<[u8; 32]>,
}

impl BoundCreditLedger {
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            credited_pairs: BTreeSet::new(),
            seen_reveal_digests: BTreeSet::new(),
            operator_credited: BTreeMap::new(),
            chunk_operators: BTreeMap::new(),
            first_commitment: BTreeMap::new(),
            equivocated_pairs: BTreeSet::new(),
            nonce_receipts: BTreeMap::new(),
            chunk_roots: BTreeMap::new(),
            equivocated_operators: BTreeSet::new(),
            binding: None,
        }
    }

    pub fn credited_pairs(&self) -> u64 {
        self.credited_pairs.len() as u64
    }

    pub fn is_equivocated_pair(&self, operator_id: u64, chunk_id: u64) -> bool {
        self.equivocated_pairs.contains(&(operator_id, chunk_id))
    }

    /// Credited pairs excluding pairs later proven to have
    /// equivocating commitments. This — not per-batch `credited`
    /// counts — is the only set a credit layer may finalize after
    /// the epoch evidence window: a second, different signed
    /// commitment arriving in a later batch retroactively removes
    /// the pair here even though an earlier batch reported it
    /// credited.
    pub fn final_credited_pairs(&self) -> Vec<(u64, u64)> {
        self.credited_pairs
            .iter()
            .copied()
            .filter(|pair| {
                !self.equivocated_pairs.contains(pair)
                    && !self.equivocated_operators.contains(&pair.0)
            })
            .collect()
    }

    /// Verify one batch through [`verify_bound_credit`] plus this
    /// ledger's cross-batch state. Commitments are recorded only
    /// when signed/timely/assigned exactly as the batch check
    /// requires (re-derived here from the same inputs).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_batch(
        &mut self,
        hash: &DigestFn,
        verify_signature: &SignatureVerifierFn,
        context: &VerifyContext,
        policy: &BoundChallengePolicy,
        registry: &[WorkKeyRegistration],
        commitments: &[RootCommitmentSubmission],
        reveals: &[BoundReveal],
    ) -> Result<BoundCreditReport, WorkProofError> {
        self.verify_batch_inner(
            hash,
            verify_signature,
            context,
            policy,
            registry,
            commitments,
            reveals,
            None,
        )
    }

    /// [`Self::verify_batch`] with per-operator weight-derived
    /// quotas enforced in-batch and cross-batch (see
    /// [`verify_bound_credit_with_operator_quotas`]). The quotas are
    /// part of the ledger binding: changing them (or mixing quota
    /// and non-quota batches) between batches is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_batch_with_operator_quotas(
        &mut self,
        hash: &DigestFn,
        verify_signature: &SignatureVerifierFn,
        context: &VerifyContext,
        policy: &BoundChallengePolicy,
        registry: &[WorkKeyRegistration],
        commitments: &[RootCommitmentSubmission],
        reveals: &[BoundReveal],
        operator_quotas: &[(u64, u64)],
    ) -> Result<BoundCreditReport, WorkProofError> {
        if operator_quotas.len() > MAX_REGISTRY_ENTRIES {
            return Err(WorkProofError::InvalidConfig(
                "operator_quotas exceed MAX_REGISTRY_ENTRIES",
            ));
        }
        let mut quotas: BTreeMap<u64, u64> = BTreeMap::new();
        for &(operator_id, quota) in operator_quotas {
            if operator_id == 0 {
                continue;
            }
            let entry = quotas.entry(operator_id).or_insert(quota);
            *entry = (*entry).min(quota);
        }
        self.verify_batch_inner(
            hash,
            verify_signature,
            context,
            policy,
            registry,
            commitments,
            reveals,
            Some(&quotas),
        )
    }

    /// [`Self::verify_batch`] with identity-cost quotas derived
    /// in-module ([`identity_cost_quotas`]) enforced in-batch and
    /// cross-batch, so a Sybil split's total credited slots across
    /// batches stay bounded by its total bonded cost and copied /
    /// under-bonded identities earn zero. The derived quotas are
    /// part of the ledger binding: changing gate/claims so quotas
    /// change (or mixing quota and non-quota batches) between
    /// batches is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_batch_with_identity_cost(
        &mut self,
        hash: &DigestFn,
        verify_signature: &SignatureVerifierFn,
        context: &VerifyContext,
        policy: &BoundChallengePolicy,
        registry: &[WorkKeyRegistration],
        commitments: &[RootCommitmentSubmission],
        reveals: &[BoundReveal],
        gate: &IdentityCostGate,
        claims: &[IdentityCostClaim],
    ) -> Result<BoundCreditReport, WorkProofError> {
        let quotas: BTreeMap<u64, u64> =
            identity_cost_quotas(gate, context.epoch, registry, claims)?
                .into_iter()
                .collect();
        self.verify_batch_inner(
            hash,
            verify_signature,
            context,
            policy,
            registry,
            commitments,
            reveals,
            Some(&quotas),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_batch_inner(
        &mut self,
        hash: &DigestFn,
        verify_signature: &SignatureVerifierFn,
        context: &VerifyContext,
        policy: &BoundChallengePolicy,
        registry: &[WorkKeyRegistration],
        commitments: &[RootCommitmentSubmission],
        reveals: &[BoundReveal],
        operator_quotas: Option<&BTreeMap<u64, u64>>,
    ) -> Result<BoundCreditReport, WorkProofError> {
        if context.epoch != self.epoch {
            return Err(WorkProofError::InvalidConfig(
                "bound ledger epoch does not match context epoch",
            ));
        }
        // Binding + validate-before-mutate: collect valid
        // commitments without recording, run full verification, and
        // only then apply state. An error leaves the ledger intact.
        let mut extra: Vec<[u8; 32]> = vec![hash(
            b"shc.small-operator.bound-schedule.v1",
            &[
                &policy.commit_deadline_slot.to_be_bytes(),
                &policy.root_disclosure_slot.to_be_bytes(),
            ],
        )];
        let mut expected_sorted: Vec<(u64, u64, [u8; 32])> = policy.expected_responses.to_vec();
        expected_sorted.sort_unstable();
        for (op, chunk, response) in expected_sorted {
            extra.push(hash(
                b"shc.small-operator.expected-response.v1",
                &[&op.to_be_bytes(), &chunk.to_be_bytes(), &response],
            ));
        }
        if let Some(quotas) = operator_quotas {
            extra.push(hash(b"shc.small-operator.operator-quotas.v1", &[]));
            for (operator_id, quota) in quotas {
                extra.push(hash(
                    b"shc.small-operator.operator-quota.v1",
                    &[&operator_id.to_be_bytes(), &quota.to_be_bytes()],
                ));
            }
        }
        let binding = ledger_binding(hash, context, &policy.assignment, registry, &extra);
        if self.binding.is_some_and(|bound| bound != binding) {
            return Err(WorkProofError::InvalidConfig(
                "bound ledger policy/context/registry binding changed between batches (D-17)",
            ));
        }
        policy.validate(context)?;
        if commitments.len() > MAX_BOUND_COMMITMENTS || reveals.len() > MAX_BOUND_REVEALS {
            return Err(WorkProofError::InvalidConfig(
                "bound batch exceeds commitment/reveal caps",
            ));
        }
        let challenged: BTreeSet<(u64, u64)> =
            policy.assignment.challenged.iter().copied().collect();
        let (keys, _) = sanitize_registry(registry, context.epoch)?;
        let mut valid_commitments: Vec<((u64, u64), [u8; 32])> = Vec::new();
        for submission in commitments {
            let c = &submission.commitment;
            let pair = (c.operator_id, c.chunk_id);
            let valid = c.epoch == context.epoch
                && c.chunk_id < context.num_chunks
                && c.commitment != [0u8; 32]
                && challenged.contains(&pair)
                && submission.observed_slot > context.issued_slot
                && submission.observed_slot <= policy.commit_deadline_slot
                && c.challenge_id
                    == derive_challenge_id(
                        hash,
                        &context.seed(),
                        c.epoch,
                        c.operator_id,
                        c.chunk_id,
                    )
                && keys.get(&c.operator_id).is_some_and(|entry| {
                    entry.registered_epoch < context.epoch
                        && !entry
                            .revoked_epoch
                            .is_some_and(|revoked| context.epoch >= revoked)
                        && verify_signature(&entry.work_pubkey, &c.signature, &c.signing_bytes())
                });
            if valid {
                valid_commitments.push((pair, c.commitment));
            }
        }
        // State caps, fail closed before mutation.
        let new_pairs: BTreeSet<(u64, u64)> = valid_commitments
            .iter()
            .map(|(pair, _)| *pair)
            .filter(|pair| !self.first_commitment.contains_key(pair))
            .collect();
        // Nonce/chunk receipt history is ledger state
        // too; without a bound, unlimited batches of distinct
        // nonces grow it without limit (memory DoS by a bonded
        // identity). Conservative like the checks below it: the
        // whole batch size is charged before any mutation.
        if self.first_commitment.len() + new_pairs.len() > MAX_LEDGER_SIGNATURE_VALID_RECEIPTS
            || self.credited_pairs.len() + reveals.len() > MAX_LEDGER_SIGNATURE_VALID_RECEIPTS
            || self.seen_reveal_digests.len() + reveals.len() > MAX_LEDGER_SIGNATURE_VALID_RECEIPTS
            || self.nonce_receipts.len() + reveals.len() > MAX_LEDGER_SIGNATURE_VALID_RECEIPTS
            || self.chunk_roots.len() + reveals.len() > MAX_LEDGER_SIGNATURE_VALID_RECEIPTS
        {
            return Err(WorkProofError::InvalidConfig(
                "bound ledger state bound exceeded for epoch (D-18)",
            ));
        }

        let mut report = verify_bound_credit_inner(
            hash,
            verify_signature,
            context,
            policy,
            registry,
            commitments,
            reveals,
            operator_quotas,
        )?;

        // Verification succeeded: now record commitments/equivocation.
        for (pair, commitment) in valid_commitments {
            match self.first_commitment.get(&pair) {
                Some(existing) if *existing != commitment => {
                    self.equivocated_pairs.insert(pair);
                }
                Some(_) => {}
                None => {
                    self.first_commitment.insert(pair, commitment);
                }
            }
        }
        // Receipt equivocation (nonce reuse / conflicting
        // signed roots) retroactively removes operator credit.
        {
            let mut ordered: Vec<usize> = (0..reveals.len())
                .filter(|&i| {
                    report.receipt_report.verdicts[i].rejection.is_none()
                        || report.receipt_report.verdicts[i]
                            .rejection
                            .is_some_and(|r| r.signature_was_verified())
                })
                .collect();
            ordered.sort_by_key(|&i| {
                let r = &reveals[i].submission.receipt;
                (
                    r.operator_id,
                    r.chunk_id,
                    r.nonce,
                    report.receipt_report.verdicts[i].receipt_digest,
                )
            });
            for &i in &ordered {
                let r = reveals[i].submission.receipt;
                let digest = report.receipt_report.verdicts[i].receipt_digest;
                let conflict = self
                    .nonce_receipts
                    .get(&(r.operator_id, r.nonce))
                    .is_some_and(|st| st.digest(hash) != digest)
                    || self
                        .chunk_roots
                        .get(&(r.operator_id, r.chunk_id))
                        .is_some_and(|st| st.claimed_root != r.claimed_root);
                if conflict
                    || report.receipt_report.verdicts[i].rejection
                        == Some(ReceiptRejection::Equivocation)
                {
                    self.equivocated_operators.insert(r.operator_id);
                }
                self.nonce_receipts
                    .entry((r.operator_id, r.nonce))
                    .or_insert(r);
                self.chunk_roots
                    .entry((r.operator_id, r.chunk_id))
                    .or_insert(r);
            }
            for evidence in &report.receipt_report.equivocations {
                self.equivocated_operators.insert(evidence.operator_id);
            }
        }
        self.binding = Some(binding);
        // Pairs proven equivocating free quota/replication
        // slots before this batch's selection.
        self.operator_credited.clear();
        self.chunk_operators.clear();
        for &(operator_id, chunk_id) in &self.credited_pairs {
            if self.equivocated_pairs.contains(&(operator_id, chunk_id))
                || self.equivocated_operators.contains(&operator_id)
            {
                continue;
            }
            *self.operator_credited.entry(operator_id).or_insert(0) += 1;
            self.chunk_operators
                .entry(chunk_id)
                .or_default()
                .insert(operator_id);
        }

        // Cross-batch quota/replication selection in
        // seed-rank order, exactly as the in-batch core and
        // ReceiptLedger select. Input order here let a copier /
        // Sybil front-run the last cross-batch replication slot
        // simply by being listed first in the batch, even when
        // seed rank would have credited an honest operator.
        let mut contenders: Vec<usize> = (0..report.verdicts.len())
            .filter(|&i| report.verdicts[i].credited())
            .collect();
        contenders.sort_by_key(|&i| {
            let r = &reveals[i].submission.receipt;
            (
                selection_rank(
                    hash,
                    &context.seed(),
                    context.epoch,
                    r.operator_id,
                    r.chunk_id,
                ),
                r.operator_id,
                r.chunk_id,
                r.nonce,
                report.receipt_report.verdicts[i].receipt_digest,
            )
        });
        for i in contenders {
            let verdict = report.verdicts[i];
            let pair = (verdict.operator_id, verdict.chunk_id);
            let reveal_digest = reveals[i].digest(hash, policy);
            let rejection = if self.equivocated_operators.contains(&verdict.operator_id) {
                Some(BoundRejection::Receipt(ReceiptRejection::Equivocation))
            } else if self.equivocated_pairs.contains(&pair) {
                Some(BoundRejection::CommitmentEquivocation)
            } else if self.credited_pairs.contains(&pair)
                || self.seen_reveal_digests.contains(&reveal_digest)
            {
                Some(BoundRejection::AlreadyCredited)
            } else if self
                .operator_credited
                .get(&verdict.operator_id)
                .copied()
                .unwrap_or(0)
                >= match operator_quotas {
                    Some(quotas) => policy
                        .assignment
                        .max_verified_per_operator
                        .min(quotas.get(&verdict.operator_id).copied().unwrap_or(0)),
                    None => policy.assignment.max_verified_per_operator,
                }
            {
                Some(BoundRejection::Receipt(ReceiptRejection::QuotaExceeded))
            } else if self
                .chunk_operators
                .get(&verdict.chunk_id)
                .map(|ops| ops.len() as u64)
                .unwrap_or(0)
                >= policy.assignment.replication_cap
            {
                Some(BoundRejection::Receipt(
                    ReceiptRejection::ReplicationCapExceeded,
                ))
            } else {
                None
            };
            match rejection {
                Some(reason) => {
                    report.verdicts[i].rejection = Some(reason);
                    if report.receipt_report.verdicts[i].rejection.is_none() {
                        report.receipt_report.verdicts[i].rejection =
                            Some(ReceiptRejection::BoundCreditRejected);
                    }
                }
                None => {
                    self.credited_pairs.insert(pair);
                    self.seen_reveal_digests.insert(reveal_digest);
                    *self
                        .operator_credited
                        .entry(verdict.operator_id)
                        .or_insert(0) += 1;
                    self.chunk_operators
                        .entry(verdict.chunk_id)
                        .or_default()
                        .insert(verdict.operator_id);
                }
            }
        }
        report.credited = report.verdicts.iter().filter(|v| v.credited()).count() as u64;
        report.receipt_report.verified = report
            .receipt_report
            .verdicts
            .iter()
            .filter(|v| v.verified())
            .count() as u64;
        report.receipt_report.verified_unique_chunks = report
            .receipt_report
            .verdicts
            .iter()
            .filter(|v| v.verified())
            .map(|v| v.chunk_id)
            .collect::<BTreeSet<_>>()
            .len() as u64;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    // Test doubles ONLY: these stand in for SHA-256/Ed25519 so the
    // classification logic can be unit-tested standalone. They are
    // not cryptography and prove nothing about the real primitives;
    // the integration test wires the established ones.
    fn test_hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (slot, chunk) in out.chunks_mut(8).enumerate() {
            let mut hasher = DefaultHasher::new();
            domain.hash(&mut hasher);
            slot.hash(&mut hasher);
            for part in parts {
                part.hash(&mut hasher);
            }
            chunk.copy_from_slice(&hasher.finish().to_be_bytes());
        }
        if out == [0u8; 32] {
            out[0] = 1;
        }
        out
    }

    fn test_pubkey(operator_id: u64) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[24..].copy_from_slice(&operator_id.to_be_bytes());
        key
    }

    // Fake signature: binds pubkey+message via the test hash, so
    // transplant/tamper cases fail verification in logic tests.
    fn test_sign(operator_id: u64, receipt: &WorkProofReceipt) -> [u8; 64] {
        let digest = test_hash(
            b"test-sig",
            &[&test_pubkey(operator_id), &receipt.signing_bytes()],
        );
        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&digest);
        signature[32..].copy_from_slice(&digest);
        signature
    }

    fn test_verify(pubkey: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> bool {
        let digest = test_hash(b"test-sig", &[pubkey, message]);
        signature[..32] == digest && signature[32..] == digest
    }

    const EPOCH: u64 = 5;
    const SEED: [u8; 32] = [7u8; 32];

    fn roots() -> Vec<[u8; 32]> {
        (0..10u64)
            .map(|chunk| test_hash(b"root", &[&chunk.to_be_bytes()]))
            .collect()
    }

    fn registry() -> Vec<WorkKeyRegistration> {
        (1..=3u64)
            .map(|operator_id| WorkKeyRegistration {
                operator_id,
                work_pubkey: test_pubkey(operator_id),
                registered_epoch: EPOCH - 1,
                revoked_epoch: None,
            })
            .collect()
    }

    fn receipt(operator_id: u64, chunk_id: u64, nonce: u64) -> WorkProofReceipt {
        let mut r = WorkProofReceipt {
            version: WORK_PROOF_RECEIPT_VERSION,
            operator_id,
            epoch: EPOCH,
            chunk_id,
            challenge_id: derive_challenge_id(&test_hash, &SEED, EPOCH, operator_id, chunk_id),
            claimed_root: roots()[chunk_id as usize],
            txs_verified: 1_000,
            nonce,
            signature: [0u8; 64],
        };
        r.signature = test_sign(operator_id, &r);
        r
    }

    fn revealed_seed() -> RevealedSeed {
        let commitment = SeedCommitment {
            epoch: EPOCH,
            commitment: seed_commitment_digest(&test_hash, EPOCH, &SEED),
            committed_slot: 10,
            registration_close_slot: 20,
        };
        verify_seed_reveal(&test_hash, &commitment, EPOCH, SEED, 21).unwrap()
    }

    fn verify(submissions: &[ReceiptSubmission]) -> ReceiptReport {
        let roots = roots();
        let revealed = revealed_seed();
        let context = VerifyContext {
            epoch: EPOCH,
            revealed: &revealed,
            num_chunks: 10,
            txs_per_chunk: 1_000,
            issued_slot: 100,
            deadline_slot: 200,
            canonical_roots: &roots,
        };
        verify_receipts(&test_hash, &test_verify, &context, &registry(), submissions).unwrap()
    }

    fn sub(receipt: WorkProofReceipt) -> ReceiptSubmission {
        ReceiptSubmission {
            receipt,
            observed_slot: 150,
        }
    }

    #[test]
    fn seed_lifecycle_ordering_and_reveal() {
        let commitment = SeedCommitment {
            epoch: EPOCH,
            commitment: seed_commitment_digest(&test_hash, EPOCH, &SEED),
            committed_slot: 10,
            registration_close_slot: 20,
        };
        let revealed = verify_seed_reveal(&test_hash, &commitment, EPOCH, SEED, 21).unwrap();
        assert_eq!(revealed.seed(), SEED);
        // Reveal before/at close, commit after close, wrong seed,
        // wrong epoch, zero seed: all refused.
        assert_eq!(
            verify_seed_reveal(&test_hash, &commitment, EPOCH, SEED, 20).unwrap_err(),
            ChallengeError::RevealedBeforeRegistrationClose
        );
        let late_commit = SeedCommitment {
            committed_slot: 21,
            ..commitment
        };
        assert_eq!(
            verify_seed_reveal(&test_hash, &late_commit, EPOCH, SEED, 30).unwrap_err(),
            ChallengeError::CommittedAfterRegistrationClose
        );
        assert_eq!(
            verify_seed_reveal(&test_hash, &commitment, EPOCH, [8u8; 32], 30).unwrap_err(),
            ChallengeError::RevealMismatch
        );
        assert!(verify_seed_reveal(&test_hash, &commitment, EPOCH + 1, SEED, 30).is_err());
        assert_eq!(
            verify_seed_reveal(&test_hash, &commitment, EPOCH, [0u8; 32], 30).unwrap_err(),
            ChallengeError::ZeroSeed
        );
    }

    #[test]
    fn challenge_selection_deterministic_distinct_and_bound() {
        let revealed = revealed_seed();
        let params = ChallengeParams {
            epoch: EPOCH,
            num_chunks: 100,
            challenges_per_operator: 10,
            issued_slot: 100,
            response_window_slots: 50,
        };
        let a = select_challenged_chunks(&test_hash, &revealed, &params, 1).unwrap();
        let b = select_challenged_chunks(&test_hash, &revealed, &params, 1).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 10);
        let chunks: BTreeSet<u64> = a.iter().map(|c| c.chunk_id).collect();
        assert_eq!(chunks.len(), 10, "challenges must be distinct chunks");
        assert!(a.iter().all(|c| c.deadline_slot == 150
            && c.challenge_id == derive_challenge_id(&test_hash, &SEED, EPOCH, 1, c.chunk_id)));
        // Different operator / seed / epoch: different set (sampled
        // assertion on this deterministic fixture).
        let other_op = select_challenged_chunks(&test_hash, &revealed, &params, 2).unwrap();
        assert_ne!(a, other_op);
        let other_seed = {
            let commitment = SeedCommitment {
                epoch: EPOCH,
                commitment: seed_commitment_digest(&test_hash, EPOCH, &[9u8; 32]),
                committed_slot: 10,
                registration_close_slot: 20,
            };
            verify_seed_reveal(&test_hash, &commitment, EPOCH, [9u8; 32], 21).unwrap()
        };
        assert_ne!(
            a,
            select_challenged_chunks(&test_hash, &other_seed, &params, 1).unwrap()
        );
        // Issuing before reveal and oversized quotas are refused.
        let early = ChallengeParams {
            issued_slot: 20,
            ..params
        };
        assert!(select_challenged_chunks(&test_hash, &revealed, &early, 1).is_err());
        let oversized = ChallengeParams {
            challenges_per_operator: 101,
            ..params
        };
        assert!(select_challenged_chunks(&test_hash, &revealed, &oversized, 1).is_err());
    }

    #[test]
    fn grinding_operator_ids_after_seed_known_avoids_a_chunk() {
        // The named limit of the deterministic model: with the seed
        // known, an actor choosing among 1,000 ids finds ids whose
        // 10-of-100 challenged set avoids chunk 0 entirely. Expected
        // share avoiding chunk 0 is 90%, so this is easy — which is
        // exactly why registration must close before reveal, and
        // why this is not a VRF.
        let revealed = revealed_seed();
        let params = ChallengeParams {
            epoch: EPOCH,
            num_chunks: 100,
            challenges_per_operator: 10,
            issued_slot: 100,
            response_window_slots: 50,
        };
        let avoiding = (1..=1_000u64)
            .filter(|&id| {
                select_challenged_chunks(&test_hash, &revealed, &params, id)
                    .unwrap()
                    .iter()
                    .all(|c| c.chunk_id != 0)
            })
            .count();
        println!("ids avoiding chunk 0 with seed known: {avoiding}/1000");
        assert!(
            avoiding > 800,
            "grinding must be demonstrably easy: {avoiding}"
        );
    }

    #[test]
    fn honest_receipt_verifies_and_counts_unique_chunks() {
        let report = verify(&[
            sub(receipt(1, 3, 1)),
            sub(receipt(2, 3, 1)),
            sub(receipt(1, 4, 2)),
        ]);
        assert_eq!((report.submitted, report.verified), (3, 3));
        assert_eq!(report.verified_unique_chunks, 2);
        assert!(report.equivocations.is_empty());
    }

    #[test]
    fn copied_transplanted_and_replayed_receipts_rejected() {
        let honest = receipt(1, 3, 1);
        // Copy under another operator id (signature/challenge were
        // for operator 1): challenge binding rejects it.
        let mut copied = honest;
        copied.operator_id = 2;
        // Replay next epoch.
        let mut replayed = honest;
        replayed.epoch = EPOCH + 1;
        // Transplant to another chunk.
        let mut transplanted = honest;
        transplanted.chunk_id = 4;
        // Tamper with the root after signing.
        let mut tampered = honest;
        tampered.claimed_root = roots()[4];
        // Forge: correct fields, signature by the wrong key.
        let mut forged = receipt(2, 3, 1);
        forged.signature = test_sign(1, &forged);
        let report = verify(&[
            sub(honest),
            sub(copied),
            sub(replayed),
            sub(transplanted),
            sub(tampered),
            sub(forged),
        ]);
        assert_eq!(report.verified, 1);
        assert_eq!(report.rejected(ReceiptRejection::ChallengeMismatch), 2);
        assert_eq!(report.rejected(ReceiptRejection::EpochMismatch), 1);
        // Signature before root: the tampered
        // root and the forgery are both InvalidSignature, never
        // attributable RootMismatch evidence.
        assert_eq!(report.rejected(ReceiptRejection::RootMismatch), 0);
        assert_eq!(report.rejected(ReceiptRejection::InvalidSignature), 2);
        assert!(report.signed_root_mismatches.is_empty());
        assert!(!report.assignment_enforced);
    }

    #[test]
    fn window_registry_and_structural_rejections() {
        let honest = receipt(1, 3, 1);
        let late = ReceiptSubmission {
            receipt: honest,
            observed_slot: 201,
        };
        let early = ReceiptSubmission {
            receipt: receipt(1, 4, 2),
            observed_slot: 100,
        };
        let mut unknown = receipt(1, 5, 3);
        unknown.operator_id = 99;
        let mut wrong_txs = receipt(1, 6, 4);
        wrong_txs.txs_verified = 999;
        wrong_txs.signature = test_sign(1, &wrong_txs);
        let mut zero_sig = receipt(1, 7, 5);
        zero_sig.signature = [0u8; 64];
        let report = verify(&[late, early, sub(unknown), sub(wrong_txs), sub(zero_sig)]);
        assert_eq!(report.verified, 0);
        assert_eq!(report.rejected(ReceiptRejection::OutsideResponseWindow), 2);
        assert_eq!(report.rejected(ReceiptRejection::UnknownOperator), 1);
        assert_eq!(report.rejected(ReceiptRejection::WrongTxCount), 1);
        assert_eq!(report.rejected(ReceiptRejection::ZeroSignature), 1);

        // Revoked / late-registered keys, duplicate registry keys.
        let roots = roots();
        let revealed = revealed_seed();
        let context = VerifyContext {
            epoch: EPOCH,
            revealed: &revealed,
            num_chunks: 10,
            txs_per_chunk: 1_000,
            issued_slot: 100,
            deadline_slot: 200,
            canonical_roots: &roots,
        };
        let mut reg = registry();
        reg[0].revoked_epoch = Some(EPOCH);
        let report = verify_receipts(
            &test_hash,
            &test_verify,
            &context,
            &reg,
            &[sub(receipt(1, 3, 1))],
        )
        .unwrap();
        assert_eq!(report.rejected(ReceiptRejection::KeyRevoked), 1);
        reg[0].revoked_epoch = None;
        reg[0].registered_epoch = EPOCH;
        let report = verify_receipts(
            &test_hash,
            &test_verify,
            &context,
            &reg,
            &[sub(receipt(1, 3, 1))],
        )
        .unwrap();
        assert_eq!(report.rejected(ReceiptRejection::KeyRegisteredTooLate), 1);
        // Duplicate work pubkey: the colliding
        // late entry is skipped, the honest first entry still
        // verifies — no whole-snapshot rejection/griefing.
        reg[0].registered_epoch = EPOCH - 1;
        reg[1].work_pubkey = reg[0].work_pubkey;
        let report = verify_receipts(
            &test_hash,
            &test_verify,
            &context,
            &reg,
            &[sub(receipt(1, 3, 1))],
        )
        .unwrap();
        assert_eq!(report.verified, 1);
        assert_eq!(report.registry_entries_skipped, 1);
    }

    #[test]
    fn duplicates_and_equivocation_earn_nothing() {
        let honest = receipt(1, 3, 1);
        // Exact resubmission + same work under a new nonce.
        let report = verify(&[sub(honest), sub(honest), sub(receipt(1, 3, 2))]);
        assert_eq!(report.verified, 1);
        assert_eq!(report.rejected(ReceiptRejection::DuplicateReceipt), 1);
        assert_eq!(report.rejected(ReceiptRejection::DuplicateWork), 1);

        // Nonce reuse for different content: both sides rejected,
        // evidence recorded, input order does not matter.
        let a = receipt(1, 3, 7);
        let b = receipt(1, 4, 7);
        for submissions in [[sub(a), sub(b)], [sub(b), sub(a)]] {
            let report = verify(&submissions);
            assert_eq!(report.verified, 0);
            assert_eq!(report.rejected(ReceiptRejection::Equivocation), 2);
            assert_eq!(report.equivocations.len(), 1);
            assert_eq!(report.equivocations[0].operator_id, 1);
            assert_eq!(report.equivocations[0].chunk_ids, vec![3, 4]);
            assert_eq!(report.equivocations[0].receipt_digests.len(), 2);
        }
        // An honest operator in the same batch is unaffected.
        let report = verify(&[sub(a), sub(b), sub(receipt(2, 3, 1))]);
        assert_eq!(report.verified, 1);
    }

    #[test]
    fn batch_decisions_are_input_order_independent() {
        let submissions = vec![
            sub(receipt(1, 3, 1)),
            sub(receipt(1, 3, 1)),
            sub(receipt(2, 3, 1)),
            sub(receipt(1, 4, 2)),
            sub(receipt(3, 9, 1)),
        ];
        let forward = verify(&submissions);
        let mut reversed = submissions.clone();
        reversed.reverse();
        let backward = verify(&reversed);
        assert_eq!(forward.verified, backward.verified);
        let mut f: Vec<_> = forward
            .verdicts
            .iter()
            .filter(|v| v.verified())
            .map(|v| v.receipt_digest)
            .collect();
        let mut b: Vec<_> = backward
            .verdicts
            .iter()
            .filter(|v| v.verified())
            .map(|v| v.receipt_digest)
            .collect();
        f.sort();
        b.sort();
        assert_eq!(f, b);
    }
}
