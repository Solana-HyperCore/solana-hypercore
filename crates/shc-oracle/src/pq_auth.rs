//! Post-quantum / hybrid signature authorization, RESEARCH MODE ONLY.
//!
//! Established libraries only; no custom cryptography:
//!
//! - ML-DSA-44 / ML-DSA-65 (FIPS 204) via RustCrypto `ml-dsa` `=0.1.3`.
//!   That crate states it has never been independently audited; the
//!   label is repeated in [`ML_DSA_AUDIT_STATUS`] and the docs.
//! - Falcon-512 via `fn-dsa` `=0.4.0`, a provisional FN-DSA
//!   implementation by the Falcon author. FIPS 206 is not final and
//!   backward compatibility of keys/signatures is not promised
//!   ([`FALCON_STATUS`]). Falcon schemes additionally require an
//!   explicit opt-in flag in [`PqResearchConfig`].
//! - Ed25519 (hybrid classical member) via `shc-core::auth`, i.e.
//!   `ed25519-dalek` `verify_strict`.
//!
//! ## Admission honesty (the load-bearing part)
//!
//! Canonical Solana mainnet admission remains Ed25519 until
//! protocol/SIMD adoption. [`authorize_pq_research`] is **default off**
//! ([`PqResearchConfig::default`] has `enabled: false`), requires an
//! explicit config to run at all, and its success type carries
//! `mainnet_admission_authorized: false` permanently. It is not wired
//! into `shc-core`'s pipeline; the wiring point, if a future SIMD ever
//! authorizes it, is documented in `docs/SECURITY-MODEL.md`.
//!
//! Hybrid means both members must verify; either failing rejects. A
//! hybrid envelope is not thereby "quantum-safe": the Ed25519 member
//! is classical and remains breakable by a quantum attacker — the
//! hybrid's value is that such an attacker must *also* break the PQ
//! member, and a classical attacker must also break Ed25519. No
//! alias/multisig combination is claimed quantum-safe here.
//!
//! Signing helpers in this module are for research fixtures/benches:
//! seeds are caller-managed secret material, ML-DSA signing uses the
//! deterministic FIPS 204 variant with the envelope domain as context
//! string, and Falcon key generation uses OS randomness.

use crate::pq_envelope::{
    ED25519_KEY_BYTES, ED25519_SIG_BYTES, EnvelopeError, EnvelopeSigner, MAX_SIGNERS,
    MAX_SLOT_WINDOW, PqEnvelope, PqScheme, decode_envelope, encode_envelope, envelope_digest,
    signing_payload_checked,
};
use std::collections::HashSet;
use std::fmt;
use std::hint::black_box;
use std::time::Instant;

/// Audit status of the ML-DSA implementation, verbatim in spirit from
/// the crate README. Do not soften this label.
pub const ML_DSA_AUDIT_STATUS: &str =
    "ml-dsa =0.1.3 (RustCrypto, FIPS 204): never independently audited (crate README)";
/// Standardization status of the Falcon implementation.
pub const FALCON_STATUS: &str = "fn-dsa =0.4.0: provisional FN-DSA, FIPS 206 not final, \
     pre-standard; key/signature backward compatibility not promised";
/// What authorizes canonical Solana mainnet admission today.
pub const MAINNET_ADMISSION_LABEL: &str = "Canonical Solana mainnet admission remains Ed25519 (verify_strict) until protocol/SIMD \
     adoption; PQ/hybrid authorization here is research-mode only and authorizes no mainnet \
     transaction.";

/// Which member of a (possibly hybrid) signature failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureMember {
    /// Ed25519 member of a hybrid scheme.
    ClassicalEd25519,
    /// Post-quantum member (or the only member of a PQ-only scheme).
    PostQuantum,
}

/// Why research-mode PQ authorization was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqAuthError {
    /// Research mode not explicitly enabled. This is the default.
    ResearchModeDisabled,
    /// Envelope failed canonical decoding.
    Envelope(EnvelopeError),
    /// Envelope domain does not equal the configured expected domain.
    WrongDomain,
    /// Falcon (provisional) scheme presented without its explicit
    /// pre-standard opt-in flag.
    FalconNotOptedIn,
    /// PQ-only scheme presented while config requires hybrid.
    HybridRequired,
    /// Current slot is before the envelope's bound slot.
    SlotNotYetValid { slot: u64, current_slot: u64 },
    /// Current slot is after the envelope's expiry slot.
    SlotExpired { expiry_slot: u64, current_slot: u64 },
    /// This exact envelope was already authorized (replay), or the
    /// replay guard is full and fails closed.
    Replay,
    /// A signature member did not verify. For hybrid schemes both
    /// members are always evaluated; the classical member is reported
    /// first if both fail.
    InvalidSignature {
        index: usize,
        member: SignatureMember,
    },
    /// Signing-fixture construction problem (scheme/material mismatch,
    /// duplicate signer, bad Falcon key material, empty signer list).
    SigningFixture(&'static str),
    /// Envelope batch_id does not equal the caller's expected batch
    /// (only checked by APIs that take an expected batch).
    WrongBatch { expected: u64, actual: u64 },
    /// A deterministic verification-cost cap would be exceeded; refused
    /// *before* the expensive PQ verification runs.
    CostCapExceeded { what: &'static str, limit: usize },
    /// The caller-supplied replay store failed or refused a record.
    /// Authorization fails closed: an unrecorded envelope is never
    /// authorized.
    ReplayStoreUnavailable(&'static str),
    /// Caller-supplied slot went backwards relative to a previously
    /// authorized envelope; a rewound slot source must not reopen
    /// expired envelopes.
    SlotRewound { last_seen: u64, current_slot: u64 },
    /// Controlled activation is disabled, not yet at its activation
    /// slot, past its deactivation slot, or halted (kill switch).
    /// Refused before replay/budget state is touched.
    ActivationRefused(&'static str),
    /// Activation parameters are invalid (zero genesis/epoch, empty
    /// or duplicate scheme pin, PQ-only/Falcon pin without its
    /// explicit opt-in, unbounded activation window, ...).
    BadActivation(&'static str),
    /// Envelope scheme/domain/slot window does not exactly match the
    /// pinned activation (cross-cluster, cross-epoch, scheme
    /// substitution, or pre-/post-activation envelope).
    ActivationBindingMismatch(&'static str),
    /// A signer key/signature encoding is non-canonical (malleable):
    /// Ed25519 `S >= L` / small-order / `y >= p` member, ML-DSA hint
    /// encoding violation, Falcon header/coefficient violation, or a
    /// degenerate member. Refused on *every* authorization path in
    /// this module, before policy/budget/replay state is touched, so
    /// the unbound paths cannot be used as a downgrade around the
    /// hardening layer's canonicality gate.
    NonCanonical(&'static str),
    /// Signature verification itself failed to complete: a verify
    /// worker thread could not be spawned, panicked, or the pure
    /// verification of this envelope panicked. The envelope is
    /// refused unverified (fail-closed); it is never authorized on
    /// the strength of a verdict that was not produced, and one
    /// envelope's failure does not panic the whole batch.
    VerificationWorkerFailed(&'static str),
}

impl fmt::Display for PqAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqAuthError::ResearchModeDisabled => write!(
                f,
                "PQ research mode is disabled (default); {MAINNET_ADMISSION_LABEL}"
            ),
            PqAuthError::Envelope(e) => write!(f, "envelope rejected: {e}"),
            PqAuthError::WrongDomain => write!(f, "envelope domain mismatch"),
            PqAuthError::FalconNotOptedIn => write!(
                f,
                "Falcon-512 is provisional/pre-standard and needs explicit opt-in ({FALCON_STATUS})"
            ),
            PqAuthError::HybridRequired => {
                write!(
                    f,
                    "config requires hybrid Ed25519+PQ; PQ-only envelope refused"
                )
            }
            PqAuthError::SlotNotYetValid { slot, current_slot } => {
                write!(
                    f,
                    "envelope bound to slot {slot}, current slot {current_slot}"
                )
            }
            PqAuthError::SlotExpired {
                expiry_slot,
                current_slot,
            } => write!(
                f,
                "envelope expired at slot {expiry_slot}, current slot {current_slot}"
            ),
            PqAuthError::Replay => write!(f, "envelope replay rejected"),
            PqAuthError::InvalidSignature { index, member } => {
                let member = match member {
                    SignatureMember::ClassicalEd25519 => "Ed25519 member",
                    SignatureMember::PostQuantum => "PQ member",
                };
                write!(f, "signer {index} {member} signature invalid")
            }
            PqAuthError::SigningFixture(why) => write!(f, "signing fixture error: {why}"),
            PqAuthError::WrongBatch { expected, actual } => {
                write!(f, "envelope batch {actual}, expected batch {expected}")
            }
            PqAuthError::CostCapExceeded { what, limit } => {
                write!(f, "verification cost cap exceeded: {what} (limit {limit})")
            }
            PqAuthError::ReplayStoreUnavailable(why) => {
                write!(f, "replay store unavailable, failing closed: {why}")
            }
            PqAuthError::SlotRewound {
                last_seen,
                current_slot,
            } => write!(
                f,
                "current slot {current_slot} rewound below last authorized slot {last_seen}"
            ),
            PqAuthError::ActivationRefused(why) => {
                write!(f, "PQ controlled activation refused: {why}")
            }
            PqAuthError::BadActivation(why) => {
                write!(f, "PQ controlled activation parameters invalid: {why}")
            }
            PqAuthError::ActivationBindingMismatch(why) => {
                write!(f, "envelope does not match pinned activation: {why}")
            }
            PqAuthError::NonCanonical(why) => {
                write!(f, "non-canonical (malleable) signer encoding: {why}")
            }
            PqAuthError::VerificationWorkerFailed(why) => {
                write!(
                    f,
                    "signature verification did not complete, envelope refused unverified: {why}"
                )
            }
        }
    }
}

impl std::error::Error for PqAuthError {}

impl From<EnvelopeError> for PqAuthError {
    fn from(e: EnvelopeError) -> Self {
        PqAuthError::Envelope(e)
    }
}

/// Explicit opt-in configuration for research-mode PQ authorization.
///
/// `Default` is fully off: `enabled: false`. Turning research mode on
/// still does not authorize mainnet admission (see module docs), does
/// not enable provisional Falcon, and by default requires hybrid
/// Ed25519+PQ rather than PQ-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqResearchConfig {
    /// Master switch. Default `false`; when false every envelope is
    /// refused before decoding.
    pub enabled: bool,
    /// Exact domain-separation string envelopes must carry.
    pub expected_domain: Vec<u8>,
    /// Separate explicit opt-in for provisional/pre-standard Falcon.
    pub allow_falcon_provisional: bool,
    /// When true (default), PQ-only schemes are refused; only hybrid
    /// Ed25519+PQ envelopes may authorize in research mode.
    pub require_hybrid: bool,
}

impl Default for PqResearchConfig {
    fn default() -> Self {
        PqResearchConfig {
            enabled: false,
            expected_domain: b"solana-hypercore/pq-research/v1".to_vec(),
            allow_falcon_provisional: false,
            require_hybrid: true,
        }
    }
}

impl PqResearchConfig {
    /// Research mode on, hybrid required, Falcon still off.
    pub fn research_hybrid() -> Self {
        PqResearchConfig {
            enabled: true,
            ..PqResearchConfig::default()
        }
    }
}

// Controlled activation (devnet/research): genesis + epoch pinning

/// Longest controlled-activation window, in slots. Activation is a
/// bounded trial, never an open-ended enable: re-arming requires a
/// new epoch (hence a new domain, so envelopes signed under the old
/// epoch cannot replay under the new one).
pub const MAX_PQ_ACTIVATION_WINDOW_SLOTS: u64 = 1_000_000;

/// Lifecycle of a [`PqActivation`] at a given slot. `Armed`/`Expired`
/// are derived from the pinned window; `Disabled`/`Halted` are
/// explicit states. Only `Active` may authorize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqActivationStatus {
    Disabled,
    /// Scheduled, activation slot not yet reached.
    Armed,
    Active,
    /// Deactivation slot reached; the window does not reopen.
    Expired,
    /// Kill switch pulled. Terminal for this activation object/epoch.
    Halted,
}

/// Controlled activation for PQ research authorization on one pinned
/// cluster (e.g. a devnet trial). This replaces the bare
/// `enabled: bool` + caller-chosen domain of [`PqResearchConfig`] on
/// the activated path ([`authorize_pq_research_activated`]):
///
/// - **Cluster pinning.** The genesis hash and activation epoch are
///   pinned at construction and folded into the envelope domain
///   ([`Self::domain`]), so an envelope signed for another cluster
///   (different genesis) or another epoch carries a different domain
///   and fails domain, signature-context, and message-replay-identity
///   checks here. There is no setter: changing genesis/epoch/window/
///   schemes means constructing a new activation (new epoch).
/// - **Scheme pinning.** An exact allowlist of hybrid schemes.
///   PQ-only schemes can never be pinned; provisional Falcon can be
///   pinned only with its separate explicit opt-in, and the opt-in
///   without a Falcon scheme (or vice versa) is rejected as an
///   inconsistent pin rather than silently widening/narrowing.
/// - **Bounded window.** Authorization only in
///   `[activate_slot, deactivate_slot)`, window length capped by
///   [`MAX_PQ_ACTIVATION_WINDOW_SLOTS`], and the envelope's own
///   `[slot, expiry_slot]` must lie inside the window too — an
///   envelope pre-signed before activation, or expiring after
///   deactivation, is refused even if presented while active.
/// - **Kill switch.** [`Self::halt`] is irreversible for the whole
///   genesis+epoch in this process; there is deliberately no
///   un-halt/resume/extend operation. The envelope domain binds
///   genesis+epoch (window/schemes are enforced by
///   [`Self::check_envelope`]), so keying the halt registry by the
///   full activation id would let a pre-constructed twin, or a
///   reconstruction with a tweaked window/scheme list, resurrect a
///   halted epoch with envelopes that still verify under the same
///   domain. The registry is therefore epoch-scoped: halting one
///   activation halts every activation for that genesis+epoch in
///   this process, and scheduling another is refused. Re-arming
///   requires a new epoch (hence a new domain). The halt also binds
///   the non-activated paths: a hand-built config naming the halted
///   epoch's domain is refused by domain on every authorization
///   entry point, including a halt recorded while verification was
///   in flight (the final pre-receipt check is the linearization
///   point). [`halt_activation_epoch`] pulls the same switch
///   without holding an activation object, including pre-emptively.
///   Process-local only: a restart/other process does not inherit
///   the halt.
///
/// Honest limits: this is caller-held research state, not a consensus
/// feature gate. It does not prove the caller supplied the real
/// cluster genesis hash or a consensus slot, does not distribute the
/// pin to other validators, and authorizes no mainnet admission
/// ([`MAINNET_ADMISSION_LABEL`]). A caller that constructs a fresh
/// activation + fresh replay store can reopen replay; durable replay
/// state remains the caller's [`ReplayStore`] obligation.
///
/// Deliberately not `Clone`: cloning an un-halted copy before
/// pulling the kill switch would silently bypass it.
#[derive(Debug, PartialEq, Eq)]
pub struct PqActivation {
    state: PqActivationState,
}

#[derive(Debug, PartialEq, Eq)]
enum PqActivationState {
    Disabled,
    Scheduled {
        genesis_hash: [u8; 32],
        epoch: u64,
        activate_slot: u64,
        deactivate_slot: u64,
        allowed_schemes: Vec<PqScheme>,
        allow_falcon_provisional: bool,
        halted: bool,
    },
}

impl Default for PqActivation {
    /// Disabled. The default activation authorizes nothing.
    fn default() -> Self {
        PqActivation::disabled()
    }
}

/// Cap on distinct halted `(genesis, epoch)` pairs remembered in
/// this process. Halting beyond the cap trips the halt-all latch
/// (see [`HaltRegistry`]) instead of forgetting an epoch: bounded
/// memory, fail-closed, never a silent resurrection.
pub const MAX_HALTED_ACTIVATION_EPOCHS: usize = 8_192;

/// Prefix of every activation domain ([`PqActivation::domain`]).
/// The halt-all latch refuses exactly these domains on the
/// caller-config paths, leaving unrelated research domains alone.
pub const ACTIVATION_DOMAIN_PREFIX: &[u8] = b"shc/pq-devnet/v1/";

/// Epoch-scoped halt registry: `(genesis_hash, epoch)` pairs halted
/// in this process, plus their derived envelope domains so the
/// caller-config authorization paths (which never see a
/// [`PqActivation`]) can refuse a halted epoch's envelopes by domain
/// in O(1). Deliberately not keyed by activation id — see the
/// kill-switch note on [`PqActivation`].
///
/// `halt_all` is the overflow latch: once more than
/// [`MAX_HALTED_ACTIVATION_EPOCHS`] distinct epochs are halted, every
/// activation epoch is treated as halted for the rest of the
/// process. Forgetting the oldest halt to stay bounded would
/// resurrect it; latching shut cannot.
#[derive(Default)]
struct HaltRegistry {
    epochs: HashSet<([u8; 32], u64)>,
    domains: HashSet<Vec<u8>>,
    halt_all: bool,
}

fn halt_registry() -> &'static std::sync::Mutex<HaltRegistry> {
    static REGISTRY: std::sync::OnceLock<std::sync::Mutex<HaltRegistry>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| std::sync::Mutex::new(HaltRegistry::default()))
}

/// Lock the halt registry, recovering from poisoning instead of
/// panicking: the registry is plain sets, so a panic elsewhere while
/// holding it cannot corrupt it, and panicking here would turn one
/// thread's bug into a process-wide authorization outage. Recovery
/// preserves every recorded halt (fail-closed).
fn lock_halt_registry() -> std::sync::MutexGuard<'static, HaltRegistry> {
    halt_registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Envelope domain for a pinned genesis + epoch (see
/// [`PqActivation::domain`]).
fn activation_domain(genesis_hash: [u8; 32], epoch: u64) -> Vec<u8> {
    let digest = shc_core::hash::hash_domain(
        b"shc/pq-activation-domain/v1",
        &[genesis_hash.as_slice(), &epoch.to_be_bytes()],
    );
    let mut domain = ACTIVATION_DOMAIN_PREFIX.to_vec();
    for byte in &digest[..20] {
        domain.push(b"0123456789abcdef"[usize::from(byte >> 4)]);
        domain.push(b"0123456789abcdef"[usize::from(byte & 0x0f)]);
    }
    domain
}

/// Record a halt. Returns `true` if this call newly halted the epoch
/// (or tripped the halt-all latch), `false` if it was already halted.
fn halt_epoch_locked(registry: &mut HaltRegistry, genesis_hash: [u8; 32], epoch: u64) -> bool {
    if registry.halt_all || registry.epochs.contains(&(genesis_hash, epoch)) {
        return false;
    }
    if registry.epochs.len() >= MAX_HALTED_ACTIVATION_EPOCHS {
        registry.halt_all = true;
        return true;
    }
    registry.epochs.insert((genesis_hash, epoch));
    registry
        .domains
        .insert(activation_domain(genesis_hash, epoch));
    true
}

fn activation_epoch_halted(genesis_hash: [u8; 32], epoch: u64) -> bool {
    let registry = lock_halt_registry();
    registry.halt_all || registry.epochs.contains(&(genesis_hash, epoch))
}

/// Pull the kill switch for a genesis + epoch without holding a
/// [`PqActivation`] object — the incident-response path when the
/// activation object is lost, moved, or was never constructed in
/// this process. Also halts pre-emptively: an epoch halted before
/// scheduling can never be scheduled in this process. Irreversible
/// in-process, exactly like [`PqActivation::halt`]; re-arming
/// requires a new epoch. Returns `true` if newly halted. The zero
/// genesis hash / epoch 0 are unset pins that can never schedule,
/// so halting them is a no-op returning `false` (it must not waste
/// registry capacity or trip the halt-all latch).
pub fn halt_activation_epoch(genesis_hash: [u8; 32], epoch: u64) -> bool {
    if genesis_hash == [0u8; 32] || epoch == 0 {
        return false;
    }
    halt_epoch_locked(&mut lock_halt_registry(), genesis_hash, epoch)
}

/// Has this genesis + epoch been halted in this process (including
/// via the halt-all overflow latch)? Receipt holders use this to
/// revalidate an authorization issued before a halt.
pub fn activation_epoch_is_halted(genesis_hash: [u8; 32], epoch: u64) -> bool {
    activation_epoch_halted(genesis_hash, epoch)
}

/// Refuse if `domain` is a halted activation epoch's domain. This
/// is what closes the downgrade around the kill switch: without it,
/// a caller could pair a halted epoch's envelopes with a hand-built
/// [`PqResearchConfig`] naming the same domain and authorize through
/// the non-activated paths. Checked before verification (burn-free)
/// and again after verification, immediately before a receipt is
/// issued; that final check is the authorization's linearization
/// point — a halt recorded after it linearizes after the
/// authorization, a halt recorded before it refuses the receipt
/// even if verification already succeeded (replay records already
/// written stay written: fail-closed, never reopened).
fn check_domain_not_halted(domain: &[u8]) -> Result<(), PqAuthError> {
    let registry = lock_halt_registry();
    if registry.domains.contains(domain)
        || (registry.halt_all && domain.starts_with(ACTIVATION_DOMAIN_PREFIX))
    {
        return Err(PqAuthError::ActivationRefused(
            "activation epoch halted (kill switch); domain refused on every path",
        ));
    }
    Ok(())
}

impl PqActivation {
    /// Explicitly disabled activation (the default).
    pub fn disabled() -> Self {
        PqActivation {
            state: PqActivationState::Disabled,
        }
    }

    /// Schedule a bounded activation pinned to `genesis_hash` +
    /// `epoch`. Fails closed on any inconsistent pin (see type docs);
    /// epoch 0 and the zero genesis hash are rejected as unset/
    /// downgrade values, mirroring envelope version/scheme 0.
    pub fn scheduled(
        genesis_hash: [u8; 32],
        epoch: u64,
        activate_slot: u64,
        deactivate_slot: u64,
        allowed_schemes: &[PqScheme],
        allow_falcon_provisional: bool,
    ) -> Result<Self, PqAuthError> {
        let bad = PqAuthError::BadActivation;
        if genesis_hash == [0u8; 32] {
            return Err(bad("genesis hash is zero (unset pin)"));
        }
        if epoch == 0 {
            return Err(bad("activation epoch is zero (unset/downgrade)"));
        }
        if deactivate_slot <= activate_slot {
            return Err(bad("deactivation slot must exceed activation slot"));
        }
        if deactivate_slot - activate_slot > MAX_PQ_ACTIVATION_WINDOW_SLOTS {
            return Err(bad("activation window exceeds bounded-trial cap"));
        }
        if allowed_schemes.is_empty() || allowed_schemes.len() > PqScheme::ALL.len() {
            return Err(bad("allowed scheme pin is empty or oversized"));
        }
        let mut seen: Vec<PqScheme> = Vec::with_capacity(allowed_schemes.len());
        for &scheme in allowed_schemes {
            if seen.contains(&scheme) {
                return Err(bad("duplicate scheme in activation pin"));
            }
            seen.push(scheme);
            if !scheme.is_hybrid() {
                return Err(bad(
                    "PQ-only scheme cannot be pinned; activation requires hybrid",
                ));
            }
            if scheme.is_falcon_provisional() && !allow_falcon_provisional {
                return Err(bad("provisional Falcon pinned without explicit opt-in"));
            }
        }
        if allow_falcon_provisional
            && !allowed_schemes
                .iter()
                .any(|scheme| scheme.is_falcon_provisional())
        {
            return Err(bad(
                "Falcon opt-in set but no Falcon scheme pinned (inconsistent pin)",
            ));
        }
        seen.sort_by_key(|scheme| scheme.id());
        let activation = PqActivation {
            state: PqActivationState::Scheduled {
                genesis_hash,
                epoch,
                activate_slot,
                deactivate_slot,
                allowed_schemes: seen,
                allow_falcon_provisional,
                halted: false,
            },
        };
        // An epoch halted earlier in this process
        // cannot be reconstructed un-halted — not exactly, and not
        // with a tweaked window/scheme list either (the domain, and
        // therefore every signed envelope, is unchanged by those
        // tweaks). A new epoch is the only re-arm path.
        if activation_epoch_halted(genesis_hash, epoch) {
            return Err(bad(
                "activation epoch was halted in this process; reconstruction refused",
            ));
        }
        Ok(activation)
    }

    /// Pull the kill switch. Irreversible for this genesis+epoch in
    /// this process: a halted epoch never authorizes again, even
    /// inside its window, through this object, a twin constructed
    /// before the halt, or a reconstruction with different
    /// window/schemes. Halting a disabled activation is a no-op
    /// (still disabled).
    pub fn halt(&mut self) {
        if let PqActivationState::Scheduled {
            genesis_hash,
            epoch,
            halted,
            ..
        } = &mut self.state
        {
            halt_epoch_locked(&mut lock_halt_registry(), *genesis_hash, *epoch);
            *halted = true;
        }
    }

    /// Own halt flag or an epoch halt pulled through another
    /// activation object for the same genesis+epoch.
    fn is_halted(&self) -> bool {
        match &self.state {
            PqActivationState::Disabled => false,
            PqActivationState::Scheduled {
                genesis_hash,
                epoch,
                halted,
                ..
            } => *halted || activation_epoch_halted(*genesis_hash, *epoch),
        }
    }

    pub fn status_at(&self, current_slot: u64) -> PqActivationStatus {
        let halted = self.is_halted();
        match &self.state {
            PqActivationState::Disabled => PqActivationStatus::Disabled,
            PqActivationState::Scheduled {
                activate_slot,
                deactivate_slot,
                ..
            } => {
                if halted {
                    PqActivationStatus::Halted
                } else if current_slot < *activate_slot {
                    PqActivationStatus::Armed
                } else if current_slot >= *deactivate_slot {
                    PqActivationStatus::Expired
                } else {
                    PqActivationStatus::Active
                }
            }
        }
    }

    pub fn genesis_hash(&self) -> Option<[u8; 32]> {
        match &self.state {
            PqActivationState::Scheduled { genesis_hash, .. } => Some(*genesis_hash),
            PqActivationState::Disabled => None,
        }
    }

    pub fn epoch(&self) -> Option<u64> {
        match &self.state {
            PqActivationState::Scheduled { epoch, .. } => Some(*epoch),
            PqActivationState::Disabled => None,
        }
    }

    /// Exact pinned scheme allowlist (empty when disabled).
    pub fn allowed_schemes(&self) -> &[PqScheme] {
        match &self.state {
            PqActivationState::Scheduled {
                allowed_schemes, ..
            } => allowed_schemes,
            PqActivationState::Disabled => &[],
        }
    }

    /// Digest pinning every activation parameter (genesis, epoch,
    /// window, scheme allowlist, Falcon opt-in). `None` when
    /// disabled. Halt state is deliberately excluded: the id names
    /// the scheduled trial, [`Self::status_at`] names its liveness.
    pub fn activation_id(&self) -> Option<[u8; 32]> {
        match &self.state {
            PqActivationState::Disabled => None,
            PqActivationState::Scheduled {
                genesis_hash,
                epoch,
                activate_slot,
                deactivate_slot,
                allowed_schemes,
                allow_falcon_provisional,
                ..
            } => {
                let scheme_ids: Vec<u8> =
                    allowed_schemes.iter().map(|scheme| scheme.id()).collect();
                Some(shc_core::hash::hash_domain(
                    b"shc/pq-activation/v1",
                    &[
                        genesis_hash.as_slice(),
                        &epoch.to_be_bytes(),
                        &activate_slot.to_be_bytes(),
                        &deactivate_slot.to_be_bytes(),
                        &scheme_ids,
                        &[u8::from(*allow_falcon_provisional)],
                    ],
                ))
            }
        }
    }

    /// Envelope domain for this activation: printable ASCII within
    /// the 64-byte envelope domain cap, derived from the pinned
    /// genesis hash + epoch (160-bit truncated digest; the full
    /// genesis pin is also checked via [`Self::activation_id`] /
    /// [`Self::genesis_hash`] by callers that record it). Envelopes
    /// for this trial must be signed under exactly this domain, which
    /// is also the ML-DSA context string and part of the message
    /// replay identity — cross-cluster/cross-epoch replay therefore
    /// fails at domain, signature, and replay layers. `None` when
    /// disabled (a disabled activation has no signable domain).
    pub fn domain(&self) -> Option<Vec<u8>> {
        match &self.state {
            PqActivationState::Disabled => None,
            PqActivationState::Scheduled {
                genesis_hash,
                epoch,
                ..
            } => Some(activation_domain(*genesis_hash, *epoch)),
        }
    }

    /// The only research config the activated path will use, derived
    /// from the pin so a caller cannot pair an activation with a
    /// wider config (different domain, Falcon on, hybrid off).
    /// Disabled/halted activations derive a disabled config.
    pub fn derived_config(&self) -> PqResearchConfig {
        let halted = self.is_halted();
        match (&self.state, self.domain()) {
            (
                PqActivationState::Scheduled {
                    allow_falcon_provisional,
                    ..
                },
                Some(domain),
            ) => PqResearchConfig {
                enabled: !halted,
                expected_domain: domain,
                allow_falcon_provisional: *allow_falcon_provisional,
                require_hybrid: true,
            },
            _ => PqResearchConfig::default(),
        }
    }

    /// Refuse unless active at `current_slot`. Checked before any
    /// replay/budget/slot-guard state is touched, so a refused
    /// activation burns nothing.
    pub fn check_active(&self, current_slot: u64) -> Result<(), PqAuthError> {
        match self.status_at(current_slot) {
            PqActivationStatus::Active => Ok(()),
            PqActivationStatus::Disabled => {
                Err(PqAuthError::ActivationRefused("activation disabled"))
            }
            PqActivationStatus::Armed => Err(PqAuthError::ActivationRefused(
                "activation slot not yet reached",
            )),
            PqActivationStatus::Expired => Err(PqAuthError::ActivationRefused(
                "activation window expired (deactivation slot reached)",
            )),
            PqActivationStatus::Halted => Err(PqAuthError::ActivationRefused(
                "activation halted (kill switch)",
            )),
        }
    }

    /// Refuse unless `env` exactly matches the pin: active at
    /// `current_slot`, domain equal to [`Self::domain`], scheme in
    /// the exact allowlist, and the envelope's whole
    /// `[slot, expiry_slot]` window inside the activation window.
    pub fn check_envelope(&self, env: &PqEnvelope, current_slot: u64) -> Result<(), PqAuthError> {
        self.check_active(current_slot)?;
        let PqActivationState::Scheduled {
            activate_slot,
            deactivate_slot,
            allowed_schemes,
            ..
        } = &self.state
        else {
            // check_active already refused Disabled; unreachable, but
            // fail closed rather than panic.
            return Err(PqAuthError::ActivationRefused("activation disabled"));
        };
        if Some(env.domain.as_slice()) != self.domain().as_deref() {
            return Err(PqAuthError::ActivationBindingMismatch(
                "domain does not match pinned genesis/epoch (cross-cluster or cross-epoch)",
            ));
        }
        if !allowed_schemes.contains(&env.scheme) {
            return Err(PqAuthError::ActivationBindingMismatch(
                "scheme not in pinned activation allowlist",
            ));
        }
        if env.slot < *activate_slot {
            return Err(PqAuthError::ActivationBindingMismatch(
                "envelope bound before activation slot (pre-signed)",
            ));
        }
        if env.expiry_slot >= *deactivate_slot {
            return Err(PqAuthError::ActivationBindingMismatch(
                "envelope expiry reaches past deactivation slot",
            ));
        }
        Ok(())
    }
}

/// What a replay record identifies. `Envelope` is the exact canonical
/// envelope bytes (byte-identical resubmission). `Message` is the
/// transaction-level identity — domain + message — so re-signing the
/// same message under a fresh batch/slot/signature inside the window
/// is still a replay. Every authorization path in this
/// module records both identities (the legacy
/// in-memory path previously recorded `Envelope` only, which let a
/// re-signed copy of the same message authorize a second time through
/// it, and cross-path after a store-backed authorization).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayRecordKind {
    Envelope,
    Message,
}

impl ReplayRecordKind {
    fn id(self) -> u8 {
        match self {
            ReplayRecordKind::Envelope => 1,
            ReplayRecordKind::Message => 2,
        }
    }
    fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(ReplayRecordKind::Envelope),
            2 => Some(ReplayRecordKind::Message),
            _ => None,
        }
    }
}

/// One durable replay record: identity digest plus the last slot at
/// which the identified envelope/message may be authorized. Records
/// may be pruned only when `expiry_slot < current_slot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayRecord {
    pub kind: ReplayRecordKind,
    pub digest: [u8; 32],
    pub expiry_slot: u64,
}

/// Transaction-level replay identity for a message under a domain.
/// Domain-separated and length-prefixed via `shc_core::hash::hash_domain`
/// (the repo hash; replacing it is out of this scope).
pub fn message_replay_identity(domain: &[u8], message: &[u8]) -> [u8; 32] {
    shc_core::hash::hash_domain(b"shc/pq-message-replay/v1", &[domain, message])
}

/// Why a replay store refused. Every variant fails authorization
/// closed; a store error is never treated as "not seen".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayStoreError {
    /// Store is at its configured capacity and nothing prunable.
    Full,
    /// Backend unavailable / not durable / write not acknowledged.
    Unavailable(&'static str),
    /// Snapshot/record input malformed, oversized, or non-canonical.
    Malformed(&'static str),
}

impl fmt::Display for ReplayStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplayStoreError::Full => write!(f, "replay store full (failing closed)"),
            ReplayStoreError::Unavailable(why) => write!(f, "replay store unavailable: {why}"),
            ReplayStoreError::Malformed(why) => write!(f, "replay record malformed: {why}"),
        }
    }
}
impl std::error::Error for ReplayStoreError {}

/// Persistence interface for replay protection.
///
/// Contract for a production implementation (consensus state or a
/// durable store — **not** provided here; [`ReplayGuard`] is the
/// in-memory reference implementation only):
/// - `record_if_absent` must be atomic check-and-insert and must not
///   return `Ok(true)` until the record is durable/consensus-visible;
///   a crash after authorization must not reopen the envelope.
/// - Errors fail closed: callers must not authorize on `Err`.
/// - Records are pruned only after `expiry_slot < current_slot`.
/// - Capacity exhaustion rejects new authorizations; it never evicts
///   a live record to make room.
pub trait ReplayStore {
    /// Has this identity already been recorded (and not pruned)?
    fn contains(&self, digest: &[u8; 32]) -> Result<bool, ReplayStoreError>;
    /// Kind-scoped presence: an envelope digest equal to
    /// a prior message identity (or vice versa) is not a replay.
    /// Default falls back to unscoped `contains` (fail-closed) for
    /// stores that cannot distinguish kinds.
    fn contains_kind(
        &self,
        _kind: ReplayRecordKind,
        digest: &[u8; 32],
    ) -> Result<bool, ReplayStoreError> {
        self.contains(digest)
    }
    /// Atomically record if absent. `Ok(true)` = newly recorded,
    /// `Ok(false)` = already present (replay).
    fn record_if_absent(
        &mut self,
        record: &ReplayRecord,
        current_slot: u64,
    ) -> Result<bool, ReplayStoreError>;
    /// Drop records whose expiry has passed. Returns count dropped.
    fn prune_expired(&mut self, current_slot: u64) -> Result<usize, ReplayStoreError>;
    /// Live record count, for capacity accounting/metrics.
    fn live_records(&self) -> usize;
}

/// Monotonic slot source guard: once an envelope has been
/// authorized at slot N, a later call claiming `current_slot < N` is
/// refused, so a rewound/stale slot source cannot reopen expired
/// envelopes. This does not make a caller-supplied slot trustworthy —
/// production still needs a consensus slot — it only removes the
/// rewind failure mode. Failed attempts do not advance the mark, so
/// an attacker cannot push it into the future with garbage envelopes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MonotonicSlot {
    last_authorized_slot: Option<u64>,
}

impl MonotonicSlot {
    pub fn new() -> Self {
        MonotonicSlot::default()
    }
    pub fn last_authorized_slot(&self) -> Option<u64> {
        self.last_authorized_slot
    }
    /// Refuse a rewound slot; does not advance the mark.
    pub fn check(&self, current_slot: u64) -> Result<(), PqAuthError> {
        match self.last_authorized_slot {
            Some(last) if current_slot < last => Err(PqAuthError::SlotRewound {
                last_seen: last,
                current_slot,
            }),
            _ => Ok(()),
        }
    }
    /// Advance after a successful authorization only.
    pub fn observe_authorized(&mut self, current_slot: u64) {
        self.last_authorized_slot = Some(
            self.last_authorized_slot
                .map_or(current_slot, |last| last.max(current_slot)),
        );
    }
}

/// Deterministic verification-cost budget. Charged
/// *after* cheap pre-screens (config/domain/scheme/slot/binding/
/// registry/replay-presence) and *before* signature verification, so
/// unauthenticated garbage cannot consume unbounded PQ verify CPU.
/// Units are a documented model, not measured time: per signer
/// ML-DSA-44/Falcon-512 = 2, ML-DSA-65 = 3, hybrid classical member
/// adds 1. A caller maps its rate limit (per peer / per slot) onto
/// these units; this type only enforces the arithmetic, fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyCostBudget {
    max_envelopes: usize,
    max_cost_units: usize,
    max_envelope_bytes: usize,
    spent_envelopes: usize,
    spent_cost_units: usize,
    spent_envelope_bytes: usize,
}

impl VerifyCostBudget {
    pub fn new(max_envelopes: usize, max_cost_units: usize, max_envelope_bytes: usize) -> Self {
        VerifyCostBudget {
            max_envelopes,
            max_cost_units,
            max_envelope_bytes,
            spent_envelopes: 0,
            spent_cost_units: 0,
            spent_envelope_bytes: 0,
        }
    }
    /// Model cost units for one envelope of `scheme` with `signers`
    /// signers. Saturating: absurd inputs price at `usize::MAX`.
    pub fn cost_units(scheme: PqScheme, signers: usize) -> usize {
        let per_signer: usize = match scheme {
            PqScheme::MlDsa44 | PqScheme::Falcon512Provisional => 2,
            PqScheme::MlDsa65 => 3,
            PqScheme::HybridEd25519MlDsa44 | PqScheme::HybridEd25519Falcon512Provisional => 3,
            PqScheme::HybridEd25519MlDsa65 => 4,
        };
        per_signer.saturating_mul(signers)
    }
    pub fn remaining_envelopes(&self) -> usize {
        self.max_envelopes.saturating_sub(self.spent_envelopes)
    }
    pub fn remaining_cost_units(&self) -> usize {
        self.max_cost_units.saturating_sub(self.spent_cost_units)
    }
    /// Charge one envelope. On refusal nothing is spent.
    pub fn charge(
        &mut self,
        scheme: PqScheme,
        signers: usize,
        envelope_bytes: usize,
    ) -> Result<(), PqAuthError> {
        let cost = Self::cost_units(scheme, signers);
        // Checked arithmetic into locals, commit last
        // saturating pre-checks + plain += overflowed at
        // max=usize::MAX, and a failed charge must spend nothing.
        let over = |what: &'static str, limit: usize| PqAuthError::CostCapExceeded { what, limit };
        let new_envelopes = self
            .spent_envelopes
            .checked_add(1)
            .filter(|v| *v <= self.max_envelopes)
            .ok_or_else(|| over("envelopes in budget window", self.max_envelopes))?;
        let new_cost = self
            .spent_cost_units
            .checked_add(cost)
            .filter(|v| *v <= self.max_cost_units)
            .ok_or_else(|| over("PQ verify cost units in budget window", self.max_cost_units))?;
        let new_bytes = self
            .spent_envelope_bytes
            .checked_add(envelope_bytes)
            .filter(|v| *v <= self.max_envelope_bytes)
            .ok_or_else(|| over("envelope bytes in budget window", self.max_envelope_bytes))?;
        self.spent_envelopes = new_envelopes;
        self.spent_cost_units = new_cost;
        self.spent_envelope_bytes = new_bytes;
        Ok(())
    }
}

/// Hard caps on unauthenticated verification work. PQ
/// verification costs milliseconds per envelope, so every public entry
/// point that can be fed untrusted bytes is bounded: batch length,
/// worker threads, and replay-guard memory. Callers with more work
/// chunk it and re-check their own admission/rate policy between
/// chunks; there is deliberately no unbounded mode.
pub const MAX_AUTHORIZE_BATCH: usize = 4_096;
pub const MAX_VERIFY_WORKERS: usize = 32;
pub const MAX_REPLAY_GUARD_CAPACITY: usize = 1_000_000;
/// Snapshot bound: header + per-record (digest + expiry + kind) + trailer.
pub const MAX_REPLAY_SNAPSHOT_BYTES: usize = 64 + MAX_REPLAY_GUARD_CAPACITY * 48 + 32;

/// Bounded replay guard: remembers digests of successfully authorized
/// envelopes until their expiry slot. Fails closed when full (a full
/// guard rejects rather than forgetting, which would reopen replay).
///
/// Honest limit: this in-memory guard is *duplicate
/// suppression for one process lifetime*, not durable replay
/// protection. It resets on restart and is not shared across nodes.
/// Durable deployments must implement [`ReplayStore`] over consensus
/// state or a persistent store and use
/// [`authorize_pq_research_with_store`]; [`ReplayGuard::snapshot`] /
/// [`ReplayGuard::restore`] exist so a caller can persist/restore the
/// in-memory set across restarts in the meantime.
#[derive(Debug)]
pub struct ReplayGuard {
    /// Keyed by (kind, digest): the same digest under Envelope and
    /// Message kinds are distinct records and round-trip.
    seen: HashSet<(u8, [u8; 32])>,
    /// Full records for pruning/snapshot; kept in insertion order.
    records: Vec<ReplayRecord>,
    capacity: usize,
    /// Earliest expiry among records; lets prune skip the O(n) scan
    /// when nothing can have expired yet.
    earliest_expiry: Option<u64>,
}

impl ReplayGuard {
    /// Capacity is clamped to [`MAX_REPLAY_GUARD_CAPACITY`] so a buggy
    /// caller cannot commit unbounded memory.
    /// Capacity 0 stays fail-closed: everything is refused.
    pub fn new(capacity: usize) -> Self {
        ReplayGuard {
            seen: HashSet::new(),
            records: Vec::new(),
            capacity: capacity.min(MAX_REPLAY_GUARD_CAPACITY),
            earliest_expiry: None,
        }
    }

    /// Like [`ReplayGuard::new`] but refuses an over-cap capacity
    /// instead of clamping it.
    pub fn try_new(capacity: usize) -> Result<Self, ReplayStoreError> {
        if capacity > MAX_REPLAY_GUARD_CAPACITY {
            return Err(ReplayStoreError::Malformed(
                "replay guard capacity exceeds hard cap",
            ));
        }
        Ok(ReplayGuard::new(capacity))
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    fn contains(&self, digest: &[u8; 32]) -> bool {
        // Envelope-kind only.
        self.seen
            .contains(&(ReplayRecordKind::Envelope.id(), *digest))
    }

    /// Record a successfully authorized envelope. Prunes entries whose
    /// expiry has passed first; if still at capacity, returns
    /// [`PqAuthError::Replay`] (fail closed) and records nothing.
    fn record(
        &mut self,
        digest: [u8; 32],
        expiry_slot: u64,
        current_slot: u64,
    ) -> Result<(), PqAuthError> {
        let record = ReplayRecord {
            kind: ReplayRecordKind::Envelope,
            digest,
            expiry_slot,
        };
        match self.record_if_absent(&record, current_slot) {
            Ok(true) => Ok(()),
            Ok(false) => Err(PqAuthError::Replay),
            Err(_) => Err(PqAuthError::Replay),
        }
    }

    /// Canonical snapshot of live records for caller-side persistence
    /// across restarts: magic `SHRP`, version 1 (0 = downgrade,
    /// rejected on restore), count u32 BE, records strictly ascending
    /// by (kind, digest) as kind u8 + digest 32 + expiry u64 BE, then
    /// a SHA-256 trailer over all preceding bytes. The trailer detects
    /// corruption/tampering relative to the bytes; it does not
    /// authenticate the snapshot — store it with the same integrity
    /// protection as other validator state.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut records = self.records.clone();
        records.sort_by_key(|a| (a.kind.id(), a.digest));
        let mut out = Vec::with_capacity(4 + 1 + 4 + records.len() * 41 + 32);
        out.extend_from_slice(b"SHRP");
        out.push(1);
        out.extend_from_slice(&(records.len() as u32).to_be_bytes());
        for record in &records {
            out.push(record.kind.id());
            out.extend_from_slice(&record.digest);
            out.extend_from_slice(&record.expiry_slot.to_be_bytes());
        }
        let digest = shc_core::hash::sha256(&out);
        out.extend_from_slice(&digest);
        out
    }

    /// Restore a guard from [`ReplayGuard::snapshot`] bytes. Strict:
    /// size/count caps before allocation, digest trailer verified,
    /// version 0 rejected, records strictly ascending (duplicates
    /// rejected), no trailing bytes. Records already expired at
    /// `current_slot` are dropped; live records must fit `capacity`
    /// or the restore fails closed rather than forgetting some.
    pub fn restore(
        bytes: &[u8],
        capacity: usize,
        current_slot: u64,
    ) -> Result<Self, ReplayStoreError> {
        if capacity > MAX_REPLAY_GUARD_CAPACITY {
            return Err(ReplayStoreError::Malformed(
                "replay guard capacity exceeds hard cap",
            ));
        }
        if bytes.len() > MAX_REPLAY_SNAPSHOT_BYTES || bytes.len() < 4 + 1 + 4 + 32 {
            return Err(ReplayStoreError::Malformed(
                "replay snapshot size out of bounds",
            ));
        }
        let (body, trailer) = bytes.split_at(bytes.len() - 32);
        if shc_core::hash::sha256(body).as_slice() != trailer {
            return Err(ReplayStoreError::Malformed(
                "replay snapshot digest mismatch",
            ));
        }
        if &body[0..4] != b"SHRP" {
            return Err(ReplayStoreError::Malformed("replay snapshot bad magic"));
        }
        if body[4] != 1 {
            return Err(ReplayStoreError::Malformed(
                "replay snapshot version not 1 (0 is a downgrade)",
            ));
        }
        let count = u32::from_be_bytes([body[5], body[6], body[7], body[8]]) as usize;
        if count > MAX_REPLAY_GUARD_CAPACITY {
            return Err(ReplayStoreError::Malformed(
                "replay snapshot count over cap",
            ));
        }
        if body.len() != 9 + count * 41 {
            return Err(ReplayStoreError::Malformed(
                "replay snapshot length does not match count (truncated/trailing)",
            ));
        }
        let mut guard = ReplayGuard::new(capacity);
        let mut previous: Option<(u8, [u8; 32])> = None;
        for i in 0..count {
            let at = 9 + i * 41;
            let kind = ReplayRecordKind::from_id(body[at])
                .ok_or(ReplayStoreError::Malformed("replay record kind unknown"))?;
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&body[at + 1..at + 33]);
            let expiry_slot =
                u64::from_be_bytes(body[at + 33..at + 41].try_into().expect("8 bytes"));
            let key = (kind.id(), digest);
            if previous.is_some_and(|prev| prev >= key) {
                return Err(ReplayStoreError::Malformed(
                    "replay records not strictly ascending (duplicate/reordered)",
                ));
            }
            previous = Some(key);
            if expiry_slot < current_slot {
                continue; // already prunable; dropping is safe
            }
            // A live record's expiry is within one slot window
            // of now; far-future expiries are forged/corrupt and
            // would pin capacity indefinitely.
            if expiry_slot > current_slot.saturating_add(MAX_SLOT_WINDOW) {
                return Err(ReplayStoreError::Malformed(
                    "replay record expiry implausibly far in future",
                ));
            }
            if guard.seen.len() >= guard.capacity {
                return Err(ReplayStoreError::Full);
            }
            if !guard.seen.insert((kind.id(), digest)) {
                return Err(ReplayStoreError::Malformed("duplicate replay digest"));
            }
            guard.earliest_expiry = Some(
                guard
                    .earliest_expiry
                    .map_or(expiry_slot, |e| e.min(expiry_slot)),
            );
            guard.records.push(ReplayRecord {
                kind,
                digest,
                expiry_slot,
            });
        }
        Ok(guard)
    }
}

impl ReplayStore for ReplayGuard {
    fn contains(&self, digest: &[u8; 32]) -> Result<bool, ReplayStoreError> {
        Ok(self
            .seen
            .contains(&(ReplayRecordKind::Envelope.id(), *digest))
            || self
                .seen
                .contains(&(ReplayRecordKind::Message.id(), *digest)))
    }

    fn contains_kind(
        &self,
        kind: ReplayRecordKind,
        digest: &[u8; 32],
    ) -> Result<bool, ReplayStoreError> {
        Ok(self.seen.contains(&(kind.id(), *digest)))
    }

    fn record_if_absent(
        &mut self,
        record: &ReplayRecord,
        current_slot: u64,
    ) -> Result<bool, ReplayStoreError> {
        // Same far-future expiry bound restore() applies,
        // so direct recording cannot pin capacity indefinitely.
        if record.expiry_slot > current_slot.saturating_add(MAX_SLOT_WINDOW) {
            return Err(ReplayStoreError::Malformed(
                "replay record expiry implausibly far in future",
            ));
        }
        if record.expiry_slot < current_slot {
            return Err(ReplayStoreError::Malformed(
                "expired replay record refused (D4-53)",
            ));
        }
        // An expired record must not block re-recording
        // indefinitely just because capacity never filled.
        if self.seen.contains(&(record.kind.id(), record.digest)) {
            let expired = self.records.iter().any(|r| {
                r.kind == record.kind && r.digest == record.digest && r.expiry_slot < current_slot
            });
            if !expired {
                return Ok(false);
            }
            self.prune_expired(current_slot)?;
        }
        if self.seen.len() >= self.capacity {
            self.prune_expired(current_slot)?;
        }
        if self.seen.len() >= self.capacity {
            return Err(ReplayStoreError::Full);
        }
        self.seen.insert((record.kind.id(), record.digest));
        self.earliest_expiry = Some(
            self.earliest_expiry
                .map_or(record.expiry_slot, |e| e.min(record.expiry_slot)),
        );
        self.records.push(*record);
        Ok(true)
    }

    fn prune_expired(&mut self, current_slot: u64) -> Result<usize, ReplayStoreError> {
        // No O(n) rebuild when nothing can have expired.
        if self.earliest_expiry.is_none_or(|e| e >= current_slot) {
            return Ok(0);
        }
        let before = self.records.len();
        self.records.retain(|r| r.expiry_slot >= current_slot);
        self.seen = self
            .records
            .iter()
            .map(|r| (r.kind.id(), r.digest))
            .collect();
        self.earliest_expiry = self.records.iter().map(|r| r.expiry_slot).min();
        Ok(before - self.records.len())
    }

    fn live_records(&self) -> usize {
        self.seen.len()
    }
}

/// A research-mode authorized envelope.: fields are
/// private with accessors and there are no settable boolean fields,
/// so a genuine authorization cannot be cloned-and-mutated into a
/// forged envelope/digest or a mainnet-admission claim.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PqResearchAuthorized {
    envelope: PqEnvelope,
    digest: [u8; 32],
}

impl PqResearchAuthorized {
    pub(crate) fn new(envelope: PqEnvelope, digest: [u8; 32]) -> Self {
        Self { envelope, digest }
    }
    pub fn envelope(&self) -> &PqEnvelope {
        &self.envelope
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    /// Constant false: research mode never authorizes mainnet admission.
    pub fn mainnet_admission_authorized(&self) -> bool {
        false
    }
    pub fn mainnet_admission(&self) -> bool {
        false
    }
    pub fn research_only(&self) -> bool {
        true
    }
    pub fn is_research_only(&self) -> bool {
        true
    }
}

// Signing fixtures (research/test/bench only)

/// Key material for building signed research envelopes. Seeds are
/// secret material managed by the caller; nothing here stores them
/// beyond the call. Falcon material is the encoded `fn-dsa` signing
/// key plus its public key (see [`falcon512_keygen`]).
///
/// Secret-handling rules: `Debug` is manually
/// redacted (variant + scheme only, never seed/key bytes), there is
/// deliberately no `Clone` (cloning duplicates secret material), and
/// `Drop` best-effort wipes the seed/signing-key bytes held by this
/// value. That wipe is not audited zeroization and cannot reach
/// copies the caller or libraries made; production key handling
/// belongs in an HSM/KMS boundary, not this fixture type.
pub enum PqSignerMaterial {
    MlDsa44 {
        seed: [u8; 32],
    },
    MlDsa65 {
        seed: [u8; 32],
    },
    Falcon512Provisional {
        sign_key: Vec<u8>,
        public_key: Vec<u8>,
    },
    HybridMlDsa44 {
        ed25519_seed: [u8; 32],
        pq_seed: [u8; 32],
    },
    HybridMlDsa65 {
        ed25519_seed: [u8; 32],
        pq_seed: [u8; 32],
    },
    HybridFalcon512Provisional {
        ed25519_seed: [u8; 32],
        sign_key: Vec<u8>,
        public_key: Vec<u8>,
    },
}

impl fmt::Debug for PqSignerMaterial {
    /// Redacted: scheme only. Seed/signing-key bytes must never reach
    /// logs, panic messages, or error context.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PqSignerMaterial({} {{ secret: <redacted> }})",
            self.scheme().name()
        )
    }
}

fn wipe_bytes(bytes: &mut [u8]) {
    // Best-effort wipe of this value's own copy (`forbid(unsafe_code)`
    // rules out volatile writes here; `black_box` discourages elision).
    // Not a claim of audited zeroization: copies elsewhere are out of
    // reach, which is why production keys belong in an HSM/KMS.
    bytes.fill(0);
    std::hint::black_box(bytes);
}

impl Drop for PqSignerMaterial {
    fn drop(&mut self) {
        match self {
            PqSignerMaterial::MlDsa44 { seed } | PqSignerMaterial::MlDsa65 { seed } => {
                wipe_bytes(seed)
            }
            PqSignerMaterial::Falcon512Provisional { sign_key, .. } => wipe_bytes(sign_key),
            PqSignerMaterial::HybridMlDsa44 {
                ed25519_seed,
                pq_seed,
            }
            | PqSignerMaterial::HybridMlDsa65 {
                ed25519_seed,
                pq_seed,
            } => {
                wipe_bytes(ed25519_seed);
                wipe_bytes(pq_seed);
            }
            PqSignerMaterial::HybridFalcon512Provisional {
                ed25519_seed,
                sign_key,
                ..
            } => {
                wipe_bytes(ed25519_seed);
                wipe_bytes(sign_key);
            }
        }
    }
}

impl PqSignerMaterial {
    /// Reject hybrid material whose classical and PQ seeds are equal:
    /// one seed disclosure would compromise both members and defeat
    /// the hybrid guarantee. Called by
    /// [`build_signed_envelope`] for every signer.
    pub fn validate(&self) -> Result<(), PqAuthError> {
        // (partial): zero seeds are never acceptable material.
        let zero = match self {
            PqSignerMaterial::MlDsa44 { seed } | PqSignerMaterial::MlDsa65 { seed } => {
                *seed == [0u8; 32]
            }
            PqSignerMaterial::HybridMlDsa44 {
                ed25519_seed,
                pq_seed,
            }
            | PqSignerMaterial::HybridMlDsa65 {
                ed25519_seed,
                pq_seed,
            } => *ed25519_seed == [0u8; 32] || *pq_seed == [0u8; 32],
            PqSignerMaterial::HybridFalcon512Provisional { ed25519_seed, .. } => {
                *ed25519_seed == [0u8; 32]
            }
            _ => false,
        };
        if zero {
            return Err(PqAuthError::SigningFixture("zero seed refused"));
        }
        let reused = match self {
            PqSignerMaterial::HybridMlDsa44 {
                ed25519_seed,
                pq_seed,
            }
            | PqSignerMaterial::HybridMlDsa65 {
                ed25519_seed,
                pq_seed,
            } => ed25519_seed == pq_seed,
            _ => false,
        };
        if reused {
            return Err(PqAuthError::SigningFixture(
                "hybrid ed25519_seed == pq_seed (seed reuse compromises both members)",
            ));
        }
        // Falcon material must decode at logn=9, public key
        // must decode, sizes exact, not all-zero.
        let falcon: Option<(&[u8], &[u8])> = match self {
            PqSignerMaterial::Falcon512Provisional {
                sign_key,
                public_key,
            } => Some((sign_key, public_key)),
            PqSignerMaterial::HybridFalcon512Provisional {
                sign_key,
                public_key,
                ..
            } => Some((sign_key, public_key)),
            _ => None,
        };
        if let Some((sign_key, public_key)) = falcon {
            use fn_dsa::{FN_DSA_LOGN_512, SigningKey, SigningKeyStandard, sign_key_size};
            if sign_key.len() != sign_key_size(FN_DSA_LOGN_512)
                || sign_key.iter().all(|&b| b == 0)
                || SigningKeyStandard::decode(sign_key)
                    .is_none_or(|sk| sk.get_logn() != FN_DSA_LOGN_512)
            {
                return Err(PqAuthError::SigningFixture("Falcon signing key invalid"));
            }
            check_falcon_public_key(public_key)?;
        }
        Ok(())
    }

    pub fn scheme(&self) -> PqScheme {
        match self {
            PqSignerMaterial::MlDsa44 { .. } => PqScheme::MlDsa44,
            PqSignerMaterial::MlDsa65 { .. } => PqScheme::MlDsa65,
            PqSignerMaterial::Falcon512Provisional { .. } => PqScheme::Falcon512Provisional,
            PqSignerMaterial::HybridMlDsa44 { .. } => PqScheme::HybridEd25519MlDsa44,
            PqSignerMaterial::HybridMlDsa65 { .. } => PqScheme::HybridEd25519MlDsa65,
            PqSignerMaterial::HybridFalcon512Provisional { .. } => {
                PqScheme::HybridEd25519Falcon512Provisional
            }
        }
    }

    fn public_key(&self) -> Result<Vec<u8>, PqAuthError> {
        match self {
            PqSignerMaterial::MlDsa44 { seed } => Ok(mldsa44_public_key(seed)),
            PqSignerMaterial::MlDsa65 { seed } => Ok(mldsa65_public_key(seed)),
            PqSignerMaterial::Falcon512Provisional { public_key, .. } => {
                check_falcon_public_key(public_key)?;
                Ok(public_key.clone())
            }
            PqSignerMaterial::HybridMlDsa44 {
                ed25519_seed,
                pq_seed,
            } => Ok(join_hybrid(
                &ed25519_public_key(ed25519_seed),
                &mldsa44_public_key(pq_seed),
            )),
            PqSignerMaterial::HybridMlDsa65 {
                ed25519_seed,
                pq_seed,
            } => Ok(join_hybrid(
                &ed25519_public_key(ed25519_seed),
                &mldsa65_public_key(pq_seed),
            )),
            PqSignerMaterial::HybridFalcon512Provisional {
                ed25519_seed,
                public_key,
                ..
            } => {
                check_falcon_public_key(public_key)?;
                Ok(join_hybrid(&ed25519_public_key(ed25519_seed), public_key))
            }
        }
    }

    fn sign(&self, payload: &[u8], domain: &[u8]) -> Result<Vec<u8>, PqAuthError> {
        match self {
            PqSignerMaterial::MlDsa44 { seed } => mldsa44_sign(seed, payload, domain),
            PqSignerMaterial::MlDsa65 { seed } => mldsa65_sign(seed, payload, domain),
            PqSignerMaterial::Falcon512Provisional { sign_key, .. } => {
                falcon512_sign(sign_key, payload, domain)
            }
            PqSignerMaterial::HybridMlDsa44 {
                ed25519_seed,
                pq_seed,
            } => Ok(join_hybrid(
                &classical_member_signature(ed25519_seed, payload),
                &mldsa44_sign(pq_seed, payload, domain)?,
            )),
            PqSignerMaterial::HybridMlDsa65 {
                ed25519_seed,
                pq_seed,
            } => Ok(join_hybrid(
                &classical_member_signature(ed25519_seed, payload),
                &mldsa65_sign(pq_seed, payload, domain)?,
            )),
            PqSignerMaterial::HybridFalcon512Provisional {
                ed25519_seed,
                sign_key,
                ..
            } => Ok(join_hybrid(
                &classical_member_signature(ed25519_seed, payload),
                &falcon512_sign(sign_key, payload, domain)?,
            )),
        }
    }
}

fn join_hybrid(ed: &[u8], pq: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ed.len() + pq.len());
    out.extend_from_slice(ed);
    out.extend_from_slice(pq);
    out
}

fn ed25519_public_key(seed: &[u8; 32]) -> Vec<u8> {
    shc_core::auth::sign_message(seed, b"").1.to_vec()
}

fn classical_member_signature(seed: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    shc_core::auth::sign_message(seed, payload).0.to_vec()
}

// Small explicit wrappers (no macro-generated crypto; each calls the
// established crate directly).
fn mldsa44_public_key(seed: &[u8; 32]) -> Vec<u8> {
    use ml_dsa::{KeyExport, Keypair};
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&(*seed).into());
    sk.verifying_key().to_bytes().to_vec()
}
fn mldsa65_public_key(seed: &[u8; 32]) -> Vec<u8> {
    use ml_dsa::{KeyExport, Keypair};
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&(*seed).into());
    sk.verifying_key().to_bytes().to_vec()
}
fn mldsa44_sign(seed: &[u8; 32], payload: &[u8], domain: &[u8]) -> Result<Vec<u8>, PqAuthError> {
    use ml_dsa::SignatureEncoding;
    let sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa44>::from_seed(&(*seed).into());
    let sig = sk
        .sign_deterministic(payload, domain)
        .map_err(|_| PqAuthError::SigningFixture("ML-DSA-44 signing failed (domain > 255?)"))?;
    Ok(sig.to_bytes().to_vec())
}
fn mldsa65_sign(seed: &[u8; 32], payload: &[u8], domain: &[u8]) -> Result<Vec<u8>, PqAuthError> {
    use ml_dsa::SignatureEncoding;
    let sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(&(*seed).into());
    let sig = sk
        .sign_deterministic(payload, domain)
        .map_err(|_| PqAuthError::SigningFixture("ML-DSA-65 signing failed (domain > 255?)"))?;
    Ok(sig.to_bytes().to_vec())
}
fn mldsa44_verify(key: &[u8], sig: &[u8], payload: &[u8], domain: &[u8]) -> bool {
    let Ok(enc) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa44>::try_from(key) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(&enc);
    let Ok(signature) = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(sig) else {
        return false;
    };
    vk.verify_with_context(payload, domain, &signature)
}
fn mldsa65_verify(key: &[u8], sig: &[u8], payload: &[u8], domain: &[u8]) -> bool {
    let Ok(enc) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(key) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc);
    let Ok(signature) = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig) else {
        return false;
    };
    vk.verify_with_context(payload, domain, &signature)
}

/// Generate a provisional Falcon-512 key pair with OS randomness.
/// Returns `(encoded_signing_key, encoded_public_key)`. Pre-standard:
/// keys may not be accepted by future FN-DSA versions.
pub fn falcon512_keygen() -> (Vec<u8>, Vec<u8>) {
    use fn_dsa::{
        FN_DSA_LOGN_512, KeyPairGenerator, KeyPairGeneratorStandard, sign_key_size, vrfy_key_size,
    };
    use rand_core::OsRng;
    let mut generator = Box::new(KeyPairGeneratorStandard::default());
    let mut sign_key = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut vrfy_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
    generator.keygen(FN_DSA_LOGN_512, &mut OsRng, &mut sign_key, &mut vrfy_key);
    (sign_key, vrfy_key)
}

fn check_falcon_public_key(public_key: &[u8]) -> Result<(), PqAuthError> {
    use fn_dsa::{VerifyingKey, VerifyingKey512};
    if public_key.len() != crate::pq_envelope::FALCON512_KEY_BYTES
        || VerifyingKey512::decode(public_key).is_none()
    {
        return Err(PqAuthError::SigningFixture(
            "Falcon-512 public key does not decode as logn=9",
        ));
    }
    Ok(())
}

fn falcon512_sign(sign_key: &[u8], payload: &[u8], domain: &[u8]) -> Result<Vec<u8>, PqAuthError> {
    use fn_dsa::{
        DomainContext, FN_DSA_LOGN_512, HASH_ID_RAW, SigningKey, SigningKeyStandard, signature_size,
    };
    use rand_core::OsRng;
    let mut sk = Box::new(SigningKeyStandard::decode(sign_key).ok_or(
        PqAuthError::SigningFixture("Falcon signing key does not decode"),
    )?);
    if sk.get_logn() != FN_DSA_LOGN_512 {
        return Err(PqAuthError::SigningFixture(
            "Falcon signing key is not logn=9 (512)",
        ));
    }
    let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_512)];
    sk.sign(
        &mut OsRng,
        &DomainContext(domain),
        &HASH_ID_RAW,
        payload,
        &mut signature,
    );
    Ok(signature)
}

fn falcon512_verify(key: &[u8], sig: &[u8], payload: &[u8], domain: &[u8]) -> bool {
    use fn_dsa::{DomainContext, HASH_ID_RAW, VerifyingKey, VerifyingKey512};
    // VerifyingKey512 pins logn=9, so a Falcon-1024 (or weak-parameter)
    // key encoding cannot be substituted under the 512 scheme id.
    let Some(vk) = VerifyingKey512::decode(key) else {
        return false;
    };
    vk.verify(sig, &DomainContext(domain), &HASH_ID_RAW, payload)
}

/// Build a canonically encoded, fully signed research envelope.
/// Signers are sorted by key bytes (canonical order); duplicate keys
/// and scheme/material mismatches are refused.
pub fn build_signed_envelope(
    scheme: PqScheme,
    domain: &[u8],
    slot: u64,
    batch_id: u64,
    expiry_slot: u64,
    message: &[u8],
    materials: &[PqSignerMaterial],
) -> Result<Vec<u8>, PqAuthError> {
    if materials.is_empty() || materials.len() > MAX_SIGNERS {
        return Err(PqAuthError::SigningFixture("signer count out of range"));
    }
    let mut keyed: Vec<(Vec<u8>, &PqSignerMaterial)> = Vec::with_capacity(materials.len());
    for material in materials {
        material.validate()?;
        if material.scheme() != scheme {
            return Err(PqAuthError::SigningFixture(
                "signer material scheme does not match envelope scheme",
            ));
        }
        keyed.push((material.public_key()?, material));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    if keyed.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(PqAuthError::SigningFixture("duplicate signer key"));
    }
    // No component/member key may repeat across signers.
    if scheme.is_hybrid() {
        for i in 0..keyed.len() {
            for j in i + 1..keyed.len() {
                let (a, b) = (&keyed[i].0, &keyed[j].0);
                if a[..ED25519_KEY_BYTES] == b[..ED25519_KEY_BYTES]
                    || a[ED25519_KEY_BYTES..] == b[ED25519_KEY_BYTES..]
                {
                    return Err(PqAuthError::SigningFixture(
                        "duplicate component/member key across signers",
                    ));
                }
            }
        }
    }
    let mut env = PqEnvelope {
        scheme,
        domain: domain.to_vec(),
        slot,
        batch_id,
        expiry_slot,
        message: message.to_vec(),
        signers: keyed
            .iter()
            .map(|(key, _)| EnvelopeSigner {
                key: key.clone(),
                signature: vec![0u8; scheme.signature_bytes()],
            })
            .collect(),
    };
    for (index, (_, material)) in keyed.iter().enumerate() {
        let payload = signing_payload_checked(&env, index)?;
        env.signers[index].signature = material.sign(&payload, domain)?;
    }
    Ok(encode_envelope(&env)?)
}

// Verification / authorization

fn verify_pq_member(
    scheme: PqScheme,
    key: &[u8],
    sig: &[u8],
    payload: &[u8],
    domain: &[u8],
) -> bool {
    match scheme {
        PqScheme::MlDsa44 | PqScheme::HybridEd25519MlDsa44 => {
            mldsa44_verify(key, sig, payload, domain)
        }
        PqScheme::MlDsa65 | PqScheme::HybridEd25519MlDsa65 => {
            mldsa65_verify(key, sig, payload, domain)
        }
        PqScheme::Falcon512Provisional | PqScheme::HybridEd25519Falcon512Provisional => {
            falcon512_verify(key, sig, payload, domain)
        }
    }
}

/// Signer-encoding canonicality gate shared by every path in this
/// module. The rules themselves live in
/// [`crate::pq_hardening::check_envelope_signers_canonical`] (exact
/// sizes, degenerate members, Ed25519 `S < L` / non-small-order /
/// `y < p`, ML-DSA hint rules, Falcon logn/coefficient rules); this
/// wrapper only maps the refusal into [`PqAuthError`]. Encoding
/// validation only — it verifies no signature and authorizes no
/// mainnet admission.
fn check_signers_canonical(env: &PqEnvelope) -> Result<(), PqAuthError> {
    crate::pq_hardening::check_envelope_signers_canonical(env).map_err(|e| match e {
        crate::pq_hardening::HardeningError::Envelope(inner) => PqAuthError::Envelope(inner),
        crate::pq_hardening::HardeningError::NonCanonical { what } => {
            PqAuthError::NonCanonical(what)
        }
        _ => PqAuthError::NonCanonical("signer canonicality check failed"),
    })
}

/// Verify every signer of an envelope. Hybrid: both members are
/// always evaluated (no short-circuit), either failing rejects.
/// Does not check config/domain/slot/replay policy.
///
/// The envelope is first re-validated against every canonical rule
/// (signer count 1..=MAX_SIGNERS, exact key/signature sizes, sorted
/// signers, domain/slot/message bounds) via `encode_envelope`, so a
/// hand-built struct can neither vacuously verify with zero signers
/// nor panic the hybrid split on a short key/signature. Fuzz round 5
/// (`fuzz_corpus5_pq`) found both. Signer-encoding canonicality
/// (malleability) is likewise enforced here, so no
/// caller of this public verifier can accept a second encoding of
/// one signature by skipping the hardening layer.
///
/// A panic inside verification (e.g. in an established-library
/// verifier on a crafted envelope) is contained and returned as
/// [`PqAuthError::VerificationWorkerFailed`]: verification is a
/// pure function of `env`, so containing the panic cannot leave
/// inconsistent state, and every caller -- single-envelope,
/// batch, hardening -- fails closed instead of panicking.
pub fn verify_envelope_signatures(env: &PqEnvelope) -> Result<(), PqAuthError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        verify_envelope_signatures_inner(env)
    })) {
        Ok(verdict) => verdict,
        Err(_) => Err(PqAuthError::VerificationWorkerFailed(
            "signature verification panicked",
        )),
    }
}

fn verify_envelope_signatures_inner(env: &PqEnvelope) -> Result<(), PqAuthError> {
    encode_envelope(env)?;
    // Malleable encodings are refused here too, not only on the
    // bound/hardened paths: a second encoding of one signature must
    // never verify as a distinct envelope anywhere.
    check_signers_canonical(env)?;
    for (index, signer) in env.signers.iter().enumerate() {
        let payload = signing_payload_checked(env, index)?;
        if env.scheme.is_hybrid() {
            let (ed_key, pq_key) = signer.key.split_at(ED25519_KEY_BYTES);
            let (ed_sig, pq_sig) = signer.signature.split_at(ED25519_SIG_BYTES);
            let ed_key_arr: &[u8; 32] = ed_key.try_into().expect("exact hybrid key size");
            let ed_sig_arr: &[u8; 64] = ed_sig.try_into().expect("exact hybrid sig size");
            let classical_ok = shc_core::auth::verify_signature(ed_key_arr, ed_sig_arr, &payload);
            let pq_ok = verify_pq_member(env.scheme, pq_key, pq_sig, &payload, &env.domain);
            if !classical_ok {
                return Err(PqAuthError::InvalidSignature {
                    index,
                    member: SignatureMember::ClassicalEd25519,
                });
            }
            if !pq_ok {
                return Err(PqAuthError::InvalidSignature {
                    index,
                    member: SignatureMember::PostQuantum,
                });
            }
        } else if !verify_pq_member(
            env.scheme,
            &signer.key,
            &signer.signature,
            &payload,
            &env.domain,
        ) {
            return Err(PqAuthError::InvalidSignature {
                index,
                member: SignatureMember::PostQuantum,
            });
        }
    }
    Ok(())
}

fn prepare(
    bytes: &[u8],
    config: &PqResearchConfig,
    current_slot: u64,
) -> Result<(PqEnvelope, [u8; 32]), PqAuthError> {
    prepare_expected_batch(bytes, config, current_slot, None)
}

fn prepare_expected_batch(
    bytes: &[u8],
    config: &PqResearchConfig,
    current_slot: u64,
    expected_batch_id: Option<u64>,
) -> Result<(PqEnvelope, [u8; 32]), PqAuthError> {
    if !config.enabled {
        return Err(PqAuthError::ResearchModeDisabled);
    }
    // Epoch-halt gate, before decoding/verification/budget/replay:
    // a halted activation epoch's domain is refused even when the
    // caller hand-built this config to route around the activation
    // object. `env.domain == expected_domain` is enforced below, so
    // checking the expected domain covers the envelope's.
    check_domain_not_halted(&config.expected_domain)?;
    let env = decode_envelope(bytes)?;
    // Malleability gate, cheap-first: a non-canonical
    // signer encoding is refused before domain/policy/slot checks
    // and therefore before any replay presence check, verify-budget
    // charge, or PQ verification on every path that prepares here
    // (legacy, store-backed, activated, batch).
    check_signers_canonical(&env)?;
    if env.domain != config.expected_domain {
        return Err(PqAuthError::WrongDomain);
    }
    if env.scheme.is_falcon_provisional() && !config.allow_falcon_provisional {
        return Err(PqAuthError::FalconNotOptedIn);
    }
    if config.require_hybrid && !env.scheme.is_hybrid() {
        return Err(PqAuthError::HybridRequired);
    }
    if current_slot < env.slot {
        return Err(PqAuthError::SlotNotYetValid {
            slot: env.slot,
            current_slot,
        });
    }
    if current_slot > env.expiry_slot {
        return Err(PqAuthError::SlotExpired {
            expiry_slot: env.expiry_slot,
            current_slot,
        });
    }
    if let Some(expected) = expected_batch_id
        && env.batch_id != expected
    {
        return Err(PqAuthError::WrongBatch {
            expected,
            actual: env.batch_id,
        });
    }
    Ok((env, envelope_digest(bytes)))
}

/// Authorize one envelope in research mode. Default config refuses
/// everything. On success *both* replay identities — the exact
/// envelope digest and the transaction-level domain+message identity
/// — are recorded in `replay` (only after signatures verify, so a
/// tampered copy cannot burn the genuine envelope's replay slot).
/// Resubmitting the same envelope, or a re-signed copy of the same
/// domain+message under a fresh slot/batch/signature/scheme, is then
/// rejected as replay — including cross-path, if the first
/// authorization went through the store-backed path sharing this
/// guard (this path previously recorded the
/// envelope digest only). The guard therefore needs two free records
/// per authorization; if both cannot be recorded, nothing is
/// recorded and authorization fails closed. Still research-only:
/// success carries `mainnet_admission_authorized: false`, and this
/// path has no identity/account/threshold binding, expected-batch
/// pin, slot-rewind guard, or verify-cost budget — prefer
/// [`authorize_pq_research_with_store`] / `authorize_bound`.
pub fn authorize_pq_research(
    bytes: &[u8],
    config: &PqResearchConfig,
    current_slot: u64,
    replay: &mut ReplayGuard,
) -> Result<PqResearchAuthorized, PqAuthError> {
    let (env, digest) = prepare(bytes, config, current_slot)?;
    let message_identity = message_replay_identity(&env.domain, &env.message);
    for (kind, identity) in [
        (ReplayRecordKind::Envelope, digest),
        (ReplayRecordKind::Message, message_identity),
    ] {
        match replay.contains_kind(kind, &identity) {
            Ok(true) => return Err(PqAuthError::Replay),
            Ok(false) => {}
            Err(_) => return Err(PqAuthError::Replay),
        }
    }
    verify_envelope_signatures(&env)?;
    // Halt recorded during verification refuses the receipt before
    // any replay record is written.
    check_domain_not_halted(&env.domain)?;
    // Both-or-neither capacity pre-check (after pruning expired
    // records): recording the envelope identity and then failing on
    // the message identity would burn the envelope without
    // authorizing it. Both identities are known absent above, so
    // exactly two free records are required.
    replay
        .prune_expired(current_slot)
        .map_err(|_| PqAuthError::Replay)?;
    if replay.len().saturating_add(2) > replay.capacity() {
        return Err(PqAuthError::Replay);
    }
    replay.record(digest, env.expiry_slot, current_slot)?;
    match replay.record_if_absent(
        &ReplayRecord {
            kind: ReplayRecordKind::Message,
            digest: message_identity,
            expiry_slot: env.expiry_slot,
        },
        current_slot,
    ) {
        // Final halt check (linearization point): a halt recorded
        // while recording refuses the receipt; the records stay
        // written, failing closed.
        Ok(true) => {
            check_domain_not_halted(&env.domain)?;
            Ok(PqResearchAuthorized::new(env, digest))
        }
        // Unreachable given the absence + capacity pre-checks in this
        // single-threaded guard; fail closed if it ever happens (the
        // envelope identity stays recorded, never reopening replay).
        _ => Err(PqAuthError::Replay),
    }
}

/// Store-backed, cost-budgeted research authorization: the hardened
/// entry point. Compared to
/// [`authorize_pq_research`] it additionally, in cheap-first order:
/// refuses a rewound slot source ([`MonotonicSlot`]), requires the
/// caller's expected `batch_id`, checks *both* replay identities
/// (exact envelope and transaction-level domain+message, as the
/// legacy path now also does), charges
/// the [`VerifyCostBudget`] before any PQ verification, and records
/// both identities in the caller's [`ReplayStore`] only after
/// signatures verify (a tampered copy cannot burn the genuine
/// envelope/message). Any store error fails closed. If recording the
/// second identity fails after the first succeeded, the first stays
/// recorded — failing closed, never reopening replay.
///
/// Still research mode only: default config refuses everything and
/// success carries `mainnet_admission_authorized: false`. Identity/
/// account/threshold binding is layered on top in
/// `crate::pq_hardening::authorize_bound`; this function alone still
/// proves only that the envelope's own keys signed.
#[allow(clippy::too_many_arguments)]
pub fn authorize_pq_research_with_store<S: ReplayStore>(
    bytes: &[u8],
    config: &PqResearchConfig,
    current_slot: u64,
    expected_batch_id: u64,
    store: &mut S,
    slot_guard: &mut MonotonicSlot,
    budget: &mut VerifyCostBudget,
) -> Result<PqResearchAuthorized, PqAuthError> {
    slot_guard.check(current_slot)?;
    let (env, digest) =
        prepare_expected_batch(bytes, config, current_slot, Some(expected_batch_id))?;
    let message_identity = message_replay_identity(&env.domain, &env.message);
    for (kind, identity) in [
        (ReplayRecordKind::Envelope, digest),
        (ReplayRecordKind::Message, message_identity),
    ] {
        match store.contains_kind(kind, &identity) {
            Ok(true) => return Err(PqAuthError::Replay),
            Ok(false) => {}
            Err(_) => {
                return Err(PqAuthError::ReplayStoreUnavailable(
                    "replay presence check failed",
                ));
            }
        }
    }
    // Cheap Ed25519 pre-screen for hybrids before charging
    // the shared PQ verify budget, so garbage classical members
    // cannot exhaust it. PQ members still charge (their verify CPU
    // is really spent on failure).
    if env.scheme.is_hybrid() {
        for (index, signer) in env.signers.iter().enumerate() {
            let payload = signing_payload_checked(&env, index)?;
            let ed_key: &[u8; 32] = signer.key[..ED25519_KEY_BYTES]
                .try_into()
                .expect("exact hybrid key size");
            let ed_sig: &[u8; 64] = signer.signature[..ED25519_SIG_BYTES]
                .try_into()
                .expect("exact hybrid sig size");
            if !shc_core::auth::verify_signature(ed_key, ed_sig, &payload) {
                return Err(PqAuthError::InvalidSignature {
                    index,
                    member: SignatureMember::ClassicalEd25519,
                });
            }
        }
    }
    budget.charge(env.scheme, env.signers.len(), bytes.len())?;
    verify_envelope_signatures(&env)?;
    // Halt recorded during verification (or by a store callback
    // above) refuses the receipt before any replay record is
    // written; the verify budget stays charged, the CPU was spent.
    check_domain_not_halted(&env.domain)?;
    for (kind, identity) in [
        (ReplayRecordKind::Envelope, digest),
        (ReplayRecordKind::Message, message_identity),
    ] {
        let record = ReplayRecord {
            kind,
            digest: identity,
            expiry_slot: env.expiry_slot,
        };
        match store.record_if_absent(&record, current_slot) {
            Ok(true) => {}
            Ok(false) => return Err(PqAuthError::Replay),
            Err(_) => {
                return Err(PqAuthError::ReplayStoreUnavailable(
                    "replay record not durably stored; authorization refused",
                ));
            }
        }
    }
    // Final halt check (linearization point): a halt recorded by a
    // store callback while recording refuses the receipt and does
    // not advance the slot guard; records stay written.
    check_domain_not_halted(&env.domain)?;
    slot_guard.observe_authorized(current_slot);
    Ok(PqResearchAuthorized::new(env, digest))
}

/// Controlled-activation research authorization: the devnet-trial
/// entry point. The caller supplies no config — it is derived from
/// the pinned [`PqActivation`] — so activation and config can never
/// disagree (wider domain, Falcon widened, hybrid dropped).
///
/// Order is fail-closed and burn-free on refusal: activation
/// liveness is checked before decoding, then the decoded envelope is
/// checked against the pin (domain = pinned genesis/epoch, exact
/// scheme allowlist, envelope window inside activation window)
/// before delegating to [`authorize_pq_research_with_store`]
/// (rewind guard, expected batch, both replay identities — the
/// message identity inherits the genesis/epoch binding via the
/// domain — cost budget before verification, both hybrid members,
/// replay recorded only after verification). A disabled/armed/
/// expired/halted or mis-bound attempt therefore consumes no replay
/// record, no verify budget, and does not advance the slot guard:
/// the same envelope may still authorize once legitimately active.
///
/// Still research mode only; success carries
/// `mainnet_admission_authorized: false`. Identity/account/threshold
/// binding is layered on top in
/// `crate::pq_hardening::authorize_bound_activated`.
#[allow(clippy::too_many_arguments)]
pub fn authorize_pq_research_activated<S: ReplayStore>(
    bytes: &[u8],
    activation: &PqActivation,
    current_slot: u64,
    expected_batch_id: u64,
    store: &mut S,
    slot_guard: &mut MonotonicSlot,
    budget: &mut VerifyCostBudget,
) -> Result<PqResearchAuthorized, PqAuthError> {
    activation.check_active(current_slot)?;
    let env = decode_envelope(bytes)?;
    activation.check_envelope(&env, current_slot)?;
    authorize_pq_research_with_store(
        bytes,
        &activation.derived_config(),
        current_slot,
        expected_batch_id,
        store,
        slot_guard,
        budget,
    )
}

/// Verify `items` in parallel across `workers` scoped threads
/// (0 or 1 = sequential), preserving input order and length.
///
/// Fail-closed on infrastructure failure, never panicking the
/// caller: a worker that cannot be spawned or that panics, and a
/// `verify` call that panics on one item, refuse exactly the
/// affected items with [`PqAuthError::VerificationWorkerFailed`]
/// instead of authorizing them unverified or aborting the batch.
/// Unlike the borrowed-input recompute fallbacks in `shc-core`'s
/// auth batching, a panicking verification is *not* retried on the
/// calling thread: verification here is a pure function of the
/// envelope, so a deterministic panic would simply panic again,
/// this time in the caller. Refusal is the safe verdict.
fn parallel_verify<T, F>(items: &[T], workers: usize, verify: F) -> Vec<Result<(), PqAuthError>>
where
    T: Sync,
    F: Fn(&T) -> Result<(), PqAuthError> + Sync,
{
    // One item under catch_unwind: `verify` is pure over `&T`
    // (canonical re-encode, canonicality check, established-library
    // signature checks; no shared state is mutated), so containing
    // a panic cannot leave inconsistent state behind.
    let verify_one = |item: &T| -> Result<(), PqAuthError> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verify(item))) {
            Ok(verdict) => verdict,
            Err(_) => Err(PqAuthError::VerificationWorkerFailed(
                "signature verification panicked",
            )),
        }
    };
    if workers <= 1 || items.len() <= 1 {
        return items.iter().map(verify_one).collect();
    }
    let workers = workers.min(MAX_VERIFY_WORKERS).min(items.len());
    let chunk = items.len().div_ceil(workers);
    let chunks: Vec<&[T]> = items.chunks(chunk).collect();
    let mut slots: Vec<Option<Vec<Result<(), PqAuthError>>>> =
        (0..chunks.len()).map(|_| None).collect();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (index, part) in chunks.iter().enumerate() {
            let part: &[T] = part;
            let verify_one_ref = &verify_one;
            // Builder spawn, not scope.spawn: spawn failure is an
            // error to fail closed on, not a panic (the pattern
            // in shc-core).
            if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, move || {
                (index, part.iter().map(verify_one_ref).collect::<Vec<_>>())
            }) {
                handles.push(handle);
            }
        }
        for handle in handles {
            if let Ok((index, done)) = handle.join() {
                slots[index] = Some(done);
            }
        }
    });
    let mut out = Vec::with_capacity(items.len());
    for (index, slot) in slots.into_iter().enumerate() {
        match slot {
            Some(done) => out.extend(done),
            // Spawn failure / worker panic: refuse this chunk
            // unverified; other chunks keep their real verdicts.
            None => out.extend(chunks[index].iter().map(|_| {
                Err(PqAuthError::VerificationWorkerFailed(
                    "verify worker did not complete",
                ))
            })),
        }
    }
    out
}

/// Authorize a batch in research mode, verifying signatures in
/// parallel across `workers` scoped threads (0 or 1 = sequential).
/// Results preserve input order. Replay rules: duplicates inside the
/// batch and against `replay` are rejected; only successfully
/// verified envelopes are recorded.
///
/// DoS caps: at most [`MAX_AUTHORIZE_BATCH`] envelopes
/// are processed — entries beyond the cap are refused per-entry with
/// [`PqAuthError::CostCapExceeded`] before any verification — and
/// `workers` is clamped to [`MAX_VERIFY_WORKERS`] threads.
pub fn authorize_pq_research_batch(
    batch: &[Vec<u8>],
    config: &PqResearchConfig,
    current_slot: u64,
    replay: &mut ReplayGuard,
    workers: usize,
) -> Vec<Result<PqResearchAuthorized, PqAuthError>> {
    let mut results: Vec<Option<Result<PqResearchAuthorized, PqAuthError>>> =
        (0..batch.len()).map(|_| None).collect();
    let mut prepared: Vec<(usize, PqEnvelope, [u8; 32])> = Vec::new();
    let mut batch_digests: HashSet<[u8; 32]> = HashSet::new();
    let mut budget = VerifyCostBudget::new(
        MAX_AUTHORIZE_BATCH,
        MAX_AUTHORIZE_BATCH * 16,
        MAX_AUTHORIZE_BATCH * crate::pq_envelope::MAX_ENVELOPE_BYTES,
    );
    for (index, bytes) in batch.iter().enumerate() {
        if index >= MAX_AUTHORIZE_BATCH {
            results[index] = Some(Err(PqAuthError::CostCapExceeded {
                what: "authorize batch length",
                limit: MAX_AUTHORIZE_BATCH,
            }));
            continue;
        }
        match prepare(bytes, config, current_slot) {
            Ok((env, digest)) => {
                let message_id = message_replay_identity(&env.domain, &env.message);
                if replay.contains(&digest)
                    || replay
                        .contains_kind(ReplayRecordKind::Message, &message_id)
                        .unwrap_or(true)
                    || !batch_digests.insert(digest)
                // Message identity is NOT reserved here: an
                // unverified/tampered envelope must not burn the
                // message slot for a later genuine one. It is
                // checked/recorded after verification, in order.
                {
                    results[index] = Some(Err(PqAuthError::Replay));
                } else if let Err(e) = budget.charge(env.scheme, env.signers.len(), bytes.len()) {
                    results[index] = Some(Err(e));
                } else {
                    prepared.push((index, env, digest));
                }
            }
            Err(e) => results[index] = Some(Err(e)),
        }
    }

    // Parallel signature verification over prepared envelopes.
    let verdicts: Vec<Result<(), PqAuthError>> =
        parallel_verify(&prepared, workers, |(_, env, _)| {
            verify_envelope_signatures(env)
        });

    // Domains of envelopes this batch authorized, for the final
    // halt sweep below.
    let mut authorized_domains: Vec<(usize, Vec<u8>)> = Vec::new();
    for ((index, env, digest), verdict) in prepared.into_iter().zip(verdicts) {
        results[index] = Some(match verdict {
            // Halt recorded while the batch verified (parallel
            // workers widen that window) refuses this envelope
            // before any replay record is written for it.
            Ok(()) if check_domain_not_halted(&env.domain).is_err() => {
                Err(PqAuthError::ActivationRefused(
                    "activation epoch halted (kill switch); domain refused on every path",
                ))
            }
            Ok(()) => {
                let message_id = message_replay_identity(&env.domain, &env.message);
                if replay
                    .contains_kind(ReplayRecordKind::Message, &message_id)
                    .unwrap_or(true)
                {
                    Err(PqAuthError::Replay)
                } else {
                    match replay
                        .record(digest, env.expiry_slot, current_slot)
                        .and_then(|()| {
                            replay
                                .record_if_absent(
                                    &ReplayRecord {
                                        kind: ReplayRecordKind::Message,
                                        digest: message_id,
                                        expiry_slot: env.expiry_slot,
                                    },
                                    current_slot,
                                )
                                .map_err(|_| PqAuthError::Replay)
                                .and_then(|new| {
                                    if new {
                                        Ok(())
                                    } else {
                                        Err(PqAuthError::Replay)
                                    }
                                })
                        }) {
                        Ok(()) => {
                            authorized_domains.push((index, env.domain.clone()));
                            Ok(PqResearchAuthorized::new(env, digest))
                        }
                        Err(e) => Err(e),
                    }
                }
            }
            Err(e) => Err(e),
        });
    }
    // Final halt sweep (batch linearization point): results are
    // only handed to the caller here, so a halt recorded at any
    // point during verification/recording flips every not-yet-
    // delivered authorization under the halted domain to a refusal.
    // Replay records already written stay written (fail-closed).
    for (index, domain) in authorized_domains {
        if check_domain_not_halted(&domain).is_err() {
            results[index] = Some(Err(PqAuthError::ActivationRefused(
                "activation epoch halted (kill switch); domain refused on every path",
            )));
        }
    }
    results
        .into_iter()
        .map(|r| r.expect("every batch slot filled"))
        .collect()
}

// Bandwidth model + measurement (honest labels: model vs measured)

/// One row of the 100K-TPS bandwidth/CPU model. Wire numbers are exact
/// envelope arithmetic; core numbers exist only when a measured verify
/// rate is supplied by the caller.
#[derive(Debug, Clone, PartialEq)]
pub struct PqBandwidthRow {
    pub scheme: String,
    pub signature_bytes: usize,
    pub key_bytes: usize,
    /// Exact v1 envelope bytes for one signer, the default research
    /// domain, and a `base_tx_bytes` message (key carried in envelope).
    pub envelope_bytes_per_tx: usize,
    /// Model: envelope_bytes * 100,000 * 8 / 1e6 Mbit/s per validator.
    pub wire_mbit_per_sec_at_100k_tps: f64,
    /// Model: signature-only Mbit/s at 100K TPS (key known/cached).
    pub signature_only_mbit_per_sec_at_100k_tps: f64,
    /// Caller-supplied measured single-thread verify/sec, if any.
    pub measured_verify_per_sec: Option<f64>,
    /// Model: 100,000 / measured rate. `None` without a measurement.
    pub verify_cores_at_100k_tps: Option<f64>,
    /// Always `false` for PQ/hybrid rows: research only.
    pub mainnet_admission_authorized: bool,
}

/// Bandwidth model at 100,000 TPS for every PQ/hybrid scheme.
/// `measured_rates` maps scheme -> measured single-thread verify/sec
/// from [`measure_envelope_verify`] on some machine; pass an empty
/// slice to keep core cost honestly unknown.
pub fn pq_bandwidth_model(
    base_tx_bytes: usize,
    measured_rates: &[(PqScheme, f64)],
) -> Vec<PqBandwidthRow> {
    let domain_len = PqResearchConfig::default().expected_domain.len();
    PqScheme::ALL
        .iter()
        .map(|&scheme| {
            // Header: magic4 ver1 scheme1 count1 domlen1 domain slot8
            // batch8 expiry8 msglen4; signer: keylen2 key siglen2 sig.
            let envelope_bytes = 4
                + 1
                + 1
                + 1
                + 1
                + domain_len
                + 8
                + 8
                + 8
                + 4
                + base_tx_bytes
                + 2
                + scheme.key_bytes()
                + 2
                + scheme.signature_bytes();
            let rate = measured_rates
                .iter()
                .find(|(s, _)| *s == scheme)
                .map(|(_, r)| *r)
                .filter(|r| r.is_finite() && *r > 0.0);
            PqBandwidthRow {
                scheme: scheme.name().to_string(),
                signature_bytes: scheme.signature_bytes(),
                key_bytes: scheme.key_bytes(),
                envelope_bytes_per_tx: envelope_bytes,
                wire_mbit_per_sec_at_100k_tps: envelope_bytes as f64 * 0.8,
                signature_only_mbit_per_sec_at_100k_tps: scheme.signature_bytes() as f64 * 0.8,
                measured_verify_per_sec: rate,
                verify_cores_at_100k_tps: rate.map(|r| 100_000.0 / r),
                mainnet_admission_authorized: false,
            }
        })
        .collect()
}

fn fixture_material(scheme: PqScheme) -> PqSignerMaterial {
    match scheme {
        PqScheme::MlDsa44 => PqSignerMaterial::MlDsa44 { seed: [0x11; 32] },
        PqScheme::MlDsa65 => PqSignerMaterial::MlDsa65 { seed: [0x11; 32] },
        PqScheme::Falcon512Provisional => {
            let (sign_key, public_key) = falcon512_keygen();
            PqSignerMaterial::Falcon512Provisional {
                sign_key,
                public_key,
            }
        }
        PqScheme::HybridEd25519MlDsa44 => PqSignerMaterial::HybridMlDsa44 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        },
        PqScheme::HybridEd25519MlDsa65 => PqSignerMaterial::HybridMlDsa65 {
            ed25519_seed: [0x22; 32],
            pq_seed: [0x11; 32],
        },
        PqScheme::HybridEd25519Falcon512Provisional => {
            let (sign_key, public_key) = falcon512_keygen();
            PqSignerMaterial::HybridFalcon512Provisional {
                ed25519_seed: [0x22; 32],
                sign_key,
                public_key,
            }
        }
    }
}

fn fixture_envelope(scheme: PqScheme, batch_id: u64) -> Vec<u8> {
    let config = PqResearchConfig::default();
    build_signed_envelope(
        scheme,
        &config.expected_domain,
        100,
        batch_id,
        200,
        b"hypercore pq research bench message",
        &[fixture_material(scheme)],
    )
    .expect("fixture envelope")
}

/// Measure end-to-end envelope verification (canonical decode +
/// signature verification, hybrid = both members) in envelopes/sec.
/// `workers` scoped threads split the iterations; each verifies the
/// same fixture envelope. Signing/keygen are untimed. This measures
/// this machine only; release builds only give meaningful numbers.
pub fn measure_envelope_verify(scheme: PqScheme, iterations: usize, workers: usize) -> Option<f64> {
    if iterations == 0 || iterations > 1_000_000 {
        return None;
    }
    let bytes = fixture_envelope(scheme, 1);
    let env = decode_envelope(&bytes).ok()?;
    verify_envelope_signatures(&env).ok()?;
    let workers = workers.max(1).min(MAX_VERIFY_WORKERS).min(iterations);
    let per_worker = iterations.div_ceil(workers);
    let start = Instant::now();
    // Spawn failure / worker panic is a failed measurement
    // (`None`), never a panic in the caller and never a rate
    // computed from work that did not run.
    let completed = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers {
            let bytes = &bytes;
            match std::thread::Builder::new().spawn_scoped(scope, move || {
                for _ in 0..per_worker {
                    let env = decode_envelope(bytes).expect("fixture decodes");
                    black_box(verify_envelope_signatures(&env).is_ok());
                }
            }) {
                Ok(handle) => handles.push(handle),
                Err(_) => return false,
            }
        }
        handles.into_iter().all(|h| h.join().is_ok())
    });
    if !completed {
        return None;
    }
    let elapsed = start.elapsed().as_secs_f64();
    if elapsed <= 0.0 {
        return None;
    }
    Some((per_worker * workers) as f64 / elapsed)
}

/// Result of the signed-PQ pipeline bench (research mode).
#[derive(Debug, Clone, PartialEq)]
pub struct PqPipelineBench {
    pub scheme: String,
    pub tx_count: usize,
    pub workers: usize,
    /// Measured envelopes authorized per second (decode + policy +
    /// replay + parallel verify). Signing is done before timing.
    pub authorized_per_sec: f64,
    pub envelope_bytes: usize,
}

/// Signed PQ pipeline bench: pre-sign `tx_count` distinct envelopes
/// (untimed), then time [`authorize_pq_research_batch`] over them.
/// Research mode only; this is not a mainnet TPS claim.
pub fn bench_signed_pq_pipeline(
    scheme: PqScheme,
    tx_count: usize,
    workers: usize,
) -> Option<PqPipelineBench> {
    if tx_count == 0 || tx_count > MAX_AUTHORIZE_BATCH {
        return None;
    }
    let material = fixture_material(scheme);
    let config = PqResearchConfig {
        enabled: true,
        allow_falcon_provisional: true,
        require_hybrid: false,
        ..PqResearchConfig::default()
    };
    let batch: Vec<Vec<u8>> = (0..tx_count)
        .map(|i| {
            build_signed_envelope(
                scheme,
                &config.expected_domain,
                100,
                i as u64,
                200,
                format!("hypercore pq research bench tx {i}").as_bytes(),
                std::slice::from_ref(&material),
            )
            .expect("bench envelope")
        })
        .collect();
    let envelope_bytes = batch[0].len();
    let mut replay = ReplayGuard::new(tx_count);
    let start = Instant::now();
    let results = authorize_pq_research_batch(&batch, &config, 150, &mut replay, workers);
    let elapsed = start.elapsed().as_secs_f64();
    if elapsed <= 0.0 || results.iter().any(|r| r.is_err()) {
        return None;
    }
    Some(PqPipelineBench {
        scheme: scheme.name().to_string(),
        tx_count,
        workers,
        authorized_per_sec: tx_count as f64 / elapsed,
        envelope_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_verify_panicking_item_fails_closed_not_batch() {
        // One item's verification panics: exactly that item is
        // refused unverified, the rest keep their verdicts, order
        // and length are preserved, and the caller does not panic
        // -- sequentially or across workers.
        let items: Vec<u64> = (0..9).collect();
        let verify = |item: &u64| -> Result<(), PqAuthError> {
            assert_ne!(*item, 4, "crafted envelope panics verification");
            if *item == 7 {
                Err(PqAuthError::WrongDomain)
            } else {
                Ok(())
            }
        };
        for workers in [0, 1, 3] {
            let verdicts = parallel_verify(&items, workers, verify);
            assert_eq!(verdicts.len(), items.len(), "workers={workers}");
            for (item, verdict) in items.iter().zip(&verdicts) {
                match item {
                    4 => assert!(
                        matches!(verdict, Err(PqAuthError::VerificationWorkerFailed(_))),
                        "workers={workers}: panicking item must fail closed, got {verdict:?}"
                    ),
                    7 => assert_eq!(verdict, &Err(PqAuthError::WrongDomain)),
                    _ => assert_eq!(verdict, &Ok(()), "workers={workers} item={item}"),
                }
            }
        }
        assert!(parallel_verify::<u64, _>(&[], 4, verify).is_empty());
    }

    #[test]
    fn default_config_refuses_everything() {
        let bytes = fixture_envelope(PqScheme::HybridEd25519MlDsa44, 1);
        let mut replay = ReplayGuard::new(16);
        assert_eq!(
            authorize_pq_research(&bytes, &PqResearchConfig::default(), 150, &mut replay),
            Err(PqAuthError::ResearchModeDisabled)
        );
        assert!(replay.is_empty());
    }

    #[test]
    fn bandwidth_model_arithmetic() {
        let rows = pq_bandwidth_model(150, &[(PqScheme::MlDsa44, 10_000.0)]);
        assert_eq!(rows.len(), 6);
        let mldsa44 = &rows[0];
        assert_eq!(mldsa44.signature_bytes, 2420);
        // (150 + 2420) * 0.8 would be sig+base; envelope is larger (key
        // + header), signature-only column is exact:
        assert!((mldsa44.signature_only_mbit_per_sec_at_100k_tps - 1936.0).abs() < 1e-9);
        assert_eq!(mldsa44.verify_cores_at_100k_tps, Some(10.0));
        assert!(!mldsa44.mainnet_admission_authorized);
        // Unmeasured rows keep cores unknown.
        assert_eq!(rows[1].verify_cores_at_100k_tps, None);
        // Hybrid signature = ed + pq exactly.
        assert_eq!(rows[3].signature_bytes, 64 + 2420);
        assert_eq!(rows[5].signature_bytes, 64 + 666);
    }
}
