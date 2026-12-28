//! Validator node runtime state machine: observer pipeline first,
//! validator participation gated on proofs that do not exist yet.
//!
//! In simple words: this is the checklist a node walks through before
//! anyone may call it ready. Example: a node loads a snapshot
//! (`bootstrap`), watches gossip without joining (`gossip-observe`),
//! receives shreds (`shred-ingest`), rebuilds blocks
//! (`reconstruct`), replays them and compares roots (`replay`),
//! watches other validators' votes (`vote-observe`), and only then
//! is `observer-ready`. Observer-ready means "watching correctly".
//! It does **not** mean joined, voting, or producing blocks.
//!
//! # Honesty rules (read before quoting any output)
//!
//! * This module opens no sockets, holds no keys, casts no votes,
//!   produces no blocks, and joins no cluster. Every input is
//!   caller-supplied evidence or a caller-supplied metric sample;
//!   every output is a state/metrics report over that input,
//!   labelled [`RUNTIME_LABEL`]. [`ValidatorRuntime::joined_cluster`]
//!   and [`ValidatorRuntime::casts_votes`] are always `false`.
//! * The linear observer pipeline is
//!   `bootstrap -> gossip-observe -> shred-ingest -> reconstruct ->
//!   replay -> vote-observe -> observer-ready`. Each step requires
//!   typed evidence and refuses out-of-order calls with a typed
//!   error; a refused call changes no state or counter (the one
//!   deliberate exception is the stored list of unsatisfied gate
//!   proofs after a refused gate request, kept for diagnostics).
//! * `observer-ready` additionally requires: replay root checks all
//!   matched (a mismatch blocks replay completion; unknown is never
//!   agreement), slot lag within the configured bound, and any
//!   configured minimum shred/replay rates met. If lag grows too
//!   large, [`ValidatorRuntime::begin_next_cycle`] returns the node
//!   to `shred-ingest` for the next contiguous slot range instead
//!   of trapping it; cumulative metrics are kept, per-cycle
//!   coverage markers are cleared, and any passed validator gate
//!   is demoted because its evidence may have gone stale.
//! * The validator-ready gate
//!   ([`ValidatorRuntime::request_validator_ready`]) requires all
//!   five proof kinds — canonical networking, canonical consensus,
//!   Agave differential, stake, and key custody — present, bound to
//!   the current epoch, and inside their validity slot window.
//!   Absent or invalid proofs produce a typed refusal naming every
//!   missing/invalid kind in deterministic order. This module
//!   checks proof *records* for completeness, binding, and
//!   freshness only; it cannot verify the underlying proofs (that
//!   is the producing tracks' job), so even a passed gate is
//!   labelled evidence-present, not verified, and still does not
//!   join, vote, or lead: [`ValidatorRuntime::request_join_cluster`],
//!   [`ValidatorRuntime::request_voting`], and
//!   [`ValidatorRuntime::request_leader_production`] always refuse,
//!   with [`ParticipationRefusalReason::GateNotPassed`] before the
//!   gate and
//!   [`ParticipationRefusalReason::CanonicalParticipationNotImplemented`]
//!   after it. See [`VALIDATOR_GATE_BLOCKERS`].
//! * Metrics are integer arithmetic over caller-supplied windows:
//!   slot lag (observed tip minus local slot), shreds/sec and
//!   replay TPS (totals over summed batch windows, floored), root
//!   match permille, and CPU/RAM latest/peak from resource samples.
//!   A metric with no input yet is `None` (unknown), never zero.
//! * Deterministic and bounded: no wall clock (every input carries
//!   a monotonic `at_ms`), no randomness, checked arithmetic, hard
//!   bounds on every count/slot/window, and no panicking path on
//!   adversarial input. Slot ranges must be contiguous (first shred
//!   slot is `snapshot_slot + 1`); that is a stated model rule of
//!   this runtime, not a canonical-protocol claim.
//!
//! This file is intentionally self-contained (std only, no
//! `crate::` imports) so it can be verified standalone before
//! whoever owns `lib.rs` wires it in with
//! `pub mod validator_runtime;`.

use std::fmt;

/// Label attached to every report this module produces.
pub const RUNTIME_LABEL: &str = "validator runtime state machine only: \
    caller-supplied evidence and samples, no sockets, no keys, not joined, \
    not voting, not producing blocks, no canonical or mainnet claim";

/// Label for the observer-ready state specifically.
pub const OBSERVER_READY_LABEL: &str = "observer-ready only: watching and \
    replaying with matched roots within lag bound; not joined, not voting, \
    not a validator";

/// Label for a passed validator-ready gate specifically.
pub const VALIDATOR_GATE_LABEL: &str = "validator-ready gate evidence present \
    only: proof records complete, epoch-bound and fresh as checked here, \
    underlying proofs not verified by this module; still not joined, not \
    voting, not producing blocks";

/// Exact blockers between this runtime and any participation claim.
/// Each entry names the missing piece; none is waivable by relabelling.
pub const VALIDATOR_GATE_BLOCKERS: &[&str] = &[
    "Canonical networking: no proof that gossip/Turbine/QUIC wire behaviour \
     matches a pinned Agave reference; observing gossip-shaped inputs is \
     not joining the cluster.",
    "Canonical consensus: no proof of TowerBFT/Alpenglow fork-choice, \
     lockout, timeout, and certificate rules against a pinned reference; \
     observing votes is not voting.",
    "Agave differential: no pinned Agave differential vectors proving \
     replay, root, and vote/certificate grammar equivalence end to end.",
    "Stake: no stake derivation proof (vote-account layout, authorized \
     voter windows, warmup/cooldown effective stake, epoch snapshot).",
    "Key custody: no identity/vote-account key custody proof; this module \
     holds no keys and must never be handed one in chat or config.",
    "Participation implementation: even with all five proof records \
     present, canonical join/vote/leader code does not exist in this \
     runtime, so participation requests always refuse.",
];

/// Hard bound on any slot accepted by this runtime. Far above any
/// real cluster slot; exists so range/lag arithmetic cannot overflow.
pub const MAX_SLOT: u64 = 1 << 62;
/// Hard bound on any epoch accepted by this runtime.
pub const MAX_EPOCH: u64 = 1_000_000;
/// Hard bound on configured observer-ready slot lag.
pub const MAX_CONFIG_SLOT_LAG: u64 = 1_000_000;
/// Hard bound on peers in one gossip observation.
pub const MAX_PEERS_OBSERVED: u64 = 100_000;
/// Hard bound on gossip records in one observation.
pub const MAX_GOSSIP_RECORDS: u64 = 1_000_000;
/// Hard bound on shreds in one ingest batch.
pub const MAX_SHREDS_PER_BATCH: u64 = 1_000_000;
/// Hard bound on cumulative shreds across the runtime lifetime
/// (until reset). Exceeding it is a typed error, never wraparound.
pub const MAX_TOTAL_SHREDS: u64 = 100_000_000;
/// Hard bound on shred batches (also bounds replay batches).
pub const MAX_BATCHES: u64 = 1_024;
/// Hard bound on one batch counting window, milliseconds (1 hour).
pub const MAX_WINDOW_MS: u64 = 3_600_000;
/// Hard bound on blocks in one reconstruct step.
pub const MAX_BLOCKS_PER_RECONSTRUCT: u64 = 100_000;
/// Hard bound on entries in one reconstruct step.
pub const MAX_ENTRIES_PER_RECONSTRUCT: u64 = 10_000_000;
/// Hard bound on transactions in one replay batch.
pub const MAX_TXS_PER_BATCH: u64 = 10_000_000;
/// Hard bound on cumulative replayed transactions (until reset).
pub const MAX_TOTAL_TXS: u64 = 1_000_000_000;
/// Hard bound on votes in one vote observation.
pub const MAX_OBSERVED_VOTES: u64 = 1_000_000;
/// Hard bound on distinct validators in one vote observation.
pub const MAX_DISTINCT_VALIDATORS: u64 = 100_000;
/// Model bound on how far the observed finalized slot may trail
/// the local replayed slot for the evidence to count as current
/// finality observation. A finalized slot far behind local (or
/// absent) is stale/unknown finality, never devnet-ready evidence.
/// This is a runtime model bound, not a canonical-protocol claim.
pub const MAX_FINALIZED_LAG_SLOTS: u64 = 256;
/// Hard bound on a gate proof validity window, in slots.
pub const MAX_PROOF_VALIDITY_SLOTS: u64 = 10_000_000;
/// CPU input bound: permille of one core, so 64_000 = 64 cores busy.
pub const MAX_CPU_PERMILLE: u64 = 64_000;
/// RAM input bound: 16 TiB total.
pub const MAX_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
/// Bound on retained transition history (oldest dropped past this;
/// the total transition count is kept separately).
pub const MAX_TRANSITION_HISTORY: usize = 64;
/// Bound on configured minimum rates (shreds/sec or replay TPS).
pub const MAX_CONFIG_RATE: u64 = 100_000_000;

/// Hash / root / evidence digest as raw bytes. Never authenticated
/// by this module; zero is rejected wherever a digest is required.
pub type Hash32 = [u8; 32];

fn is_zero(hash: &Hash32) -> bool {
    hash.iter().all(|byte| *byte == 0)
}

/// Runtime state. The first seven are the observer pipeline in
/// order; `ValidatorReadyGatePassed` is evidence-present only (see
/// [`VALIDATOR_GATE_LABEL`]); `Halted` exits only via reset. There
/// is deliberately no joined/voting/leader state in this runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeState {
    Bootstrap,
    GossipObserve,
    ShredIngest,
    Reconstruct,
    Replay,
    VoteObserve,
    ObserverReady,
    ValidatorReadyGatePassed,
    Halted,
}

impl RuntimeState {
    /// Stable hyphenated machine name, matching the pipeline spec.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::GossipObserve => "gossip-observe",
            Self::ShredIngest => "shred-ingest",
            Self::Reconstruct => "reconstruct",
            Self::Replay => "replay",
            Self::VoteObserve => "vote-observe",
            Self::ObserverReady => "observer-ready",
            Self::ValidatorReadyGatePassed => "validator-ready-gate-passed",
            Self::Halted => "halted",
        }
    }

    /// Position in the observer pipeline, `None` for gate/halted.
    pub const fn pipeline_index(self) -> Option<u8> {
        match self {
            Self::Bootstrap => Some(0),
            Self::GossipObserve => Some(1),
            Self::ShredIngest => Some(2),
            Self::Reconstruct => Some(3),
            Self::Replay => Some(4),
            Self::VoteObserve => Some(5),
            Self::ObserverReady => Some(6),
            Self::ValidatorReadyGatePassed | Self::Halted => None,
        }
    }
}

impl fmt::Display for RuntimeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why the runtime was halted by its operator. Halting is a caller
/// decision; this module never halts itself silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HaltReason {
    OperatorRequested,
    RootMismatchObserved,
    TipRegressionObserved,
    ResourceExhaustion,
    EvidenceInvalidated,
}

impl HaltReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorRequested => "operator-requested",
            Self::RootMismatchObserved => "root-mismatch-observed",
            Self::TipRegressionObserved => "tip-regression-observed",
            Self::ResourceExhaustion => "resource-exhaustion",
            Self::EvidenceInvalidated => "evidence-invalidated",
        }
    }
}

impl fmt::Display for HaltReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Operator configuration for the observer-ready gate. Model values,
/// not canonical thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Maximum slot lag (tip minus local) allowed at observer-ready
    /// and at the validator gate.
    pub observer_ready_max_slot_lag: u64,
    /// Minimum cumulative shreds/sec required at observer-ready;
    /// `0` means no rate threshold.
    pub min_shreds_per_sec: u64,
    /// Minimum cumulative replay TPS required at observer-ready;
    /// `0` means no rate threshold.
    pub min_replay_tps: u64,
}

impl RuntimeConfig {
    /// Documented model defaults: lag at most 64 slots, no rate
    /// thresholds. Root match is always required and not configurable.
    pub const fn default_observer() -> Self {
        Self {
            observer_ready_max_slot_lag: 64,
            min_shreds_per_sec: 0,
            min_replay_tps: 0,
        }
    }

    fn validate(&self) -> Result<(), RuntimeError> {
        if self.observer_ready_max_slot_lag > MAX_CONFIG_SLOT_LAG {
            return Err(RuntimeError::BoundExceeded {
                field: "observer_ready_max_slot_lag",
                limit: MAX_CONFIG_SLOT_LAG,
                attempted: self.observer_ready_max_slot_lag,
            });
        }
        if self.min_shreds_per_sec > MAX_CONFIG_RATE {
            return Err(RuntimeError::BoundExceeded {
                field: "min_shreds_per_sec",
                limit: MAX_CONFIG_RATE,
                attempted: self.min_shreds_per_sec,
            });
        }
        if self.min_replay_tps > MAX_CONFIG_RATE {
            return Err(RuntimeError::BoundExceeded {
                field: "min_replay_tps",
                limit: MAX_CONFIG_RATE,
                attempted: self.min_replay_tps,
            });
        }
        Ok(())
    }
}

/// Evidence that a snapshot was loaded. `snapshot_slot` is the
/// highest slot already contained in the snapshot, so shred ingest
/// must start at `snapshot_slot + 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapEvidence {
    pub genesis_hash: Hash32,
    pub snapshot_slot: u64,
    pub snapshot_root: Hash32,
    pub epoch: u64,
    pub at_ms: u64,
}

/// Evidence of watching gossip. Observing peers/records is not
/// joining; no identity is announced by this runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GossipObserveEvidence {
    pub observed_tip_slot: u64,
    pub peer_count: u64,
    pub gossip_records: u64,
    pub at_ms: u64,
}

/// One shred-ingest batch over a contiguous slot range.
/// `duplicate_shreds` and `coding_shreds` are subsets of
/// `shreds_received`. `window_ms` is the caller's measured ingest
/// window for this batch and feeds the shreds/sec metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShredBatch {
    pub first_slot: u64,
    pub last_slot: u64,
    pub shreds_received: u64,
    pub duplicate_shreds: u64,
    pub coding_shreds: u64,
    pub window_ms: u64,
    pub at_ms: u64,
}

/// Evidence that the cycle's shred range was rebuilt into blocks.
/// The range must equal the cycle's ingested range exactly and
/// `blocks_reconstructed` must equal its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconstructEvidence {
    pub first_slot: u64,
    pub last_slot: u64,
    pub blocks_reconstructed: u64,
    pub entries_reconstructed: u64,
    pub missing_shreds_recovered: u64,
    pub at_ms: u64,
}

/// One replay batch over a contiguous sub-range of the reconstructed
/// range. `local_root` is this node's replay root at `last_slot`;
/// `expected_root` is the caller-supplied reference root at the same
/// slot. Equality is counted as a root match; inequality is counted
/// as a mismatch and blocks replay completion. Neither root is
/// authenticated by this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayBatch {
    pub first_slot: u64,
    pub last_slot: u64,
    pub txs_executed: u64,
    pub txs_failed: u64,
    pub window_ms: u64,
    pub local_root: Hash32,
    pub expected_root: Hash32,
    pub at_ms: u64,
}

/// Evidence of watching other validators' votes. Observing votes
/// casts none. `finalized_slot_observed` is what the caller claims
/// to have seen finalized, recorded as observation only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteObserveEvidence {
    pub observed_votes: u64,
    pub distinct_validators: u64,
    pub highest_voted_slot: u64,
    pub finalized_slot_observed: Option<u64>,
    pub at_ms: u64,
}

/// Caller-supplied resource/tip sample. CPU is permille of one core
/// (1000 = one core busy). Samples may arrive in any non-halted
/// state; `observed_tip_slot` must never regress and must never be
/// behind the local slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceSample {
    pub observed_tip_slot: u64,
    pub cpu_permille: u64,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub at_ms: u64,
}

/// One recorded state transition (audit trail, bounded retention).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub from: RuntimeState,
    pub to: RuntimeState,
    pub at_ms: u64,
    pub label: &'static str,
}

/// Metrics snapshot. `None` means no input yet (unknown), never
/// zero. `joined_cluster` and `casts_votes` are always `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeMetrics {
    pub state: RuntimeState,
    pub local_slot: Option<u64>,
    pub observed_tip_slot: Option<u64>,
    pub slot_lag: Option<u64>,
    pub total_shreds: u64,
    pub duplicate_shreds: u64,
    pub coding_shreds: u64,
    pub shred_batches: u64,
    pub shred_window_ms: u64,
    pub shreds_per_sec: Option<u64>,
    pub total_blocks_reconstructed: u64,
    pub total_entries_reconstructed: u64,
    pub replay_batches: u64,
    pub total_txs_executed: u64,
    pub total_txs_failed: u64,
    pub replay_window_ms: u64,
    pub replay_tps: Option<u64>,
    pub root_checks: u64,
    pub root_matches: u64,
    pub root_match_permille: Option<u64>,
    pub last_root_matched: Option<bool>,
    pub cpu_permille_latest: Option<u64>,
    pub cpu_permille_peak: Option<u64>,
    pub ram_used_bytes_latest: Option<u64>,
    pub ram_used_bytes_peak: Option<u64>,
    pub ram_total_bytes_latest: Option<u64>,
    pub ram_used_permille: Option<u64>,
    pub observed_votes: u64,
    pub resets: u64,
    pub total_transitions: u64,
    pub joined_cluster: bool,
    pub casts_votes: bool,
    pub label: &'static str,
}

/// The five proof kinds the validator-ready gate requires, in the
/// deterministic order used in every refusal/report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofKind {
    CanonicalNetworking,
    CanonicalConsensus,
    AgaveDifferential,
    Stake,
    KeyCustody,
}

impl ProofKind {
    /// All five kinds in report order.
    pub const ALL: [ProofKind; 5] = [
        Self::CanonicalNetworking,
        Self::CanonicalConsensus,
        Self::AgaveDifferential,
        Self::Stake,
        Self::KeyCustody,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanonicalNetworking => "canonical-networking",
            Self::CanonicalConsensus => "canonical-consensus",
            Self::AgaveDifferential => "agave-differential",
            Self::Stake => "stake",
            Self::KeyCustody => "key-custody",
        }
    }
}

impl fmt::Display for ProofKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One gate proof record as supplied by the producing track. This
/// module checks completeness, epoch binding, and slot-window
/// freshness of the record only; it does not verify the underlying
/// proof and must never be handed key material as a "digest".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateProof {
    pub kind: ProofKind,
    pub evidence_digest: Hash32,
    pub epoch: u64,
    pub valid_from_slot: u64,
    pub valid_until_slot: u64,
}

/// The five gate proof slots. `None` means that proof does not
/// exist yet and the gate must refuse, naming it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GateEvidence {
    pub canonical_networking: Option<GateProof>,
    pub canonical_consensus: Option<GateProof>,
    pub agave_differential: Option<GateProof>,
    pub stake: Option<GateProof>,
    pub key_custody: Option<GateProof>,
}

impl GateEvidence {
    /// No proofs at all: the honest current state of the project.
    pub const fn none() -> Self {
        Self {
            canonical_networking: None,
            canonical_consensus: None,
            agave_differential: None,
            stake: None,
            key_custody: None,
        }
    }

    fn slot(&self, kind: ProofKind) -> Option<GateProof> {
        match kind {
            ProofKind::CanonicalNetworking => self.canonical_networking,
            ProofKind::CanonicalConsensus => self.canonical_consensus,
            ProofKind::AgaveDifferential => self.agave_differential,
            ProofKind::Stake => self.stake,
            ProofKind::KeyCustody => self.key_custody,
        }
    }
}

/// Why one present proof record failed gate checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofInvalidReason {
    KindMismatch {
        expected: ProofKind,
        got: ProofKind,
    },
    ZeroDigest,
    /// Same digest reused for another proof kind.
    DuplicateDigest,
    WrongEpoch {
        expected: u64,
        got: u64,
    },
    EpochOutOfBounds {
        epoch: u64,
    },
    CurrentSlotOutOfBounds {
        current_slot: u64,
    },
    InvertedWindow {
        valid_from_slot: u64,
        valid_until_slot: u64,
    },
    WindowTooLong {
        window_slots: u64,
        limit: u64,
    },
    NotYetValid {
        valid_from_slot: u64,
        current_slot: u64,
    },
    Expired {
        valid_until_slot: u64,
        current_slot: u64,
    },
}

impl fmt::Display for ProofInvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::KindMismatch { expected, got } => {
                write!(f, "proof kind mismatch: expected {expected}, got {got}")
            }
            Self::ZeroDigest => write!(f, "evidence digest is zero"),
            Self::DuplicateDigest => {
                write!(f, "evidence digest reused across proof kinds")
            }
            Self::WrongEpoch { expected, got } => {
                write!(
                    f,
                    "proof epoch {got} does not match current epoch {expected}"
                )
            }
            Self::EpochOutOfBounds { epoch } => {
                write!(f, "epoch {epoch} exceeds bound {MAX_EPOCH}")
            }
            Self::CurrentSlotOutOfBounds { current_slot } => {
                write!(f, "current slot {current_slot} exceeds bound {MAX_SLOT}")
            }
            Self::InvertedWindow {
                valid_from_slot,
                valid_until_slot,
            } => write!(
                f,
                "validity window inverted: from {valid_from_slot} until {valid_until_slot}"
            ),
            Self::WindowTooLong {
                window_slots,
                limit,
            } => write!(
                f,
                "validity window {window_slots} slots exceeds limit {limit}"
            ),
            Self::NotYetValid {
                valid_from_slot,
                current_slot,
            } => write!(
                f,
                "proof not valid until slot {valid_from_slot}, current slot {current_slot}"
            ),
            Self::Expired {
                valid_until_slot,
                current_slot,
            } => write!(
                f,
                "proof expired at slot {valid_until_slot}, current slot {current_slot}"
            ),
        }
    }
}

/// One invalid proof record in a gate report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidProof {
    pub kind: ProofKind,
    pub reason: ProofInvalidReason,
}

/// Deterministic gate evaluation over supplied proof records.
/// `ready` is true only when nothing is missing and nothing is
/// invalid; it means evidence-present, never joined/voting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateReport {
    pub missing: Vec<ProofKind>,
    pub invalid: Vec<InvalidProof>,
    pub ready: bool,
    pub label: &'static str,
}

impl GateReport {
    /// Every kind not satisfied (missing first, then invalid), in
    /// report order within each group.
    pub fn unsatisfied(&self) -> Vec<ProofKind> {
        let mut kinds = self.missing.clone();
        kinds.extend(self.invalid.iter().map(|invalid| invalid.kind));
        kinds
    }
}

/// Evaluate gate proof records for completeness, epoch binding, and
/// freshness. Pure and deterministic; verifies no underlying proof.
pub fn evaluate_validator_gate(
    evidence: &GateEvidence,
    epoch: u64,
    current_slot: u64,
) -> GateReport {
    let mut missing = Vec::new();
    let mut invalid = Vec::new();
    let mut seen_digests: Vec<Hash32> = Vec::new();
    for kind in ProofKind::ALL {
        let Some(proof) = evidence.slot(kind) else {
            missing.push(kind);
            continue;
        };
        let reason = if proof.kind != kind {
            Some(ProofInvalidReason::KindMismatch {
                expected: kind,
                got: proof.kind,
            })
        } else if is_zero(&proof.evidence_digest) {
            Some(ProofInvalidReason::ZeroDigest)
        } else if seen_digests.contains(&proof.evidence_digest) {
            Some(ProofInvalidReason::DuplicateDigest)
        } else if epoch > MAX_EPOCH || proof.epoch > MAX_EPOCH {
            Some(ProofInvalidReason::EpochOutOfBounds {
                epoch: proof.epoch.max(epoch),
            })
        } else if current_slot > MAX_SLOT
            || proof.valid_from_slot > MAX_SLOT
            || proof.valid_until_slot > MAX_SLOT
        {
            Some(ProofInvalidReason::CurrentSlotOutOfBounds { current_slot })
        } else if proof.epoch != epoch {
            Some(ProofInvalidReason::WrongEpoch {
                expected: epoch,
                got: proof.epoch,
            })
        } else if proof.valid_until_slot < proof.valid_from_slot {
            Some(ProofInvalidReason::InvertedWindow {
                valid_from_slot: proof.valid_from_slot,
                valid_until_slot: proof.valid_until_slot,
            })
        } else if proof.valid_until_slot - proof.valid_from_slot >= MAX_PROOF_VALIDITY_SLOTS {
            Some(ProofInvalidReason::WindowTooLong {
                window_slots: proof.valid_until_slot - proof.valid_from_slot,
                limit: MAX_PROOF_VALIDITY_SLOTS,
            })
        } else if current_slot < proof.valid_from_slot {
            Some(ProofInvalidReason::NotYetValid {
                valid_from_slot: proof.valid_from_slot,
                current_slot,
            })
        } else if current_slot > proof.valid_until_slot {
            Some(ProofInvalidReason::Expired {
                valid_until_slot: proof.valid_until_slot,
                current_slot,
            })
        } else {
            None
        };
        if proof.kind == kind && !is_zero(&proof.evidence_digest) {
            seen_digests.push(proof.evidence_digest);
        }
        if let Some(reason) = reason {
            invalid.push(InvalidProof { kind, reason });
        }
    }
    let ready = missing.is_empty() && invalid.is_empty();
    GateReport {
        missing,
        invalid,
        ready,
        label: VALIDATOR_GATE_LABEL,
    }
}

/// Participation a caller asked for. All three always refuse in
/// this runtime; the variants exist so refusals are typed and
/// named, not so the actions can succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParticipationKind {
    JoinCluster,
    Voting,
    LeaderProduction,
}

impl ParticipationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JoinCluster => "join-cluster",
            Self::Voting => "voting",
            Self::LeaderProduction => "leader-production",
        }
    }
}

impl fmt::Display for ParticipationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why participation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParticipationRefusalReason {
    /// Validator-ready gate not passed; `unsatisfied_proofs` names
    /// every proof kind still missing or invalid.
    GateNotPassed,
    /// Gate evidence is present, but canonical join/vote/leader
    /// code does not exist in this runtime.
    CanonicalParticipationNotImplemented,
}

impl fmt::Display for ParticipationRefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GateNotPassed => {
                write!(
                    f,
                    "validator-ready gate not passed; proofs still unsatisfied"
                )
            }
            Self::CanonicalParticipationNotImplemented => write!(
                f,
                "canonical participation is not implemented in this runtime; \
                 gate evidence alone never joins, votes, or leads"
            ),
        }
    }
}

/// Typed refusal of a participation request. This is the only
/// possible outcome of join/vote/leader requests here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipationRefusal {
    pub requested: ParticipationKind,
    pub state: RuntimeState,
    pub reason: ParticipationRefusalReason,
    pub unsatisfied_proofs: Vec<ProofKind>,
    pub label: &'static str,
}

impl fmt::Display for ParticipationRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} refused in state {}: {}",
            self.requested, self.state, self.reason
        )?;
        if !self.unsatisfied_proofs.is_empty() {
            write!(f, " (unsatisfied:")?;
            for kind in &self.unsatisfied_proofs {
                write!(f, " {kind}")?;
            }
            write!(f, ")")?;
        }
        Ok(())
    }
}

impl std::error::Error for ParticipationRefusal {}

/// Typed runtime errors. Every variant is a refusal that leaves
/// state and counters unchanged (except the documented stored
/// unsatisfied-proof list after a gate refusal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    /// Call not allowed in the current state.
    WrongState {
        action: &'static str,
        expected: &'static str,
        actual: RuntimeState,
    },
    /// A count/slot/window exceeded its hard bound.
    BoundExceeded {
        field: &'static str,
        limit: u64,
        attempted: u64,
    },
    /// A required count was zero.
    ZeroValue { field: &'static str },
    /// A required digest/root/hash was all zero.
    ZeroDigest { field: &'static str },
    /// A subset count exceeded its superset count.
    SubsetExceedsTotal {
        subset: &'static str,
        subset_count: u64,
        total_count: u64,
    },
    /// Slot range with `last < first`.
    InvertedSlotRange { first_slot: u64, last_slot: u64 },
    /// Slot range did not start exactly where contiguity requires.
    NonContiguousSlots {
        expected_first_slot: u64,
        got_first_slot: u64,
    },
    /// A slot/tip moved backwards.
    SlotRegression {
        field: &'static str,
        previous: u64,
        got: u64,
    },
    /// Observed tip is behind the local slot.
    TipBehindLocal { tip_slot: u64, local_slot: u64 },
    /// Input timestamp moved backwards.
    TimestampRegression { previous_ms: u64, got_ms: u64 },
    /// Reconstruct range/count disagreed with the ingested range.
    ReconstructMismatch { detail: &'static str },
    /// Replay coverage does not yet cover the reconstructed range.
    ReplayIncomplete {
        expected_last_slot: u64,
        replayed_last_slot: Option<u64>,
    },
    /// At least one replay root check mismatched; replay completion
    /// and observer-ready are blocked until reset and re-replay.
    RootMismatch { root_checks: u64, root_matches: u64 },
    /// Slot lag above the configured observer-ready bound.
    SlotLagTooHigh { slot_lag: u64, max_slot_lag: u64 },
    /// A configured minimum rate was not met.
    RateTooLow {
        metric: &'static str,
        rate: u64,
        minimum: u64,
    },
    /// Vote observation internally inconsistent.
    VoteObservationInvalid { detail: &'static str },
    /// Resource sample internally inconsistent.
    ResourceSampleInvalid { detail: &'static str },
    /// Gate epoch/current-slot inconsistent with runtime position.
    GatePositionInvalid { detail: &'static str },
    /// Validator-ready gate refused; report names every missing and
    /// invalid proof kind.
    ValidatorGateRefused { report: GateReport },
    /// New pipeline/health work refused because graceful shutdown
    /// was requested. Shutdown steps and halt remain available;
    /// reset is refused until shutdown stops (see `reset`).
    ShutdownInProgress {
        action: &'static str,
        phase: ShutdownPhase,
    },
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongState {
                action,
                expected,
                actual,
            } => write!(
                f,
                "{action} requires state {expected}, actual state {actual}"
            ),
            Self::BoundExceeded {
                field,
                limit,
                attempted,
            } => write!(f, "{field} {attempted} exceeds bound {limit}"),
            Self::ZeroValue { field } => write!(f, "{field} must be non-zero"),
            Self::ZeroDigest { field } => write!(f, "{field} must not be all zero"),
            Self::SubsetExceedsTotal {
                subset,
                subset_count,
                total_count,
            } => write!(f, "{subset} {subset_count} exceeds total {total_count}"),
            Self::InvertedSlotRange {
                first_slot,
                last_slot,
            } => write!(
                f,
                "slot range inverted: first {first_slot}, last {last_slot}"
            ),
            Self::NonContiguousSlots {
                expected_first_slot,
                got_first_slot,
            } => write!(
                f,
                "slot range must start at {expected_first_slot} for contiguity, got {got_first_slot}"
            ),
            Self::SlotRegression {
                field,
                previous,
                got,
            } => write!(f, "{field} regressed from {previous} to {got}"),
            Self::TipBehindLocal {
                tip_slot,
                local_slot,
            } => write!(
                f,
                "observed tip {tip_slot} is behind local slot {local_slot}"
            ),
            Self::TimestampRegression {
                previous_ms,
                got_ms,
            } => write!(f, "timestamp regressed from {previous_ms}ms to {got_ms}ms"),
            Self::ReconstructMismatch { detail } => {
                write!(f, "reconstruct evidence mismatch: {detail}")
            }
            Self::ReplayIncomplete {
                expected_last_slot,
                replayed_last_slot,
            } => write!(
                f,
                "replay incomplete: expected through slot {expected_last_slot}, replayed through {replayed_last_slot:?}"
            ),
            Self::RootMismatch {
                root_checks,
                root_matches,
            } => write!(
                f,
                "root mismatch: {root_matches} of {root_checks} root checks matched; \
                 completion blocked until reset and re-replay"
            ),
            Self::SlotLagTooHigh {
                slot_lag,
                max_slot_lag,
            } => write!(f, "slot lag {slot_lag} exceeds bound {max_slot_lag}"),
            Self::RateTooLow {
                metric,
                rate,
                minimum,
            } => write!(f, "{metric} {rate} is below configured minimum {minimum}"),
            Self::VoteObservationInvalid { detail } => {
                write!(f, "vote observation invalid: {detail}")
            }
            Self::ResourceSampleInvalid { detail } => {
                write!(f, "resource sample invalid: {detail}")
            }
            Self::GatePositionInvalid { detail } => {
                write!(f, "validator gate position invalid: {detail}")
            }
            Self::ShutdownInProgress { action, phase } => write!(
                f,
                "{action} refused: shutdown in progress (phase {phase}); new work is not accepted"
            ),
            Self::ValidatorGateRefused { report } => {
                write!(f, "validator-ready gate refused; unsatisfied proofs:")?;
                for kind in report.unsatisfied() {
                    write!(f, " {kind}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for RuntimeError {}

/// Record of a passed validator-ready gate: evidence-present only,
/// never joined/voting (see [`VALIDATOR_GATE_LABEL`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatePassRecord {
    pub epoch: u64,
    pub slot: u64,
    pub at_ms: u64,
    pub label: &'static str,
}

fn check_bound(field: &'static str, value: u64, limit: u64) -> Result<(), RuntimeError> {
    if value > limit {
        return Err(RuntimeError::BoundExceeded {
            field,
            limit,
            attempted: value,
        });
    }
    Ok(())
}

fn check_slot(field: &'static str, slot: u64) -> Result<(), RuntimeError> {
    check_bound(field, slot, MAX_SLOT)
}

fn check_range(first_slot: u64, last_slot: u64) -> Result<u64, RuntimeError> {
    check_slot("first_slot", first_slot)?;
    check_slot("last_slot", last_slot)?;
    if last_slot < first_slot {
        return Err(RuntimeError::InvertedSlotRange {
            first_slot,
            last_slot,
        });
    }
    // Both slots are bounded by MAX_SLOT, so this cannot overflow.
    Ok(last_slot - first_slot + 1)
}

fn checked_total(
    field: &'static str,
    current: u64,
    add: u64,
    limit: u64,
) -> Result<u64, RuntimeError> {
    let attempted = current.saturating_add(add);
    if attempted > limit {
        return Err(RuntimeError::BoundExceeded {
            field,
            limit,
            attempted,
        });
    }
    Ok(attempted)
}

fn rate_per_sec(total: u64, window_ms: u64) -> Option<u64> {
    if window_ms == 0 {
        return None;
    }
    let rate = (total as u128 * 1_000) / window_ms as u128;
    Some(rate.min(u64::MAX as u128) as u64)
}

fn permille(numerator: u64, denominator: u64) -> Option<u64> {
    if denominator == 0 {
        return None;
    }
    let value = (numerator as u128 * 1_000) / denominator as u128;
    Some(value.min(u64::MAX as u128) as u64)
}

/// The validator node runtime state machine. See module docs for
/// the honesty rules; in particular this type can never report
/// joined or voting.
#[derive(Debug, Clone)]
pub struct ValidatorRuntime {
    config: RuntimeConfig,
    state: RuntimeState,
    last_input_ms: Option<u64>,
    bootstrap_epoch: Option<u64>,
    bootstrap_genesis_hash: Option<Hash32>,
    bootstrap_snapshot_root: Option<Hash32>,
    bootstrap_snapshot_slot: Option<u64>,
    cycle_root_checks: u64,
    cycle_root_matches: u64,
    local_slot: Option<u64>,
    observed_tip_slot: Option<u64>,
    next_expected_shred_slot: Option<u64>,
    cycle_shred_first_slot: Option<u64>,
    cycle_shred_last_slot: Option<u64>,
    cycle_shred_batches: u64,
    total_shreds: u64,
    duplicate_shreds: u64,
    coding_shreds: u64,
    shred_batches: u64,
    shred_window_ms: u64,
    reconstruct_range: Option<(u64, u64)>,
    total_blocks_reconstructed: u64,
    total_entries_reconstructed: u64,
    next_expected_replay_slot: Option<u64>,
    cycle_replay_last_slot: Option<u64>,
    cycle_replay_batches: u64,
    replay_batches: u64,
    total_txs_executed: u64,
    total_txs_failed: u64,
    replay_window_ms: u64,
    root_checks: u64,
    root_matches: u64,
    last_root_matched: Option<bool>,
    total_observed_votes: u64,
    last_finalized_slot_observed: Option<u64>,
    observer_evidence_at_ms: Option<u64>,
    cpu_permille_latest: Option<u64>,
    cpu_permille_peak: Option<u64>,
    ram_used_bytes_latest: Option<u64>,
    ram_used_bytes_peak: Option<u64>,
    ram_total_bytes_latest: Option<u64>,
    last_resource_sample_ms: Option<u64>,
    gate_pass_record: Option<GatePassRecord>,
    gate_valid_until_slot: Option<u64>,
    shutdown: Option<ShutdownCoordinator>,
    last_gate_unsatisfied: Vec<ProofKind>,
    halt_reason: Option<HaltReason>,
    transitions: Vec<Transition>,
    total_transitions: u64,
    resets: u64,
}

impl ValidatorRuntime {
    /// Create a runtime in `bootstrap`. Invalid config is a typed
    /// error; there is no partially-constructed runtime.
    pub fn new(config: RuntimeConfig) -> Result<Self, RuntimeError> {
        config.validate()?;
        Ok(Self {
            config,
            state: RuntimeState::Bootstrap,
            last_input_ms: None,
            bootstrap_epoch: None,
            bootstrap_genesis_hash: None,
            bootstrap_snapshot_root: None,
            bootstrap_snapshot_slot: None,
            cycle_root_checks: 0,
            cycle_root_matches: 0,
            local_slot: None,
            observed_tip_slot: None,
            next_expected_shred_slot: None,
            cycle_shred_first_slot: None,
            cycle_shred_last_slot: None,
            cycle_shred_batches: 0,
            total_shreds: 0,
            duplicate_shreds: 0,
            coding_shreds: 0,
            shred_batches: 0,
            shred_window_ms: 0,
            reconstruct_range: None,
            total_blocks_reconstructed: 0,
            total_entries_reconstructed: 0,
            next_expected_replay_slot: None,
            cycle_replay_last_slot: None,
            cycle_replay_batches: 0,
            replay_batches: 0,
            total_txs_executed: 0,
            total_txs_failed: 0,
            replay_window_ms: 0,
            root_checks: 0,
            root_matches: 0,
            last_root_matched: None,
            total_observed_votes: 0,
            last_finalized_slot_observed: None,
            observer_evidence_at_ms: None,
            cpu_permille_latest: None,
            cpu_permille_peak: None,
            ram_used_bytes_latest: None,
            ram_used_bytes_peak: None,
            ram_total_bytes_latest: None,
            last_resource_sample_ms: None,
            gate_pass_record: None,
            gate_valid_until_slot: None,
            shutdown: None,
            last_gate_unsatisfied: Vec::new(),
            halt_reason: None,
            transitions: Vec::new(),
            total_transitions: 0,
            resets: 0,
        })
    }

    pub fn config(&self) -> RuntimeConfig {
        self.config
    }

    pub fn state(&self) -> RuntimeState {
        self.state
    }

    pub fn halt_reason(&self) -> Option<HaltReason> {
        self.halt_reason
    }

    /// True only in `observer-ready` or after the gate evidence was
    /// presented. Observer-ready is not validator participation.
    pub fn is_observer_ready(&self) -> bool {
        matches!(
            self.state,
            RuntimeState::ObserverReady | RuntimeState::ValidatorReadyGatePassed
        )
    }

    /// Always `false`: this runtime never joins a cluster.
    pub const fn joined_cluster(&self) -> bool {
        false
    }

    /// Always `false`: this runtime never casts votes.
    pub const fn casts_votes(&self) -> bool {
        false
    }

    /// Gate pass record, if the gate evidence was presented and
    /// accepted as complete/fresh. Not a participation claim.
    pub fn gate_pass_record(&self) -> Option<GatePassRecord> {
        self.gate_pass_record
    }

    /// Earliest proof-expiry slot of the current gate pass, if any.
    /// A resource sample whose observed tip passes this slot demotes
    /// the gate (see `record_resource_sample`): expired evidence
    /// never keeps a gate-passed state alive.
    pub fn gate_valid_until_slot(&self) -> Option<u64> {
        self.gate_valid_until_slot
    }

    /// Exact gate proof kinds still unsatisfied, in report order.
    /// Empty only in `validator-ready-gate-passed` (proof *records*
    /// complete/fresh; underlying proofs unverified here, and
    /// participation still refuses). Before any gate request every
    /// kind is unsatisfied: no proof was ever presented, so none
    /// may be assumed. After a refused request this is exactly the
    /// missing/invalid set that request named; after halt/demotion
    /// it is every kind again.
    pub fn unsatisfied_gate_proofs(&self) -> Vec<ProofKind> {
        if self.state == RuntimeState::ValidatorReadyGatePassed {
            Vec::new()
        } else if self.last_gate_unsatisfied.is_empty() {
            ProofKind::ALL.to_vec()
        } else {
            self.last_gate_unsatisfied.clone()
        }
    }

    /// Genesis hash recorded at bootstrap, if any. Exposed so an
    /// operator gate can compare it with an operator-pinned value;
    /// this module does not know any cluster's canonical genesis.
    pub fn bootstrap_genesis_hash(&self) -> Option<Hash32> {
        self.bootstrap_genesis_hash
    }

    /// Epoch recorded at bootstrap, if any.
    pub fn bootstrap_epoch(&self) -> Option<u64> {
        self.bootstrap_epoch
    }

    /// Finalized slot from the current cycle's vote observation,
    /// if one was supplied. Cleared when a new cycle begins, on
    /// halt, and on reset, so a previous cycle's finality can
    /// never bless later evidence. `None` is unknown finality.
    pub fn last_finalized_slot_observed(&self) -> Option<u64> {
        self.last_finalized_slot_observed
    }

    /// Timestamp of the vote observation that completed the
    /// current observer-ready cycle, if any. Resource samples and
    /// gate passes do not refresh it: only a fresh pipeline cycle
    /// does, so old watching evidence cannot stay "fresh" forever
    /// on the strength of new CPU/RAM samples alone.
    pub fn observer_evidence_at_ms(&self) -> Option<u64> {
        self.observer_evidence_at_ms
    }

    /// True unless shutdown was requested through this runtime.
    pub fn accepts_new_work(&self) -> bool {
        self.shutdown
            .as_ref()
            .is_none_or(|shutdown| shutdown.accepts_new_work())
    }

    /// Shutdown progress, if shutdown was requested through this
    /// runtime (see `request_shutdown`).
    pub fn shutdown_report(&self) -> Option<ShutdownReport> {
        self.shutdown.as_ref().map(|shutdown| shutdown.report())
    }

    fn ensure_accepting_work(&self, action: &'static str) -> Result<(), RuntimeError> {
        if let Some(shutdown) = &self.shutdown
            && !shutdown.accepts_new_work()
        {
            return Err(RuntimeError::ShutdownInProgress {
                action,
                phase: shutdown.phase(),
            });
        }
        Ok(())
    }

    /// Retained transition history, oldest first, bounded by
    /// [`MAX_TRANSITION_HISTORY`].
    pub fn transitions(&self) -> &[Transition] {
        &self.transitions
    }

    fn require_state(
        &self,
        action: &'static str,
        expected: RuntimeState,
    ) -> Result<(), RuntimeError> {
        if self.state != expected {
            return Err(RuntimeError::WrongState {
                action,
                expected: expected.as_str(),
                actual: self.state,
            });
        }
        Ok(())
    }

    fn check_timestamp(&self, at_ms: u64) -> Result<(), RuntimeError> {
        if let Some(previous_ms) = self.last_input_ms
            && at_ms < previous_ms
        {
            return Err(RuntimeError::TimestampRegression {
                previous_ms,
                got_ms: at_ms,
            });
        }
        Ok(())
    }

    fn slot_lag(&self) -> Option<u64> {
        match (self.observed_tip_slot, self.local_slot) {
            // Saturates at 0 when replay ran ahead of the last
            // observed tip (stale tip), never wraps or goes negative.
            (Some(tip), Some(local)) => Some(tip.saturating_sub(local)),
            _ => None,
        }
    }

    fn transition(&mut self, to: RuntimeState, at_ms: u64) -> Transition {
        let transition = Transition {
            from: self.state,
            to,
            at_ms,
            label: RUNTIME_LABEL,
        };
        self.state = to;
        self.last_input_ms = Some(at_ms);
        self.total_transitions = self.total_transitions.saturating_add(1);
        if self.transitions.len() >= MAX_TRANSITION_HISTORY {
            self.transitions.remove(0);
        }
        self.transitions.push(transition);
        transition
    }

    /// `bootstrap -> gossip-observe`: record a loaded snapshot.
    pub fn complete_bootstrap(
        &mut self,
        evidence: BootstrapEvidence,
    ) -> Result<Transition, RuntimeError> {
        self.require_state("complete_bootstrap", RuntimeState::Bootstrap)?;
        self.ensure_accepting_work("complete_bootstrap")?;
        self.check_timestamp(evidence.at_ms)?;
        if is_zero(&evidence.genesis_hash) {
            return Err(RuntimeError::ZeroDigest {
                field: "genesis_hash",
            });
        }
        if is_zero(&evidence.snapshot_root) {
            return Err(RuntimeError::ZeroDigest {
                field: "snapshot_root",
            });
        }
        // Snapshot must leave room for the next shred slot.
        check_bound("snapshot_slot", evidence.snapshot_slot, MAX_SLOT - 1)?;
        check_bound("epoch", evidence.epoch, MAX_EPOCH)?;
        self.bootstrap_epoch = Some(evidence.epoch);
        self.bootstrap_genesis_hash = Some(evidence.genesis_hash);
        self.bootstrap_snapshot_root = Some(evidence.snapshot_root);
        self.bootstrap_snapshot_slot = Some(evidence.snapshot_slot);
        self.local_slot = Some(evidence.snapshot_slot);
        self.next_expected_shred_slot = Some(evidence.snapshot_slot + 1);
        Ok(self.transition(RuntimeState::GossipObserve, evidence.at_ms))
    }

    /// `gossip-observe -> shred-ingest`: record observed peers/tip.
    /// Observing gossip does not join the cluster.
    pub fn complete_gossip_observe(
        &mut self,
        evidence: GossipObserveEvidence,
    ) -> Result<Transition, RuntimeError> {
        self.require_state("complete_gossip_observe", RuntimeState::GossipObserve)?;
        self.ensure_accepting_work("complete_gossip_observe")?;
        self.check_timestamp(evidence.at_ms)?;
        check_slot("observed_tip_slot", evidence.observed_tip_slot)?;
        if evidence.peer_count == 0 {
            return Err(RuntimeError::ZeroValue {
                field: "peer_count",
            });
        }
        check_bound("peer_count", evidence.peer_count, MAX_PEERS_OBSERVED)?;
        if evidence.gossip_records == 0 {
            return Err(RuntimeError::ZeroValue {
                field: "gossip_records",
            });
        }
        check_bound(
            "gossip_records",
            evidence.gossip_records,
            MAX_GOSSIP_RECORDS,
        )?;
        if let Some(previous) = self.observed_tip_slot
            && evidence.observed_tip_slot < previous
        {
            return Err(RuntimeError::SlotRegression {
                field: "observed_tip_slot",
                previous,
                got: evidence.observed_tip_slot,
            });
        }
        if let Some(local) = self.local_slot
            && evidence.observed_tip_slot < local
        {
            return Err(RuntimeError::TipBehindLocal {
                tip_slot: evidence.observed_tip_slot,
                local_slot: local,
            });
        }
        self.observed_tip_slot = Some(evidence.observed_tip_slot);
        Ok(self.transition(RuntimeState::ShredIngest, evidence.at_ms))
    }

    /// Record one shred batch while in `shred-ingest` (self-loop).
    /// Ranges must be contiguous with everything ingested so far.
    pub fn record_shred_batch(
        &mut self,
        batch: ShredBatch,
    ) -> Result<RuntimeMetrics, RuntimeError> {
        self.require_state("record_shred_batch", RuntimeState::ShredIngest)?;
        self.ensure_accepting_work("record_shred_batch")?;
        self.check_timestamp(batch.at_ms)?;
        check_range(batch.first_slot, batch.last_slot)?;
        let expected_first = self.next_expected_shred_slot.unwrap_or(0);
        if batch.first_slot != expected_first {
            return Err(RuntimeError::NonContiguousSlots {
                expected_first_slot: expected_first,
                got_first_slot: batch.first_slot,
            });
        }
        if batch.shreds_received == 0 {
            return Err(RuntimeError::ZeroValue {
                field: "shreds_received",
            });
        }
        check_bound(
            "shreds_received",
            batch.shreds_received,
            MAX_SHREDS_PER_BATCH,
        )?;
        if batch.duplicate_shreds > batch.shreds_received {
            return Err(RuntimeError::SubsetExceedsTotal {
                subset: "duplicate_shreds",
                subset_count: batch.duplicate_shreds,
                total_count: batch.shreds_received,
            });
        }
        if batch.coding_shreds > batch.shreds_received {
            return Err(RuntimeError::SubsetExceedsTotal {
                subset: "coding_shreds",
                subset_count: batch.coding_shreds,
                total_count: batch.shreds_received,
            });
        }
        if batch.window_ms == 0 {
            return Err(RuntimeError::ZeroValue { field: "window_ms" });
        }
        check_bound("window_ms", batch.window_ms, MAX_WINDOW_MS)?;
        // At least one non-duplicate shred per slot in range.
        let range_len = batch.last_slot - batch.first_slot + 1;
        if batch.shreds_received - batch.duplicate_shreds < range_len {
            return Err(RuntimeError::SubsetExceedsTotal {
                subset: "slots_without_shreds",
                subset_count: range_len,
                total_count: batch.shreds_received - batch.duplicate_shreds,
            });
        }
        let shred_batches =
            checked_total("shred_batches", self.cycle_shred_batches, 1, MAX_BATCHES)?;
        let lifetime_shred_batches = self.shred_batches.saturating_add(1);
        let total_shreds = checked_total(
            "total_shreds",
            self.total_shreds,
            batch.shreds_received,
            MAX_TOTAL_SHREDS,
        )?;
        let duplicate_shreds = checked_total(
            "duplicate_shreds",
            self.duplicate_shreds,
            batch.duplicate_shreds,
            MAX_TOTAL_SHREDS,
        )?;
        let coding_shreds = checked_total(
            "coding_shreds",
            self.coding_shreds,
            batch.coding_shreds,
            MAX_TOTAL_SHREDS,
        )?;
        let shred_window_ms = checked_total(
            "shred_window_ms",
            self.shred_window_ms,
            batch.window_ms,
            MAX_BATCHES * MAX_WINDOW_MS,
        )?;
        if self.cycle_shred_first_slot.is_none() {
            self.cycle_shred_first_slot = Some(batch.first_slot);
        }
        self.cycle_shred_last_slot = Some(batch.last_slot);
        self.cycle_shred_batches = self.cycle_shred_batches.saturating_add(1);
        self.next_expected_shred_slot = batch.last_slot.checked_add(1);
        self.shred_batches = lifetime_shred_batches;
        let _ = shred_batches;
        self.total_shreds = total_shreds;
        self.duplicate_shreds = duplicate_shreds;
        self.coding_shreds = coding_shreds;
        self.shred_window_ms = shred_window_ms;
        self.last_input_ms = Some(batch.at_ms);
        Ok(self.metrics())
    }

    /// `shred-ingest -> reconstruct`: requires at least one batch
    /// in the current cycle.
    pub fn complete_shred_ingest(&mut self, at_ms: u64) -> Result<Transition, RuntimeError> {
        self.require_state("complete_shred_ingest", RuntimeState::ShredIngest)?;
        self.ensure_accepting_work("complete_shred_ingest")?;
        self.check_timestamp(at_ms)?;
        if self.cycle_shred_batches == 0 {
            return Err(RuntimeError::ZeroValue {
                field: "shred_batches_in_cycle",
            });
        }
        Ok(self.transition(RuntimeState::Reconstruct, at_ms))
    }

    /// `reconstruct -> replay`: the rebuilt range must equal the
    /// cycle's ingested range, block for block.
    pub fn complete_reconstruct(
        &mut self,
        evidence: ReconstructEvidence,
    ) -> Result<Transition, RuntimeError> {
        self.require_state("complete_reconstruct", RuntimeState::Reconstruct)?;
        self.ensure_accepting_work("complete_reconstruct")?;
        self.check_timestamp(evidence.at_ms)?;
        let range_len = check_range(evidence.first_slot, evidence.last_slot)?;
        if Some(evidence.first_slot) != self.cycle_shred_first_slot
            || Some(evidence.last_slot) != self.cycle_shred_last_slot
        {
            return Err(RuntimeError::ReconstructMismatch {
                detail: "range does not equal the cycle shred-ingest range",
            });
        }
        check_bound(
            "blocks_reconstructed",
            evidence.blocks_reconstructed,
            MAX_BLOCKS_PER_RECONSTRUCT,
        )?;
        if evidence.blocks_reconstructed != range_len {
            return Err(RuntimeError::ReconstructMismatch {
                detail: "blocks_reconstructed does not equal range length",
            });
        }
        if evidence.entries_reconstructed == 0 {
            return Err(RuntimeError::ZeroValue {
                field: "entries_reconstructed",
            });
        }
        check_bound(
            "entries_reconstructed",
            evidence.entries_reconstructed,
            MAX_ENTRIES_PER_RECONSTRUCT,
        )?;
        check_bound(
            "missing_shreds_recovered",
            evidence.missing_shreds_recovered,
            MAX_TOTAL_SHREDS,
        )?;
        let total_blocks = checked_total(
            "total_blocks_reconstructed",
            self.total_blocks_reconstructed,
            evidence.blocks_reconstructed,
            MAX_TOTAL_SHREDS,
        )?;
        let total_entries = checked_total(
            "total_entries_reconstructed",
            self.total_entries_reconstructed,
            evidence.entries_reconstructed,
            MAX_TOTAL_TXS,
        )?;
        self.reconstruct_range = Some((evidence.first_slot, evidence.last_slot));
        self.next_expected_replay_slot = Some(evidence.first_slot);
        self.cycle_replay_last_slot = None;
        self.cycle_replay_batches = 0;
        self.cycle_root_checks = 0;
        self.cycle_root_matches = 0;
        self.total_blocks_reconstructed = total_blocks;
        self.total_entries_reconstructed = total_entries;
        Ok(self.transition(RuntimeState::Replay, evidence.at_ms))
    }

    /// Record one replay batch while in `replay` (self-loop).
    /// Ranges must contiguously cover the reconstructed range; the
    /// root comparison is counted, matched or not.
    pub fn record_replay_batch(
        &mut self,
        batch: ReplayBatch,
    ) -> Result<RuntimeMetrics, RuntimeError> {
        self.require_state("record_replay_batch", RuntimeState::Replay)?;
        self.ensure_accepting_work("record_replay_batch")?;
        self.check_timestamp(batch.at_ms)?;
        check_range(batch.first_slot, batch.last_slot)?;
        let expected_first = self.next_expected_replay_slot.unwrap_or(0);
        if batch.first_slot != expected_first {
            return Err(RuntimeError::NonContiguousSlots {
                expected_first_slot: expected_first,
                got_first_slot: batch.first_slot,
            });
        }
        if let Some((_, reconstruct_last)) = self.reconstruct_range
            && batch.last_slot > reconstruct_last
        {
            return Err(RuntimeError::BoundExceeded {
                field: "replay_last_slot",
                limit: reconstruct_last,
                attempted: batch.last_slot,
            });
        }
        check_bound("txs_executed", batch.txs_executed, MAX_TXS_PER_BATCH)?;
        if batch.txs_failed > batch.txs_executed {
            return Err(RuntimeError::SubsetExceedsTotal {
                subset: "txs_failed",
                subset_count: batch.txs_failed,
                total_count: batch.txs_executed,
            });
        }
        if batch.window_ms == 0 {
            return Err(RuntimeError::ZeroValue { field: "window_ms" });
        }
        check_bound("window_ms", batch.window_ms, MAX_WINDOW_MS)?;
        if is_zero(&batch.local_root) {
            return Err(RuntimeError::ZeroDigest {
                field: "local_root",
            });
        }
        if is_zero(&batch.expected_root) {
            return Err(RuntimeError::ZeroDigest {
                field: "expected_root",
            });
        }
        let replay_batches =
            checked_total("replay_batches", self.cycle_replay_batches, 1, MAX_BATCHES)?;
        let lifetime_replay_batches = self.replay_batches.saturating_add(1);
        let total_txs = checked_total(
            "total_txs_executed",
            self.total_txs_executed,
            batch.txs_executed,
            MAX_TOTAL_TXS,
        )?;
        let total_failed = checked_total(
            "total_txs_failed",
            self.total_txs_failed,
            batch.txs_failed,
            MAX_TOTAL_TXS,
        )?;
        let replay_window_ms = checked_total(
            "replay_window_ms",
            self.replay_window_ms,
            batch.window_ms,
            MAX_BATCHES * MAX_WINDOW_MS,
        )?;
        let matched = batch.local_root == batch.expected_root;
        self.replay_batches = lifetime_replay_batches;
        let _ = replay_batches;
        self.cycle_replay_batches = self.cycle_replay_batches.saturating_add(1);
        self.cycle_replay_last_slot = Some(batch.last_slot);
        self.next_expected_replay_slot = batch.last_slot.checked_add(1);
        self.local_slot = Some(batch.last_slot);
        self.total_txs_executed = total_txs;
        self.total_txs_failed = total_failed;
        self.replay_window_ms = replay_window_ms;
        self.root_checks = self.root_checks.saturating_add(1);
        self.cycle_root_checks = self.cycle_root_checks.saturating_add(1);
        if matched {
            self.root_matches = self.root_matches.saturating_add(1);
            self.cycle_root_matches = self.cycle_root_matches.saturating_add(1);
        }
        self.last_root_matched = Some(matched);
        self.last_input_ms = Some(batch.at_ms);
        Ok(self.metrics())
    }

    /// `replay -> vote-observe`: requires full coverage of the
    /// reconstructed range and every root check matched.
    pub fn complete_replay(&mut self, at_ms: u64) -> Result<Transition, RuntimeError> {
        self.require_state("complete_replay", RuntimeState::Replay)?;
        self.ensure_accepting_work("complete_replay")?;
        self.check_timestamp(at_ms)?;
        let expected_last = self.reconstruct_range.map(|(_, last)| last).unwrap_or(0);
        if self.cycle_replay_batches == 0 || self.cycle_replay_last_slot != Some(expected_last) {
            return Err(RuntimeError::ReplayIncomplete {
                expected_last_slot: expected_last,
                replayed_last_slot: self.cycle_replay_last_slot,
            });
        }
        if self.cycle_root_checks == 0 || self.cycle_root_matches != self.cycle_root_checks {
            return Err(RuntimeError::RootMismatch {
                root_checks: self.cycle_root_checks,
                root_matches: self.cycle_root_matches,
            });
        }
        Ok(self.transition(RuntimeState::VoteObserve, at_ms))
    }

    /// Bounded re-replay recovery after a root mismatch in
    /// this cycle; cumulative mismatch metrics are retained.
    pub fn recover_replay_mismatch(&mut self, at_ms: u64) -> Result<(), RuntimeError> {
        self.require_state("recover_replay_mismatch", RuntimeState::Replay)?;
        self.ensure_accepting_work("recover_replay_mismatch")?;
        self.check_timestamp(at_ms)?;
        if self.cycle_root_checks == self.cycle_root_matches {
            return Err(RuntimeError::WrongState {
                action: "recover_replay_mismatch",
                expected: "replay with an unmatched root check in this cycle",
                actual: self.state,
            });
        }
        let first = self.reconstruct_range.map(|(f, _)| f).unwrap_or(0);
        self.next_expected_replay_slot = Some(first);
        self.cycle_replay_last_slot = None;
        self.cycle_replay_batches = 0;
        self.cycle_root_checks = 0;
        self.cycle_root_matches = 0;
        self.local_slot = Some(first.saturating_sub(1));
        self.last_input_ms = Some(at_ms);
        Ok(())
    }
    /// `vote-observe -> observer-ready`: records observed votes and
    /// enforces root-match, slot-lag, and configured rate gates.
    /// On refusal the runtime stays in `vote-observe`; use
    /// [`ValidatorRuntime::begin_next_cycle`] to catch up.
    pub fn complete_vote_observe(
        &mut self,
        evidence: VoteObserveEvidence,
    ) -> Result<Transition, RuntimeError> {
        self.require_state("complete_vote_observe", RuntimeState::VoteObserve)?;
        self.ensure_accepting_work("complete_vote_observe")?;
        self.check_timestamp(evidence.at_ms)?;
        if evidence.observed_votes == 0 || evidence.distinct_validators == 0 {
            return Err(RuntimeError::VoteObservationInvalid {
                detail: "observed votes and distinct validators must be non-zero",
            });
        }
        check_bound(
            "observed_votes",
            evidence.observed_votes,
            MAX_OBSERVED_VOTES,
        )?;
        check_bound(
            "distinct_validators",
            evidence.distinct_validators,
            MAX_DISTINCT_VALIDATORS,
        )?;
        if evidence.distinct_validators > evidence.observed_votes {
            return Err(RuntimeError::VoteObservationInvalid {
                detail: "distinct_validators exceeds observed_votes",
            });
        }
        check_slot("highest_voted_slot", evidence.highest_voted_slot)?;
        if let Some(finalized) = evidence.finalized_slot_observed {
            check_slot("finalized_slot_observed", finalized)?;
            if finalized > evidence.highest_voted_slot {
                return Err(RuntimeError::VoteObservationInvalid {
                    detail: "finalized_slot_observed exceeds highest_voted_slot",
                });
            }
        }
        if self.cycle_root_checks == 0 || self.cycle_root_matches != self.cycle_root_checks {
            return Err(RuntimeError::RootMismatch {
                root_checks: self.cycle_root_checks,
                root_matches: self.cycle_root_matches,
            });
        }
        // Voted/finalized slots consistent with local/tip;
        // stale tip behind local counts as lag, not zero.
        let local = self.local_slot.unwrap_or(0);
        if evidence.highest_voted_slot
            < local.saturating_sub(self.config.observer_ready_max_slot_lag)
            || self
                .observed_tip_slot
                .is_some_and(|tip| evidence.highest_voted_slot > tip)
            || evidence.finalized_slot_observed.is_some_and(|f| f > local)
            || evidence
                .finalized_slot_observed
                .is_some_and(|f| f < local.saturating_sub(MAX_FINALIZED_LAG_SLOTS))
        {
            return Err(RuntimeError::VoteObservationInvalid {
                detail: "voted/finalized slot inconsistent with local/tip slot",
            });
        }
        if let (Some(tip), Some(local_slot)) = (self.observed_tip_slot, self.local_slot)
            && tip < local_slot
        {
            return Err(RuntimeError::SlotLagTooHigh {
                slot_lag: local_slot - tip,
                max_slot_lag: self.config.observer_ready_max_slot_lag,
            });
        }
        let lag = self.slot_lag().unwrap_or(u64::MAX);
        if lag > self.config.observer_ready_max_slot_lag {
            return Err(RuntimeError::SlotLagTooHigh {
                slot_lag: lag,
                max_slot_lag: self.config.observer_ready_max_slot_lag,
            });
        }
        let shreds_per_sec = rate_per_sec(
            self.total_shreds.saturating_sub(self.duplicate_shreds),
            self.shred_window_ms,
        )
        .unwrap_or(0);
        if shreds_per_sec < self.config.min_shreds_per_sec {
            return Err(RuntimeError::RateTooLow {
                metric: "shreds_per_sec",
                rate: shreds_per_sec,
                minimum: self.config.min_shreds_per_sec,
            });
        }
        let replay_tps = rate_per_sec(self.total_txs_executed, self.replay_window_ms).unwrap_or(0);
        if replay_tps < self.config.min_replay_tps {
            return Err(RuntimeError::RateTooLow {
                metric: "replay_tps",
                rate: replay_tps,
                minimum: self.config.min_replay_tps,
            });
        }
        let total_votes = checked_total(
            "total_observed_votes",
            self.total_observed_votes,
            evidence.observed_votes,
            MAX_TOTAL_TXS,
        )?;
        self.total_observed_votes = total_votes;
        self.last_finalized_slot_observed = evidence.finalized_slot_observed;
        self.observer_evidence_at_ms = Some(evidence.at_ms);
        Ok(self.transition(RuntimeState::ObserverReady, evidence.at_ms))
    }

    /// Return to `shred-ingest` for the next contiguous slot range
    /// from `vote-observe`, `observer-ready`, or a passed gate.
    /// Cumulative metrics are kept; per-cycle coverage markers and
    /// any gate pass are cleared (evidence may be stale).
    pub fn begin_next_cycle(&mut self, at_ms: u64) -> Result<Transition, RuntimeError> {
        if !matches!(
            self.state,
            RuntimeState::VoteObserve
                | RuntimeState::ObserverReady
                | RuntimeState::ValidatorReadyGatePassed
        ) {
            return Err(RuntimeError::WrongState {
                action: "begin_next_cycle",
                expected: "vote-observe, observer-ready, or validator-ready-gate-passed",
                actual: self.state,
            });
        }
        self.check_timestamp(at_ms)?;
        self.ensure_accepting_work("begin_next_cycle")?;
        self.cycle_shred_first_slot = None;
        self.cycle_root_checks = 0;
        self.cycle_root_matches = 0;
        self.cycle_shred_last_slot = None;
        self.cycle_shred_batches = 0;
        self.reconstruct_range = None;
        self.next_expected_replay_slot = None;
        self.cycle_replay_last_slot = None;
        self.cycle_replay_batches = 0;
        self.last_finalized_slot_observed = None;
        self.observer_evidence_at_ms = None;
        self.gate_pass_record = None;
        self.gate_valid_until_slot = None;
        self.last_gate_unsatisfied.clear();
        Ok(self.transition(RuntimeState::ShredIngest, at_ms))
    }

    /// Record a CPU/RAM/tip sample in any non-halted state.
    pub fn record_resource_sample(
        &mut self,
        sample: ResourceSample,
    ) -> Result<RuntimeMetrics, RuntimeError> {
        if self.state == RuntimeState::Halted {
            return Err(RuntimeError::WrongState {
                action: "record_resource_sample",
                expected: "any non-halted state",
                actual: self.state,
            });
        }
        self.ensure_accepting_work("record_resource_sample")?;
        self.check_timestamp(sample.at_ms)?;
        check_slot("observed_tip_slot", sample.observed_tip_slot)?;
        check_bound("cpu_permille", sample.cpu_permille, MAX_CPU_PERMILLE)?;
        if sample.ram_total_bytes == 0 {
            return Err(RuntimeError::ZeroValue {
                field: "ram_total_bytes",
            });
        }
        check_bound("ram_total_bytes", sample.ram_total_bytes, MAX_RAM_BYTES)?;
        if sample.ram_used_bytes > sample.ram_total_bytes {
            return Err(RuntimeError::ResourceSampleInvalid {
                detail: "ram_used_bytes exceeds ram_total_bytes",
            });
        }
        if let Some(previous) = self.observed_tip_slot
            && sample.observed_tip_slot < previous
        {
            return Err(RuntimeError::SlotRegression {
                field: "observed_tip_slot",
                previous,
                got: sample.observed_tip_slot,
            });
        }
        if let Some(local) = self.local_slot
            && sample.observed_tip_slot < local
        {
            return Err(RuntimeError::TipBehindLocal {
                tip_slot: sample.observed_tip_slot,
                local_slot: local,
            });
        }
        self.observed_tip_slot = Some(sample.observed_tip_slot);
        self.cpu_permille_latest = Some(sample.cpu_permille);
        self.cpu_permille_peak = Some(
            self.cpu_permille_peak
                .map_or(sample.cpu_permille, |peak| peak.max(sample.cpu_permille)),
        );
        self.ram_used_bytes_latest = Some(sample.ram_used_bytes);
        self.ram_used_bytes_peak = Some(
            self.ram_used_bytes_peak
                .map_or(sample.ram_used_bytes, |peak| {
                    peak.max(sample.ram_used_bytes)
                }),
        );
        self.ram_total_bytes_latest = Some(sample.ram_total_bytes);
        self.last_resource_sample_ms = Some(sample.at_ms);
        self.last_input_ms = Some(sample.at_ms);
        // Expired gate evidence demotes immediately: a tip past the
        // earliest proof expiry returns the node to observer-ready
        // (still not joined/voting) and participation refusals name
        // all proof kinds again until fresh evidence is presented.
        if self.state == RuntimeState::ValidatorReadyGatePassed
            && self
                .gate_valid_until_slot
                .is_some_and(|until| sample.observed_tip_slot > until)
        {
            self.gate_pass_record = None;
            self.gate_valid_until_slot = None;
            self.last_gate_unsatisfied = ProofKind::ALL.to_vec();
            self.transition(RuntimeState::ObserverReady, sample.at_ms);
        }
        Ok(self.metrics())
    }

    /// `observer-ready -> validator-ready-gate-passed` only when
    /// all five proof records are present, epoch-bound, and fresh,
    /// and slot lag is still within bound. Absent/invalid proofs
    /// refuse with [`RuntimeError::ValidatorGateRefused`] naming
    /// every unsatisfied kind; state is unchanged. A pass is
    /// evidence-present only and never joins or votes.
    pub fn request_validator_ready(
        &mut self,
        evidence: &GateEvidence,
        epoch: u64,
        current_slot: u64,
        at_ms: u64,
    ) -> Result<Transition, RuntimeError> {
        self.require_state("request_validator_ready", RuntimeState::ObserverReady)?;
        self.ensure_accepting_work("request_validator_ready")?;
        self.check_timestamp(at_ms)?;
        check_bound("epoch", epoch, MAX_EPOCH)?;
        check_slot("current_slot", current_slot)?;
        if let Some(bootstrap_epoch) = self.bootstrap_epoch
            && epoch < bootstrap_epoch
        {
            return Err(RuntimeError::GatePositionInvalid {
                detail: "epoch is before the bootstrap epoch",
            });
        }
        // Epoch cannot jump arbitrarily ahead of bootstrap
        // given observed slots (432k slots/epoch reference + 1).
        if let (Some(boot_epoch), Some(boot_slot)) =
            (self.bootstrap_epoch, self.bootstrap_snapshot_slot)
        {
            let max_advance = current_slot.saturating_sub(boot_slot) / 432_000 + 1;
            if epoch > boot_epoch.saturating_add(max_advance) {
                return Err(RuntimeError::GatePositionInvalid {
                    detail: "epoch too far ahead of bootstrap for observed slots",
                });
            }
        }
        let local = self.local_slot.unwrap_or(0);
        if current_slot < local {
            return Err(RuntimeError::GatePositionInvalid {
                detail: "current_slot is behind the local slot",
            });
        }
        let furthest_known = self.observed_tip_slot.unwrap_or(local).max(local);
        if current_slot > furthest_known {
            return Err(RuntimeError::GatePositionInvalid {
                detail: "current_slot is ahead of every observed slot",
            });
        }
        let lag = self.slot_lag().unwrap_or(u64::MAX);
        if lag > self.config.observer_ready_max_slot_lag {
            return Err(RuntimeError::SlotLagTooHigh {
                slot_lag: lag,
                max_slot_lag: self.config.observer_ready_max_slot_lag,
            });
        }
        let report = evaluate_validator_gate(evidence, epoch, current_slot);
        if !report.ready {
            // Deliberate diagnostic store; state/counters unchanged.
            self.last_gate_unsatisfied = report.unsatisfied();
            return Err(RuntimeError::ValidatorGateRefused { report });
        }
        self.last_gate_unsatisfied.clear();
        // Gate expires at the earliest proof expiry; all five
        // records are present here because the report was ready.
        self.gate_valid_until_slot = ProofKind::ALL
            .iter()
            .filter_map(|kind| evidence.slot(*kind))
            .map(|proof| proof.valid_until_slot)
            .min();
        self.gate_pass_record = Some(GatePassRecord {
            epoch,
            slot: current_slot,
            at_ms,
            label: VALIDATOR_GATE_LABEL,
        });
        Ok(self.transition(RuntimeState::ValidatorReadyGatePassed, at_ms))
    }

    fn participation_refusal(&self, requested: ParticipationKind) -> ParticipationRefusal {
        if self.state == RuntimeState::ValidatorReadyGatePassed {
            ParticipationRefusal {
                requested,
                state: self.state,
                reason: ParticipationRefusalReason::CanonicalParticipationNotImplemented,
                unsatisfied_proofs: Vec::new(),
                label: VALIDATOR_GATE_LABEL,
            }
        } else {
            let unsatisfied_proofs = if self.last_gate_unsatisfied.is_empty() {
                ProofKind::ALL.to_vec()
            } else {
                self.last_gate_unsatisfied.clone()
            };
            ParticipationRefusal {
                requested,
                state: self.state,
                reason: ParticipationRefusalReason::GateNotPassed,
                unsatisfied_proofs,
                label: RUNTIME_LABEL,
            }
        }
    }

    /// Always refuses: this runtime never joins a cluster.
    pub fn request_join_cluster(&self) -> Result<(), ParticipationRefusal> {
        Err(self.participation_refusal(ParticipationKind::JoinCluster))
    }

    /// Always refuses: this runtime never casts votes. Before the
    /// gate the refusal names every unsatisfied proof kind.
    pub fn request_voting(&self) -> Result<(), ParticipationRefusal> {
        Err(self.participation_refusal(ParticipationKind::Voting))
    }

    /// Always refuses: this runtime never produces blocks as leader.
    pub fn request_leader_production(&self) -> Result<(), ParticipationRefusal> {
        Err(self.participation_refusal(ParticipationKind::LeaderProduction))
    }

    /// Halt from any non-halted state. Only [`ValidatorRuntime::reset`]
    /// exits `halted`.
    pub fn halt(&mut self, reason: HaltReason, at_ms: u64) -> Result<Transition, RuntimeError> {
        if self.state == RuntimeState::Halted {
            return Err(RuntimeError::WrongState {
                action: "halt",
                expected: "any non-halted state",
                actual: self.state,
            });
        }
        self.check_timestamp(at_ms)?;
        self.halt_reason = Some(reason);
        self.last_finalized_slot_observed = None;
        self.observer_evidence_at_ms = None;
        // A halted node keeps no gate pass: evidence may be stale or
        // invalidated, and participation refusals must name all proofs.
        self.gate_pass_record = None;
        self.gate_valid_until_slot = None;
        self.last_gate_unsatisfied = ProofKind::ALL.to_vec();
        Ok(self.transition(RuntimeState::Halted, at_ms))
    }

    /// Reset to `bootstrap`, clearing evidence, counters, samples,
    /// and any gate pass. Config, the monotonic input clock, the
    /// transition audit trail, and the reset count are retained.
    pub fn reset(&mut self, at_ms: u64) -> Result<Transition, RuntimeError> {
        // Reset must not bypass an unfinished graceful shutdown
        // (journal flush / checkpoint). After stopped/forced-stop it
        // starts a fresh lifecycle and clears the coordinator.
        if let Some(shutdown) = &self.shutdown
            && matches!(
                shutdown.phase(),
                ShutdownPhase::Draining | ShutdownPhase::Checkpointing
            )
        {
            return Err(RuntimeError::ShutdownInProgress {
                action: "reset",
                phase: shutdown.phase(),
            });
        }
        self.check_timestamp(at_ms)?;
        self.shutdown = None;
        self.bootstrap_epoch = None;
        self.bootstrap_genesis_hash = None;
        self.bootstrap_snapshot_root = None;
        self.bootstrap_snapshot_slot = None;
        self.cycle_root_checks = 0;
        self.cycle_root_matches = 0;
        self.local_slot = None;
        self.observed_tip_slot = None;
        self.next_expected_shred_slot = None;
        self.cycle_shred_first_slot = None;
        self.cycle_shred_last_slot = None;
        self.cycle_shred_batches = 0;
        self.total_shreds = 0;
        self.duplicate_shreds = 0;
        self.coding_shreds = 0;
        self.shred_batches = 0;
        self.shred_window_ms = 0;
        self.reconstruct_range = None;
        self.total_blocks_reconstructed = 0;
        self.total_entries_reconstructed = 0;
        self.next_expected_replay_slot = None;
        self.cycle_replay_last_slot = None;
        self.cycle_replay_batches = 0;
        self.replay_batches = 0;
        self.total_txs_executed = 0;
        self.total_txs_failed = 0;
        self.replay_window_ms = 0;
        self.root_checks = 0;
        self.root_matches = 0;
        self.last_root_matched = None;
        self.total_observed_votes = 0;
        self.last_finalized_slot_observed = None;
        self.observer_evidence_at_ms = None;
        self.cpu_permille_latest = None;
        self.cpu_permille_peak = None;
        self.ram_used_bytes_latest = None;
        self.ram_used_bytes_peak = None;
        self.ram_total_bytes_latest = None;
        self.last_resource_sample_ms = None;
        self.gate_pass_record = None;
        self.gate_valid_until_slot = None;
        self.last_gate_unsatisfied.clear();
        self.halt_reason = None;
        self.resets = self.resets.saturating_add(1);
        Ok(self.transition(RuntimeState::Bootstrap, at_ms))
    }

    /// Current metrics snapshot. Unknown metrics are `None`, never
    /// zero; `joined_cluster`/`casts_votes` are always `false`.
    pub fn metrics(&self) -> RuntimeMetrics {
        RuntimeMetrics {
            state: self.state,
            local_slot: self.local_slot,
            observed_tip_slot: self.observed_tip_slot,
            slot_lag: self.slot_lag(),
            total_shreds: self.total_shreds,
            duplicate_shreds: self.duplicate_shreds,
            coding_shreds: self.coding_shreds,
            shred_batches: self.shred_batches,
            shred_window_ms: self.shred_window_ms,
            shreds_per_sec: rate_per_sec(self.total_shreds, self.shred_window_ms),
            total_blocks_reconstructed: self.total_blocks_reconstructed,
            total_entries_reconstructed: self.total_entries_reconstructed,
            replay_batches: self.replay_batches,
            total_txs_executed: self.total_txs_executed,
            total_txs_failed: self.total_txs_failed,
            replay_window_ms: self.replay_window_ms,
            replay_tps: rate_per_sec(self.total_txs_executed, self.replay_window_ms),
            root_checks: self.root_checks,
            root_matches: self.root_matches,
            root_match_permille: permille(self.root_matches, self.root_checks),
            last_root_matched: self.last_root_matched,
            cpu_permille_latest: self.cpu_permille_latest,
            cpu_permille_peak: self.cpu_permille_peak,
            ram_used_bytes_latest: self.ram_used_bytes_latest,
            ram_used_bytes_peak: self.ram_used_bytes_peak,
            ram_total_bytes_latest: self.ram_total_bytes_latest,
            ram_used_permille: match (self.ram_used_bytes_latest, self.ram_total_bytes_latest) {
                (Some(used), Some(total)) => permille(used, total),
                _ => None,
            },
            observed_votes: self.total_observed_votes,
            resets: self.resets,
            total_transitions: self.total_transitions,
            joined_cluster: false,
            casts_votes: false,
            label: RUNTIME_LABEL,
        }
    }
}

// ---------------------------------------------------------------------
// Operator config, hardware gates, health/readiness, graceful shutdown
// ---------------------------------------------------------------------
//
// In simple words: before a node starts, an operator writes a config
// file saying "observer mode, devnet, this machine has 32 cores".
// This section checks that file. Example: `mode = "validator"` is
// refused with the exact blockers, because no proof exists yet that
// Hypercore can join or vote canonically. `mode = "observer"` with
// enough declared hardware passes for a dry-run observer only.
// Passing config checks never joins a cluster, casts a vote, holds a
// key, or touches mainnet. Declared hardware is operator-supplied
// input, not a measurement; unknown (zero) hardware never passes.

/// Label attached to config/health/shutdown reports in this section.
pub const OPERATOR_LABEL: &str = "operator config/health/shutdown model only: \
    declared hardware and caller-supplied samples, no sockets, no keys, \
    no stake, not joined, not voting, no mainnet claim";

/// Bound on config text accepted by [`parse_validator_config`].
pub const MAX_CONFIG_TEXT_BYTES: usize = 65_536;
/// Bound on config lines accepted by [`parse_validator_config`].
pub const MAX_CONFIG_LINES: usize = 512;
/// Bound on a config string value (paths, URLs, mode names).
pub const MAX_CONFIG_STRING_BYTES: usize = 512;
/// Bound on the health sample age limit, milliseconds (1 hour).
pub const MAX_HEALTH_SAMPLE_AGE_MS: u64 = 3_600_000;
/// Bound on a graceful-shutdown deadline, milliseconds (10 minutes).
pub const MAX_SHUTDOWN_DEADLINE_MS: u64 = 600_000;
/// RAM use above this permille makes readiness degraded, not healthy.
pub const RAM_DEGRADED_PERMILLE: u64 = 900;
/// Plausibility caps on declared hardware: above these a declaration
/// is treated as a typo/fabrication, not evidence (declared values
/// are never measured here, so absurd values must not pass floors).
pub const MAX_DECLARED_CORES: u64 = 4_096;
pub const MAX_DECLARED_RAM_GIB: u64 = 16_384;
pub const MAX_DECLARED_NVME_CAPACITY_GB: u64 = 1_000_000;
pub const MAX_DECLARED_NVME_WRITE_MB_PER_SEC: u64 = 100_000;
pub const MAX_DECLARED_BANDWIDTH_MBIT_PER_SEC: u64 = 1_000_000;

/// What the operator asks the node to be. `Validator` is a real,
/// parseable request that validation always refuses today (see
/// [`VALIDATOR_GATE_BLOCKERS`]); it is never silently downgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeMode {
    Observer,
    Validator,
}

impl NodeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observer => "observer",
            Self::Validator => "validator",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "observer" => Some(Self::Observer),
            "validator" => Some(Self::Validator),
            _ => None,
        }
    }
}

impl fmt::Display for NodeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which cluster the config names. Naming a cluster opens no
/// connection. `MainnetBeta` is always refused by this runtime:
/// no mainnet operation exists here, observer or otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClusterTarget {
    Local,
    Devnet,
    Testnet,
    MainnetBeta,
}

impl ClusterTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Devnet => "devnet",
            Self::Testnet => "testnet",
            Self::MainnetBeta => "mainnet-beta",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "local" => Some(Self::Local),
            "devnet" => Some(Self::Devnet),
            "testnet" => Some(Self::Testnet),
            "mainnet-beta" | "mainnet" => Some(Self::MainnetBeta),
            _ => None,
        }
    }
}

impl fmt::Display for ClusterTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Hardware tiers from `docs/BENCHMARKS.md` (model assumptions,
/// not measured machines). Minimums below are that document's tier
/// shapes, plus a free-disk floor so a full disk cannot pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HardwareProfileKind {
    Small,
    Full,
    Validator,
}

/// Minimum declared hardware for one tier. All values are floors:
/// declared hardware below any floor fails that check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareMinimums {
    pub cores: u64,
    pub ram_gib: u64,
    pub nvme_capacity_gb: u64,
    pub nvme_write_mb_per_sec: u64,
    pub bandwidth_mbit_per_sec: u64,
    pub disk_free_gb: u64,
}

impl HardwareProfileKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Full => "full",
            Self::Validator => "validator",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "small" => Some(Self::Small),
            "full" => Some(Self::Full),
            "validator" => Some(Self::Validator),
            _ => None,
        }
    }

    /// Tier floors. `small` matches the measured-anchor machine
    /// class; `full` is full-stream replay class; `validator` adds
    /// headroom for unmeasured leader/voting/networking costs.
    pub const fn minimums(self) -> HardwareMinimums {
        match self {
            Self::Small => HardwareMinimums {
                cores: 4,
                ram_gib: 8,
                nvme_capacity_gb: 1_000,
                nvme_write_mb_per_sec: 500,
                bandwidth_mbit_per_sec: 100,
                disk_free_gb: 100,
            },
            Self::Full => HardwareMinimums {
                cores: 32,
                ram_gib: 128,
                nvme_capacity_gb: 4_000,
                nvme_write_mb_per_sec: 3_000,
                bandwidth_mbit_per_sec: 10_000,
                disk_free_gb: 500,
            },
            Self::Validator => HardwareMinimums {
                cores: 64,
                ram_gib: 256,
                nvme_capacity_gb: 8_000,
                nvme_write_mb_per_sec: 6_000,
                bandwidth_mbit_per_sec: 25_000,
                disk_free_gb: 1_000,
            },
        }
    }

    /// Lowest profile a mode may claim. Observer may run on the
    /// small tier (dry-run/replay class); validator mode requires
    /// the validator tier even before its proof blockers apply.
    pub const fn minimum_for_mode(mode: NodeMode) -> Self {
        match mode {
            NodeMode::Observer => Self::Small,
            NodeMode::Validator => Self::Validator,
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Small => 0,
            Self::Full => 1,
            Self::Validator => 2,
        }
    }
}

impl fmt::Display for HardwareProfileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Operator-declared machine shape. Zero means unknown, and unknown
/// never passes a hardware gate. Nothing here is probed or measured
/// by this module; the CLI doctor probes core count separately and
/// reports the rest as unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeclaredHardware {
    pub cores: u64,
    pub ram_gib: u64,
    pub nvme_capacity_gb: u64,
    pub nvme_write_mb_per_sec: u64,
    pub bandwidth_mbit_per_sec: u64,
    pub disk_free_gb: u64,
}

/// One exact reason declared hardware does not meet the validator
/// tier. `code` is a stable machine name; `detail` names the
/// declared value and the floor/cap it missed. An empty blocker
/// list means only that the *declaration* meets validator floors:
/// declared hardware is operator-supplied, never measured here, so
/// it is not proof the machine can run a validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareBlocker {
    pub code: &'static str,
    pub detail: String,
}

/// Operator node config, as parsed from `docs/validator.toml.example`
/// shape. There is deliberately no field for a key, keypair path,
/// vote account, or stake: supplying one in config text is a parse
/// refusal, not an ignored extra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorNodeConfig {
    pub mode: NodeMode,
    pub cluster: ClusterTarget,
    pub hardware_profile: HardwareProfileKind,
    pub hardware: DeclaredHardware,
    pub observer_ready_max_slot_lag: u64,
    pub min_shreds_per_sec: u64,
    pub min_replay_tps: u64,
    /// How old the newest resource sample may be for readiness.
    pub max_health_sample_age_ms: u64,
    /// Graceful-shutdown budget once shutdown is requested.
    pub shutdown_deadline_ms: u64,
    pub data_dir: String,
    /// Read-only RPC endpoint label for observer evidence. Required
    /// for non-local clusters; credentials in the URL are refused.
    pub rpc_url: Option<String>,
    /// Unsafe-mode switches. Any `true` fails validation outright;
    /// they exist so a config asking for participation is refused
    /// by name instead of silently ignored.
    pub join_cluster: bool,
    pub enable_voting: bool,
    pub enable_leader_production: bool,
}

impl ValidatorNodeConfig {
    /// Safe defaults: local observer dry-run, small profile, no
    /// participation switches. Hardware is unknown (zero) until the
    /// operator declares it, so defaults alone do not pass gates.
    pub fn default_observer_dry_run() -> Self {
        Self {
            mode: NodeMode::Observer,
            cluster: ClusterTarget::Local,
            hardware_profile: HardwareProfileKind::Small,
            hardware: DeclaredHardware::default(),
            observer_ready_max_slot_lag: 64,
            min_shreds_per_sec: 0,
            min_replay_tps: 0,
            max_health_sample_age_ms: 30_000,
            shutdown_deadline_ms: 120_000,
            data_dir: "/var/lib/hypercore".to_string(),
            rpc_url: None,
            join_cluster: false,
            enable_voting: false,
            enable_leader_production: false,
        }
    }

    /// Observer pipeline thresholds carried into [`ValidatorRuntime`].
    pub fn runtime_config(&self) -> RuntimeConfig {
        RuntimeConfig {
            observer_ready_max_slot_lag: self.observer_ready_max_slot_lag,
            min_shreds_per_sec: self.min_shreds_per_sec,
            min_replay_tps: self.min_replay_tps,
        }
    }

    /// Exact blockers between the declared hardware and the
    /// *validator* tier, regardless of mode/profile. Observer
    /// config validation only requires the small tier, so a config
    /// can pass every observer check on a 4-core/8-GiB declaration;
    /// this names, per field, why that same declaration cannot
    /// support joining as a validator. Zero is unknown and blocks,
    /// values above the plausibility caps block as
    /// typo/fabrication, free disk above NVMe capacity blocks as
    /// inconsistent, and a non-validator profile blocks even when
    /// the numbers meet the floors (the operator did not declare
    /// validator intent). Empty means the declaration meets the
    /// floors only — nothing here is measured or probed.
    pub fn validator_hardware_blockers(&self) -> Vec<HardwareBlocker> {
        let floors = HardwareProfileKind::Validator.minimums();
        let mut blockers: Vec<HardwareBlocker> = Vec::new();
        if self.hardware_profile != HardwareProfileKind::Validator {
            blockers.push(HardwareBlocker {
                code: "hardware.profile_not_validator",
                detail: format!(
                    "hardware_profile is {} (validator tier required to join; \
                     observer/small/full declarations never support a join claim)",
                    self.hardware_profile
                ),
            });
        }
        for (code, name, declared, floor, cap, unit) in [
            (
                "hardware.cores_below_validator_floor",
                "hardware.cores",
                self.hardware.cores,
                floors.cores,
                MAX_DECLARED_CORES,
                "cores",
            ),
            (
                "hardware.ram_gib_below_validator_floor",
                "hardware.ram_gib",
                self.hardware.ram_gib,
                floors.ram_gib,
                MAX_DECLARED_RAM_GIB,
                "GiB RAM",
            ),
            (
                "hardware.nvme_capacity_gb_below_validator_floor",
                "hardware.nvme_capacity_gb",
                self.hardware.nvme_capacity_gb,
                floors.nvme_capacity_gb,
                MAX_DECLARED_NVME_CAPACITY_GB,
                "GB NVMe capacity",
            ),
            (
                "hardware.nvme_write_mb_per_sec_below_validator_floor",
                "hardware.nvme_write_mb_per_sec",
                self.hardware.nvme_write_mb_per_sec,
                floors.nvme_write_mb_per_sec,
                MAX_DECLARED_NVME_WRITE_MB_PER_SEC,
                "MB/s NVMe sustained write",
            ),
            (
                "hardware.bandwidth_mbit_per_sec_below_validator_floor",
                "hardware.bandwidth_mbit_per_sec",
                self.hardware.bandwidth_mbit_per_sec,
                floors.bandwidth_mbit_per_sec,
                MAX_DECLARED_BANDWIDTH_MBIT_PER_SEC,
                "Mbit/s bandwidth",
            ),
            (
                "hardware.disk_free_gb_below_validator_floor",
                "hardware.disk_free_gb",
                self.hardware.disk_free_gb,
                floors.disk_free_gb,
                MAX_DECLARED_NVME_CAPACITY_GB,
                "GB free disk",
            ),
        ] {
            if declared > cap {
                blockers.push(HardwareBlocker {
                    code,
                    detail: format!(
                        "{name} declared {declared} {unit} exceeds plausibility cap \
                         {cap} {unit}; absurd declarations are not evidence"
                    ),
                });
            } else if declared == 0 {
                blockers.push(HardwareBlocker {
                    code,
                    detail: format!(
                        "{name} unknown (0 declared); unknown never passes, \
                         validator floor is {floor} {unit}"
                    ),
                });
            } else if declared < floor {
                blockers.push(HardwareBlocker {
                    code,
                    detail: format!(
                        "{name} declared {declared} {unit} is below validator \
                         floor {floor} {unit}"
                    ),
                });
            }
        }
        if self.hardware.disk_free_gb > 0
            && self.hardware.nvme_capacity_gb > 0
            && self.hardware.disk_free_gb > self.hardware.nvme_capacity_gb
        {
            blockers.push(HardwareBlocker {
                code: "hardware.disk_free_exceeds_nvme_capacity",
                detail: format!(
                    "declared free disk {} GB exceeds declared NVMe capacity {} GB; \
                     inconsistent declaration",
                    self.hardware.disk_free_gb, self.hardware.nvme_capacity_gb
                ),
            });
        }
        blockers
    }

    /// Validate mode, cluster, safety switches, hardware floors,
    /// limits, and paths. Deterministic check order. The report's
    /// `validator_ready` is always `false` in this runtime.
    pub fn validate(&self) -> ConfigReport {
        let mut checks: Vec<ValidationCheck> = Vec::new();
        let mut blockers: Vec<String> = Vec::new();
        let mut push = |name: &'static str, status: CheckStatus, detail: String| {
            checks.push(ValidationCheck {
                name,
                status,
                detail,
            });
        };

        // Mode: validator is refused with the exact proof blockers.
        match self.mode {
            NodeMode::Observer => push(
                "mode",
                CheckStatus::Pass,
                "observer mode: dry-run/observer only, not joined, not voting".to_string(),
            ),
            NodeMode::Validator => {
                push(
                    "mode",
                    CheckStatus::Blocked,
                    "validator mode refused: canonical participation proofs do not exist yet"
                        .to_string(),
                );
                blockers.extend(VALIDATOR_GATE_BLOCKERS.iter().map(|b| (*b).to_string()));
            }
        }
        // Cluster: mainnet is refused in every mode.
        match self.cluster {
            ClusterTarget::MainnetBeta => {
                push(
                    "cluster",
                    CheckStatus::Blocked,
                    "mainnet-beta refused: this runtime has no mainnet operation".to_string(),
                );
                blockers.push(
                    "Mainnet: no mainnet observer or validator operation exists in this \
                     runtime; use local/devnet/testnet observer dry-run only."
                        .to_string(),
                );
            }
            other => push(
                "cluster",
                CheckStatus::Pass,
                format!("cluster {other}: observer evidence target only, no join"),
            ),
        }
        // Unsafe participation switches refuse by name.
        for (name, enabled) in [
            ("join_cluster", self.join_cluster),
            ("enable_voting", self.enable_voting),
            ("enable_leader_production", self.enable_leader_production),
        ] {
            if enabled {
                push(
                    name,
                    CheckStatus::Fail,
                    format!("{name} = true refused: participation is not implemented"),
                );
                blockers.push(format!(
                    "{name}: canonical participation is not implemented; this switch must stay false."
                ));
            } else {
                push(name, CheckStatus::Pass, format!("{name} = false"));
            }
        }
        // Hardware profile must cover the mode, then declared
        // hardware must cover the stricter of profile/mode floors.
        let mode_floor = HardwareProfileKind::minimum_for_mode(self.mode);
        if self.hardware_profile.rank() < mode_floor.rank() {
            push(
                "hardware_profile",
                CheckStatus::Fail,
                format!(
                    "profile {} is below the {} minimum for {} mode",
                    self.hardware_profile, mode_floor, self.mode
                ),
            );
        } else {
            push(
                "hardware_profile",
                CheckStatus::Pass,
                format!(
                    "profile {} covers {} mode floor",
                    self.hardware_profile, self.mode
                ),
            );
        }
        let floors = if self.hardware_profile.rank() >= mode_floor.rank() {
            self.hardware_profile.minimums()
        } else {
            mode_floor.minimums()
        };
        for (name, declared, floor, cap, unit) in [
            (
                "hardware.cores",
                self.hardware.cores,
                floors.cores,
                MAX_DECLARED_CORES,
                "cores",
            ),
            (
                "hardware.ram_gib",
                self.hardware.ram_gib,
                floors.ram_gib,
                MAX_DECLARED_RAM_GIB,
                "GiB RAM",
            ),
            (
                "hardware.nvme_capacity_gb",
                self.hardware.nvme_capacity_gb,
                floors.nvme_capacity_gb,
                MAX_DECLARED_NVME_CAPACITY_GB,
                "GB NVMe capacity",
            ),
            (
                "hardware.nvme_write_mb_per_sec",
                self.hardware.nvme_write_mb_per_sec,
                floors.nvme_write_mb_per_sec,
                MAX_DECLARED_NVME_WRITE_MB_PER_SEC,
                "MB/s NVMe sustained write",
            ),
            (
                "hardware.bandwidth_mbit_per_sec",
                self.hardware.bandwidth_mbit_per_sec,
                floors.bandwidth_mbit_per_sec,
                MAX_DECLARED_BANDWIDTH_MBIT_PER_SEC,
                "Mbit/s bandwidth",
            ),
            (
                "hardware.disk_free_gb",
                self.hardware.disk_free_gb,
                floors.disk_free_gb,
                MAX_DECLARED_NVME_CAPACITY_GB,
                "GB free disk",
            ),
        ] {
            if declared > cap {
                push(
                    name,
                    CheckStatus::Fail,
                    format!(
                        "declared {declared} {unit} exceeds plausibility cap {cap} {unit}; fix the declaration, absurd values are not evidence"
                    ),
                );
            } else if declared == 0 {
                push(
                    name,
                    CheckStatus::Unknown,
                    format!(
                        "{name} unknown (0 declared); unknown never passes, floor is {floor} {unit}"
                    ),
                );
            } else if declared < floor {
                push(
                    name,
                    CheckStatus::Fail,
                    format!("declared {declared} {unit} is below floor {floor} {unit}"),
                );
            } else {
                push(
                    name,
                    CheckStatus::Pass,
                    format!(
                        "declared {declared} {unit} meets floor {floor} {unit} (declared, not measured)"
                    ),
                );
            }
        }
        // Declared shape must be internally consistent.
        if self.hardware.disk_free_gb > 0
            && self.hardware.nvme_capacity_gb > 0
            && self.hardware.disk_free_gb > self.hardware.nvme_capacity_gb
        {
            push(
                "hardware.consistency",
                CheckStatus::Fail,
                format!(
                    "declared free disk {} GB exceeds declared NVMe capacity {} GB",
                    self.hardware.disk_free_gb, self.hardware.nvme_capacity_gb
                ),
            );
        } else if self.hardware.disk_free_gb == 0 || self.hardware.nvme_capacity_gb == 0 {
            push(
                "hardware.consistency",
                CheckStatus::Unknown,
                "free disk / NVMe capacity unknown; consistency unproven".to_string(),
            );
        } else {
            push(
                "hardware.consistency",
                CheckStatus::Pass,
                "declared free disk does not exceed declared NVMe capacity".to_string(),
            );
        }
        // Numeric limits.
        for (name, value, limit) in [
            (
                "observer_ready_max_slot_lag",
                self.observer_ready_max_slot_lag,
                MAX_CONFIG_SLOT_LAG,
            ),
            (
                "min_shreds_per_sec",
                self.min_shreds_per_sec,
                MAX_CONFIG_RATE,
            ),
            ("min_replay_tps", self.min_replay_tps, MAX_CONFIG_RATE),
            (
                "max_health_sample_age_ms",
                self.max_health_sample_age_ms,
                MAX_HEALTH_SAMPLE_AGE_MS,
            ),
            (
                "shutdown_deadline_ms",
                self.shutdown_deadline_ms,
                MAX_SHUTDOWN_DEADLINE_MS,
            ),
        ] {
            if value > limit {
                push(
                    name,
                    CheckStatus::Fail,
                    format!("{value} exceeds bound {limit}"),
                );
            } else if value == 0
                && matches!(name, "max_health_sample_age_ms" | "shutdown_deadline_ms")
            {
                push(name, CheckStatus::Fail, "must be non-zero".to_string());
            } else if value == 0 && matches!(name, "min_shreds_per_sec" | "min_replay_tps") {
                // 0 is the example file's sentinel for "not
                // measured yet"; unknown thresholds never pass, so
                // copying the example cannot reach green health.
                push(
                    name,
                    CheckStatus::Unknown,
                    "0 = sentinel/not measured; set a real measured threshold (unknown never passes)"
                        .to_string(),
                );
            } else {
                push(name, CheckStatus::Pass, format!("{name} = {value}"));
            }
        }
        // Data dir: absolute, bounded, no parent traversal, not root.
        let data_dir_ok = !self.data_dir.is_empty()
            && self.data_dir.len() <= MAX_CONFIG_STRING_BYTES
            && self.data_dir.starts_with('/')
            && self.data_dir != "/"
            && !self.data_dir.ends_with('/')
            && !self
                .data_dir
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part == "." || part == "..")
            && ![
                "/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev", "/root", "/tmp",
                "/var/tmp",
            ]
            .iter()
            .any(|sys| self.data_dir == *sys || self.data_dir.starts_with(&format!("{sys}/")))
            && !self
                .data_dir
                .split('/')
                .any(|part| matches!(part, ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker"))
            && !self
                .data_dir
                .chars()
                .any(|c| c.is_control() || c.is_whitespace());
        push(
            "data_dir",
            if data_dir_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if data_dir_ok {
                format!(
                    "data_dir {} (existence/writability checked by doctor, not here)",
                    self.data_dir
                )
            } else {
                "data_dir must be a bounded absolute path, not /, no ./.. or empty components, not inside a system or shared-temp directory (/etc, /usr, /bin, /sbin, /boot, /proc, /sys, /dev, /root, /tmp, /var/tmp), and not inside a credential directory (.ssh/.gnupg/.aws/.kube/.docker)".to_string()
            },
        );
        // RPC URL: required off-local, credential-free, https or
        // loopback http only. This module never connects to it.
        match &self.rpc_url {
            None => {
                if self.cluster == ClusterTarget::Local {
                    push(
                        "rpc_url",
                        CheckStatus::Pass,
                        "no rpc_url (local dry-run)".to_string(),
                    );
                } else {
                    push(
                        "rpc_url",
                        CheckStatus::Unknown,
                        format!(
                            "rpc_url required for {} observer evidence; unknown endpoint never passes",
                            self.cluster
                        ),
                    );
                }
            }
            Some(url) => {
                // A known/other-cluster endpoint label (mainnet or
                // testnet host for a devnet config, etc.) is refused:
                // evidence gathered from another cluster must never
                // be filed under this cluster's name.
                let ok = url.len() <= MAX_CONFIG_STRING_BYTES
                    && rpc_url_ok(url)
                    && !rpc_cluster_mismatch(self.cluster, url);
                push(
                    "rpc_url",
                    if ok {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    },
                    if ok {
                        // Never echo the full URL: provider paths can
                        // carry an API key, and reports get logged.
                        format!(
                            "rpc_url {} (path redacted; read-only evidence label, not connected by config check)",
                            rpc_redacted(url)
                        )
                    } else {
                        "rpc_url must be https with a real host (or http only to exact loopback 127.0.0.1/localhost/[::1]), optional valid port, no credentials/query/fragment, and must not name a different cluster in host or path tokens (mainnet/testnet/devnet, incl. hyphenated provider spellings and solana.com suffix spoofs)".to_string()
                    },
                );
            }
        }

        let observer_dry_run_ready = self.mode == NodeMode::Observer
            && checks.iter().all(|check| check.status == CheckStatus::Pass);
        ConfigReport {
            checks,
            blockers,
            observer_dry_run_ready,
            validator_ready: false,
            label: OPERATOR_LABEL,
        }
    }
}

/// Outcome of one config/health check. `Unknown` never counts as a
/// pass; `Blocked` means a missing proof/capability, not a typo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckStatus {
    Pass,
    Fail,
    Blocked,
    Unknown,
}

impl CheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Blocked => "blocked",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One named check in a config or readiness report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationCheck {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

/// Config validation result. `observer_dry_run_ready` is the only
/// ready state this runtime can grant; `validator_ready` is always
/// `false` and `blockers` names exactly why when it matters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigReport {
    pub checks: Vec<ValidationCheck>,
    pub blockers: Vec<String>,
    pub observer_dry_run_ready: bool,
    pub validator_ready: bool,
    pub label: &'static str,
}

impl ConfigReport {
    pub fn failed_checks(&self) -> Vec<&ValidationCheck> {
        self.checks
            .iter()
            .filter(|check| check.status != CheckStatus::Pass)
            .collect()
    }
}

/// Config text parse refusal, with 1-based line number (`0` for
/// whole-input problems such as size).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigParseError {
    pub line: usize,
    pub detail: String,
}

impl fmt::Display for ConfigParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "config parse error: {}", self.detail)
        } else {
            write!(
                f,
                "config parse error at line {}: {}",
                self.line, self.detail
            )
        }
    }
}

impl std::error::Error for ConfigParseError {}

fn parse_error(line: usize, detail: impl Into<String>) -> ConfigParseError {
    ConfigParseError {
        line,
        detail: detail.into(),
    }
}

/// Strip a trailing `#` comment that is outside double quotes.
fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (index, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..index],
            _ => {}
        }
    }
    line
}

fn parse_config_string(raw: &str, line: usize, key: &str) -> Result<String, ConfigParseError> {
    let raw = raw.trim();
    let inner = raw
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or_else(|| parse_error(line, format!("{key} must be a double-quoted string")))?;
    if inner.len() > MAX_CONFIG_STRING_BYTES
        || inner
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return Err(parse_error(
            line,
            format!("{key} string is too long or contains control/quote/backslash characters"),
        ));
    }
    Ok(inner.to_string())
}

fn parse_config_u64(raw: &str, line: usize, key: &str) -> Result<u64, ConfigParseError> {
    let raw = raw.trim();
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(parse_error(
            line,
            format!("{key} must be a non-negative decimal integer"),
        ));
    }
    raw.parse::<u64>()
        .map_err(|_| parse_error(line, format!("{key} integer is out of range")))
}

fn parse_config_bool(raw: &str, line: usize, key: &str) -> Result<bool, ConfigParseError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(parse_error(line, format!("{key} must be true or false"))),
    }
}

/// Strict RPC URL shape: `https://host[:port][/path]` with a real
/// host, or `http://` only to exact loopback (`127.0.0.1`,
/// `localhost`, `[::1]`) — prefix lookalikes such as
/// `127.0.0.1.evil.example` are refused. No userinfo/query/fragment.
fn rpc_url_ok(url: &str) -> bool {
    if url.contains('@')
        || url.contains('?')
        || url.contains('#')
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return false;
    }
    let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((host, "")) => (host, None),
            Some((host, tail)) => match tail.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None => return false,
            },
            None => return false,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            _ if authority.contains(':') => return false,
            _ => (authority, None),
        }
    };
    if let Some(port) = port {
        match port.parse::<u32>() {
            Ok(1..=65_535) if port.bytes().all(|b| b.is_ascii_digit()) => {}
            _ => return false,
        }
    }
    let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
    if !https {
        return loopback;
    }
    if loopback || host == "::1" {
        return true;
    }
    // IP literals must be public; single-label names refused.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        // Inline (module is path-included by tests; keep standalone).
        return match ip {
            std::net::IpAddr::V4(v4) => {
                !(v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_documentation()
                    || v4.octets()[0] == 0
                    || v4.octets()[0] >= 240
                    || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
                    || (v4.octets()[0] == 198 && (18..=19).contains(&v4.octets()[1]))
                    || (v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 0))
            }
            std::net::IpAddr::V6(v6) => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || (v6.segments()[0] & 0xffc0) == 0xfec0
                    || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8)
                    // IPv4-mapped/compatible (::ffff:a.b.c.d, ::a.b.c.d)
                    // can smuggle a private/loopback IPv4 past the v4 rules.
                    || (v6.segments()[..5] == [0, 0, 0, 0, 0]
                        && matches!(v6.segments()[5], 0 | 0xffff))
                    // NAT64 (well-known + local-use), Teredo, benchmarking,
                    // ORCHIDv2, 6to4, and SRv6 SIDs embed or tunnel other
                    // addresses; none is a plain public RPC host.
                    || (v6.segments()[0] == 0x0064 && v6.segments()[1] == 0xff9b)
                    || v6.segments()[0] == 0x2001 && v6.segments()[1] == 0
                    || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0002)
                    || (v6.segments()[0] == 0x2001 && (v6.segments()[1] & 0xfff0) == 0x0020)
                    || v6.segments()[0] == 0x2002
                    || v6.segments()[0] == 0x5f00
                    || (v6.segments()[0] == 0x0100
                        && v6.segments()[1] == 0
                        && v6.segments()[2] == 0
                        && v6.segments()[3] == 0))
            }
        };
    }
    let host_lower = host.to_ascii_lowercase();
    // *.localhost resolves to loopback in common resolvers and
    // *.local is mDNS; neither is a remote public endpoint.
    if host_lower.ends_with(".localhost") || host_lower.ends_with(".local") {
        return false;
    }
    if !host.contains('.') {
        return false;
    }
    // Dotted all-numeric / hex labels that are not a valid IPv4
    // literal (127.1, 0177.0.0.1, 0x7f.0.0.1, 999.1.1.1, 1.2.3.4.5)
    // are resolver-dependent IP spellings, never DNS names here.
    // A valid IPv4 literal already returned above.
    if host.split('.').all(|label| {
        !label.is_empty()
            && (label.bytes().all(|b| b.is_ascii_digit())
                || label.strip_prefix("0x").is_some_and(|hex| {
                    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                }))
    }) {
        return false;
    }
    // DNS name: dot-separated labels of letters/digits/hyphen,
    // no empty label, no leading/trailing hyphen or dot.
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Scheme + lowercased host of an RPC URL, for cluster-label and
/// redaction checks. `None` for shapes [`rpc_url_ok`] also refuses.
fn rpc_scheme_host(url: &str) -> Option<(bool, String)> {
    let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else {
        let rest = url.strip_prefix("http://")?;
        (false, rest)
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host)
    };
    if host.is_empty() {
        return None;
    }
    Some((https, host.to_ascii_lowercase()))
}

/// True when the RPC host or path names a different cluster than
/// the config. Cluster names are matched as tokens split on
/// `.`/`-` in the host and `/`/`-`/`_`/`.` in the path, so
/// provider spellings such as `solana-mainnet.example.com`,
/// `mainnetbeta.example.com`, or `rpc.example.com/solana_testnet`
/// cannot slip a mainnet/testnet endpoint under a devnet config
/// (exact-label matching alone missed all three). A host that
/// embeds the official `solana.com` labels without ending in them
/// (`api.devnet.solana.com.evil.example`) is a suffix spoof and
/// always mismatches. Generic provider hosts/paths with no
/// cluster token are not mismatches; the genesis pin, not the
/// hostname, is the cluster-identity proof.
fn rpc_cluster_mismatch(cluster: ClusterTarget, url: &str) -> bool {
    let Some((_, host)) = rpc_scheme_host(url) else {
        return true;
    };
    let labels: Vec<&str> = host.split('.').collect();
    let embeds_official = labels
        .windows(2)
        .any(|pair| pair[0] == "solana" && pair[1] == "com");
    let ends_official = labels.len() >= 2
        && labels[labels.len() - 2] == "solana"
        && labels[labels.len() - 1] == "com";
    if embeds_official && !ends_official {
        return true;
    }
    let path = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .map_or("", |(_, path)| path);
    host.split(['.', '-'])
        .chain(path.split(['/', '-', '_', '.']))
        .any(|token| match token.to_ascii_lowercase().as_str() {
            "mainnet" | "mainnetbeta" => cluster != ClusterTarget::MainnetBeta,
            "testnet" => cluster != ClusterTarget::Testnet,
            "devnet" => cluster != ClusterTarget::Devnet,
            _ => false,
        })
}

/// `scheme://host` only, for reports: URL paths can carry provider
/// API keys and must never be echoed into logs or gate reports.
fn rpc_redacted(url: &str) -> String {
    match rpc_scheme_host(url) {
        Some((true, host)) => format!("https://{host}/<redacted>"),
        Some((false, host)) => format!("http://{host}/<redacted>"),
        None => "<unparseable rpc_url redacted>".to_string(),
    }
}

/// True only for a remote https RPC endpoint: loopback/localhost/
/// mDNS endpoints may be a local proxy for config purposes, but
/// they are not devnet evidence and never pass the devnet gate.
fn rpc_is_remote_https(url: &str) -> bool {
    match rpc_scheme_host(url) {
        Some((true, host)) => {
            !matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1")
                && !host.ends_with(".localhost")
                && !host.ends_with(".local")
                && rpc_url_ok(url)
        }
        _ => false,
    }
}

/// Parse the strict TOML subset used by `docs/validator.toml.example`:
/// `[node]`/`[hardware]`/`[limits]`/`[paths]`/`[safety]` sections,
/// `key = value` lines, `#` comments, quoted strings, decimal
/// integers, booleans. Unknown sections/keys, duplicates, and any
/// secret-shaped key (keypair, private key, seed, mnemonic, token,
/// password, vote account, stake) are refusals. Starting point is
/// [`ValidatorNodeConfig::default_observer_dry_run`], so an omitted
/// key keeps its safe default and omitted hardware stays unknown.
pub fn parse_validator_config(text: &str) -> Result<ValidatorNodeConfig, ConfigParseError> {
    if text.len() > MAX_CONFIG_TEXT_BYTES {
        return Err(parse_error(0, "config text exceeds size bound"));
    }
    // No control characters anywhere (comments included): config
    // text and the keys/values echoed in parse errors flow into
    // operator reports, where ESC/NUL/BEL would be terminal-escape
    // log injection. Mirrors the systemd-unit parser. Tab and
    // CR/LF line endings stay legal.
    if text
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t' | '\r'))
    {
        return Err(parse_error(0, "config text contains control characters"));
    }
    let mut config = ValidatorNodeConfig::default_observer_dry_run();
    let mut section = "";
    let mut seen: Vec<String> = Vec::new();
    let mut seen_sections: Vec<&str> = Vec::new();
    let mut line_count = 0usize;
    for (index, raw_line) in text.lines().enumerate() {
        line_count += 1;
        if line_count > MAX_CONFIG_LINES {
            return Err(parse_error(0, "config exceeds line bound"));
        }
        let line_no = index + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            section = match name.trim() {
                "node" => "node",
                "hardware" => "hardware",
                "limits" => "limits",
                "paths" => "paths",
                "safety" => "safety",
                other => {
                    return Err(parse_error(line_no, format!("unknown section [{other}]")));
                }
            };
            if seen_sections.contains(&section) {
                return Err(parse_error(
                    line_no,
                    format!("duplicate section [{section}]"),
                ));
            }
            seen_sections.push(section);
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| parse_error(line_no, "expected key = value"))?;
        let key = key.trim();
        let value = value.trim();
        if section.is_empty() {
            return Err(parse_error(
                line_no,
                format!("key {key} appears before any [section]"),
            ));
        }
        let lowered = key.to_ascii_lowercase();
        if [
            "private",
            "secret",
            "mnemonic",
            "seed",
            "keypair",
            "password",
            "token",
            "vote_account",
            "identity",
            "stake",
            "api_key",
            "credential",
            "wallet",
            "auth",
            "key",
        ]
        .iter()
        .any(|needle| lowered.contains(needle))
        {
            return Err(parse_error(
                line_no,
                format!(
                    "key {key} refused: no keys, vote accounts, stake, or secrets in config; \
                     never paste key material into config or chat"
                ),
            ));
        }
        let qualified = format!("{section}.{key}");
        if seen.contains(&qualified) {
            return Err(parse_error(line_no, format!("duplicate key {qualified}")));
        }
        seen.push(qualified.clone());
        match qualified.as_str() {
            "node.mode" => {
                let value = parse_config_string(value, line_no, key)?;
                config.mode = NodeMode::parse(&value).ok_or_else(|| {
                    parse_error(
                        line_no,
                        format!("unknown mode {value:?}; use observer or validator"),
                    )
                })?;
            }
            "node.cluster" => {
                let value = parse_config_string(value, line_no, key)?;
                config.cluster = ClusterTarget::parse(&value).ok_or_else(|| {
                    parse_error(
                        line_no,
                        format!(
                            "unknown cluster {value:?}; use local, devnet, testnet, or mainnet-beta"
                        ),
                    )
                })?;
            }
            "node.hardware_profile" => {
                let value = parse_config_string(value, line_no, key)?;
                config.hardware_profile = HardwareProfileKind::parse(&value).ok_or_else(|| {
                    parse_error(
                        line_no,
                        format!(
                            "unknown hardware_profile {value:?}; use small, full, or validator"
                        ),
                    )
                })?;
            }
            "node.rpc_url" => config.rpc_url = Some(parse_config_string(value, line_no, key)?),
            "hardware.cores" => config.hardware.cores = parse_config_u64(value, line_no, key)?,
            "hardware.ram_gib" => config.hardware.ram_gib = parse_config_u64(value, line_no, key)?,
            "hardware.nvme_capacity_gb" => {
                config.hardware.nvme_capacity_gb = parse_config_u64(value, line_no, key)?
            }
            "hardware.nvme_write_mb_per_sec" => {
                config.hardware.nvme_write_mb_per_sec = parse_config_u64(value, line_no, key)?
            }
            "hardware.bandwidth_mbit_per_sec" => {
                config.hardware.bandwidth_mbit_per_sec = parse_config_u64(value, line_no, key)?
            }
            "hardware.disk_free_gb" => {
                config.hardware.disk_free_gb = parse_config_u64(value, line_no, key)?
            }
            "limits.observer_ready_max_slot_lag" => {
                config.observer_ready_max_slot_lag = parse_config_u64(value, line_no, key)?
            }
            "limits.min_shreds_per_sec" => {
                config.min_shreds_per_sec = parse_config_u64(value, line_no, key)?
            }
            "limits.min_replay_tps" => {
                config.min_replay_tps = parse_config_u64(value, line_no, key)?
            }
            "limits.max_health_sample_age_ms" => {
                config.max_health_sample_age_ms = parse_config_u64(value, line_no, key)?
            }
            "limits.shutdown_deadline_ms" => {
                config.shutdown_deadline_ms = parse_config_u64(value, line_no, key)?
            }
            "paths.data_dir" => config.data_dir = parse_config_string(value, line_no, key)?,
            "safety.join_cluster" => config.join_cluster = parse_config_bool(value, line_no, key)?,
            "safety.enable_voting" => {
                config.enable_voting = parse_config_bool(value, line_no, key)?
            }
            "safety.enable_leader_production" => {
                config.enable_leader_production = parse_config_bool(value, line_no, key)?
            }
            _ => return Err(parse_error(line_no, format!("unknown key {qualified}"))),
        }
    }
    Ok(config)
}

/// Overall health derived from readiness checks. `Healthy` requires
/// observer-ready plus fresh, in-budget resource samples; it never
/// means validator-ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HealthStatus {
    Healthy,
    Degraded,
    NotReady,
    Halted,
}

impl HealthStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::NotReady => "not-ready",
            Self::Halted => "halted",
        }
    }
}

impl fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Liveness/readiness report. `live` means not halted (process may
/// answer probes); `observer_ready` means every observer gate below
/// passed on fresh evidence; `validator_ready` is always `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessReport {
    pub status: HealthStatus,
    pub live: bool,
    pub observer_ready: bool,
    pub validator_ready: bool,
    pub state: RuntimeState,
    pub checks: Vec<ValidationCheck>,
    pub label: &'static str,
}

/// Evaluate liveness/readiness from a metrics snapshot, the operator
/// config thresholds, and the age of the newest resource sample
/// (`None` = no sample, or a sample timestamp ahead of `now`).
/// Unknown evidence is never ready. Pure and deterministic.
pub fn evaluate_readiness(
    metrics: &RuntimeMetrics,
    config: &ValidatorNodeConfig,
    resource_sample_age_ms: Option<u64>,
) -> ReadinessReport {
    let mut checks: Vec<ValidationCheck> = Vec::new();
    let mut push = |name: &'static str, status: CheckStatus, detail: String| {
        checks.push(ValidationCheck {
            name,
            status,
            detail,
        });
    };
    // Readiness never blesses an unsafe config: validator mode,
    // mainnet, participation switches, or out-of-bound thresholds
    // cannot become observer-ready by presenting good metrics.
    let config_safe = config.validate().observer_dry_run_ready
        && config.mode == NodeMode::Observer
        && config.cluster != ClusterTarget::MainnetBeta
        && !config.join_cluster
        && !config.enable_voting
        && !config.enable_leader_production
        && config.observer_ready_max_slot_lag <= MAX_CONFIG_SLOT_LAG
        && config.min_shreds_per_sec <= MAX_CONFIG_RATE
        && config.min_replay_tps <= MAX_CONFIG_RATE
        && (1..=MAX_HEALTH_SAMPLE_AGE_MS).contains(&config.max_health_sample_age_ms)
        && (1..=MAX_SHUTDOWN_DEADLINE_MS).contains(&config.shutdown_deadline_ms);
    push(
        "config_safety",
        if config_safe {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        if config_safe {
            "observer mode, non-mainnet, participation switches off, thresholds in bounds"
                .to_string()
        } else {
            "config is validator/mainnet/participation-enabled or thresholds out of bounds; readiness refused".to_string()
        },
    );
    // A caller-supplied snapshot must be internally consistent and
    // must never claim participation: forged/inconsistent metrics
    // are degraded evidence, never readiness.
    let state_ready_early = matches!(
        metrics.state,
        RuntimeState::ObserverReady | RuntimeState::ValidatorReadyGatePassed
    );
    let lag_consistent = match (
        metrics.observed_tip_slot,
        metrics.local_slot,
        metrics.slot_lag,
    ) {
        (Some(tip), Some(local), Some(lag)) => tip >= local && lag == tip - local,
        (None, None, None) => true,
        (Some(_), None, None) | (None, Some(_), None) => !state_ready_early,
        _ => false,
    };
    // A real runtime rate is exactly rate_per_sec(total, window):
    // a missing rate with a nonzero total/window, or any other
    // value, is forged/inconsistent evidence.
    let rate_consistent =
        |rate: Option<u64>, total: u64, window_ms: u64| rate == rate_per_sec(total, window_ms);
    let metrics_consistent = !metrics.joined_cluster
        && !metrics.casts_votes
        && metrics.root_matches <= metrics.root_checks
        && (metrics.root_checks > 0 || metrics.last_root_matched.is_none())
        && metrics.root_match_permille.is_none_or(|value| {
            value <= 1_000 && permille(metrics.root_matches, metrics.root_checks) == Some(value)
        })
        && metrics.total_shreds <= MAX_TOTAL_SHREDS
        && metrics.total_blocks_reconstructed <= MAX_TOTAL_SHREDS
        && metrics.total_entries_reconstructed <= MAX_TOTAL_TXS
        && metrics.total_txs_executed <= MAX_TOTAL_TXS
        && metrics.observed_votes <= MAX_TOTAL_TXS
        && metrics.shred_window_ms <= MAX_BATCHES * MAX_WINDOW_MS
        && metrics.replay_window_ms <= MAX_BATCHES * MAX_WINDOW_MS
        // One root check per replay batch, lifetime included.
        && metrics.root_checks <= metrics.replay_batches
        && metrics.duplicate_shreds <= metrics.total_shreds
        && metrics.coding_shreds <= metrics.total_shreds
        && metrics.total_txs_failed <= metrics.total_txs_executed
        && metrics.local_slot.is_none_or(|slot| slot <= MAX_SLOT)
        && metrics
            .observed_tip_slot
            .is_none_or(|slot| slot <= MAX_SLOT)
        && lag_consistent
        && rate_consistent(
            metrics.shreds_per_sec,
            metrics.total_shreds,
            metrics.shred_window_ms,
        )
        && rate_consistent(
            metrics.replay_tps,
            metrics.total_txs_executed,
            metrics.replay_window_ms,
        )
        && metrics.ram_used_permille.is_none_or(|value| value <= 1_000)
        && metrics
            .ram_total_bytes_latest
            .is_none_or(|total| total > 0 && total <= MAX_RAM_BYTES)
        && match (
            metrics.ram_used_bytes_latest,
            metrics.ram_total_bytes_latest,
        ) {
            (Some(used), Some(total)) => {
                used <= total
                    // A stated permille must be the permille of the
                    // stated bytes, not a smaller invented number.
                    && metrics
                        .ram_used_permille
                        .is_none_or(|value| permille(used, total) == Some(value))
            }
            _ => true,
        }
        // Last-check flag must not contradict the counts.
        && !(metrics.root_checks > 0
            && metrics.root_matches == metrics.root_checks
            && metrics.last_root_matched == Some(false))
        && !(metrics.root_checks > 0
            && metrics.root_matches == 0
            && metrics.last_root_matched == Some(true))
        && metrics
            .cpu_permille_latest
            .is_none_or(|cpu| cpu <= MAX_CPU_PERMILLE)
        && metrics
            .cpu_permille_peak
            .is_none_or(|cpu| cpu <= MAX_CPU_PERMILLE)
        && match (metrics.cpu_permille_latest, metrics.cpu_permille_peak) {
            (Some(latest), Some(peak)) => peak >= latest,
            _ => true,
        }
        && match (metrics.ram_used_bytes_latest, metrics.ram_used_bytes_peak) {
            (Some(latest), Some(peak)) => peak >= latest,
            _ => true,
        }
        && (!state_ready_early
            || (metrics.shred_batches > 0
                && metrics.replay_batches > 0
                && metrics.total_shreds > 0
                && metrics.total_blocks_reconstructed > 0
                && metrics.total_entries_reconstructed > 0
                && metrics.root_checks > 0
                && metrics.local_slot.is_some()
                && metrics.observed_tip_slot.is_some()
                && metrics.slot_lag.is_some()));
    push(
        "metrics_consistency",
        if metrics_consistent {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        if metrics_consistent {
            "metrics internally consistent; joined/casts_votes false".to_string()
        } else {
            "metrics inconsistent or claim joined/voting; snapshot refused as readiness evidence"
                .to_string()
        },
    );
    let halted = metrics.state == RuntimeState::Halted;
    push(
        "liveness",
        if halted {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        },
        if halted {
            "halted: liveness probe must fail; reset is an operator decision".to_string()
        } else {
            format!("live in state {}", metrics.state)
        },
    );
    let state_ready = matches!(
        metrics.state,
        RuntimeState::ObserverReady | RuntimeState::ValidatorReadyGatePassed
    );
    push(
        "observer_state",
        if state_ready {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        if state_ready {
            format!(
                "state {} (observer-ready only, not joined/voting)",
                metrics.state
            )
        } else {
            format!(
                "state {} has not completed the observer pipeline",
                metrics.state
            )
        },
    );
    // Root agreement: unknown is not agreement, mismatch is degraded.
    // Cumulative counts keep historical mismatches. A node that
    // recovered (re-replayed the cycle with matched roots) and
    // reached observer-ready is not degraded forever; the pipeline
    // itself only reaches that state on a fully matched cycle, and
    // the last root check must be a match.
    let root_ok = metrics.root_checks > 0
        && metrics.root_matches <= metrics.root_checks
        && (metrics.root_matches == metrics.root_checks
            || (state_ready && metrics.last_root_matched == Some(true)));
    if metrics.root_checks == 0 {
        push(
            "root_agreement",
            CheckStatus::Unknown,
            "no root checks yet; unknown is never agreement".to_string(),
        );
    } else if root_ok {
        push(
            "root_agreement",
            CheckStatus::Pass,
            format!(
                "{}/{} cumulative root checks matched (current cycle matched)",
                metrics.root_matches, metrics.root_checks
            ),
        );
    } else {
        push(
            "root_agreement",
            CheckStatus::Fail,
            format!(
                "root mismatch: {}/{} matched; do not trust this node, investigate before reset",
                metrics.root_matches, metrics.root_checks
            ),
        );
    }
    let lag_ok = match metrics.slot_lag {
        Some(lag) if lag <= config.observer_ready_max_slot_lag => {
            push(
                "slot_lag",
                CheckStatus::Pass,
                format!(
                    "slot lag {lag} within bound {}",
                    config.observer_ready_max_slot_lag
                ),
            );
            true
        }
        Some(lag) => {
            push(
                "slot_lag",
                CheckStatus::Fail,
                format!(
                    "slot lag {lag} exceeds bound {}",
                    config.observer_ready_max_slot_lag
                ),
            );
            false
        }
        None => {
            push(
                "slot_lag",
                CheckStatus::Unknown,
                "slot lag unknown (no tip/local slot)".to_string(),
            );
            false
        }
    };
    let mut rates_ok = true;
    // Duplicate shreds must not inflate the readiness rate: use the
    // non-duplicate rate, matching the observer-ready pipeline gate.
    let effective_shreds_per_sec = rate_per_sec(
        metrics
            .total_shreds
            .saturating_sub(metrics.duplicate_shreds),
        metrics.shred_window_ms,
    );
    for (name, rate, minimum) in [
        (
            "shreds_per_sec",
            effective_shreds_per_sec,
            config.min_shreds_per_sec,
        ),
        ("replay_tps", metrics.replay_tps, config.min_replay_tps),
    ] {
        if minimum == 0 {
            push(
                name,
                CheckStatus::Pass,
                format!("{name}: no configured minimum"),
            );
        } else {
            match rate {
                Some(rate) if rate >= minimum => push(
                    name,
                    CheckStatus::Pass,
                    format!("{name} {rate} >= minimum {minimum}"),
                ),
                Some(rate) => {
                    rates_ok = false;
                    push(
                        name,
                        CheckStatus::Fail,
                        format!("{name} {rate} < minimum {minimum}"),
                    );
                }
                None => {
                    rates_ok = false;
                    push(
                        name,
                        CheckStatus::Unknown,
                        format!("{name} unknown; minimum {minimum} unproven"),
                    );
                }
            }
        }
    }
    let sample_fresh = match resource_sample_age_ms {
        Some(age) if age <= config.max_health_sample_age_ms => {
            push(
                "resource_sample_age",
                CheckStatus::Pass,
                format!(
                    "newest resource sample {age}ms old, limit {}ms",
                    config.max_health_sample_age_ms
                ),
            );
            true
        }
        Some(age) => {
            push(
                "resource_sample_age",
                CheckStatus::Fail,
                format!(
                    "newest resource sample {age}ms old exceeds limit {}ms; stale health is not health",
                    config.max_health_sample_age_ms
                ),
            );
            false
        }
        None => {
            push(
                "resource_sample_age",
                CheckStatus::Unknown,
                "no resource sample (or sample clock ahead of now); freshness unknown".to_string(),
            );
            false
        }
    };
    // Resource headroom affects Healthy vs Degraded, not observer
    // readiness itself: a ready observer under memory pressure is
    // degraded and must be paged on, not silently called healthy.
    let mut resources_ok = true;
    match metrics.ram_used_permille {
        Some(permille) if permille <= RAM_DEGRADED_PERMILLE => push(
            "ram_headroom",
            CheckStatus::Pass,
            format!("RAM use {permille} permille within {RAM_DEGRADED_PERMILLE}"),
        ),
        Some(permille) => {
            resources_ok = false;
            push(
                "ram_headroom",
                CheckStatus::Fail,
                format!("RAM use {permille} permille exceeds {RAM_DEGRADED_PERMILLE}; degraded"),
            );
        }
        None => {
            resources_ok = false;
            push(
                "ram_headroom",
                CheckStatus::Unknown,
                "RAM use unknown".to_string(),
            );
        }
    }
    match metrics.cpu_permille_latest {
        Some(cpu) => {
            let capacity = config.hardware.cores.saturating_mul(1_000);
            if capacity == 0 {
                resources_ok = false;
                push(
                    "cpu_headroom",
                    CheckStatus::Unknown,
                    "declared cores unknown (0); CPU headroom unproven".to_string(),
                );
            } else if cpu > capacity {
                resources_ok = false;
                push(
                    "cpu_headroom",
                    CheckStatus::Fail,
                    format!("CPU {cpu} permille exceeds declared capacity {capacity} permille"),
                );
            } else if cpu.saturating_mul(1_000) > capacity.saturating_mul(RAM_DEGRADED_PERMILLE) {
                resources_ok = false;
                push(
                    "cpu_headroom",
                    CheckStatus::Fail,
                    format!(
                        "CPU {cpu} permille exceeds {RAM_DEGRADED_PERMILLE} permille of declared capacity {capacity}; degraded"
                    ),
                );
            } else {
                push(
                    "cpu_headroom",
                    CheckStatus::Pass,
                    format!("CPU {cpu} permille of one core"),
                );
            }
        }
        None => {
            resources_ok = false;
            push(
                "cpu_headroom",
                CheckStatus::Unknown,
                "CPU use unknown".to_string(),
            );
        }
    }

    let observer_ready = config_safe
        && metrics_consistent
        && !halted
        && state_ready
        && root_ok
        && lag_ok
        && rates_ok
        && sample_fresh;
    let status = if halted {
        HealthStatus::Halted
    } else if observer_ready && resources_ok {
        HealthStatus::Healthy
    } else if observer_ready || !metrics_consistent || (metrics.root_checks > 0 && !root_ok) {
        HealthStatus::Degraded
    } else {
        HealthStatus::NotReady
    };
    ReadinessReport {
        status,
        live: !halted,
        observer_ready,
        validator_ready: false,
        state: metrics.state,
        checks,
        label: OPERATOR_LABEL,
    }
}

impl ValidatorRuntime {
    /// Readiness at caller-supplied `now_ms`, using the age of the
    /// newest resource sample. A sample timestamp ahead of `now_ms`
    /// is reported as unknown freshness, never as fresh.
    pub fn readiness(&self, config: &ValidatorNodeConfig, now_ms: u64) -> ReadinessReport {
        let age = self
            .last_resource_sample_ms
            .and_then(|sample_ms| now_ms.checked_sub(sample_ms));
        let mut report = evaluate_readiness(&self.metrics(), config, age);
        if let Some(last_ms) = self.last_input_ms
            && now_ms < last_ms
        {
            // Evaluating "before" the newest evidence is time
            // travel: a fresh-looking sample age must not bless a
            // state that, at now_ms, had not happened yet.
            report.checks.push(ValidationCheck {
                name: "evaluation_time",
                status: CheckStatus::Fail,
                detail: format!(
                    "now_ms {now_ms} is before newest runtime input {last_ms}ms; readiness refused"
                ),
            });
            report.observer_ready = false;
            if report.status == HealthStatus::Healthy {
                report.status = HealthStatus::Degraded;
            }
        }
        if let Some(shutdown) = &self.shutdown
            && shutdown.phase() != ShutdownPhase::Running
        {
            // Readiness probes must fail from the first shutdown
            // request; liveness fails once stopped/forced-stop.
            let phase = shutdown.phase();
            report.checks.push(ValidationCheck {
                name: "shutdown",
                status: CheckStatus::Fail,
                detail: format!("shutdown phase {phase}; readiness refused, new work not accepted"),
            });
            report.observer_ready = false;
            if matches!(phase, ShutdownPhase::Stopped | ShutdownPhase::ForcedStop) {
                report.live = false;
                if report.status != HealthStatus::Halted {
                    report.status = HealthStatus::NotReady;
                }
            } else if report.status == HealthStatus::Healthy {
                report.status = HealthStatus::Degraded;
            }
        }
        report
    }

    /// Request graceful shutdown through this runtime. From this
    /// point pipeline/sample/gate work and reset are refused with
    /// [`RuntimeError::ShutdownInProgress`] until shutdown stops;
    /// readiness fails immediately. Repeat requests are idempotent
    /// only with the same deadline (a second signal cannot extend
    /// or shrink the budget) and inside the budget.
    pub fn request_shutdown(
        &mut self,
        deadline_ms: u64,
        at_ms: u64,
    ) -> Result<ShutdownReport, ShutdownError> {
        if let Some(previous_ms) = self.last_input_ms
            && at_ms < previous_ms
        {
            return Err(ShutdownError::TimestampRegression {
                previous_ms,
                got_ms: at_ms,
            });
        }
        match &mut self.shutdown {
            None => {
                let mut coordinator = ShutdownCoordinator::new(deadline_ms)?;
                let report = coordinator.request(at_ms)?;
                self.shutdown = Some(coordinator);
                self.last_input_ms = Some(at_ms);
                Ok(report)
            }
            Some(coordinator) => {
                if coordinator.deadline_ms != deadline_ms {
                    return Err(ShutdownError::InvalidDeadline { deadline_ms });
                }
                let report = coordinator.request(at_ms)?;
                self.last_input_ms = Some(at_ms);
                Ok(report)
            }
        }
    }

    /// Record completion of the next shutdown step (ordered; see
    /// [`ShutdownStep::ALL`]). Refused if shutdown was never
    /// requested through this runtime.
    pub fn complete_shutdown_step(
        &mut self,
        step: ShutdownStep,
        at_ms: u64,
    ) -> Result<ShutdownReport, ShutdownError> {
        let Some(coordinator) = &mut self.shutdown else {
            return Err(ShutdownError::NotRequested);
        };
        let report = coordinator.complete_step(step, at_ms);
        if report.is_ok() || matches!(report, Err(ShutdownError::DeadlineExceeded { .. })) {
            self.last_input_ms = Some(at_ms);
        }
        report
    }

    /// Deadline watchdog for shutdown requested through this runtime.
    pub fn check_shutdown_deadline(&mut self, at_ms: u64) -> Result<ShutdownReport, ShutdownError> {
        let Some(coordinator) = &mut self.shutdown else {
            return Err(ShutdownError::NotRequested);
        };
        let report = coordinator.check_deadline(at_ms)?;
        self.last_input_ms = Some(at_ms);
        Ok(report)
    }

    /// Timestamp of the newest resource sample, if any.
    pub fn last_resource_sample_ms(&self) -> Option<u64> {
        self.last_resource_sample_ms
    }
}

/// Graceful-shutdown phase. There is no vote-flush phase: this
/// runtime never casts votes, so shutdown has nothing to withdraw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShutdownPhase {
    Running,
    Draining,
    Checkpointing,
    Stopped,
    ForcedStop,
}

impl ShutdownPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Draining => "draining",
            Self::Checkpointing => "checkpointing",
            Self::Stopped => "stopped",
            Self::ForcedStop => "forced-stop",
        }
    }
}

impl fmt::Display for ShutdownPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ordered shutdown steps. Steps must complete in this order;
/// skipping journal flush or checkpoint is a typed refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShutdownStep {
    StopIngest,
    FinishInFlightReplay,
    FlushJournal,
    WriteCheckpoint,
    ReleaseResources,
}

impl ShutdownStep {
    pub const ALL: [ShutdownStep; 5] = [
        Self::StopIngest,
        Self::FinishInFlightReplay,
        Self::FlushJournal,
        Self::WriteCheckpoint,
        Self::ReleaseResources,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StopIngest => "stop-ingest",
            Self::FinishInFlightReplay => "finish-in-flight-replay",
            Self::FlushJournal => "flush-journal",
            Self::WriteCheckpoint => "write-checkpoint",
            Self::ReleaseResources => "release-resources",
        }
    }
}

impl fmt::Display for ShutdownStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Shutdown model refusals. `DeadlineExceeded` also moves the
/// coordinator to `forced-stop` with incomplete steps named in the
/// report; a forced stop is never reported as graceful.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShutdownError {
    InvalidDeadline {
        deadline_ms: u64,
    },
    TimestampRegression {
        previous_ms: u64,
        got_ms: u64,
    },
    NotRequested,
    AlreadyStopped,
    OutOfOrderStep {
        expected: ShutdownStep,
        got: ShutdownStep,
    },
    DeadlineExceeded {
        deadline_at_ms: u64,
        at_ms: u64,
    },
}

impl fmt::Display for ShutdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidDeadline { deadline_ms } => write!(
                f,
                "shutdown deadline {deadline_ms}ms must be within 1..={MAX_SHUTDOWN_DEADLINE_MS}"
            ),
            Self::TimestampRegression {
                previous_ms,
                got_ms,
            } => {
                write!(
                    f,
                    "shutdown timestamp regressed from {previous_ms}ms to {got_ms}ms"
                )
            }
            Self::NotRequested => write!(f, "shutdown step before shutdown was requested"),
            Self::AlreadyStopped => write!(f, "shutdown already stopped"),
            Self::OutOfOrderStep { expected, got } => {
                write!(
                    f,
                    "shutdown step out of order: expected {expected}, got {got}"
                )
            }
            Self::DeadlineExceeded {
                deadline_at_ms,
                at_ms,
            } => write!(
                f,
                "shutdown deadline {deadline_at_ms}ms exceeded at {at_ms}ms; forced stop, not graceful"
            ),
        }
    }
}

impl std::error::Error for ShutdownError {}

/// Shutdown progress snapshot for operator logs/probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    pub phase: ShutdownPhase,
    pub completed_steps: Vec<ShutdownStep>,
    pub incomplete_steps: Vec<ShutdownStep>,
    pub requested_at_ms: Option<u64>,
    pub deadline_at_ms: Option<u64>,
    pub accepts_new_work: bool,
    pub graceful: bool,
    pub label: &'static str,
}

/// Deterministic graceful-shutdown coordinator (model only: it
/// performs no I/O; the embedding process executes each step and
/// reports completion). Requesting shutdown twice is idempotent
/// and keeps the original deadline, so a second signal cannot
/// extend the budget. New work is refused from `draining` onward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownCoordinator {
    deadline_ms: u64,
    phase: ShutdownPhase,
    requested_at_ms: Option<u64>,
    last_input_ms: Option<u64>,
    completed: Vec<ShutdownStep>,
}

impl ShutdownCoordinator {
    pub fn new(deadline_ms: u64) -> Result<Self, ShutdownError> {
        if deadline_ms == 0 || deadline_ms > MAX_SHUTDOWN_DEADLINE_MS {
            return Err(ShutdownError::InvalidDeadline { deadline_ms });
        }
        Ok(Self {
            deadline_ms,
            phase: ShutdownPhase::Running,
            requested_at_ms: None,
            last_input_ms: None,
            completed: Vec::new(),
        })
    }

    pub fn phase(&self) -> ShutdownPhase {
        self.phase
    }

    /// True only while running. From the first shutdown request the
    /// node must refuse new ingest/replay work.
    pub fn accepts_new_work(&self) -> bool {
        self.phase == ShutdownPhase::Running
    }

    fn check_timestamp(&self, at_ms: u64) -> Result<(), ShutdownError> {
        if let Some(previous_ms) = self.last_input_ms
            && at_ms < previous_ms
        {
            return Err(ShutdownError::TimestampRegression {
                previous_ms,
                got_ms: at_ms,
            });
        }
        Ok(())
    }

    fn deadline_at_ms(&self) -> Option<u64> {
        self.requested_at_ms
            .map(|requested| requested.saturating_add(self.deadline_ms))
    }

    /// Begin shutdown (`running -> draining`). Idempotent: repeat
    /// requests keep the original request time and deadline.
    pub fn request(&mut self, at_ms: u64) -> Result<ShutdownReport, ShutdownError> {
        self.check_timestamp(at_ms)?;
        match self.phase {
            ShutdownPhase::Stopped | ShutdownPhase::ForcedStop => {
                return Err(ShutdownError::AlreadyStopped);
            }
            ShutdownPhase::Running => {
                self.phase = ShutdownPhase::Draining;
                self.requested_at_ms = Some(at_ms);
            }
            ShutdownPhase::Draining | ShutdownPhase::Checkpointing => {
                // Repeat signal is idempotent only inside the budget;
                // after the deadline it forces the stop, like any
                // other late shutdown activity.
                if let Some(deadline_at_ms) = self.deadline_at_ms()
                    && at_ms > deadline_at_ms
                {
                    self.phase = ShutdownPhase::ForcedStop;
                    self.last_input_ms = Some(at_ms);
                    return Err(ShutdownError::DeadlineExceeded {
                        deadline_at_ms,
                        at_ms,
                    });
                }
            }
        }
        self.last_input_ms = Some(at_ms);
        Ok(self.report())
    }

    /// Record completion of the next expected step. Completing
    /// `finish-in-flight-replay` moves to `checkpointing`;
    /// completing `release-resources` moves to `stopped`. A step
    /// reported after the deadline forces a stop instead and is
    /// not counted as completed.
    pub fn complete_step(
        &mut self,
        step: ShutdownStep,
        at_ms: u64,
    ) -> Result<ShutdownReport, ShutdownError> {
        self.check_timestamp(at_ms)?;
        match self.phase {
            ShutdownPhase::Running => return Err(ShutdownError::NotRequested),
            ShutdownPhase::Stopped | ShutdownPhase::ForcedStop => {
                return Err(ShutdownError::AlreadyStopped);
            }
            ShutdownPhase::Draining | ShutdownPhase::Checkpointing => {}
        }
        if let Some(deadline_at_ms) = self.deadline_at_ms()
            && at_ms > deadline_at_ms
        {
            self.phase = ShutdownPhase::ForcedStop;
            self.last_input_ms = Some(at_ms);
            return Err(ShutdownError::DeadlineExceeded {
                deadline_at_ms,
                at_ms,
            });
        }
        let expected = ShutdownStep::ALL[self.completed.len()];
        if step != expected {
            return Err(ShutdownError::OutOfOrderStep {
                expected,
                got: step,
            });
        }
        self.completed.push(step);
        self.phase = match step {
            ShutdownStep::StopIngest => ShutdownPhase::Draining,
            ShutdownStep::FinishInFlightReplay
            | ShutdownStep::FlushJournal
            | ShutdownStep::WriteCheckpoint => ShutdownPhase::Checkpointing,
            ShutdownStep::ReleaseResources => ShutdownPhase::Stopped,
        };
        self.last_input_ms = Some(at_ms);
        Ok(self.report())
    }

    /// Deadline watchdog for a timer loop: if the deadline has
    /// passed and shutdown has not finished, force the stop and
    /// name the incomplete steps in the returned report.
    pub fn check_deadline(&mut self, at_ms: u64) -> Result<ShutdownReport, ShutdownError> {
        self.check_timestamp(at_ms)?;
        self.last_input_ms = Some(at_ms);
        if matches!(
            self.phase,
            ShutdownPhase::Draining | ShutdownPhase::Checkpointing
        ) && let Some(deadline_at_ms) = self.deadline_at_ms()
            && at_ms > deadline_at_ms
        {
            self.phase = ShutdownPhase::ForcedStop;
        }
        Ok(self.report())
    }

    pub fn report(&self) -> ShutdownReport {
        ShutdownReport {
            phase: self.phase,
            completed_steps: self.completed.clone(),
            incomplete_steps: ShutdownStep::ALL[self.completed.len()..].to_vec(),
            requested_at_ms: self.requested_at_ms,
            deadline_at_ms: self.deadline_at_ms(),
            accepts_new_work: self.accepts_new_work(),
            graceful: self.phase == ShutdownPhase::Stopped,
            label: OPERATOR_LABEL,
        }
    }
}

/// Label for the exact devnet observer gate below.
pub const DEVNET_OBSERVER_LABEL: &str = "devnet observer gate only: config, \
    pinned genesis, fresh healthy observer evidence; not joined, not voting, \
    not a validator, no mainnet claim";

/// Exact devnet observer-ready gate report. `devnet_observer_ready`
/// is true only when every check passes; `validator_ready`,
/// `joined_cluster`, and `casts_votes` are always `false`, and
/// `participation_blockers` always names why participation is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevnetObserverGateReport {
    pub checks: Vec<ValidationCheck>,
    pub config: ConfigReport,
    pub readiness: ReadinessReport,
    pub devnet_observer_ready: bool,
    pub validator_ready: bool,
    pub joined_cluster: bool,
    pub casts_votes: bool,
    pub blockers: Vec<String>,
    pub participation_blockers: Vec<String>,
    pub label: &'static str,
}

/// Evaluate the exact gate for calling this runtime a devnet
/// observer. All of: config names devnet (not local/testnet/
/// mainnet), config validation passes every check (observer mode,
/// declared-hardware floors, remote https RPC label, participation
/// switches off, measured rate thresholds), the runtime pipeline
/// thresholds equal the config thresholds, bootstrap genesis equals
/// the operator-pinned `expected_genesis_hash` (this module does not
/// know the canonical devnet genesis, so an unpinned or zero pin
/// never passes), readiness is Healthy on a fresh sample, the
/// current cycle observed a finalized slot within
/// [`MAX_FINALIZED_LAG_SLOTS`] of local (absent finality is
/// unknown, never agreement), the observer pipeline evidence
/// itself is no older than the configured health-sample age (a
/// fresh CPU/RAM sample cannot freshen old watching evidence),
/// shutdown was not requested, and participation is still
/// refused. Passing
/// means observer evidence is ready to trust as devnet-shaped
/// watching only; it never joins, votes, or leads.
pub fn evaluate_devnet_observer_gate(
    runtime: &ValidatorRuntime,
    config: &ValidatorNodeConfig,
    expected_genesis_hash: &Hash32,
    now_ms: u64,
) -> DevnetObserverGateReport {
    let config_report = config.validate();
    let readiness = runtime.readiness(config, now_ms);
    let mut checks: Vec<ValidationCheck> = Vec::new();
    let mut push = |name: &'static str, status: CheckStatus, detail: String| {
        checks.push(ValidationCheck {
            name,
            status,
            detail,
        });
    };
    push(
        "cluster_devnet",
        if config.cluster == ClusterTarget::Devnet {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        format!(
            "cluster {} (devnet observer gate requires exactly devnet)",
            config.cluster
        ),
    );
    push(
        "config_observer_dry_run",
        if config_report.observer_dry_run_ready {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        if config_report.observer_dry_run_ready {
            "every config check passed (observer, hardware floors, remote https RPC, switches off)"
                .to_string()
        } else {
            format!(
                "config checks not all passing: {}",
                config_report
                    .failed_checks()
                    .iter()
                    .map(|check| check.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
    );
    let thresholds_match = runtime.config() == config.runtime_config();
    push(
        "runtime_config_matches",
        if thresholds_match {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        if thresholds_match {
            "runtime pipeline thresholds equal config thresholds".to_string()
        } else {
            "runtime pipeline thresholds differ from config thresholds; evidence was gated on other limits"
                .to_string()
        },
    );
    let (genesis_status, genesis_detail) = if is_zero(expected_genesis_hash) {
        (
            CheckStatus::Fail,
            "expected genesis pin is zero; an unpinned genesis never passes".to_string(),
        )
    } else {
        match runtime.bootstrap_genesis_hash() {
            None => (
                CheckStatus::Unknown,
                "no bootstrap genesis recorded yet; cluster identity unknown".to_string(),
            ),
            Some(genesis) if genesis == *expected_genesis_hash => (
                CheckStatus::Pass,
                "bootstrap genesis equals the operator-pinned genesis (pin correctness is the operator's proof, not this module's)"
                    .to_string(),
            ),
            Some(_) => (
                CheckStatus::Fail,
                "bootstrap genesis does not equal the operator-pinned genesis; evidence is for another cluster"
                    .to_string(),
            ),
        }
    };
    push("genesis_pinned", genesis_status, genesis_detail);
    let healthy = readiness.observer_ready && readiness.status == HealthStatus::Healthy;
    push(
        "readiness_healthy",
        if healthy {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        format!(
            "readiness status {} observer_ready={} (requires healthy: matched roots, lag/rate gates, fresh sample, resource headroom)",
            readiness.status, readiness.observer_ready
        ),
    );
    let local_slot = runtime.metrics().local_slot;
    let (finalized_status, finalized_detail) = match (
        runtime.last_finalized_slot_observed(),
        local_slot,
    ) {
        (Some(finalized), Some(local))
            if finalized <= local && local - finalized <= MAX_FINALIZED_LAG_SLOTS =>
        {
            (
                CheckStatus::Pass,
                format!(
                    "finalized slot {finalized} observed in current cycle, {} slots behind local {local} (bound {MAX_FINALIZED_LAG_SLOTS})",
                    local - finalized
                ),
            )
        }
        (None, _) => (
            CheckStatus::Unknown,
            "no finalized slot observed in current cycle; unknown finality never passes"
                .to_string(),
        ),
        (Some(finalized), local) => (
            CheckStatus::Fail,
            format!(
                "finalized slot {finalized} is ahead of or more than {MAX_FINALIZED_LAG_SLOTS} slots behind local {local:?}; stale finality evidence"
            ),
        ),
    };
    push("finalized_observed", finalized_status, finalized_detail);
    let (evidence_status, evidence_detail) = match runtime.observer_evidence_at_ms() {
        Some(evidence_ms)
            if now_ms >= evidence_ms && now_ms - evidence_ms <= config.max_health_sample_age_ms =>
        {
            (
                CheckStatus::Pass,
                format!(
                    "observer pipeline evidence {}ms old, limit {}ms",
                    now_ms - evidence_ms,
                    config.max_health_sample_age_ms
                ),
            )
        }
        None => (
            CheckStatus::Unknown,
            "no completed observer cycle evidence; freshness unknown".to_string(),
        ),
        Some(evidence_ms) => (
            CheckStatus::Fail,
            format!(
                "observer pipeline evidence from {evidence_ms}ms is stale at {now_ms}ms (limit {}ms); run a fresh cycle, a new resource sample does not freshen watching evidence",
                config.max_health_sample_age_ms
            ),
        ),
    };
    push("observer_evidence_fresh", evidence_status, evidence_detail);
    push(
        "shutdown_not_requested",
        if runtime.accepts_new_work() {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        if runtime.accepts_new_work() {
            "shutdown not requested; runtime accepts new work".to_string()
        } else {
            "shutdown requested; a draining/stopped node is not devnet-ready".to_string()
        },
    );
    let rpc_devnet = config.rpc_url.as_deref().is_some_and(|url| {
        rpc_is_remote_https(url) && !rpc_cluster_mismatch(ClusterTarget::Devnet, url)
    });
    push(
        "rpc_endpoint_devnet",
        if rpc_devnet {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        if rpc_devnet {
            format!(
                "rpc_url {} is a remote https endpoint naming no other cluster (path redacted)",
                rpc_redacted(config.rpc_url.as_deref().unwrap_or(""))
            )
        } else {
            "rpc_url must be a remote https endpoint for devnet evidence: loopback/localhost/mDNS, http, missing, mainnet/testnet-naming (host or path token), or solana.com-suffix-spoof endpoints never pass the devnet gate"
                .to_string()
        },
    );
    let time_ok = runtime
        .last_input_ms
        .is_none_or(|last_ms| now_ms >= last_ms);
    push(
        "evaluation_time",
        if time_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        if time_ok {
            "evaluation time is not before the newest runtime evidence".to_string()
        } else {
            format!(
                "now_ms {now_ms} is before newest runtime input {}ms; devnet readiness refused",
                runtime.last_input_ms.unwrap_or(0)
            )
        },
    );
    let participation_refused = !runtime.joined_cluster()
        && !runtime.casts_votes()
        && runtime.request_join_cluster().is_err()
        && runtime.request_voting().is_err()
        && runtime.request_leader_production().is_err();
    push(
        "participation_refused",
        if participation_refused {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        "joined_cluster=false casts_votes=false; join/vote/leader requests refuse".to_string(),
    );
    let devnet_observer_ready = checks.iter().all(|check| check.status == CheckStatus::Pass);
    let blockers = checks
        .iter()
        .filter(|check| check.status != CheckStatus::Pass)
        .map(|check| format!("{}: {}", check.name, check.detail))
        .collect();
    DevnetObserverGateReport {
        checks,
        config: config_report,
        readiness,
        devnet_observer_ready,
        validator_ready: false,
        joined_cluster: false,
        casts_votes: false,
        blockers,
        participation_blockers: VALIDATOR_GATE_BLOCKERS
            .iter()
            .map(|blocker| (*blocker).to_string())
            .collect(),
        label: DEVNET_OBSERVER_LABEL,
    }
}

/// Exact missing pieces between this runtime and real validator
/// operation, for operator reports. Each entry is a blocker, not a
/// roadmap promise; none is waivable by config or relabelling.
pub const MISSING_VALIDATOR_OPERATIONS: &[&str] = &[
    "Identity and key custody: no identity/vote-account key generation, storage, HSM/remote signer, authorized-voter rotation, or custody proof; config must never carry key material.",
    "Stake and vote account: no vote-account creation/layout, stake delegation, warmup/cooldown, commission, or epoch stake snapshot derivation.",
    "Canonical gossip: no entrypoint discovery, CRDS push/pull, contact-info advertisement, or gossip spy equivalence against a pinned Agave reference.",
    "Turbine/block propagation: no shred broadcast/retransmit tree, repair protocol, or Turbine fanout under real network conditions.",
    "QUIC/TPU ingress: no canonical QUIC transaction ingress, stake-weighted QoS, or connection management.",
    "Consensus: no TowerBFT/Alpenglow fork choice, lockouts, timeouts, vote signing, certificate aggregation, or delinquency handling.",
    "Leader production: no leader schedule execution, PoH, block packing/production, or shred signing.",
    "Accounts/ledger storage: no production accounts DB, blockstore, snapshot download/generation (full/incremental), pruning, or crash-recovery proof at validator scale.",
    "Snapshot/genesis trust: no verified genesis/snapshot bootstrap from known validators with hash checks against trusted sources.",
    "RPC and metrics: no JSON-RPC service, Prometheus/health endpoints, log rotation, or alerting integration.",
    "Operations: no failover/hot-spare identity swap, upgrade/rollback automation, firewall/port management, NTP/clock-sync enforcement, or delinquency paging runbook proof.",
    "Network identity: no public IP/port advertisement, NAT traversal, or peer eclipse/DoS resistance evidence.",
    "Economics: no vote fees, leader rewards, rent, or cost accounting against real cluster rules.",
    "Interop proof: no pinned Agave differential vectors for replay/root/vote grammar and no Devnet join/vote/leader evidence.",
];

// ---------------------------------------------------------------------------
// DevOps model: systemd unit contract, health probes/alerts, and
// upgrade/rollback. In simple words: this section checks the *wrapper*
// around the observer dry-run. Example: if the systemd unit says
// `User=root`, `Restart=always`, or `TimeoutStopSec=5` while the
// config shutdown deadline is 120 s, deployment is refused here
// before anyone installs it. Example upgrade: a new binary is only
// swapped in after its hash, config check, doctor, and dry-run pass,
// and it is only committed after repeated health passes; repeated
// health failures require rollback to the retained previous binary.
//
// Honesty rules: this is a deterministic model over caller-supplied
// text and outcomes. It installs nothing, starts no service, opens no
// socket, and proves nothing about a real host. A green report means
// "the supplied unit/config/policy/plan match the observer dry-run
// contract", never "a validator is running". `validator_ready` is
// false in every report below. `docs/VALIDATOR-RUNBOOK.md` is the
// operator-facing side of this contract.
// ---------------------------------------------------------------------------

/// Label attached to every DevOps report in this section.
pub const DEVOPS_LABEL: &str = "devops model only: systemd/probe/upgrade \
    contract over caller-supplied text and outcomes, nothing installed or \
    started, observer dry-run only, not joined, not voting, no mainnet claim";

/// Bound on systemd unit text accepted by [`parse_systemd_unit`].
pub const MAX_UNIT_TEXT_BYTES: usize = 65_536;
/// Bound on systemd unit lines accepted by [`parse_systemd_unit`].
pub const MAX_UNIT_LINES: usize = 512;
/// Bound on one systemd unit value.
pub const MAX_UNIT_VALUE_BYTES: usize = 1_024;
/// Extra seconds `TimeoutStopSec` must exceed the config shutdown
/// deadline by, so systemd cannot SIGKILL a graceful shutdown that
/// is still inside its own budget.
pub const SYSTEMD_STOP_MARGIN_SEC: u64 = 10;
/// Sanity cap on `TimeoutStopSec` (the shutdown deadline itself is
/// capped at 600 s, so a stop timeout above an hour is a typo).
pub const MAX_TIMEOUT_STOP_SEC: u64 = 3_600;
/// The only service account the observer unit may run as.
pub const SERVICE_USER: &str = "hypercore";
/// Config format version this runtime reads. A binary upgrade must
/// not change the config format in the same step (see upgrade model).
pub const SUPPORTED_CONFIG_FORMAT_VERSION: u32 = 1;

/// Generic DevOps check report (systemd unit, probe policy, upgrade
/// request). `ready` means every check passed; `validator_ready` is
/// always `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevopsReport {
    pub checks: Vec<ValidationCheck>,
    pub ready: bool,
    pub validator_ready: bool,
    pub label: &'static str,
}

impl DevopsReport {
    fn from_checks(checks: Vec<ValidationCheck>) -> Self {
        let ready = checks.iter().all(|check| check.status == CheckStatus::Pass);
        Self {
            checks,
            ready,
            validator_ready: false,
            label: DEVOPS_LABEL,
        }
    }

    pub fn failed_checks(&self) -> Vec<&ValidationCheck> {
        self.checks
            .iter()
            .filter(|check| check.status != CheckStatus::Pass)
            .collect()
    }
}

fn devops_check(
    checks: &mut Vec<ValidationCheck>,
    name: &'static str,
    ok: bool,
    pass_detail: String,
    fail_detail: String,
) {
    checks.push(ValidationCheck {
        name,
        status: if ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        detail: if ok { pass_detail } else { fail_detail },
    });
}

/// One `Section.Key = Value` line of a systemd unit, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdEntry {
    pub section: String,
    pub key: String,
    pub value: String,
    /// 1-based line number in the supplied text.
    pub line: usize,
}

/// Parsed systemd unit (strict subset). Entries are kept verbatim;
/// interpretation and refusal live in [`validate_systemd_unit`], so a
/// dangerous-but-parseable unit is refused by name, not by a vague
/// parse failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUnit {
    entries: Vec<SystemdEntry>,
}

impl SystemdUnit {
    pub fn entries(&self) -> &[SystemdEntry] {
        &self.entries
    }

    /// First value for `section.key`, if present.
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|entry| entry.section == section && entry.key == key)
            .map(|entry| entry.value.as_str())
    }

    /// Every value for `section.key`, in file order (systemd list
    /// settings such as `ReadWritePaths=` may repeat).
    pub fn get_all(&self, section: &str, key: &str) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|entry| entry.section == section && entry.key == key)
            .map(|entry| entry.value.as_str())
            .collect()
    }

    pub fn has_section(&self, section: &str) -> bool {
        self.entries.iter().any(|entry| entry.section == section)
    }
}

/// Systemd unit parse refusal, with 1-based line number (`0` for
/// whole-input problems such as size).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdParseError {
    pub line: usize,
    pub detail: String,
}

impl fmt::Display for SystemdParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "systemd unit parse error: {}", self.detail)
        } else {
            write!(
                f,
                "systemd unit parse error at line {}: {}",
                self.line, self.detail
            )
        }
    }
}

impl std::error::Error for SystemdParseError {}

fn unit_error(line: usize, detail: impl Into<String>) -> SystemdParseError {
    SystemdParseError {
        line,
        detail: detail.into(),
    }
}

/// Keys that may legitimately repeat in the units this project
/// ships. Every other key is a singleton: a duplicate is a parse
/// refusal, because in real systemd the later value silently wins
/// and an auditor reading the first value would be misled.
const REPEATABLE_UNIT_KEYS: &[(&str, &str)] = &[
    ("Unit", "After"),
    ("Unit", "Before"),
    ("Unit", "Wants"),
    ("Unit", "Requires"),
    ("Unit", "Documentation"),
    ("Service", "ExecStart"),
    ("Service", "ReadWritePaths"),
    ("Service", "IPAddressDeny"),
    ("Service", "IPAddressAllow"),
    ("Service", "RestrictAddressFamilies"),
    ("Service", "Environment"),
];

/// Parse a systemd unit in the strict subset this project ships:
/// `[Unit]`/`[Service]`/`[Install]`/`[Timer]` sections, `Key=Value`
/// lines, `#`/`;` comments. No line continuations, no empty-value
/// resets (except `CapabilityBoundingSet=`), no duplicate
/// singletons or repeated section headers, bounded size. Unknown
/// sections are a parse refusal; unknown keys parse but fail
/// validation by name.
pub fn parse_systemd_unit(text: &str) -> Result<SystemdUnit, SystemdParseError> {
    if text.len() > MAX_UNIT_TEXT_BYTES {
        return Err(unit_error(
            0,
            format!(
                "unit text {} bytes exceeds bound {MAX_UNIT_TEXT_BYTES}",
                text.len()
            ),
        ));
    }
    if text
        .chars()
        .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
    {
        return Err(unit_error(0, "unit text contains control characters"));
    }
    let mut entries: Vec<SystemdEntry> = Vec::new();
    let mut section: Option<String> = None;
    let mut seen_sections: Vec<&str> = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        if line_no > MAX_UNIT_LINES {
            return Err(unit_error(
                line_no,
                format!("unit exceeds bound of {MAX_UNIT_LINES} lines"),
            ));
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.ends_with('\\') {
            return Err(unit_error(
                line_no,
                "line continuations are refused: write the full value on one line so it can be audited",
            ));
        }
        if line.starts_with('[') {
            let name = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
                .ok_or_else(|| unit_error(line_no, format!("malformed section header {line:?}")))?;
            if !matches!(name, "Unit" | "Service" | "Install" | "Timer") {
                return Err(unit_error(
                    line_no,
                    format!(
                        "unknown section [{name}]; only [Unit], [Service], [Install], [Timer] are in the shipped subset"
                    ),
                ));
            }
            // A repeated section header merges silently in real
            // systemd: directives under a second [Service] are
            // easy for a human auditor to miss. Refuse, mirroring
            // the validator-config parser's duplicate sections.
            if seen_sections.contains(&name) {
                return Err(unit_error(line_no, format!("duplicate section [{name}]")));
            }
            seen_sections.push(name);
            section = Some(name.to_string());
            continue;
        }
        let Some(current) = section.clone() else {
            return Err(unit_error(line_no, "key=value line before any [section]"));
        };
        let Some((key, value)) = line.split_once('=') else {
            return Err(unit_error(
                line_no,
                format!("expected Key=Value, got {line:?}"),
            ));
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        {
            return Err(unit_error(line_no, format!("malformed key {key:?}")));
        }
        if value.len() > MAX_UNIT_VALUE_BYTES {
            return Err(unit_error(
                line_no,
                format!("value for {key} exceeds bound {MAX_UNIT_VALUE_BYTES} bytes"),
            ));
        }
        // systemd treats an empty assignment as "reset to default"
        // for list settings (e.g. a second ExecStart= clears the
        // first). That ambiguity is refused here; the one shipped
        // empty value is the capability bounding set.
        if value.is_empty() && !(current == "Service" && key == "CapabilityBoundingSet") {
            return Err(unit_error(
                line_no,
                format!(
                    "empty value for {current}.{key} refused (systemd empty-assignment resets are not auditable in this subset)"
                ),
            ));
        }
        let repeatable = REPEATABLE_UNIT_KEYS
            .iter()
            .any(|(sec, k)| *sec == current && *k == key);
        if !repeatable
            && entries
                .iter()
                .any(|entry| entry.section == current && entry.key == key)
        {
            return Err(unit_error(
                line_no,
                format!(
                    "duplicate singleton {current}.{key}: later systemd values silently win, so duplicates are refused"
                ),
            ));
        }
        entries.push(SystemdEntry {
            section: current,
            key: key.to_string(),
            value: value.to_string(),
            line: line_no,
        });
    }
    if entries.is_empty() {
        return Err(unit_error(0, "unit has no entries"));
    }
    Ok(SystemdUnit { entries })
}

/// systemd boolean spellings. Validation requires an explicit
/// setting for every hardening switch, so absence is `None`, never
/// an assumed default.
fn systemd_bool(value: Option<&str>) -> Option<bool> {
    match value {
        Some("true" | "yes" | "on" | "1") => Some(true),
        Some("false" | "no" | "off" | "0") => Some(false),
        _ => None,
    }
}

/// `TimeoutStopSec` subset: plain seconds, optional `s` suffix.
/// `infinity` and composite timespans (`1min 30s`) are refused so
/// the stop budget is one auditable number.
fn parse_timeout_stop_sec(value: &str) -> Option<u64> {
    let digits = value.strip_suffix('s').unwrap_or(value);
    if digits.is_empty() || !digits.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// Minimum `TimeoutStopSec` for a config: shutdown deadline rounded
/// up to whole seconds, plus [`SYSTEMD_STOP_MARGIN_SEC`].
pub fn required_timeout_stop_sec(config: &ValidatorNodeConfig) -> u64 {
    config
        .shutdown_deadline_ms
        .div_ceil(1_000)
        .saturating_add(SYSTEMD_STOP_MARGIN_SEC)
}

/// Keys validation recognises. Anything else fails by name: an
/// unreviewed systemd directive must not ride along in a unit that
/// claims the observer contract.
const KNOWN_UNIT_KEYS: &[(&str, &str)] = &[
    ("Unit", "Description"),
    ("Unit", "Documentation"),
    ("Unit", "After"),
    ("Unit", "Before"),
    ("Unit", "Wants"),
    ("Unit", "Requires"),
    ("Unit", "Conflicts"),
    ("Service", "Type"),
    ("Service", "User"),
    ("Service", "Group"),
    ("Service", "SupplementaryGroups"),
    ("Service", "DynamicUser"),
    ("Service", "ExecStart"),
    ("Service", "ExecStartPre"),
    ("Service", "ExecStartPost"),
    ("Service", "ExecStop"),
    ("Service", "ExecStopPost"),
    ("Service", "ExecReload"),
    ("Service", "Environment"),
    ("Service", "EnvironmentFile"),
    ("Service", "WorkingDirectory"),
    ("Service", "TimeoutStopSec"),
    ("Service", "TimeoutStartSec"),
    ("Service", "KillSignal"),
    ("Service", "Restart"),
    ("Service", "StateDirectory"),
    ("Service", "StateDirectoryMode"),
    ("Service", "ReadWritePaths"),
    ("Service", "UMask"),
    ("Service", "LimitNOFILE"),
    ("Service", "MemoryMax"),
    ("Service", "CPUQuota"),
    ("Service", "TasksMax"),
    ("Service", "NoNewPrivileges"),
    ("Service", "CapabilityBoundingSet"),
    ("Service", "AmbientCapabilities"),
    ("Service", "PrivateDevices"),
    ("Service", "PrivateTmp"),
    ("Service", "PrivateUsers"),
    ("Service", "PrivateNetwork"),
    ("Service", "ProtectHostname"),
    ("Service", "ProtectClock"),
    ("Service", "ProtectKernelModules"),
    ("Service", "ProtectKernelLogs"),
    ("Service", "ProtectKernelTunables"),
    ("Service", "ProtectControlGroups"),
    ("Service", "ProtectSystem"),
    ("Service", "ProtectHome"),
    ("Service", "ProtectProc"),
    ("Service", "ProcSubset"),
    ("Service", "RemoveIPC"),
    ("Service", "RestrictNamespaces"),
    ("Service", "RestrictSUIDSGID"),
    ("Service", "RestrictAddressFamilies"),
    ("Service", "LockPersonality"),
    ("Service", "MemoryDenyWriteExecute"),
    ("Service", "IPAddressDeny"),
    ("Service", "IPAddressAllow"),
    ("Service", "SystemCallFilter"),
    ("Service", "SystemCallErrorNumber"),
    ("Service", "StandardOutput"),
    ("Service", "StandardError"),
    ("Service", "SyslogIdentifier"),
    ("Install", "WantedBy"),
    ("Install", "RequiredBy"),
    ("Install", "Also"),
    ("Install", "Alias"),
    ("Timer", "OnBootSec"),
    ("Timer", "OnUnitActiveSec"),
    ("Timer", "OnCalendar"),
    ("Timer", "Persistent"),
    ("Timer", "Unit"),
    ("Timer", "RandomizedDelaySec"),
    ("Timer", "AccuracySec"),
];

/// Validate a unit against the observer dry-run contract and the
/// operator config it will run with. Deterministic check order.
/// Passing means the unit matches the shipped oneshot contract; it
/// does not mean the unit is installed or the host is healthy.
pub fn validate_systemd_unit(unit: &SystemdUnit, config: &ValidatorNodeConfig) -> DevopsReport {
    let mut checks: Vec<ValidationCheck> = Vec::new();

    // Unknown directives fail closed, by name and line.
    let unknown: Vec<String> = unit
        .entries()
        .iter()
        .filter(|entry| {
            !KNOWN_UNIT_KEYS
                .iter()
                .any(|(sec, key)| *sec == entry.section && *key == entry.key)
        })
        .map(|entry| format!("{}.{} (line {})", entry.section, entry.key, entry.line))
        .collect();
    devops_check(
        &mut checks,
        "systemd.unknown_keys",
        unknown.is_empty(),
        "every directive is in the reviewed subset".to_string(),
        format!(
            "unreviewed systemd directive(s): {}; remove or get them reviewed into the contract",
            unknown.join(", ")
        ),
    );

    // The config itself must be observer-safe; a perfect unit around
    // a validator/mainnet config is still refused.
    let config_report = config.validate();
    devops_check(
        &mut checks,
        "systemd.config",
        config_report.observer_dry_run_ready,
        "config is observer-dry-run ready".to_string(),
        "config is not observer-dry-run ready; fix config check failures before installing any unit".to_string(),
    );

    devops_check(
        &mut checks,
        "systemd.type",
        unit.get("Service", "Type") == Some("oneshot"),
        "Type=oneshot: one synthetic dry-run, then exit".to_string(),
        format!(
            "Type must be oneshot for the observer dry-run, got {:?}; a long-running service would claim participation that does not exist",
            unit.get("Service", "Type")
        ),
    );
    devops_check(
        &mut checks,
        "systemd.user",
        unit.get("Service", "User") == Some(SERVICE_USER)
            && unit.get("Service", "Group") == Some(SERVICE_USER)
            && systemd_bool(unit.get("Service", "DynamicUser")) != Some(true)
            && unit.get("Service", "SupplementaryGroups").is_none(),
        format!("runs as unprivileged {SERVICE_USER}:{SERVICE_USER}"),
        format!(
            "User=/Group= must both be {SERVICE_USER} (never root), with no DynamicUser or SupplementaryGroups; got User={:?} Group={:?}",
            unit.get("Service", "User"),
            unit.get("Service", "Group")
        ),
    );

    // Exactly one ExecStart, exactly the dry-run command, no shell,
    // no specifiers/variables that systemd would expand.
    let exec_starts = unit.get_all("Service", "ExecStart");
    let exec_ok = exec_starts.len() == 1 && {
        let value = exec_starts[0];
        let tokens: Vec<&str> = value.split_whitespace().collect();
        tokens.len() == 6
            && tokens[0].starts_with('/')
            && tokens[0].rsplit('/').next() == Some("hypercore")
            && tokens[1] == "validator"
            && tokens[2] == "dry-run"
            && tokens[3] == "observer"
            && tokens[4] == "--config"
            && tokens[5].starts_with('/')
            && tokens[5].ends_with(".toml")
            && !value.chars().any(|ch| {
                matches!(
                    ch,
                    '%' | '$' | ';' | '&' | '|' | '>' | '<' | '`' | '"' | '\'' | '\\'
                )
            })
    };
    devops_check(
        &mut checks,
        "systemd.exec_start",
        exec_ok,
        "ExecStart is exactly `hypercore validator dry-run observer --config <abs .toml>`"
            .to_string(),
        format!(
            "ExecStart must be exactly one `<abs>/hypercore validator dry-run observer --config <abs>.toml` with no shell/specifier characters; got {exec_starts:?} (run/join/vote/leader commands are refused)"
        ),
    );
    let extra_exec: Vec<&str> = [
        "ExecStartPre",
        "ExecStartPost",
        "ExecStop",
        "ExecStopPost",
        "ExecReload",
    ]
    .into_iter()
    .filter(|key| unit.get("Service", key).is_some())
    .collect();
    devops_check(
        &mut checks,
        "systemd.no_extra_exec",
        extra_exec.is_empty(),
        "no ExecStartPre/Post, ExecStop, or ExecReload hooks".to_string(),
        format!(
            "unreviewed command hook(s) {extra_exec:?} refused: hooks could run arbitrary code as the service user"
        ),
    );
    devops_check(
        &mut checks,
        "systemd.no_environment",
        unit.get("Service", "Environment").is_none()
            && unit.get("Service", "EnvironmentFile").is_none(),
        "no Environment/EnvironmentFile: no secrets can ride in the unit".to_string(),
        "Environment/EnvironmentFile refused: keys, tokens, and passwords must never be placed in the unit or its env files".to_string(),
    );

    // Stop budget must cover the config shutdown deadline + margin.
    let required_stop = required_timeout_stop_sec(config);
    let timeout_stop = unit
        .get("Service", "TimeoutStopSec")
        .and_then(parse_timeout_stop_sec);
    devops_check(
        &mut checks,
        "systemd.timeout_stop",
        matches!(timeout_stop, Some(sec) if (required_stop..=MAX_TIMEOUT_STOP_SEC).contains(&sec)),
        format!(
            "TimeoutStopSec={}s covers shutdown_deadline_ms={} + {SYSTEMD_STOP_MARGIN_SEC}s margin",
            timeout_stop.unwrap_or(0),
            config.shutdown_deadline_ms
        ),
        format!(
            "TimeoutStopSec must be plain seconds in {required_stop}..={MAX_TIMEOUT_STOP_SEC} (shutdown_deadline_ms={} + {SYSTEMD_STOP_MARGIN_SEC}s margin); got {:?} — a shorter stop timeout SIGKILLs graceful shutdown",
            config.shutdown_deadline_ms,
            unit.get("Service", "TimeoutStopSec")
        ),
    );
    // Oneshot start timeout must be explicit and cover the
    // worst case (shutdown deadline + margin, floor 180 s); the
    // systemd manager default (~90 s) would kill a slow-but-healthy
    // dry-run and report it failed.
    let required_start = required_stop.max(180);
    let timeout_start = unit
        .get("Service", "TimeoutStartSec")
        .and_then(parse_timeout_stop_sec);
    devops_check(
        &mut checks,
        "systemd.timeout_start",
        matches!(timeout_start, Some(sec) if (required_start..=MAX_TIMEOUT_STOP_SEC).contains(&sec)),
        format!(
            "TimeoutStartSec={}s covers worst-case dry-run (floor {required_start}s)",
            timeout_start.unwrap_or(0)
        ),
        format!(
            "TimeoutStartSec must be plain seconds in {required_start}..={MAX_TIMEOUT_STOP_SEC}; got {:?} — the manager default can kill a healthy oneshot",
            unit.get("Service", "TimeoutStartSec")
        ),
    );
    devops_check(
        &mut checks,
        "systemd.kill_signal",
        unit.get("Service", "KillSignal") == Some("SIGTERM"),
        "KillSignal=SIGTERM".to_string(),
        format!(
            "KillSignal must be SIGTERM so shutdown can drain; got {:?}",
            unit.get("Service", "KillSignal")
        ),
    );
    devops_check(
        &mut checks,
        "systemd.restart",
        unit.get("Service", "Restart") == Some("no"),
        "Restart=no: a failed dry-run stays failed until an operator looks".to_string(),
        format!(
            "Restart must be explicitly no; got {:?} — auto-restart would mask a failing observer and fake liveness",
            unit.get("Service", "Restart")
        ),
    );

    // No boot enablement and no timer: the dry-run is started
    // deliberately (or by the separate healthcheck timer unit).
    devops_check(
        &mut checks,
        "systemd.no_install",
        !unit.has_section("Install") && !unit.has_section("Timer"),
        "no [Install]/[Timer]: not enabled at boot".to_string(),
        "[Install]/[Timer] refused in the validator unit: the synthetic dry-run must not run at every boot; use the separate healthcheck timer if periodic checks are wanted".to_string(),
    );
    let network_deps: Vec<String> = ["After", "Wants", "Requires"]
        .into_iter()
        .flat_map(|key| unit.get_all("Unit", key))
        .flat_map(|value| {
            value
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|target| target.starts_with("network"))
        .collect();
    devops_check(
        &mut checks,
        "systemd.no_network_deps",
        network_deps.is_empty(),
        "no network.target ordering/dependency: the dry-run is local".to_string(),
        format!(
            "network dependency {network_deps:?} refused: the dry-run needs no network and must not imply cluster connectivity"
        ),
    );

    // Network isolation: the binary's RPC paths must be unreachable
    // from this unit.
    let families: Vec<&str> = unit
        .get_all("Service", "RestrictAddressFamilies")
        .into_iter()
        .flat_map(|value| value.split_whitespace().collect::<Vec<_>>())
        .collect();
    devops_check(
        &mut checks,
        "systemd.network_isolation",
        systemd_bool(unit.get("Service", "PrivateNetwork")) == Some(true)
            && unit.get_all("Service", "IPAddressDeny") == ["any"]
            && unit.get("Service", "IPAddressAllow").is_none()
            && families == ["AF_UNIX"],
        "PrivateNetwork=true, IPAddressDeny=any, RestrictAddressFamilies=AF_UNIX".to_string(),
        "network isolation must be PrivateNetwork=true + IPAddressDeny=any + no IPAddressAllow + RestrictAddressFamilies=AF_UNIX only".to_string(),
    );

    // Hardening switches must be explicit and on.
    let hardening = [
        "NoNewPrivileges",
        "PrivateDevices",
        "PrivateTmp",
        "ProtectHostname",
        "ProtectClock",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectKernelTunables",
        "ProtectControlGroups",
        "ProtectHome",
        "RestrictNamespaces",
        "RestrictSUIDSGID",
        "LockPersonality",
        "MemoryDenyWriteExecute",
    ];
    let hardening_off: Vec<&str> = hardening
        .into_iter()
        .filter(|key| systemd_bool(unit.get("Service", key)) != Some(true))
        .collect();
    devops_check(
        &mut checks,
        "systemd.hardening",
        hardening_off.is_empty()
            && unit.get("Service", "ProtectSystem") == Some("strict")
            && unit.get("Service", "CapabilityBoundingSet") == Some("")
            && matches!(unit.get("Service", "AmbientCapabilities"), None | Some(""))
            && unit.get("Service", "SystemCallFilter") == Some("@system-service"),
        "full hardening set explicit: ProtectSystem=strict, empty capability set, @system-service syscall filter".to_string(),
        format!(
            "hardening incomplete: switches not explicitly true {hardening_off:?}; also require ProtectSystem=strict, CapabilityBoundingSet= (empty), no AmbientCapabilities, SystemCallFilter=@system-service"
        ),
    );

    // Writable paths: data_dir must be writable under
    // ProtectSystem=strict, and nothing else broad may be.
    let read_write: Vec<&str> = unit
        .get_all("Service", "ReadWritePaths")
        .into_iter()
        .flat_map(|value| value.split_whitespace().collect::<Vec<_>>())
        .collect();
    let data_dir_covered = read_write.iter().any(|path| {
        config.data_dir == *path
            || config
                .data_dir
                .strip_prefix(path)
                .is_some_and(|rest| rest.starts_with('/'))
    });
    let broad_paths: Vec<&&str> = read_write
        .iter()
        .filter(|path| {
            !path.starts_with('/')
                || matches!(
                    **path,
                    "/" | "/etc" | "/usr" | "/var" | "/home" | "/root" | "/boot"
                )
        })
        .collect();
    devops_check(
        &mut checks,
        "systemd.read_write_paths",
        data_dir_covered && broad_paths.is_empty(),
        format!(
            "ReadWritePaths covers data_dir {} and nothing broad",
            config.data_dir
        ),
        format!(
            "ReadWritePaths {read_write:?} must cover data_dir {} (ProtectSystem=strict makes the rest read-only) and must not grant broad paths {broad_paths:?}",
            config.data_dir
        ),
    );
    if config.data_dir == "/var/lib/hypercore" {
        devops_check(
            &mut checks,
            "systemd.state_directory",
            unit.get("Service", "StateDirectory") == Some("hypercore")
                && unit.get("Service", "StateDirectoryMode") == Some("0750"),
            "StateDirectory=hypercore mode 0750 matches data_dir /var/lib/hypercore".to_string(),
            "data_dir /var/lib/hypercore requires StateDirectory=hypercore and StateDirectoryMode=0750".to_string(),
        );
    }

    DevopsReport::from_checks(checks)
}

// --- Health probes and alerts --------------------------------------------
//
// In simple words: one failed check is noise, three in a row is a
// page. Example: the healthcheck timer runs the dry-run every
// 5 minutes; the tracker below turns those pass/fail outcomes into
// up/down with hysteresis, so a single flake neither pages nor
// clears a real outage. Unknown (probe could not run) counts as a
// failure sample: a broken probe is not health.

/// Which probe a policy/tracker describes. Liveness answers "is the
/// process wedged/halted"; readiness answers "may this observer's
/// evidence be trusted right now".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeKind {
    Liveness,
    Readiness,
}

impl ProbeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Liveness => "liveness",
            Self::Readiness => "readiness",
        }
    }
}

impl fmt::Display for ProbeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One probe sample outcome. `Unknown` (probe error, timeout, stale
/// evidence) is never a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeOutcome {
    Pass,
    Fail,
    Unknown,
}

impl ProbeOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }
}

/// Probe timing/threshold policy. Bounds are enforced by
/// [`ProbePolicy::validate`]; a policy that probes slower than it
/// pages, or times out after the next probe starts, is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbePolicy {
    pub period_ms: u64,
    pub timeout_ms: u64,
    pub failure_threshold: u32,
    pub success_threshold: u32,
    pub initial_delay_ms: u64,
}

impl ProbePolicy {
    /// Observer healthcheck defaults: probe every 30 s, 5 s timeout,
    /// page after 3 consecutive failures, clear after 2 passes.
    pub const fn default_observer() -> Self {
        Self {
            period_ms: 30_000,
            timeout_ms: 5_000,
            failure_threshold: 3,
            success_threshold: 2,
            initial_delay_ms: 0,
        }
    }

    pub fn validate(&self) -> DevopsReport {
        let mut checks: Vec<ValidationCheck> = Vec::new();
        devops_check(
            &mut checks,
            "probe.period",
            (1_000..=3_600_000).contains(&self.period_ms),
            format!("period {}ms", self.period_ms),
            format!(
                "period {}ms must be within 1000..=3600000 (faster is probe spam, slower pages too late)",
                self.period_ms
            ),
        );
        devops_check(
            &mut checks,
            "probe.timeout",
            self.timeout_ms >= 100 && self.timeout_ms < self.period_ms,
            format!(
                "timeout {}ms < period {}ms",
                self.timeout_ms, self.period_ms
            ),
            format!(
                "timeout {}ms must be >= 100 and < period {}ms, or probes overlap and outcomes interleave",
                self.timeout_ms, self.period_ms
            ),
        );
        devops_check(
            &mut checks,
            "probe.failure_threshold",
            (1..=20).contains(&self.failure_threshold),
            format!("failure_threshold {}", self.failure_threshold),
            format!(
                "failure_threshold {} must be within 1..=20",
                self.failure_threshold
            ),
        );
        devops_check(
            &mut checks,
            "probe.success_threshold",
            (1..=20).contains(&self.success_threshold),
            format!("success_threshold {}", self.success_threshold),
            format!(
                "success_threshold {} must be within 1..=20",
                self.success_threshold
            ),
        );
        devops_check(
            &mut checks,
            "probe.initial_delay",
            self.initial_delay_ms <= 3_600_000,
            format!("initial_delay {}ms", self.initial_delay_ms),
            format!(
                "initial_delay {}ms must be <= 3600000; a longer blind window hides a dead node",
                self.initial_delay_ms
            ),
        );
        // Worst-case time from first bad sample to page must stay
        // bounded, or the policy is monitoring theatre.
        let page_latency_ms = self
            .period_ms
            .saturating_mul(u64::from(self.failure_threshold));
        devops_check(
            &mut checks,
            "probe.page_latency",
            page_latency_ms <= 1_800_000,
            format!("worst-case page latency {page_latency_ms}ms"),
            format!(
                "period x failure_threshold = {page_latency_ms}ms exceeds 1800000ms; failures would page too late to act on"
            ),
        );
        DevopsReport::from_checks(checks)
    }
}

/// Probe state after hysteresis. Starts `Unknown`: no samples is
/// not up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeState {
    Unknown,
    Up,
    Down,
}

impl ProbeState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

impl fmt::Display for ProbeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Probe tracker snapshot for operator logs/alerting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub kind: ProbeKind,
    pub state: ProbeState,
    pub consecutive_successes: u32,
    pub consecutive_failures: u32,
    pub total_samples: u64,
    pub last_outcome: Option<ProbeOutcome>,
    pub last_sample_ms: Option<u64>,
    /// True only in `Down`: page an operator. There is deliberately
    /// no auto-restart recommendation: the shipped unit is a
    /// oneshot with `Restart=no`, and restarting a halted observer
    /// without looking destroys evidence.
    pub should_page: bool,
    /// Readiness `Down` means stop trusting this observer's
    /// evidence until it clears the success threshold again.
    pub remove_from_service: bool,
    pub label: &'static str,
}

/// Probe model refusals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    InvalidPolicy { failed: Vec<&'static str> },
    TimestampRegression { previous_ms: u64, got_ms: u64 },
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { failed } => {
                write!(
                    f,
                    "invalid probe policy; failed checks: {}",
                    failed.join(", ")
                )
            }
            Self::TimestampRegression {
                previous_ms,
                got_ms,
            } => write!(
                f,
                "probe timestamp regressed from {previous_ms}ms to {got_ms}ms"
            ),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Deterministic probe hysteresis tracker (caller timestamps, no
/// clock, no I/O). Samples inside `initial_delay_ms` after start
/// are recorded as ignored (`total_samples` unchanged, state stays
/// `Unknown`) so a booting node is neither up nor paging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTracker {
    kind: ProbeKind,
    policy: ProbePolicy,
    started_at_ms: u64,
    state: ProbeState,
    consecutive_successes: u32,
    consecutive_failures: u32,
    total_samples: u64,
    last_outcome: Option<ProbeOutcome>,
    last_sample_ms: Option<u64>,
}

impl ProbeTracker {
    pub fn new(
        kind: ProbeKind,
        policy: ProbePolicy,
        started_at_ms: u64,
    ) -> Result<Self, ProbeError> {
        let report = policy.validate();
        if !report.ready {
            return Err(ProbeError::InvalidPolicy {
                failed: report
                    .failed_checks()
                    .iter()
                    .map(|check| check.name)
                    .collect(),
            });
        }
        Ok(Self {
            kind,
            policy,
            started_at_ms,
            state: ProbeState::Unknown,
            consecutive_successes: 0,
            consecutive_failures: 0,
            total_samples: 0,
            last_outcome: None,
            last_sample_ms: None,
        })
    }

    pub fn record(&mut self, outcome: ProbeOutcome, at_ms: u64) -> Result<ProbeReport, ProbeError> {
        if let Some(previous_ms) = self.last_sample_ms
            && at_ms < previous_ms
        {
            return Err(ProbeError::TimestampRegression {
                previous_ms,
                got_ms: at_ms,
            });
        }
        if at_ms
            < self
                .started_at_ms
                .saturating_add(self.policy.initial_delay_ms)
        {
            // Boot grace window: not evidence either way. Still
            // remember the timestamp so regressions are caught.
            self.last_sample_ms = Some(at_ms);
            return Ok(self.report());
        }
        self.total_samples = self.total_samples.saturating_add(1);
        self.last_outcome = Some(outcome);
        self.last_sample_ms = Some(at_ms);
        match outcome {
            ProbeOutcome::Pass => {
                self.consecutive_successes = self.consecutive_successes.saturating_add(1);
                self.consecutive_failures = 0;
                if self.consecutive_successes >= self.policy.success_threshold {
                    self.state = ProbeState::Up;
                }
            }
            // Unknown counts toward failure: a probe that cannot
            // answer is not evidence of health.
            ProbeOutcome::Fail | ProbeOutcome::Unknown => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.consecutive_successes = 0;
                if self.consecutive_failures >= self.policy.failure_threshold {
                    self.state = ProbeState::Down;
                }
            }
        }
        Ok(self.report())
    }

    pub fn report(&self) -> ProbeReport {
        ProbeReport {
            kind: self.kind,
            state: self.state,
            consecutive_successes: self.consecutive_successes,
            consecutive_failures: self.consecutive_failures,
            total_samples: self.total_samples,
            last_outcome: self.last_outcome,
            last_sample_ms: self.last_sample_ms,
            should_page: self.state == ProbeState::Down,
            remove_from_service: self.kind == ProbeKind::Readiness
                && self.state == ProbeState::Down,
            label: DEVOPS_LABEL,
        }
    }
}

/// Map a readiness report to one probe sample. Liveness passes
/// unless halted. Readiness passes only when observer-ready
/// (healthy or degraded-under-pressure; degraded still alerts via
/// [`evaluate_alerts`], it just does not flap readiness).
pub fn probe_outcome_from_readiness(kind: ProbeKind, report: &ReadinessReport) -> ProbeOutcome {
    match kind {
        ProbeKind::Liveness => {
            if report.live {
                ProbeOutcome::Pass
            } else {
                ProbeOutcome::Fail
            }
        }
        ProbeKind::Readiness => {
            if report.observer_ready
                && matches!(
                    report.status,
                    HealthStatus::Healthy | HealthStatus::Degraded
                )
            {
                ProbeOutcome::Pass
            } else {
                ProbeOutcome::Fail
            }
        }
    }
}

/// Alert severity. `Critical` pages now; `Warning` needs an
/// operator look before it becomes critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlertSeverity {
    Warning,
    Critical,
}

impl AlertSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One operator alert with the first action to take. Alerts are
/// derived from evidence only; no alert here claims validator
/// delinquency or stake risk, because this runtime has neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorAlert {
    pub severity: AlertSeverity,
    pub name: &'static str,
    pub detail: String,
    pub action: &'static str,
}

/// Derive alerts from a readiness report plus observed free disk
/// (`None` = unknown, which alerts as a warning: unmonitored disk
/// fills silently). Critical alerts come first, then warnings, in
/// deterministic order.
pub fn evaluate_alerts(
    report: &ReadinessReport,
    config: &ValidatorNodeConfig,
    disk_free_gb: Option<u64>,
) -> Vec<OperatorAlert> {
    let mut critical: Vec<OperatorAlert> = Vec::new();
    let mut warning: Vec<OperatorAlert> = Vec::new();
    let check = |name: &str| report.checks.iter().find(|check| check.name == name);

    if let Some(root) = check("root_agreement") {
        if root.status == CheckStatus::Fail {
            critical.push(OperatorAlert {
                severity: AlertSeverity::Critical,
                name: "root_mismatch",
                detail: root.detail.clone(),
                action: "stop trusting this node; preserve slots/roots/config/binary hash and compare against a trusted reference before any reset",
            });
        } else if root.status == CheckStatus::Unknown {
            warning.push(OperatorAlert {
                severity: AlertSeverity::Warning,
                name: "root_unknown",
                detail: root.detail.clone(),
                action: "no root agreement evidence yet; do not quote this observer as verified",
            });
        }
    }
    if let Some(safety) = check("config_safety")
        && safety.status != CheckStatus::Pass
    {
        critical.push(OperatorAlert {
                severity: AlertSeverity::Critical,
                name: "config_unsafe",
                detail: safety.detail.clone(),
                action: "refuse to run; fix the config to observer/non-mainnet/participation-off and re-run config check",
            });
    }
    if report.status == HealthStatus::Halted || !report.live {
        critical.push(OperatorAlert {
            severity: AlertSeverity::Critical,
            name: "halted",
            detail: format!("runtime halted in state {}", report.state),
            action: "capture logs/evidence first; reset is an operator decision, never automatic restart",
        });
    }
    let disk_floor = config.hardware_profile.minimums().disk_free_gb;
    match disk_free_gb {
        None => warning.push(OperatorAlert {
            severity: AlertSeverity::Warning,
            name: "disk_unknown",
            detail: "free disk unknown; unmonitored disk fills silently".to_string(),
            action: "wire free-disk monitoring for data_dir before trusting sustained runs",
        }),
        Some(free) if free < disk_floor => critical.push(OperatorAlert {
            severity: AlertSeverity::Critical,
            name: "disk_below_floor",
            detail: format!(
                "free disk {free} GB below {} tier floor {disk_floor} GB",
                config.hardware_profile
            ),
            action: "stop ingest growth, prune per retention policy or expand disk; do not let the journal/checkpoint write fail",
        }),
        Some(free) if free < disk_floor.saturating_mul(2) => warning.push(OperatorAlert {
            severity: AlertSeverity::Warning,
            name: "disk_approaching_floor",
            detail: format!(
                "free disk {free} GB within 2x of {} tier floor {disk_floor} GB",
                config.hardware_profile
            ),
            action: "plan pruning/expansion now; retained data at high TPS fills disks in days",
        }),
        Some(_) => {}
    }
    for (check_name, alert_name, action) in [
        (
            "slot_lag",
            "slot_lag",
            "check bandwidth/disk/CPU headroom; sustained lag means the observer evidence is stale",
        ),
        (
            "resource_sample_age",
            "stale_health_sample",
            "a stale sample is a monitoring failure, not health; fix the sampler before trusting readiness",
        ),
        (
            "ram_headroom",
            "ram_pressure",
            "RAM above the degraded permille; reduce load or move to a larger tier before OOM",
        ),
        (
            "cpu_headroom",
            "cpu_pressure",
            "CPU at/above declared capacity; replay will fall behind and lag will grow",
        ),
        (
            "shreds_per_sec",
            "shred_rate_low",
            "shred ingest below configured minimum; check network and upstream evidence source",
        ),
        (
            "replay_tps",
            "replay_rate_low",
            "replay below configured minimum; check CPU/disk and batch windows",
        ),
    ] {
        if let Some(found) = check(check_name)
            && found.status != CheckStatus::Pass
        {
            warning.push(OperatorAlert {
                severity: AlertSeverity::Warning,
                name: alert_name,
                detail: found.detail.clone(),
                action,
            });
        }
    }
    critical.extend(warning);
    critical
}

// --- Upgrade / rollback ----------------------------------------------------
//
// In simple words: never overwrite the running binary in place, and
// never change binary + config in one step. Example: stage
// `hypercore.new`, check its sha256, run config check + doctor +
// dry-run *with the new binary*, keep `hypercore.prev`, swap
// atomically, then require repeated health passes before calling
// the upgrade committed. Repeated health failures mean rollback to
// `.prev`, not "wait and hope". A rollback after commit is a new
// downgrade plan, not a silent undo.

/// Release version `major.minor.patch`, compared numerically.
/// Pre-release/build suffixes are refused: the upgrade gate needs
/// one unambiguous ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReleaseVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// What is known about one binary release. The hash is
/// caller-supplied evidence (compare against the build log /
/// bench-bundle fingerprint); this module hashes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version: ReleaseVersion,
    pub binary_sha256: Hash32,
    /// Config format this binary reads. Must equal
    /// [`SUPPORTED_CONFIG_FORMAT_VERSION`] and must not change
    /// across a binary upgrade step.
    pub config_format_version: u32,
}

/// Everything an upgrade decision needs, supplied by the operator /
/// embedding tooling. No field can carry a key or credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpgradeRequest {
    pub current: ReleaseManifest,
    pub candidate: ReleaseManifest,
    /// Hash actually measured on the staged candidate file.
    pub staged_binary_sha256: Hash32,
    /// True if the operator also wants to edit config in this step.
    /// Refused: binary first, dry-run, then config separately.
    pub config_change_in_same_step: bool,
    /// Previous binary retained for rollback (e.g. `hypercore.prev`).
    pub previous_binary_retained: bool,
    pub disk_free_gb: u64,
    pub required_disk_free_gb: u64,
    pub health_success_threshold: u32,
    pub health_failure_threshold: u32,
    /// Window after the swap in which health must prove itself.
    pub health_window_ms: u64,
}

/// Validate an upgrade request before any step runs.
pub fn validate_upgrade_request(request: &UpgradeRequest) -> DevopsReport {
    let mut checks: Vec<ValidationCheck> = Vec::new();
    devops_check(
        &mut checks,
        "upgrade.version_increases",
        request.candidate.version > request.current.version,
        format!(
            "candidate {} > current {}",
            request.candidate.version, request.current.version
        ),
        format!(
            "candidate {} must be strictly newer than current {}; a downgrade needs its own reviewed plan, not the upgrade path",
            request.candidate.version, request.current.version
        ),
    );
    devops_check(
        &mut checks,
        "upgrade.candidate_hash",
        !is_zero(&request.candidate.binary_sha256)
            && request.staged_binary_sha256 == request.candidate.binary_sha256
            && request.candidate.binary_sha256 != request.current.binary_sha256,
        "staged binary hash matches the candidate manifest and differs from current".to_string(),
        "staged binary hash must be non-zero, equal the candidate manifest hash, and differ from the current binary hash; never install an unverified or identical binary".to_string(),
    );
    devops_check(
        &mut checks,
        "upgrade.config_format",
        request.current.config_format_version == SUPPORTED_CONFIG_FORMAT_VERSION
            && request.candidate.config_format_version == SUPPORTED_CONFIG_FORMAT_VERSION,
        format!("config format {SUPPORTED_CONFIG_FORMAT_VERSION} unchanged across the swap"),
        format!(
            "config format must stay {SUPPORTED_CONFIG_FORMAT_VERSION} across a binary upgrade (current {}, candidate {}); format migration is a separate reviewed step with its own rollback story",
            request.current.config_format_version, request.candidate.config_format_version
        ),
    );
    devops_check(
        &mut checks,
        "upgrade.config_unchanged",
        !request.config_change_in_same_step,
        "config unchanged in this step".to_string(),
        "config change in the same step as a binary swap is refused: upgrade binary, dry-run, then change config separately so failures have one cause".to_string(),
    );
    devops_check(
        &mut checks,
        "upgrade.rollback_retained",
        request.previous_binary_retained,
        "previous binary retained for rollback".to_string(),
        "previous binary must be retained (e.g. hypercore.prev) before swapping; no retained binary means no rollback".to_string(),
    );
    devops_check(
        &mut checks,
        "upgrade.disk_headroom",
        request.required_disk_free_gb > 0 && request.disk_free_gb >= request.required_disk_free_gb,
        format!(
            "free disk {} GB >= required {} GB",
            request.disk_free_gb, request.required_disk_free_gb
        ),
        format!(
            "free disk {} GB must cover a non-zero requirement ({} GB) for staged + previous binaries and checkpoint headroom; unknown/zero requirement never passes",
            request.disk_free_gb, request.required_disk_free_gb
        ),
    );
    devops_check(
        &mut checks,
        "upgrade.health_gate",
        (1..=20).contains(&request.health_success_threshold)
            && (1..=20).contains(&request.health_failure_threshold)
            && (1_000..=86_400_000).contains(&request.health_window_ms),
        format!(
            "health gate: {} passes to commit, {} failures to roll back, window {}ms",
            request.health_success_threshold,
            request.health_failure_threshold,
            request.health_window_ms
        ),
        format!(
            "health thresholds must be within 1..=20 and window within 1000..=86400000ms; got success={} failure={} window={}ms",
            request.health_success_threshold,
            request.health_failure_threshold,
            request.health_window_ms
        ),
    );
    DevopsReport::from_checks(checks)
}

/// Parse `major.minor.patch` (each component bounded, no leading
/// `v`, no suffixes).
pub fn parse_release_version(text: &str) -> Result<ReleaseVersion, UpgradeError> {
    let invalid = || UpgradeError::InvalidVersion {
        text: text.to_string(),
    };
    if text.len() > 32 {
        return Err(invalid());
    }
    let mut parts = text.split('.');
    let component = |part: Option<&str>| -> Result<u32, UpgradeError> {
        let part = part.ok_or_else(invalid)?;
        if part.is_empty()
            || part.len() > 6
            || !part.chars().all(|ch| ch.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(invalid());
        }
        part.parse::<u32>().map_err(|_| invalid())
    };
    let version = ReleaseVersion {
        major: component(parts.next())?,
        minor: component(parts.next())?,
        patch: component(parts.next())?,
    };
    if parts.next().is_some() {
        return Err(invalid());
    }
    Ok(version)
}

/// Ordered pre-commit upgrade steps. Each is caller-executed and
/// caller-attested (this model runs nothing); out-of-order or
/// skipped steps are typed refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpgradeStep {
    VerifyStagedHash,
    CandidateConfigCheck,
    CandidateDoctor,
    CandidateDryRun,
    BackupPreviousBinary,
    AtomicSwap,
}

impl UpgradeStep {
    pub const ALL: [UpgradeStep; 6] = [
        Self::VerifyStagedHash,
        Self::CandidateConfigCheck,
        Self::CandidateDoctor,
        Self::CandidateDryRun,
        Self::BackupPreviousBinary,
        Self::AtomicSwap,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifyStagedHash => "verify-staged-hash",
            Self::CandidateConfigCheck => "candidate-config-check",
            Self::CandidateDoctor => "candidate-doctor",
            Self::CandidateDryRun => "candidate-dry-run",
            Self::BackupPreviousBinary => "backup-previous-binary",
            Self::AtomicSwap => "atomic-swap",
        }
    }
}

impl fmt::Display for UpgradeStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ordered rollback steps, ending in proof the restored binary
/// still passes config check + dry-run on the unchanged config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RollbackStep {
    StopService,
    RestorePreviousBinary,
    VerifyRestoredHash,
    RestoredConfigCheck,
    RestoredDryRun,
}

impl RollbackStep {
    pub const ALL: [RollbackStep; 5] = [
        Self::StopService,
        Self::RestorePreviousBinary,
        Self::VerifyRestoredHash,
        Self::RestoredConfigCheck,
        Self::RestoredDryRun,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StopService => "stop-service",
            Self::RestorePreviousBinary => "restore-previous-binary",
            Self::VerifyRestoredHash => "verify-restored-hash",
            Self::RestoredConfigCheck => "restored-config-check",
            Self::RestoredDryRun => "restored-dry-run",
        }
    }
}

impl fmt::Display for RollbackStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Upgrade phase. `Committed` and `RolledBack` are terminal for
/// this plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpgradePhase {
    Planned,
    Preflight,
    HealthChecking,
    ReadyToCommit,
    RollbackRequired,
    RollingBack,
    Committed,
    RolledBack,
    Aborted,
}

impl UpgradePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Preflight => "preflight",
            Self::HealthChecking => "health-checking",
            Self::ReadyToCommit => "ready-to-commit",
            Self::RollbackRequired => "rollback-required",
            Self::RollingBack => "rolling-back",
            Self::Committed => "committed",
            Self::RolledBack => "rolled-back",
            Self::Aborted => "aborted",
        }
    }
}

impl fmt::Display for UpgradePhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Upgrade/rollback model refusals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeError {
    InvalidVersion {
        text: String,
    },
    InvalidRequest {
        failed: Vec<&'static str>,
    },
    TimestampRegression {
        previous_ms: u64,
        got_ms: u64,
    },
    OutOfOrderStep {
        expected: UpgradeStep,
        got: UpgradeStep,
    },
    OutOfOrderRollbackStep {
        expected: RollbackStep,
        got: RollbackStep,
    },
    WrongPhase {
        phase: UpgradePhase,
        action: &'static str,
    },
    HealthGateNotPassed {
        successes: u32,
        required: u32,
    },
    AlreadyCommitted,
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion { text } => {
                write!(
                    f,
                    "invalid release version {text:?}; expected major.minor.patch"
                )
            }
            Self::InvalidRequest { failed } => {
                write!(
                    f,
                    "upgrade request refused; failed checks: {}",
                    failed.join(", ")
                )
            }
            Self::TimestampRegression {
                previous_ms,
                got_ms,
            } => write!(
                f,
                "upgrade timestamp regressed from {previous_ms}ms to {got_ms}ms"
            ),
            Self::OutOfOrderStep { expected, got } => {
                write!(
                    f,
                    "upgrade step out of order: expected {expected}, got {got}"
                )
            }
            Self::OutOfOrderRollbackStep { expected, got } => {
                write!(
                    f,
                    "rollback step out of order: expected {expected}, got {got}"
                )
            }
            Self::WrongPhase { phase, action } => {
                write!(f, "{action} refused in upgrade phase {phase}")
            }
            Self::HealthGateNotPassed {
                successes,
                required,
            } => write!(
                f,
                "commit refused: {successes} consecutive health passes, need {required}"
            ),
            Self::AlreadyCommitted => write!(
                f,
                "upgrade already committed; rollback now needs a new reviewed downgrade plan"
            ),
        }
    }
}

impl std::error::Error for UpgradeError {}

/// Upgrade progress snapshot for operator logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeReport {
    pub phase: UpgradePhase,
    pub from_version: ReleaseVersion,
    pub to_version: ReleaseVersion,
    pub completed_steps: Vec<UpgradeStep>,
    pub rollback_completed_steps: Vec<RollbackStep>,
    pub health_successes: u32,
    pub health_failures: u32,
    pub rollback_required: bool,
    pub committed: bool,
    pub label: &'static str,
}

/// Deterministic upgrade/rollback coordinator (model only).
/// Construction re-validates the request, so an invalid plan cannot
/// be driven step by step into a swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeCoordinator {
    request: UpgradeRequest,
    phase: UpgradePhase,
    completed: Vec<UpgradeStep>,
    rollback_completed: Vec<RollbackStep>,
    health_successes: u32,
    health_failures: u32,
    swapped_at_ms: Option<u64>,
    last_input_ms: Option<u64>,
}

impl UpgradeCoordinator {
    pub fn new(request: UpgradeRequest) -> Result<Self, UpgradeError> {
        let report = validate_upgrade_request(&request);
        if !report.ready {
            return Err(UpgradeError::InvalidRequest {
                failed: report
                    .failed_checks()
                    .iter()
                    .map(|check| check.name)
                    .collect(),
            });
        }
        Ok(Self {
            request,
            phase: UpgradePhase::Planned,
            completed: Vec::new(),
            rollback_completed: Vec::new(),
            health_successes: 0,
            health_failures: 0,
            swapped_at_ms: None,
            last_input_ms: None,
        })
    }

    pub fn phase(&self) -> UpgradePhase {
        self.phase
    }

    fn check_timestamp(&self, at_ms: u64) -> Result<(), UpgradeError> {
        if let Some(previous_ms) = self.last_input_ms
            && at_ms < previous_ms
        {
            return Err(UpgradeError::TimestampRegression {
                previous_ms,
                got_ms: at_ms,
            });
        }
        Ok(())
    }

    /// Record one pre-commit step, in [`UpgradeStep::ALL`] order.
    /// Completing `atomic-swap` enters health checking and starts
    /// the health window.
    pub fn complete_step(
        &mut self,
        step: UpgradeStep,
        at_ms: u64,
    ) -> Result<UpgradeReport, UpgradeError> {
        self.check_timestamp(at_ms)?;
        if !matches!(self.phase, UpgradePhase::Planned | UpgradePhase::Preflight) {
            return Err(UpgradeError::WrongPhase {
                phase: self.phase,
                action: "upgrade step",
            });
        }
        let expected = UpgradeStep::ALL[self.completed.len()];
        if step != expected {
            return Err(UpgradeError::OutOfOrderStep {
                expected,
                got: step,
            });
        }
        self.completed.push(step);
        self.last_input_ms = Some(at_ms);
        if step == UpgradeStep::AtomicSwap {
            self.phase = UpgradePhase::HealthChecking;
            self.swapped_at_ms = Some(at_ms);
        } else {
            self.phase = UpgradePhase::Preflight;
        }
        Ok(self.report())
    }

    /// Abort before the swap: nothing was installed, so there is
    /// nothing to roll back. After the swap use rollback instead.
    pub fn abort(&mut self, at_ms: u64) -> Result<UpgradeReport, UpgradeError> {
        self.check_timestamp(at_ms)?;
        if !matches!(self.phase, UpgradePhase::Planned | UpgradePhase::Preflight) {
            return Err(UpgradeError::WrongPhase {
                phase: self.phase,
                action: "abort (use rollback after the swap)",
            });
        }
        self.phase = UpgradePhase::Aborted;
        self.last_input_ms = Some(at_ms);
        Ok(self.report())
    }

    /// Record one post-swap health sample. Consecutive passes at
    /// the success threshold make the upgrade ready to commit;
    /// consecutive failures/unknowns at the failure threshold, or
    /// the health window expiring first, require rollback.
    pub fn record_health(
        &mut self,
        outcome: ProbeOutcome,
        at_ms: u64,
    ) -> Result<UpgradeReport, UpgradeError> {
        self.check_timestamp(at_ms)?;
        if self.phase != UpgradePhase::HealthChecking {
            return Err(UpgradeError::WrongPhase {
                phase: self.phase,
                action: "health sample",
            });
        }
        self.last_input_ms = Some(at_ms);
        let window_expired = self
            .swapped_at_ms
            .is_some_and(|swapped| at_ms > swapped.saturating_add(self.request.health_window_ms));
        if window_expired {
            self.phase = UpgradePhase::RollbackRequired;
            return Ok(self.report());
        }
        match outcome {
            ProbeOutcome::Pass => {
                self.health_successes = self.health_successes.saturating_add(1);
                self.health_failures = 0;
                if self.health_successes >= self.request.health_success_threshold {
                    self.phase = UpgradePhase::ReadyToCommit;
                }
            }
            ProbeOutcome::Fail | ProbeOutcome::Unknown => {
                self.health_failures = self.health_failures.saturating_add(1);
                self.health_successes = 0;
                if self.health_failures >= self.request.health_failure_threshold {
                    self.phase = UpgradePhase::RollbackRequired;
                }
            }
        }
        Ok(self.report())
    }

    /// Commit only after the health gate passed. Committing is the
    /// point of no silent return: later rollback is a downgrade.
    pub fn commit(&mut self, at_ms: u64) -> Result<UpgradeReport, UpgradeError> {
        self.check_timestamp(at_ms)?;
        match self.phase {
            UpgradePhase::ReadyToCommit => {}
            UpgradePhase::HealthChecking => {
                return Err(UpgradeError::HealthGateNotPassed {
                    successes: self.health_successes,
                    required: self.request.health_success_threshold,
                });
            }
            UpgradePhase::Committed => return Err(UpgradeError::AlreadyCommitted),
            phase => {
                return Err(UpgradeError::WrongPhase {
                    phase,
                    action: "commit",
                });
            }
        }
        self.phase = UpgradePhase::Committed;
        self.last_input_ms = Some(at_ms);
        Ok(self.report())
    }

    /// Begin rollback after the swap (health failure, window
    /// expiry, or operator choice while health-checking/ready).
    /// Refused before the swap (use [`Self::abort`]) and after
    /// commit (needs a downgrade plan).
    pub fn begin_rollback(&mut self, at_ms: u64) -> Result<UpgradeReport, UpgradeError> {
        self.check_timestamp(at_ms)?;
        match self.phase {
            UpgradePhase::HealthChecking
            | UpgradePhase::ReadyToCommit
            | UpgradePhase::RollbackRequired => {}
            UpgradePhase::Committed => return Err(UpgradeError::AlreadyCommitted),
            phase => {
                return Err(UpgradeError::WrongPhase {
                    phase,
                    action: "begin rollback",
                });
            }
        }
        self.phase = UpgradePhase::RollingBack;
        self.last_input_ms = Some(at_ms);
        Ok(self.report())
    }

    /// Record one rollback step, in [`RollbackStep::ALL`] order.
    /// The final dry-run step is the proof the restored binary
    /// works on the unchanged config.
    pub fn complete_rollback_step(
        &mut self,
        step: RollbackStep,
        at_ms: u64,
    ) -> Result<UpgradeReport, UpgradeError> {
        self.check_timestamp(at_ms)?;
        if self.phase != UpgradePhase::RollingBack {
            return Err(UpgradeError::WrongPhase {
                phase: self.phase,
                action: "rollback step",
            });
        }
        let expected = RollbackStep::ALL[self.rollback_completed.len()];
        if step != expected {
            return Err(UpgradeError::OutOfOrderRollbackStep {
                expected,
                got: step,
            });
        }
        self.rollback_completed.push(step);
        self.last_input_ms = Some(at_ms);
        if step == RollbackStep::RestoredDryRun {
            self.phase = UpgradePhase::RolledBack;
        }
        Ok(self.report())
    }

    pub fn report(&self) -> UpgradeReport {
        UpgradeReport {
            phase: self.phase,
            from_version: self.request.current.version,
            to_version: self.request.candidate.version,
            completed_steps: self.completed.clone(),
            rollback_completed_steps: self.rollback_completed.clone(),
            health_successes: self.health_successes,
            health_failures: self.health_failures,
            rollback_required: self.phase == UpgradePhase::RollbackRequired,
            committed: self.phase == UpgradePhase::Committed,
            label: DEVOPS_LABEL,
        }
    }
}

// --- Combined deploy readiness + runbook model -----------------------------

/// Config + systemd unit + probe policy, evaluated together.
/// `observer_deploy_ready` is the only green state; it means the
/// supplied artifacts match the observer dry-run contract, not
/// that anything is installed or running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployReadinessReport {
    pub config: ConfigReport,
    pub systemd: DevopsReport,
    pub probe_policy: DevopsReport,
    pub observer_deploy_ready: bool,
    pub validator_ready: bool,
    pub label: &'static str,
}

pub fn evaluate_deploy_readiness(
    config: &ValidatorNodeConfig,
    unit_text: &str,
    probe_policy: &ProbePolicy,
) -> DeployReadinessReport {
    let config_report = config.validate();
    let systemd = match parse_systemd_unit(unit_text) {
        Ok(unit) => validate_systemd_unit(&unit, config),
        Err(err) => DevopsReport::from_checks(vec![ValidationCheck {
            name: "systemd.parse",
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }]),
    };
    let probe = probe_policy.validate();
    let observer_deploy_ready =
        config_report.observer_dry_run_ready && systemd.ready && probe.ready;
    DeployReadinessReport {
        config: config_report,
        systemd,
        probe_policy: probe,
        observer_deploy_ready,
        validator_ready: false,
        label: DEVOPS_LABEL,
    }
}

/// Operator runbook: install + first health proof. Order matters;
/// `docs/VALIDATOR-RUNBOOK.md` carries the exact commands.
pub const INSTALL_RUNBOOK: &[&str] = &[
    "Create the hypercore system user/group and /var/lib/hypercore (0750) with useradd/install commands.",
    "Install the binary atomically (hypercore.new then rename), record its sha256, and keep the previous binary as hypercore.prev.",
    "Install /etc/hypercore/validator.toml (root:hypercore 0640) with real declared hardware; never put keys, stake, seeds, or tokens in it.",
    "Install your hypercore-validator.service unit; confirm TimeoutStopSec exceeds limits.shutdown_deadline_ms plus margin, then systemctl daemon-reload. Do not enable it at boot.",
    "Run config check and doctor as the hypercore service user; both must exit 0 before the first start.",
    "Start the oneshot once (systemctl start hypercore-validator), then read systemctl status and journalctl output; health is the dry-run result, not process existence.",
    "Optionally install the healthcheck service+timer for periodic dry-run health samples; page on repeated failure, root mismatch, stale samples, or disk approaching the tier floor.",
];

/// Operator runbook: binary upgrade. Mirrors [`UpgradeStep`] plus
/// the health gate and commit.
pub const UPGRADE_RUNBOOK: &[&str] = &[
    "Stage the candidate as hypercore.new beside the installed binary; never overwrite the installed binary in place.",
    "Verify the staged sha256 against the release manifest/build log before running it.",
    "Run candidate config check, doctor, and dry-run observer against the unchanged production config; all must exit 0.",
    "Confirm the previous binary is retained as hypercore.prev and free disk covers staged + previous + checkpoint headroom.",
    "Swap atomically (rename hypercore.new over hypercore) without changing config in the same step.",
    "Run the healthcheck repeatedly inside the health window: commit only after the configured consecutive passes.",
    "On repeated health failure or window expiry, roll back immediately; do not wait for a validator that does not exist to recover.",
    "After commit, record version + sha256 + health evidence; the next config change is a separate step with its own dry-run.",
];

/// Operator runbook: rollback. Mirrors [`RollbackStep`].
pub const ROLLBACK_RUNBOOK: &[&str] = &[
    "Stop the service/timer so no dry-run runs against a half-restored binary.",
    "Restore hypercore.prev atomically (rename, never copy over a running binary) on the unchanged config.",
    "Verify the restored binary sha256 equals the pre-upgrade hash.",
    "Run config check and dry-run observer with the restored binary; both must exit 0.",
    "Record the failed candidate version/hash and health evidence before investigating; a rollback after a committed upgrade needs a new reviewed downgrade plan.",
];

// --- Local pipeline: live vs model vs blocked ------------------
//
// In simple words: one local command walks the whole observer
// pipeline end to end and then shuts down gracefully, but every
// line of its output says what kind of truth it is. `live` means
// measured or executed in this process just now (for example the
// probed core count the CLI passes in, or config validation over
// the operator's file). `model` means the state machine ran over
// synthetic, caller-supplied evidence: the transitions are real
// code execution, the cluster evidence is not real. `blocked`
// means the capability does not exist or is not proven here: UDP
// egress, measured validator-tier hardware, real-cluster replay
// coverage, BLS (Alpenglow) certificate verification, Devnet
// join, voting, and leader production are always `blocked` in
// this section.
//
// That last sentence is by construction, not by convention:
// [`LocalPipelineFacts`] deliberately has no field with which a
// caller could claim UDP egress, a Devnet join, or a cast vote,
// so [`classify_local_pipeline`] cannot emit `live` (or even
// `model`-ready) for participation no matter what facts it is
// handed. Making those lines `live` requires new evidence types
// plus the canonical networking/consensus implementation, never
// a boolean. The overall class is therefore at best `model`.

use std::collections::BTreeMap;

/// Label attached to every local-pipeline report.
pub const LOCAL_PIPELINE_LABEL: &str = "local observer pipeline only: \
    synthetic evidence through the runtime state machine plus graceful-\
    shutdown and single-vote-guard models; UDP egress, measured \
    validator hardware, real-cluster replay coverage, BLS consensus, \
    Devnet join, voting and leader production are blocked, not live; \
    no sockets, no keys, no stake, not joined, not voting, no \
    mainnet claim";

/// Status lines that are [`StatusClass::Blocked`] under every
/// fact set this module can be handed. No field of
/// [`LocalPipelineFacts`] can flip them; unblocking any one
/// requires new live evidence types and the canonical
/// implementation behind it, never a boolean or a declaration.
/// The CLI fails the command if any of these is missing or not
/// blocked, so a future edit cannot quietly promote one.
pub const LOCAL_PIPELINE_ALWAYS_BLOCKED: &[&str] = &[
    "udp_egress",
    "validator_hardware",
    "replay_coverage",
    "bls_consensus",
    "devnet_join",
    "voting",
    "leader_production",
];

/// What kind of truth one status line is. See the section docs:
/// `Live` = measured/executed in this process now, `Model` =
/// state machine over synthetic evidence, `Blocked` = capability
/// absent or unproven (unknown is blocked, never live).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusClass {
    Live,
    Model,
    Blocked,
}

impl StatusClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Model => "model",
            Self::Blocked => "blocked",
        }
    }
}

impl fmt::Display for StatusClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One classified status line for operator output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedStatus {
    pub name: &'static str,
    pub class: StatusClass,
    pub detail: String,
}

/// Facts the local pipeline classification may use. There is
/// intentionally no `udp_proven` / `joined` / `voted` field: see
/// the section docs. `probed_cores` is the one measurement the
/// CLI supplies (`available_parallelism`); `None` or `0` is
/// unknown and classifies blocked, never live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPipelineFacts {
    pub probed_cores: Option<u64>,
    pub config_observer_ready: bool,
    pub observer_ready_model: bool,
    pub shutdown_graceful_model: bool,
    pub double_vote_refused: bool,
    /// Declared-hardware blockers vs the validator tier (codes
    /// from [`ValidatorNodeConfig::validator_hardware_blockers`]).
    /// Empty still classifies blocked: a declaration that meets
    /// the floors is not a measurement.
    pub validator_hardware_blocker_codes: Vec<&'static str>,
}

/// Classify every local-pipeline status line, in stable order.
/// Pure and deterministic. The lines in
/// [`LOCAL_PIPELINE_ALWAYS_BLOCKED`] (UDP egress, validator
/// hardware, replay coverage, BLS consensus, Devnet join,
/// voting, leader production) are always
/// [`StatusClass::Blocked`]; see the section docs.
pub fn classify_local_pipeline(facts: &LocalPipelineFacts) -> Vec<ClassifiedStatus> {
    let mut out: Vec<ClassifiedStatus> = Vec::new();
    let mut push = |name: &'static str, class: StatusClass, detail: String| {
        out.push(ClassifiedStatus {
            name,
            class,
            detail,
        });
    };
    match facts.probed_cores {
        Some(cores) if cores > 0 => push(
            "probed_cores",
            StatusClass::Live,
            format!("{cores} cores probed in this process (available_parallelism)"),
        ),
        _ => push(
            "probed_cores",
            StatusClass::Blocked,
            "core count unprobed/unknown; unknown never counts as live".to_string(),
        ),
    }
    if facts.config_observer_ready {
        push(
            "config_validation",
            StatusClass::Live,
            "operator config validated in this process: observer mode, \
             non-mainnet, participation switches off (declared hardware \
             inside it is still declared, not measured)"
                .to_string(),
        );
    } else {
        push(
            "config_validation",
            StatusClass::Blocked,
            "config is not observer-dry-run ready; pipeline refused".to_string(),
        );
    }
    if facts.observer_ready_model {
        push(
            "observer_pipeline",
            StatusClass::Model,
            "bootstrap -> gossip-observe -> shred-ingest -> reconstruct -> \
             replay -> vote-observe -> observer-ready over synthetic \
             evidence; no cluster was contacted"
                .to_string(),
        );
    } else {
        push(
            "observer_pipeline",
            StatusClass::Blocked,
            "observer pipeline did not reach observer-ready on its \
             synthetic evidence"
                .to_string(),
        );
    }
    if facts.double_vote_refused {
        push(
            "single_vote_guard",
            StatusClass::Model,
            "second vote intent for the same slot refused by the guard; \
             model intent only, no vote was signed or sent"
                .to_string(),
        );
    } else {
        push(
            "single_vote_guard",
            StatusClass::Blocked,
            "single-vote guard did not refuse a duplicate slot; fail closed".to_string(),
        );
    }
    if facts.shutdown_graceful_model {
        push(
            "graceful_shutdown",
            StatusClass::Model,
            "ordered shutdown steps completed inside the deadline and \
             new work refused from the shutdown request; step \
             completions are model records, no real ingest/journal \
             existed to drain or flush"
                .to_string(),
        );
    } else {
        push(
            "graceful_shutdown",
            StatusClass::Blocked,
            "shutdown did not complete gracefully inside its deadline".to_string(),
        );
    }
    push(
        "udp_egress",
        StatusClass::Blocked,
        "no UDP socket is opened by this runtime and egress to \
         gossip/Turbine/QUIC peers is unproven in this environment"
            .to_string(),
    );
    push(
        "replay_coverage",
        StatusClass::Blocked,
        "synthetic replay in this run is not real-cluster coverage: no Devnet/mainnet transaction coverage proof is produced here, and uncovered programs remain uncovered (custom sBPF execution is wired into replay, but saved-sample coverage is still 30/289 until program+pre-state fetching lands), never counted as executed"
            .to_string(),
    );
    push(
        "bls_consensus",
        StatusClass::Blocked,
        "no BLS12-381 certificate is verified and no BLS vote aggregation exists in this runtime (the consensus BLS gate stays blocked pending an established library); Alpenglow finality is not proven here"
            .to_string(),
    );
    if facts.validator_hardware_blocker_codes.is_empty() {
        push(
            "validator_hardware",
            StatusClass::Blocked,
            "declared hardware meets validator-tier floors, but it is \
             declared, not measured; RAM/NVMe/bandwidth are unprobed"
                .to_string(),
        );
    } else {
        push(
            "validator_hardware",
            StatusClass::Blocked,
            format!(
                "declared hardware misses the validator tier ({}) and is \
                 in any case declared, not measured",
                facts.validator_hardware_blocker_codes.join(", ")
            ),
        );
    }
    push(
        "devnet_join",
        StatusClass::Blocked,
        "Devnet join/vote/block production not done: canonical \
         networking/consensus, stake and key-custody proofs do not \
         exist yet (see VALIDATOR_GATE_BLOCKERS)"
            .to_string(),
    );
    push(
        "voting",
        StatusClass::Blocked,
        "voting is not implemented; participation requests always \
         refuse and this runtime holds no keys"
            .to_string(),
    );
    push(
        "leader_production",
        StatusClass::Blocked,
        "leader/block production is not implemented".to_string(),
    );
    out
}

/// Overall class of a local pipeline run: `model` at best, and
/// only when the model pipeline, the single-vote guard, and the
/// graceful shutdown all passed; otherwise `blocked`. Never
/// `live`: a local synthetic run is not a live validator, and no
/// fact available here can make it one.
pub fn local_pipeline_overall_class(facts: &LocalPipelineFacts) -> StatusClass {
    if facts.config_observer_ready
        && facts.observer_ready_model
        && facts.double_vote_refused
        && facts.shutdown_graceful_model
    {
        StatusClass::Model
    } else {
        StatusClass::Blocked
    }
}

/// Why the single-vote guard refused a vote intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteGuardError {
    /// A vote intent for this slot is already recorded. The
    /// attempted hash is irrelevant: same hash or different fork,
    /// a second intent for one slot is refused.
    DoubleVote { slot: u64 },
    /// Slot is not above the highest recorded slot. Refusing
    /// backfill/replay keeps recorded intents strictly monotonic.
    NonMonotonicSlot { slot: u64, highest: u64 },
    /// Zero hash is not a vote target.
    ZeroHash { slot: u64 },
    /// Guard was closed (shutdown requested): no new intents.
    Closed { slot: u64 },
}

impl fmt::Display for VoteGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DoubleVote { slot } => {
                write!(
                    f,
                    "double vote refused: slot {slot} already has a vote intent"
                )
            }
            Self::NonMonotonicSlot { slot, highest } => write!(
                f,
                "vote intent for slot {slot} refused: not above highest recorded slot {highest}"
            ),
            Self::ZeroHash { slot } => {
                write!(f, "vote intent for slot {slot} refused: zero hash")
            }
            Self::Closed { slot } => write!(
                f,
                "vote intent for slot {slot} refused: guard closed (shutdown)"
            ),
        }
    }
}

impl std::error::Error for VoteGuardError {}

/// No-double-vote by construction for any future voting path:
/// the only way to record a vote intent is through this guard,
/// which stores at most one hash per slot, requires strictly
/// increasing slots, and refuses everything once closed for
/// shutdown. It signs and sends nothing; today it guards model
/// intents only, and [`ValidatorRuntime::request_voting`] still
/// always refuses, so no real vote can be cast through this
/// runtime at all. A future canonical voting implementation
/// must record through this guard *before* signing/sending, so
/// a crash-and-retry cannot produce a second vote for a slot
/// the guard already accepted (durable persistence of the guard
/// across restarts is that implementation's obligation and does
/// not exist yet).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SingleVoteGuard {
    recorded: BTreeMap<u64, Hash32>,
    closed: bool,
}

impl SingleVoteGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the one allowed vote intent for `slot`. A refused
    /// intent changes nothing.
    pub fn try_record(&mut self, slot: u64, hash: Hash32) -> Result<(), VoteGuardError> {
        if self.closed {
            return Err(VoteGuardError::Closed { slot });
        }
        if is_zero(&hash) {
            return Err(VoteGuardError::ZeroHash { slot });
        }
        if self.recorded.contains_key(&slot) {
            return Err(VoteGuardError::DoubleVote { slot });
        }
        if let Some(highest) = self.highest_slot()
            && slot < highest
        {
            return Err(VoteGuardError::NonMonotonicSlot { slot, highest });
        }
        self.recorded.insert(slot, hash);
        Ok(())
    }

    /// Close the guard at shutdown request: no new vote intents
    /// while draining, checkpointing, or stopped. Idempotent.
    pub fn close(&mut self) {
        self.closed = true;
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn recorded_count(&self) -> usize {
        self.recorded.len()
    }

    pub fn recorded_hash(&self, slot: u64) -> Option<Hash32> {
        self.recorded.get(&slot).copied()
    }

    pub fn highest_slot(&self) -> Option<u64> {
        self.recorded.keys().next_back().copied()
    }
}

/// Why a local pipeline run refused or failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalPipelineError {
    /// Config validation did not reach observer-dry-run ready;
    /// `failed` names the non-pass checks in report order.
    ConfigNotObserverReady {
        failed: Vec<&'static str>,
    },
    /// Configured minimum rate exceeds what one synthetic batch
    /// may carry, so the model cannot honestly meet it.
    ThresholdTooLarge {
        field: &'static str,
        value: u64,
        limit: u64,
    },
    Runtime(RuntimeError),
    Shutdown(ShutdownError),
    /// A participation request unexpectedly succeeded. This is a
    /// hard failure, never a green result.
    ParticipationUnexpectedlyAllowed,
    /// The duplicate-slot vote intent was not refused.
    DoubleVoteNotRefused,
}

impl fmt::Display for LocalPipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigNotObserverReady { failed } => write!(
                f,
                "config is not observer-dry-run ready (failed/blocked/unknown: {})",
                failed.join(", ")
            ),
            Self::ThresholdTooLarge {
                field,
                value,
                limit,
            } => write!(
                f,
                "{field} {value} exceeds the synthetic batch limit {limit}; \
                 the local model cannot meet it honestly"
            ),
            Self::Runtime(err) => write!(f, "runtime refused pipeline evidence: {err}"),
            Self::Shutdown(err) => write!(f, "graceful shutdown failed: {err}"),
            Self::ParticipationUnexpectedlyAllowed => {
                write!(
                    f,
                    "participation request unexpectedly succeeded; fail closed"
                )
            }
            Self::DoubleVoteNotRefused => {
                write!(
                    f,
                    "single-vote guard accepted a duplicate slot; fail closed"
                )
            }
        }
    }
}

impl std::error::Error for LocalPipelineError {}

/// Result of one local pipeline run. `overall_class` is at best
/// [`StatusClass::Model`]; `validator_ready`, `joined_cluster`,
/// and `casts_votes` are always `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPipelineReport {
    pub overall_class: StatusClass,
    pub statuses: Vec<ClassifiedStatus>,
    pub state: RuntimeState,
    pub transitions: Vec<Transition>,
    pub observer_ready_model: bool,
    pub readiness_status: HealthStatus,
    pub slot_lag: Option<u64>,
    pub shreds_per_sec: Option<u64>,
    pub replay_tps: Option<u64>,
    pub root_checks: u64,
    pub root_matches: u64,
    pub vote_intents_recorded: usize,
    pub double_vote_refused: bool,
    pub vote_after_shutdown_refused: bool,
    pub shutdown: ShutdownReport,
    pub accepts_new_work_after_shutdown: bool,
    pub validator_ready: bool,
    pub joined_cluster: bool,
    pub casts_votes: bool,
    pub label: &'static str,
}

fn pipeline_hash(n: u8) -> Hash32 {
    let mut digest = [0u8; 32];
    digest[0] = n;
    digest[1] = 0xC0;
    digest
}

/// Run the observer/validator pipeline end to end locally:
/// validate the operator config, drive bootstrap -> gossip-
/// observe -> shred-ingest -> reconstruct -> replay ->
/// vote-observe -> observer-ready over fixed synthetic evidence
/// (scaled to the configured minimum rates), confirm join/vote/
/// leader requests still refuse, exercise the single-vote guard
/// (one model intent, duplicate refused), then shut down
/// gracefully through the runtime (guard closed first, new work
/// refused, ordered steps inside the configured deadline).
///
/// `probed_cores` is the caller's one live measurement; pass
/// `None` when unprobed. No sockets, keys, stake, or cluster
/// contact exist on this path, and the report classifies UDP
/// egress, validator hardware, replay coverage, BLS consensus,
/// Devnet join, voting, and leader production as blocked (see
/// [`classify_local_pipeline`] and
/// [`LOCAL_PIPELINE_ALWAYS_BLOCKED`]).
pub fn run_local_observer_pipeline(
    config: &ValidatorNodeConfig,
    probed_cores: Option<u64>,
) -> Result<LocalPipelineReport, LocalPipelineError> {
    let config_report = config.validate();
    if !config_report.observer_dry_run_ready {
        return Err(LocalPipelineError::ConfigNotObserverReady {
            failed: config_report
                .failed_checks()
                .iter()
                .map(|check| check.name)
                .collect(),
        });
    }
    // Synthetic batch sizes meet the configured minimum rates
    // over a 1s window, or the run refuses by name instead of
    // quietly lowering the operator's thresholds.
    // +10: the 10 duplicate shreds below are excluded from the
    // effective rate, so they must not count toward the minimum.
    let shreds = config.min_shreds_per_sec.saturating_add(10).max(1_000);
    if shreds > MAX_SHREDS_PER_BATCH {
        return Err(LocalPipelineError::ThresholdTooLarge {
            field: "min_shreds_per_sec",
            value: config.min_shreds_per_sec,
            limit: MAX_SHREDS_PER_BATCH,
        });
    }
    let txs = config.min_replay_tps.max(5_000);
    if txs > MAX_TXS_PER_BATCH {
        return Err(LocalPipelineError::ThresholdTooLarge {
            field: "min_replay_tps",
            value: config.min_replay_tps,
            limit: MAX_TXS_PER_BATCH,
        });
    }
    let runtime_err = LocalPipelineError::Runtime;
    let mut rt = ValidatorRuntime::new(config.runtime_config()).map_err(runtime_err)?;
    rt.complete_bootstrap(BootstrapEvidence {
        genesis_hash: pipeline_hash(1),
        snapshot_slot: 100,
        snapshot_root: pipeline_hash(2),
        epoch: 7,
        at_ms: 0,
    })
    .map_err(runtime_err)?;
    rt.complete_gossip_observe(GossipObserveEvidence {
        observed_tip_slot: 110,
        peer_count: 50,
        gossip_records: 500,
        at_ms: 1_000,
    })
    .map_err(runtime_err)?;
    rt.record_shred_batch(ShredBatch {
        first_slot: 101,
        last_slot: 110,
        shreds_received: shreds,
        duplicate_shreds: 10,
        coding_shreds: 200,
        window_ms: 1_000,
        at_ms: 2_000,
    })
    .map_err(runtime_err)?;
    rt.complete_shred_ingest(3_000).map_err(runtime_err)?;
    rt.complete_reconstruct(ReconstructEvidence {
        first_slot: 101,
        last_slot: 110,
        blocks_reconstructed: 10,
        entries_reconstructed: 500,
        missing_shreds_recovered: 5,
        at_ms: 4_000,
    })
    .map_err(runtime_err)?;
    rt.record_replay_batch(ReplayBatch {
        first_slot: 101,
        last_slot: 110,
        txs_executed: txs,
        txs_failed: 25,
        window_ms: 1_000,
        local_root: pipeline_hash(3),
        expected_root: pipeline_hash(3),
        at_ms: 5_000,
    })
    .map_err(runtime_err)?;
    let ram_total = config.hardware.ram_gib.saturating_mul(1024 * 1024 * 1024);
    rt.record_resource_sample(ResourceSample {
        observed_tip_slot: 110,
        cpu_permille: 2_500,
        ram_used_bytes: ram_total / 4,
        ram_total_bytes: ram_total,
        at_ms: 5_500,
    })
    .map_err(runtime_err)?;
    rt.complete_replay(6_000).map_err(runtime_err)?;
    rt.complete_vote_observe(VoteObserveEvidence {
        observed_votes: 300,
        distinct_validators: 100,
        highest_voted_slot: 110,
        finalized_slot_observed: Some(105),
        at_ms: 7_000,
    })
    .map_err(runtime_err)?;
    // Participation must refuse even after a clean observer run.
    if rt.request_join_cluster().is_ok()
        || rt.request_voting().is_ok()
        || rt.request_leader_production().is_ok()
    {
        return Err(LocalPipelineError::ParticipationUnexpectedlyAllowed);
    }
    let readiness = rt.readiness(config, 7_500);
    let observer_ready_model = rt.is_observer_ready() && readiness.observer_ready;
    let metrics = rt.metrics();
    let transitions = rt.transitions().to_vec();

    // Single-vote guard: one model intent for the tip slot, then
    // a duplicate for the same slot (different hash = other
    // fork) must refuse. No vote is signed or sent.
    let mut guard = SingleVoteGuard::new();
    guard
        .try_record(110, pipeline_hash(9))
        .map_err(|_| LocalPipelineError::DoubleVoteNotRefused)?;
    let double_vote_refused = matches!(
        guard.try_record(110, pipeline_hash(10)),
        Err(VoteGuardError::DoubleVote { slot: 110 })
    );
    if !double_vote_refused {
        return Err(LocalPipelineError::DoubleVoteNotRefused);
    }

    // Graceful shutdown through the runtime: close the vote
    // guard first, refuse new work from the request, then walk
    // the ordered steps inside the configured deadline. Step
    // times scale with the deadline so a small-but-valid budget
    // still completes in order instead of forcing a stop.
    guard.close();
    let vote_after_shutdown_refused = matches!(
        guard.try_record(111, pipeline_hash(11)),
        Err(VoteGuardError::Closed { slot: 111 })
    );
    rt.request_shutdown(config.shutdown_deadline_ms, 8_000)
        .map_err(LocalPipelineError::Shutdown)?;
    let accepts_new_work_after_shutdown = rt.accepts_new_work();
    for (index, step) in ShutdownStep::ALL.into_iter().enumerate() {
        let offset = (index as u64 + 1) * config.shutdown_deadline_ms / 6;
        rt.complete_shutdown_step(step, 8_000 + offset)
            .map_err(LocalPipelineError::Shutdown)?;
    }
    let shutdown = rt
        .shutdown_report()
        .ok_or(LocalPipelineError::Shutdown(ShutdownError::NotRequested))?;

    let facts = LocalPipelineFacts {
        probed_cores,
        config_observer_ready: true,
        observer_ready_model,
        shutdown_graceful_model: shutdown.graceful && !accepts_new_work_after_shutdown,
        double_vote_refused,
        validator_hardware_blocker_codes: config
            .validator_hardware_blockers()
            .iter()
            .map(|blocker| blocker.code)
            .collect(),
    };
    Ok(LocalPipelineReport {
        overall_class: local_pipeline_overall_class(&facts),
        statuses: classify_local_pipeline(&facts),
        state: metrics.state,
        transitions,
        observer_ready_model,
        readiness_status: readiness.status,
        slot_lag: metrics.slot_lag,
        shreds_per_sec: metrics.shreds_per_sec,
        replay_tps: metrics.replay_tps,
        root_checks: metrics.root_checks,
        root_matches: metrics.root_matches,
        vote_intents_recorded: guard.recorded_count(),
        double_vote_refused,
        vote_after_shutdown_refused,
        shutdown,
        accepts_new_work_after_shutdown,
        validator_ready: false,
        joined_cluster: false,
        casts_votes: false,
        label: LOCAL_PIPELINE_LABEL,
    })
}
