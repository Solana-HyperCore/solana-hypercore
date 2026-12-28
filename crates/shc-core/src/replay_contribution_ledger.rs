//! Replay-verifier contribution ledger: signed receipts in, capped
//! accounting credit out, settled epoch by epoch into a hash-chained
//! append-only ledger.
//!
//! In simple words: a small machine re-executes an assigned sample of
//! transactions and signs a receipt for that work. This ledger only
//! credits a receipt when **all** of these hold: the operator posted
//! a bond snapshot that was registered before the epoch and stays
//! locked through the dispute window, the receipt signature verifies
//! under that operator's unique work key, the work was assigned to
//! that operator in the replay-verifier role with exactly that root,
//! the counts stay inside the assignment bounds, and the operator is
//! inside both its credited-receipt rate limit and its credit cap for the
//! epoch. Example: with a 90-unit pool, bonds giving weights 20 and
//! 10, and verified work in a 2:1 ratio, the operators earn exactly
//! 60 and 30 — their bond-share caps — and nothing is invented.
//!
//! # Why splitting one actor into many identities cannot multiply credit
//!
//! * Weight is `floor(bond / bond_unit)` and zero below a minimum
//!   bond, so splitting a fixed bond budget can only lose weight to
//!   floors and the minimum, never create it.
//! * The per-epoch credit cap is `floor(pool * weight / total_weight)`
//!   ([`crate::small_operator::identity::credit_cap_units`]). Floors
//!   are subadditive: the summed caps of any split of one budget
//!   never exceed the single-identity cap, whatever the assignment
//!   luck or copied roots. Capped credit stays undistributed; it is
//!   never reallocated past a cap to an ally identity.
//! * Credited receipts are rate-limited per weight unit
//!   (`credited_receipts_per_weight_unit_epoch * weight`), never per
//!   identity, so splitting cannot raise the summed rate limit and
//!   an assignment layer that hands a Sybil swarm disproportionate
//!   work still cannot get more than its bond share of credit here
//!   (the cap above). A proportional slot quota was rejected for
//!   this layer: flooring it zeroes small operators in small
//!   epochs, and carry-over across changing total weight is an
//!   unsolved accounting problem (see identity module).
//! * One bond id or one work pubkey backing several operator ids
//!   zeroes every sharing identity (order-independent, fail closed),
//!   and an unbonded identity earns exactly zero however many
//!   receipts it submits.
//! * The pool is fixed per epoch. Credit is accounting only: no
//!   token, no redeemability, no payout promise
//!   ([`REPLAY_LEDGER_LABEL`]). An optional external pool supplied by
//!   the caller is split under the same caps and labelled
//!   [`crate::contribution::EXTERNAL_PAYMENT_LABEL`].
//!
//! # Replay and equivocation protection across epochs
//!
//! Epochs settle in strictly increasing order; an epoch can never be
//! re-settled or backfilled. Receipt ids are globally unique per
//! operator in this ledger: resubmitting the exact signed receipt
//! earns zero (counted as a replay duplicate), while two *different*
//! signature-valid receipts reusing one receipt id — or signing two
//! different roots for one work key — is equivocation evidence. The
//! operator is quarantined from that epoch onward: its cap is zero
//! (its weight stays in the denominator, so its share is burned, not
//! handed to allies) and later honest-looking receipts still earn
//! zero. Forged receipts cannot frame an operator: equivocation is
//! only ever judged on receipts whose signature verifies under the
//! operator's registered work key.
//!
//! # Honest limits (trust points this module does not remove)
//!
//! * The bond snapshot is caller-supplied. Custody binding
//!   bond <-> operator <-> work key, and proof the bond is really
//!   locked, belong to the identity/custody layer; this ledger
//!   enforces the accounting invariants *given* that snapshot. A
//!   caller that invents bonds invents weight.
//! * Assignments and assigned roots are caller-supplied. Copy
//!   resistance for an *assigned* operator (proving it executed
//!   rather than copied the root) is the bound work-proof layer's
//!   private-input commit-reveal; counts remain self-reported within
//!   assignment bounds ([`crate::contribution::SELF_REPORTED_COUNTS_LABEL`]).
//! * A wealthy actor can still buy a large share: cost makes Sybil
//!   share linear in spend, not impossible. Idle bonded weight also
//!   caps active operators (share-of-pool cap), leaving pool
//!   undistributed — the price of a cap splitting cannot defeat.
//! * The hash chain and encode checksum are tamper-*evidence*, not
//!   authentication: anchor [`ReplayContributionLedger::head_hash`]
//!   somewhere the ledger writer cannot rewrite, or a rewritten
//!   ledger with recomputed hashes is indistinguishable.
//! * Replay verifiers cast no consensus vote here and are not small
//!   validators; credit is not stake and not vote weight.

use crate::contribution::{
    BoundAssignment, ContributionError, EpochConfig, SignedWorkReceipt,
    aggregate_epoch_bound_signed,
};
use crate::hash::hash_domain;
use crate::small_operator::Role;
use crate::small_operator::identity::{IdentityCostParams, credit_cap_units};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Label that must accompany any figure derived from this ledger.
pub const REPLAY_LEDGER_LABEL: &str = "replay-verifier contribution ledger: accounting credit only, \
     not a token, not stake, not a consensus vote, no payout promise; caps are bond-share \
     caps given a caller-verified bond snapshot, assignment, and assigned roots";

/// Resource bounds: adversarial batches cannot force unbounded
/// signature verification, set construction, or ledger growth.
pub const MAX_LEDGER_OPERATORS_PER_EPOCH: usize = 10_000;
/// See [`MAX_LEDGER_OPERATORS_PER_EPOCH`].
pub const MAX_LEDGER_ASSIGNMENTS_PER_EPOCH: usize = 100_000;
/// See [`MAX_LEDGER_OPERATORS_PER_EPOCH`].
pub const MAX_LEDGER_RECEIPTS_PER_EPOCH: usize = 100_000;
/// Maximum settled epochs retained in one ledger.
pub const MAX_LEDGER_EPOCHS: usize = 100_000;
/// Maximum signature-valid receipts remembered for replay /
/// equivocation detection. Settlement fails closed (no mutation)
/// rather than forgetting receipts and reopening replay.
pub const MAX_LEDGER_SEEN_RECEIPTS: usize = 2_000_000;
/// Maximum replication cap accepted per epoch (work bound).
pub const MAX_LEDGER_REPLICATION_CAP: u64 = 1_000;
/// Maximum encoded ledger size accepted by `decode`.
pub const MAX_LEDGER_ENCODED_BYTES: usize = 64 * 1024 * 1024;

const GENESIS_DOMAIN: &[u8] = b"shc/replay-ledger/genesis/v1";
const ENTRY_DOMAIN: &[u8] = b"shc/replay-ledger/entry/v1";
const RECEIPT_DIGEST_DOMAIN: &[u8] = b"shc/replay-ledger/receipt-digest/v1";
const ASSIGNMENT_RANK_DOMAIN: &[u8] = b"shc/replay-ledger/assignment-rank/v1";
const ENCODE_CHECKSUM_DOMAIN: &[u8] = b"shc/replay-ledger/encode-checksum/v1";
const ENCODE_MAGIC: &[u8; 8] = b"SHCRLDG1";
const ENCODE_VERSION: u16 = 1;

/// Ledger configuration: identity-cost parameters plus the dispute
/// window a bond must stay locked past the settled epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayLedgerConfig {
    pub identity: IdentityCostParams,
    /// Epochs after the settled epoch the bond must remain locked
    /// (inclusive `lock_until_epoch >= epoch + dispute_lock_epochs`),
    /// so a bond cannot be withdrawn before equivocation evidence
    /// for the epoch can land. Must be non-zero.
    pub dispute_lock_epochs: u64,
}

impl ReplayLedgerConfig {
    /// Illustrative parameters (see
    /// [`IdentityCostParams::illustrative`]); assumptions, not
    /// measurements or prices.
    pub fn illustrative() -> Self {
        Self {
            identity: IdentityCostParams::illustrative(),
            dispute_lock_epochs: 2,
        }
    }

    fn validate(&self) -> Result<(), LedgerError> {
        let p = &self.identity;
        let bad = |what: &'static str| LedgerError::InvalidConfig(what);
        if p.min_bond_units == 0 {
            return Err(bad("min_bond_units must be non-zero"));
        }
        if p.bond_unit_units == 0 {
            return Err(bad("bond_unit_units must be non-zero"));
        }
        if p.work_proof_units_per_identity_epoch == 0 {
            return Err(bad(
                "work proof per identity must be non-zero, or identities are free to multiply",
            ));
        }
        if p.bond_lock_epochs == 0 {
            return Err(bad("bond_lock_epochs must be non-zero"));
        }
        if p.slash_bps_on_fake > 10_000 || p.capital_cost_bps_per_epoch > 10_000 {
            return Err(bad("bps parameters must not exceed 10000"));
        }
        // Align with the verified-identity gate. A zero (or
        // floor-to-zero at the minimum bond) slash fraction means
        // a proven fake/equivocation costs a minimum-bond identity
        // no bond at all — quarantine alone is not identity cost.
        // Custody/slashing enforcement remains caller/must-prove;
        // this only refuses pricing the offence at zero in-model.
        if p.slash_bps_on_fake == 0
            || (p.min_bond_units as u128) * (p.slash_bps_on_fake as u128) / 10_000 == 0
        {
            return Err(bad(
                "slash_bps_on_fake must slash at least one unit at the minimum bond",
            ));
        }
        if p.credited_receipts_per_weight_unit_epoch == 0 {
            return Err(bad("credited receipts rate limit must be non-zero"));
        }
        if p.max_total_weight == 0 {
            return Err(bad("max_total_weight must be non-zero"));
        }
        if self.dispute_lock_epochs == 0 {
            return Err(bad("dispute_lock_epochs must be non-zero"));
        }
        Ok(())
    }
}

/// Weight earned by one bond: `floor(bond / bond_unit)`, zero below
/// the minimum bond. Subadditive under splitting by construction.
pub fn weight_for_bond(config: &ReplayLedgerConfig, bond_units: u64) -> u64 {
    if bond_units < config.identity.min_bond_units || config.identity.bond_unit_units == 0 {
        return 0;
    }
    bond_units / config.identity.bond_unit_units
}

/// One operator's bond snapshot for an epoch, as verified by the
/// caller's custody/identity layer (see module limits). The ledger
/// re-checks every structural rule that code can check: registration
/// before the epoch, lock through the dispute window, minimum bond,
/// and one-bond / one-key uniqueness across operator ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BondSnapshot {
    pub operator_id: u64,
    /// Commitment id of the locked bond. Zero, or shared with
    /// another operator id, zeroes every sharing identity.
    pub bond_id: u64,
    pub bond_units: u64,
    /// Registered work pubkey receipts must verify under. Zero, or
    /// shared with another operator id, zeroes every sharing identity.
    pub work_pubkey: [u8; 32],
    /// Epoch the identity+bond were committed; must be strictly
    /// before the settled epoch (registration closes before the
    /// assignment seed is known).
    pub registered_epoch: u64,
    /// Epoch through which the bond stays locked, inclusive.
    pub lock_until_epoch: u64,
}

/// Everything needed to settle one epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochInput {
    pub config: EpochConfig,
    pub bonds: Vec<BondSnapshot>,
    pub assignments: Vec<BoundAssignment>,
    pub receipts: Vec<SignedWorkReceipt>,
}

/// One operator's settled row for an epoch. Every operator named in
/// the bond snapshot gets a row (weight zero when ineligible), so
/// the entry is a complete audit record of who could earn and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorSettlement {
    pub operator_id: u64,
    /// Bond weight admitted this epoch (zero when ineligible,
    /// ambiguous, or sharing a bond/key).
    pub weight: u64,
    /// Hard credit cap: bond-share of the pool, zero when
    /// quarantined. Credit never exceeds this.
    pub credit_cap_units: u64,
    /// Weighted measured-work score before the cap.
    pub raw_score: u128,
    /// Credited accounting units, at most `credit_cap_units`.
    pub credit_units: u64,
    /// Share of the caller's external pool if paid, capped like
    /// credit; `Some` only when the epoch supplied a pool.
    pub external_payment_if_paid_minor_units: Option<u64>,
    pub receipts_credited: u64,
    /// Assigned, root-matching receipts that earned zero only
    /// because the replication cap for their work was filled.
    pub receipts_zero_credit_replication_cap: u64,
    pub txs_verified_credited: u64,
}

/// One settled epoch, hash-chained to its predecessor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementEntry {
    pub epoch: u64,
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
    pub credit_pool_units: u64,
    pub external_pool_minor_units: Option<u64>,
    /// Sum of operator credit; at most the pool. The remainder is
    /// undistributed (capped/idle/quarantined share), never invented.
    pub allocated_credit_units: u64,
    /// Credit removed by bond-share caps (stays undistributed).
    pub credit_capped_units: u64,
    pub total_weight: u64,
    pub receipts_submitted: u64,
    /// Receipts earning zero before/at assignment filtering:
    /// unbonded, forged, wrong role/root, unassigned, over rate limit,
    /// quarantined, replayed, or equivocating.
    pub receipts_zero_credit_filtered: u64,
    /// Signature-valid assigned receipts skipped as structurally
    /// invalid or duplicate-id inside aggregation.
    pub receipts_skipped_invalid: u64,
    /// Exact signed receipts resubmitted (subset of filtered).
    pub receipts_replay_duplicates: u64,
    pub receipts_credited: u64,
    /// Operators newly quarantined by equivocation evidence in this
    /// epoch, sorted. Quarantine is permanent in this ledger.
    pub newly_quarantined: Vec<u64>,
    /// Operator rows sorted by operator id.
    pub operators: Vec<OperatorSettlement>,
}

impl SettlementEntry {
    /// Pool units nobody earned (capped, idle, or quarantined share).
    pub fn undistributed_credit_units(&self) -> u64 {
        self.credit_pool_units
            .saturating_sub(self.allocated_credit_units)
    }

    pub fn operator(&self, operator_id: u64) -> Option<&OperatorSettlement> {
        self.operators.iter().find(|o| o.operator_id == operator_id)
    }
}

/// Why settlement or decoding was refused. A refused settlement
/// never mutates the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    InvalidConfig(&'static str),
    EpochNotIncreasing { epoch: u64, last_epoch: u64 },
    InputTooLarge(&'static str),
    TotalWeightExceeded { total_weight: u64, max: u64 },
    Contribution(ContributionError),
    Overflow(&'static str),
    Decode(&'static str),
    ChainMismatch(&'static str),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(what) => write!(f, "invalid ledger config: {what}"),
            Self::EpochNotIncreasing { epoch, last_epoch } => write!(
                f,
                "epoch {epoch} does not strictly increase past settled epoch {last_epoch}"
            ),
            Self::InputTooLarge(what) => write!(f, "input exceeds resource bound: {what}"),
            Self::TotalWeightExceeded { total_weight, max } => {
                write!(f, "total weight {total_weight} exceeds maximum {max}")
            }
            Self::Contribution(e) => write!(f, "contribution aggregation refused: {e}"),
            Self::Overflow(what) => write!(f, "checked arithmetic overflow in {what}"),
            Self::Decode(what) => write!(f, "ledger decode refused: {what}"),
            Self::ChainMismatch(what) => write!(f, "ledger chain mismatch: {what}"),
        }
    }
}

impl std::error::Error for LedgerError {}

impl From<ContributionError> for LedgerError {
    fn from(e: ContributionError) -> Self {
        Self::Contribution(e)
    }
}

/// A signature-valid receipt remembered for replay/equivocation
/// detection. Only the digest and work/root binding are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SeenReceipt {
    digest: [u8; 32],
    work_key: [u8; 32],
    root: [u8; 32],
    epoch: u64,
}

/// Append-only multi-epoch ledger. Deliberately not `Clone`: a
/// cloned ledger would duplicate balances and the seen-receipt set,
/// letting both copies credit the same work. Persist with
/// [`Self::encode`] and restore with [`Self::decode`]; anchor
/// [`Self::head_hash`] externally (module limits).
#[derive(Debug, PartialEq, Eq)]
pub struct ReplayContributionLedger {
    config: ReplayLedgerConfig,
    entries: Vec<SettlementEntry>,
    balances: BTreeMap<u64, u64>,
    quarantined: BTreeSet<u64>,
    seen: BTreeMap<(u64, u64), SeenReceipt>,
}

impl ReplayContributionLedger {
    pub fn new(config: ReplayLedgerConfig) -> Result<Self, LedgerError> {
        config.validate()?;
        Ok(Self {
            config,
            entries: Vec::new(),
            balances: BTreeMap::new(),
            quarantined: BTreeSet::new(),
            seen: BTreeMap::new(),
        })
    }

    pub fn config(&self) -> &ReplayLedgerConfig {
        &self.config
    }

    pub fn entries(&self) -> &[SettlementEntry] {
        &self.entries
    }

    pub fn last_epoch(&self) -> Option<u64> {
        self.entries.last().map(|e| e.epoch)
    }

    /// Hash of the last settled entry, or the config-bound genesis
    /// hash when empty. Anchor this externally for tamper-evidence.
    pub fn head_hash(&self) -> [u8; 32] {
        self.entries
            .last()
            .map(|e| e.entry_hash)
            .unwrap_or_else(|| genesis_hash(&self.config))
    }

    /// Cumulative credited accounting units per operator.
    pub fn balances(&self) -> &BTreeMap<u64, u64> {
        &self.balances
    }

    pub fn balance_of(&self, operator_id: u64) -> u64 {
        self.balances.get(&operator_id).copied().unwrap_or(0)
    }

    pub fn is_quarantined(&self, operator_id: u64) -> bool {
        self.quarantined.contains(&operator_id)
    }

    pub fn quarantined(&self) -> &BTreeSet<u64> {
        &self.quarantined
    }

    pub fn seen_receipt_count(&self) -> usize {
        self.seen.len()
    }

    /// Settle one epoch. Atomic: on any error the ledger is
    /// unchanged. Input order never affects the outcome.
    ///
    /// `verify_signature` must be strict Ed25519 verification
    /// (e.g. `crate::auth::verify_signature`); receipts are only
    /// ever judged for equivocation after it accepts them.
    pub fn settle_epoch(
        &mut self,
        input: &EpochInput,
        verify_signature: &dyn Fn(&[u8; 32], &[u8; 64], &[u8]) -> bool,
    ) -> Result<SettlementEntry, LedgerError> {
        let epoch = input.config.epoch;
        if self.entries.len() >= MAX_LEDGER_EPOCHS {
            return Err(LedgerError::InputTooLarge("settled epoch count"));
        }
        if let Some(last) = self.last_epoch()
            && epoch <= last
        {
            return Err(LedgerError::EpochNotIncreasing {
                epoch,
                last_epoch: last,
            });
        }
        if input.bonds.len() > MAX_LEDGER_OPERATORS_PER_EPOCH {
            return Err(LedgerError::InputTooLarge("bond snapshot"));
        }
        if input.assignments.len() > MAX_LEDGER_ASSIGNMENTS_PER_EPOCH {
            return Err(LedgerError::InputTooLarge("assignments"));
        }
        if input.receipts.len() > MAX_LEDGER_RECEIPTS_PER_EPOCH {
            return Err(LedgerError::InputTooLarge("receipts"));
        }
        if input.config.replication_cap == 0
            || input.config.replication_cap > MAX_LEDGER_REPLICATION_CAP
        {
            return Err(LedgerError::InvalidConfig(
                "replication_cap outside 1..=MAX_LEDGER_REPLICATION_CAP",
            ));
        }

        // ---- Bond snapshot: weight, uniqueness, eligibility. ----
        let (weights, pubkeys, total_weight) = evaluate_bonds(&self.config, epoch, &input.bonds)?;
        if total_weight > self.config.identity.max_total_weight {
            return Err(LedgerError::TotalWeightExceeded {
                total_weight,
                max: self.config.identity.max_total_weight,
            });
        }

        // ---- Receipts: dedupe, authenticate, equivocation. ----
        let mut replay_duplicates = 0u64;
        let mut filtered = 0u64;
        let mut candidates: Vec<(SignedWorkReceipt, [u8; 32])> = Vec::new();
        {
            let mut seen_signed: BTreeSet<[u8; 32]> = BTreeSet::new();
            for entry in &input.receipts {
                let receipt = &entry.receipt;
                let signing_bytes = receipt.signing_bytes();
                let dedup_key =
                    hash_domain(RECEIPT_DIGEST_DOMAIN, &[&signing_bytes, &entry.signature]);
                if !seen_signed.insert(dedup_key) {
                    replay_duplicates += 1;
                    filtered += 1;
                    continue;
                }
                // Cheap filters before signature verification, so
                // unbonded spam cannot force verify work.
                let Some(pubkey) = pubkeys.get(&receipt.operator_id) else {
                    filtered += 1;
                    continue;
                };
                if entry.signature == [0u8; 64] {
                    filtered += 1;
                    continue;
                }
                // Role is deliberately NOT a pre-signature
                // filter. Receipt ids are globally unique per
                // operator in this ledger, so a signed wrong-role
                // receipt reusing an id (or signing a conflicting
                // root for a work key) is equivocation evidence;
                // filtering it before verification let an operator
                // equivocate in another role and keep earning
                // replay credit. Signature-valid wrong-role
                // receipts flow through seen/equivocation handling
                // below and earn zero at bound aggregation (the
                // kept assignments are replay-role only). Verify
                // work stays bounded by the per-epoch receipt cap
                // and the bonded-pubkey filter above.
                if !verify_signature(pubkey, &entry.signature, &signing_bytes) {
                    filtered += 1;
                    continue;
                }
                let digest = hash_domain(RECEIPT_DIGEST_DOMAIN, &[&signing_bytes]);
                candidates.push((*entry, digest));
            }
        }
        // Canonical order: outcome independent of submission order.
        candidates
            .sort_by_key(|(e, digest)| (e.receipt.operator_id, e.receipt.receipt_id, *digest));

        let mut newly_quarantined: BTreeSet<u64> = BTreeSet::new();
        let mut current: Vec<(SignedWorkReceipt, [u8; 32])> = Vec::new();
        {
            // Same content under a second signature encoding is a
            // replay duplicate, not equivocation and not new work.
            let mut batch_ids: BTreeMap<(u64, u64), [u8; 32]> = BTreeMap::new();
            for (entry, digest) in candidates {
                let receipt = &entry.receipt;
                let id_key = (receipt.operator_id, receipt.receipt_id);
                if let Some(prior) = self.seen.get(&id_key) {
                    if prior.digest == digest {
                        replay_duplicates += 1;
                    } else if !self.quarantined.contains(&receipt.operator_id) {
                        newly_quarantined.insert(receipt.operator_id);
                    }
                    filtered += 1;
                    continue;
                }
                if receipt.epoch != epoch {
                    // Signed for another epoch: earns zero here and
                    // is not recorded (submit in its own epoch).
                    filtered += 1;
                    continue;
                }
                match batch_ids.get(&id_key) {
                    Some(existing) if *existing == digest => {
                        replay_duplicates += 1;
                        filtered += 1;
                        continue;
                    }
                    Some(_) => {
                        if !self.quarantined.contains(&receipt.operator_id) {
                            newly_quarantined.insert(receipt.operator_id);
                        }
                    }
                    None => {
                        batch_ids.insert(id_key, digest);
                    }
                }
                current.push((entry, digest));
            }
        }
        // Two different signed roots for one work key, in this batch
        // or against remembered receipts, is equivocation.
        {
            let mut roots_by_work: BTreeMap<(u64, [u8; 32]), [u8; 32]> = BTreeMap::new();
            for ((operator_id, _), seen) in &self.seen {
                if seen.work_key != [0u8; 32] && seen.root != [0u8; 32] {
                    roots_by_work
                        .entry((*operator_id, seen.work_key))
                        .or_insert(seen.root);
                }
            }
            for (entry, _) in &current {
                let receipt = &entry.receipt;
                let Some(evidence) = receipt.root_evidence else {
                    continue;
                };
                if receipt.work_key == [0u8; 32] || evidence.hash == [0u8; 32] {
                    continue;
                }
                match roots_by_work.get(&(receipt.operator_id, receipt.work_key)) {
                    Some(existing) if *existing != evidence.hash => {
                        if !self.quarantined.contains(&receipt.operator_id) {
                            newly_quarantined.insert(receipt.operator_id);
                        }
                    }
                    Some(_) => {}
                    None => {
                        roots_by_work
                            .insert((receipt.operator_id, receipt.work_key), evidence.hash);
                    }
                }
            }
        }
        let effective_quarantined: BTreeSet<u64> = self
            .quarantined
            .union(&newly_quarantined)
            .copied()
            .collect();

        // Remember first canonical receipt per id (including from
        // operators quarantined this epoch: evidence is preserved).
        let mut seen_additions: BTreeMap<(u64, u64), SeenReceipt> = BTreeMap::new();
        for (entry, digest) in &current {
            let receipt = &entry.receipt;
            seen_additions
                .entry((receipt.operator_id, receipt.receipt_id))
                .or_insert(SeenReceipt {
                    digest: *digest,
                    work_key: receipt.work_key,
                    root: receipt.root_evidence.map(|e| e.hash).unwrap_or([0u8; 32]),
                    epoch,
                });
        }
        if self.seen.len() + seen_additions.len() > MAX_LEDGER_SEEN_RECEIPTS {
            return Err(LedgerError::InputTooLarge("seen receipt history"));
        }

        // ---- Assignments: replay role only, quota-capped. ----
        let kept_assignments = quota_capped_assignments(
            &self.config,
            epoch,
            &input.assignments,
            &weights,
            &effective_quarantined,
        );

        // ---- Aggregate under bond-share caps. ----
        let pool = input.config.total_credit_units;
        let caps: Vec<(u64, u64)> = weights
            .iter()
            .map(|(operator_id, weight)| {
                let cap = if effective_quarantined.contains(operator_id) {
                    0
                } else {
                    credit_cap_units(pool, *weight, total_weight)
                };
                (*operator_id, cap)
            })
            .collect();
        let cap_of: BTreeMap<u64, u64> = caps.iter().copied().collect();
        let pubkey_list: Vec<(u64, [u8; 32])> = pubkeys
            .iter()
            .filter(|(operator_id, _)| !effective_quarantined.contains(operator_id))
            .map(|(operator_id, pubkey)| (*operator_id, *pubkey))
            .collect();
        let mut to_aggregate: Vec<SignedWorkReceipt> = Vec::new();
        for (entry, _) in &current {
            if effective_quarantined.contains(&entry.receipt.operator_id) {
                filtered += 1;
            } else {
                to_aggregate.push(*entry);
            }
        }
        let bound = aggregate_epoch_bound_signed(
            &input.config,
            &to_aggregate,
            &kept_assignments,
            &caps,
            &pubkey_list,
            verify_signature,
        )?;
        filtered += bound.receipts_zero_credit_unassigned;

        // ---- Build operator rows (complete bond-snapshot audit). ----
        let agg_by_operator: BTreeMap<u64, _> = bound
            .aggregation
            .operators
            .iter()
            .map(|o| (o.operator_id, o))
            .collect();
        let mut operators: Vec<OperatorSettlement> = Vec::with_capacity(weights.len());
        let mut receipts_credited = 0u64;
        for (operator_id, weight) in &weights {
            let agg = agg_by_operator.get(operator_id);
            let credited = agg
                .map(|o| {
                    o.receipts_accepted
                        .saturating_sub(o.receipts_zero_credit_no_evidence)
                        .saturating_sub(o.receipts_zero_credit_replication_cap)
                })
                .unwrap_or(0);
            receipts_credited += credited;
            operators.push(OperatorSettlement {
                operator_id: *operator_id,
                weight: *weight,
                credit_cap_units: cap_of.get(operator_id).copied().unwrap_or(0),
                raw_score: agg.map(|o| o.raw_score).unwrap_or(0),
                credit_units: agg.map(|o| o.credit_units).unwrap_or(0),
                // External share is hard-capped at the same
                // bond share as credit (zero when quarantined), not
                // merely scaled when credit was capped: credit
                // rounding must not let the money-if-paid share
                // exceed the operator's weight share. Excess stays
                // undistributed.
                external_payment_if_paid_minor_units: input.config.external_payment.map(|pool| {
                    let external_cap = if effective_quarantined.contains(operator_id) {
                        0
                    } else {
                        credit_cap_units(pool.amount_minor_units, *weight, total_weight)
                    };
                    agg.and_then(|o| o.external_payment_if_paid_minor_units)
                        .unwrap_or(0)
                        .min(external_cap)
                }),
                receipts_credited: credited,
                receipts_zero_credit_replication_cap: agg
                    .map(|o| o.receipts_zero_credit_replication_cap)
                    .unwrap_or(0),
                txs_verified_credited: agg.map(|o| o.txs_verified).unwrap_or(0),
            });
        }

        let mut entry = SettlementEntry {
            epoch,
            prev_hash: self.head_hash(),
            entry_hash: [0u8; 32],
            credit_pool_units: pool,
            external_pool_minor_units: input.config.external_payment.map(|p| p.amount_minor_units),
            allocated_credit_units: bound.aggregation.allocated_credit_units,
            credit_capped_units: bound.credit_capped_units,
            total_weight,
            receipts_submitted: input.receipts.len() as u64,
            receipts_zero_credit_filtered: filtered,
            receipts_skipped_invalid: bound.aggregation.receipts_skipped_invalid,
            receipts_replay_duplicates: replay_duplicates,
            receipts_credited,
            newly_quarantined: newly_quarantined.iter().copied().collect(),
            operators,
        };
        entry.entry_hash = entry_hash(&entry);

        // Balance overflow is checked before any mutation (atomic).
        for operator in &entry.operators {
            self.balance_of(operator.operator_id)
                .checked_add(operator.credit_units)
                .ok_or(LedgerError::Overflow("cumulative balance"))?;
        }

        // ---- Commit. ----
        for (key, seen) in seen_additions {
            self.seen.insert(key, seen);
        }
        self.quarantined.extend(newly_quarantined);
        for operator in &entry.operators {
            if operator.credit_units > 0 {
                *self.balances.entry(operator.operator_id).or_insert(0) += operator.credit_units;
            }
        }
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Recompute the whole hash chain and every accounting invariant
    /// that can be checked from the entries alone.
    pub fn verify_chain(&self) -> Result<(), LedgerError> {
        let mut prev = genesis_hash(&self.config);
        let mut last_epoch: Option<u64> = None;
        let mut quarantined: BTreeSet<u64> = BTreeSet::new();
        let mut balances: BTreeMap<u64, u64> = BTreeMap::new();
        for entry in &self.entries {
            if entry.prev_hash != prev {
                return Err(LedgerError::ChainMismatch("prev_hash linkage"));
            }
            if entry.entry_hash != entry_hash(entry) {
                return Err(LedgerError::ChainMismatch("entry_hash recomputation"));
            }
            if let Some(last) = last_epoch
                && entry.epoch <= last
            {
                return Err(LedgerError::ChainMismatch("epochs not increasing"));
            }
            last_epoch = Some(entry.epoch);
            verify_entry_accounting(&self.config, entry, &quarantined)?;
            for operator_id in &entry.newly_quarantined {
                if !quarantined.insert(*operator_id) {
                    return Err(LedgerError::ChainMismatch("operator quarantined twice"));
                }
            }
            for operator in &entry.operators {
                if operator.credit_units > 0 {
                    let balance = balances.entry(operator.operator_id).or_insert(0);
                    *balance = balance
                        .checked_add(operator.credit_units)
                        .ok_or(LedgerError::Overflow("cumulative balance"))?;
                }
            }
            prev = entry.entry_hash;
        }
        if quarantined != self.quarantined {
            return Err(LedgerError::ChainMismatch("quarantine set"));
        }
        if balances != self.balances {
            return Err(LedgerError::ChainMismatch("cumulative balances"));
        }
        Ok(())
    }

    /// Deterministic binary encoding (config, entries, quarantine,
    /// seen-receipt history, checksum trailer). Corruption is
    /// detected on decode; authenticity still needs an externally
    /// anchored [`Self::head_hash`] (module limits).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(ENCODE_MAGIC);
        out.extend_from_slice(&ENCODE_VERSION.to_be_bytes());
        write_config(&mut out, &self.config);
        write_u64(&mut out, self.entries.len() as u64);
        for entry in &self.entries {
            write_entry(&mut out, entry);
        }
        write_u64(&mut out, self.quarantined.len() as u64);
        for operator_id in &self.quarantined {
            write_u64(&mut out, *operator_id);
        }
        write_u64(&mut out, self.seen.len() as u64);
        for ((operator_id, receipt_id), seen) in &self.seen {
            write_u64(&mut out, *operator_id);
            write_u64(&mut out, *receipt_id);
            out.extend_from_slice(&seen.digest);
            out.extend_from_slice(&seen.work_key);
            out.extend_from_slice(&seen.root);
            write_u64(&mut out, seen.epoch);
        }
        let checksum = hash_domain(ENCODE_CHECKSUM_DOMAIN, &[&out]);
        out.extend_from_slice(&checksum);
        out
    }

    /// Restore a ledger written by [`Self::encode`], verifying the
    /// checksum, hash chain, caps, accounting equations, quarantine
    /// union, and seen-history shape. Any tampering, truncation, or
    /// trailing bytes are refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, LedgerError> {
        if bytes.len() > MAX_LEDGER_ENCODED_BYTES {
            return Err(LedgerError::Decode("encoded ledger too large"));
        }
        if bytes.len() < 32 {
            return Err(LedgerError::Decode("encoded ledger truncated"));
        }
        let (body, checksum) = bytes.split_at(bytes.len() - 32);
        if hash_domain(ENCODE_CHECKSUM_DOMAIN, &[body]).as_slice() != checksum {
            return Err(LedgerError::Decode("checksum mismatch"));
        }
        let mut reader = Reader {
            bytes: body,
            pos: 0,
        };
        if reader.take(8)? != ENCODE_MAGIC.as_slice() {
            return Err(LedgerError::Decode("bad magic"));
        }
        if reader.u16()? != ENCODE_VERSION {
            return Err(LedgerError::Decode("unsupported version"));
        }
        let config = read_config(&mut reader)?;
        config.validate()?;
        let entry_count = reader.count(MAX_LEDGER_EPOCHS, "entry count")?;
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            entries.push(read_entry(&mut reader)?);
        }
        let quarantine_count = reader.count(MAX_LEDGER_SEEN_RECEIPTS, "quarantine count")?;
        let mut quarantined = BTreeSet::new();
        let mut previous = 0u64;
        for _ in 0..quarantine_count {
            let operator_id = reader.u64()?;
            if operator_id == 0 || operator_id <= previous {
                return Err(LedgerError::Decode(
                    "quarantine ids not strictly increasing",
                ));
            }
            previous = operator_id;
            quarantined.insert(operator_id);
        }
        let seen_count = reader.count(MAX_LEDGER_SEEN_RECEIPTS, "seen count")?;
        let entry_epochs: BTreeSet<u64> = entries.iter().map(|e| e.epoch).collect();
        let mut seen = BTreeMap::new();
        let mut previous_key: Option<(u64, u64)> = None;
        for _ in 0..seen_count {
            let operator_id = reader.u64()?;
            let receipt_id = reader.u64()?;
            let digest = reader.hash()?;
            let work_key = reader.hash()?;
            let root = reader.hash()?;
            let epoch = reader.u64()?;
            if operator_id == 0 || digest == [0u8; 32] || !entry_epochs.contains(&epoch) {
                return Err(LedgerError::Decode("seen receipt shape"));
            }
            if previous_key.is_some_and(|prev| (operator_id, receipt_id) <= prev) {
                return Err(LedgerError::Decode("seen keys not strictly increasing"));
            }
            previous_key = Some((operator_id, receipt_id));
            seen.insert(
                (operator_id, receipt_id),
                SeenReceipt {
                    digest,
                    work_key,
                    root,
                    epoch,
                },
            );
        }
        if reader.pos != body.len() {
            return Err(LedgerError::Decode("trailing bytes"));
        }
        // Balances are derived, never trusted from the encoding.
        let mut balances: BTreeMap<u64, u64> = BTreeMap::new();
        for entry in &entries {
            for operator in &entry.operators {
                if operator.credit_units > 0 {
                    let balance = balances.entry(operator.operator_id).or_insert(0);
                    *balance = balance
                        .checked_add(operator.credit_units)
                        .ok_or(LedgerError::Overflow("cumulative balance"))?;
                }
            }
        }
        let ledger = Self {
            config,
            entries,
            balances,
            quarantined,
            seen,
        };
        ledger.verify_chain()?;
        Ok(ledger)
    }
}

/// Evaluate a bond snapshot into `(weights, pubkeys, total_weight)`.
/// Every distinct operator id gets a weight row; ineligible,
/// ambiguous, or bond/key-sharing identities get weight zero and no
/// pubkey, so their receipts are filtered before signature checks.
fn evaluate_bonds(
    config: &ReplayLedgerConfig,
    epoch: u64,
    bonds: &[BondSnapshot],
) -> Result<(BTreeMap<u64, u64>, BTreeMap<u64, [u8; 32]>, u64), LedgerError> {
    let mut single: BTreeMap<u64, BondSnapshot> = BTreeMap::new();
    let mut ambiguous: BTreeSet<u64> = BTreeSet::new();
    for bond in bonds {
        if bond.operator_id == 0 {
            continue;
        }
        match single.get(&bond.operator_id) {
            Some(existing) if existing != bond => {
                ambiguous.insert(bond.operator_id);
            }
            Some(_) => {}
            None => {
                single.insert(bond.operator_id, *bond);
            }
        }
    }
    // One bond or one key backing several ids zeroes all of them,
    // regardless of snapshot order (no first-come advantage).
    let mut bond_owners: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut key_owners: BTreeMap<[u8; 32], BTreeSet<u64>> = BTreeMap::new();
    for bond in single.values() {
        if bond.bond_id != 0 {
            bond_owners
                .entry(bond.bond_id)
                .or_default()
                .insert(bond.operator_id);
        }
        if bond.work_pubkey != [0u8; 32] {
            key_owners
                .entry(bond.work_pubkey)
                .or_default()
                .insert(bond.operator_id);
        }
    }
    // The bond must cover BOTH horizons: the dispute window
    // past this epoch and the identity layer's bond-lock length
    // from the assignment epoch (`epoch + bond_lock_epochs - 1`,
    // mirroring `evaluate_registrations`). Previously only the
    // dispute horizon was checked, so a config with a long
    // bond_lock_epochs and a short dispute window admitted bonds
    // locked far shorter than the stated identity cost.
    let lock_required_until = epoch
        .checked_add(config.dispute_lock_epochs)
        .zip(epoch.checked_add(config.identity.bond_lock_epochs.saturating_sub(1)))
        .map(|(dispute, lock)| dispute.max(lock));
    let mut weights: BTreeMap<u64, u64> = BTreeMap::new();
    let mut pubkeys: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    let mut total_weight = 0u64;
    for bond in single.values() {
        let shared = bond.bond_id == 0
            || bond.work_pubkey == [0u8; 32]
            || bond_owners
                .get(&bond.bond_id)
                .is_some_and(|owners| owners.len() > 1)
            || key_owners
                .get(&bond.work_pubkey)
                .is_some_and(|owners| owners.len() > 1);
        let eligible = !ambiguous.contains(&bond.operator_id)
            && !shared
            && bond.registered_epoch < epoch
            && lock_required_until.is_some_and(|until| bond.lock_until_epoch >= until);
        let weight = if eligible {
            weight_for_bond(config, bond.bond_units)
        } else {
            0
        };
        if weight > 0 {
            pubkeys.insert(bond.operator_id, bond.work_pubkey);
            total_weight = total_weight
                .checked_add(weight)
                .ok_or(LedgerError::Overflow("total weight"))?;
        }
        weights.insert(bond.operator_id, weight);
    }
    Ok((weights, pubkeys, total_weight))
}

/// Keep only replay-verifier assignments for bonded, non-quarantined
/// operators, at most each operator's per-weight credited-receipt
/// rate limit, chosen by deterministic hash rank. Conflicting
/// duplicate assignments for one pair are dropped entirely (fail
/// closed). The rate limit is linear in weight, so the summed limit
/// of any identity split never exceeds the single-identity limit.
fn quota_capped_assignments(
    config: &ReplayLedgerConfig,
    epoch: u64,
    assignments: &[BoundAssignment],
    weights: &BTreeMap<u64, u64>,
    quarantined: &BTreeSet<u64>,
) -> Vec<BoundAssignment> {
    let mut by_pair: BTreeMap<(u64, [u8; 32]), BoundAssignment> = BTreeMap::new();
    let mut ambiguous: BTreeSet<(u64, [u8; 32])> = BTreeSet::new();
    for assignment in assignments {
        if assignment.role != Role::ReplayVerifier
            || assignment.work_key == [0u8; 32]
            || assignment.assigned_root == [0u8; 32]
            || quarantined.contains(&assignment.operator_id)
            || weights.get(&assignment.operator_id).copied().unwrap_or(0) == 0
        {
            continue;
        }
        let pair = (assignment.operator_id, assignment.work_key);
        match by_pair.get(&pair) {
            Some(existing) if existing != assignment => {
                ambiguous.insert(pair);
            }
            Some(_) => {}
            None => {
                by_pair.insert(pair, *assignment);
            }
        }
    }
    let mut per_operator: BTreeMap<u64, Vec<BoundAssignment>> = BTreeMap::new();
    for (pair, assignment) in by_pair {
        if ambiguous.contains(&pair) {
            continue;
        }
        per_operator
            .entry(assignment.operator_id)
            .or_default()
            .push(assignment);
    }
    let mut kept = Vec::new();
    for (operator_id, mut assigned) in per_operator {
        let weight = weights.get(&operator_id).copied().unwrap_or(0);
        let quota =
            weight.saturating_mul(config.identity.credited_receipts_per_weight_unit_epoch) as usize;
        assigned.sort_by_key(|a| {
            hash_domain(
                ASSIGNMENT_RANK_DOMAIN,
                &[
                    &epoch.to_be_bytes(),
                    &operator_id.to_be_bytes(),
                    &a.work_key,
                ],
            )
        });
        assigned.truncate(quota);
        kept.extend(assigned);
    }
    kept
}

/// Accounting invariants checkable from one entry plus the
/// quarantine set as of the previous epoch.
fn verify_entry_accounting(
    config: &ReplayLedgerConfig,
    entry: &SettlementEntry,
    prior_quarantined: &BTreeSet<u64>,
) -> Result<(), LedgerError> {
    let bad = |what: &'static str| LedgerError::ChainMismatch(what);
    if entry.operators.len() > MAX_LEDGER_OPERATORS_PER_EPOCH {
        return Err(bad("operator row count"));
    }
    let effective_quarantined: BTreeSet<u64> = prior_quarantined
        .union(&entry.newly_quarantined.iter().copied().collect())
        .copied()
        .collect();
    let mut previous_operator = 0u64;
    let mut weight_sum = 0u64;
    let mut credit_sum = 0u64;
    let mut external_sum = 0u64;
    let mut credited_sum = 0u64;
    let mut replication_sum = 0u64;
    for operator in &entry.operators {
        if operator.operator_id == 0 || operator.operator_id <= previous_operator {
            return Err(bad("operator rows not strictly increasing"));
        }
        previous_operator = operator.operator_id;
        weight_sum = weight_sum
            .checked_add(operator.weight)
            .ok_or(LedgerError::Overflow("total weight"))?;
        let expected_cap = if effective_quarantined.contains(&operator.operator_id) {
            0
        } else {
            credit_cap_units(entry.credit_pool_units, operator.weight, entry.total_weight)
        };
        if operator.credit_cap_units != expected_cap {
            return Err(bad("credit cap recomputation"));
        }
        if operator.credit_units > operator.credit_cap_units {
            return Err(bad("credit exceeds cap"));
        }
        match (
            entry.external_pool_minor_units,
            operator.external_payment_if_paid_minor_units,
        ) {
            (Some(external_pool), Some(amount)) => {
                // A rehashed/forged entry must not hand the
                // external pool to a zero-weight, quarantined, or
                // no-work operator, nor exceed any operator's bond
                // share of that pool (the settle path caps it so).
                let external_cap = if effective_quarantined.contains(&operator.operator_id) {
                    0
                } else {
                    credit_cap_units(external_pool, operator.weight, entry.total_weight)
                };
                if amount > external_cap || (amount > 0 && operator.raw_score == 0) {
                    return Err(bad("external share exceeds bond-share cap"));
                }
                external_sum = external_sum
                    .checked_add(amount)
                    .ok_or(LedgerError::Overflow("external pool"))?;
            }
            (None, None) => {}
            _ => return Err(bad("external pool presence mismatch")),
        }
        // No-work rows earn nothing, and credited replay
        // receipts each verified at least one tx (role capability
        // leaves txs_verified as their only measured work).
        if operator.raw_score == 0 && operator.credit_units > 0 {
            return Err(bad("credit without raw score"));
        }
        if (operator.receipts_credited == 0) != (operator.txs_verified_credited == 0)
            || operator.txs_verified_credited < operator.receipts_credited
        {
            return Err(bad("credited txs/receipts mismatch"));
        }
        credit_sum = credit_sum
            .checked_add(operator.credit_units)
            .ok_or(LedgerError::Overflow("allocated credit"))?;
        // Checked, like every other sum here. These two were
        // plain `+=`, so a crafted (checksum/chain-recomputed)
        // entry with huge per-operator counts panicked decode in
        // debug builds and wrapped the accounting equation in
        // release builds instead of being refused.
        credited_sum = credited_sum
            .checked_add(operator.receipts_credited)
            .ok_or(LedgerError::Overflow("credited receipts"))?;
        replication_sum = replication_sum
            .checked_add(operator.receipts_zero_credit_replication_cap)
            .ok_or(LedgerError::Overflow("replication-capped receipts"))?;
    }
    if weight_sum != entry.total_weight || entry.total_weight > config.identity.max_total_weight {
        return Err(bad("total weight recomputation"));
    }
    if credit_sum != entry.allocated_credit_units
        || entry.allocated_credit_units > entry.credit_pool_units
    {
        return Err(bad("allocated credit recomputation"));
    }
    // Capped credit came out of the pool, so it cannot
    // exceed what was left undistributed; submitted receipts are
    // bounded by the per-epoch input bound; newly quarantined
    // operators must be bonded rows in this entry (equivocation is
    // only judged on signature-valid bonded receipts).
    if entry.credit_capped_units > entry.undistributed_credit_units()
        || entry.receipts_submitted > MAX_LEDGER_RECEIPTS_PER_EPOCH as u64
    {
        return Err(bad("capped/submitted recomputation"));
    }
    {
        let row_ids: BTreeSet<u64> = entry.operators.iter().map(|o| o.operator_id).collect();
        if entry
            .newly_quarantined
            .iter()
            .any(|operator_id| !row_ids.contains(operator_id))
        {
            return Err(bad("newly quarantined operator has no bond row"));
        }
    }
    if let Some(external_pool) = entry.external_pool_minor_units
        && external_sum > external_pool
    {
        return Err(bad("external allocation exceeds pool"));
    }
    if credited_sum != entry.receipts_credited {
        return Err(bad("credited receipt recomputation"));
    }
    let accounted = entry
        .receipts_zero_credit_filtered
        .checked_add(entry.receipts_skipped_invalid)
        .and_then(|v| v.checked_add(replication_sum))
        .and_then(|v| v.checked_add(entry.receipts_credited))
        .ok_or(LedgerError::Overflow("receipt accounting"))?;
    if accounted != entry.receipts_submitted
        || entry.receipts_replay_duplicates > entry.receipts_zero_credit_filtered
    {
        return Err(bad("receipt accounting equation"));
    }
    let mut previous_quarantined = 0u64;
    for operator_id in &entry.newly_quarantined {
        if *operator_id == 0
            || *operator_id <= previous_quarantined
            || prior_quarantined.contains(operator_id)
        {
            return Err(bad("newly quarantined shape"));
        }
        previous_quarantined = *operator_id;
    }
    Ok(())
}

fn genesis_hash(config: &ReplayLedgerConfig) -> [u8; 32] {
    let mut bytes = Vec::new();
    write_config(&mut bytes, config);
    hash_domain(GENESIS_DOMAIN, &[&bytes])
}

fn entry_hash(entry: &SettlementEntry) -> [u8; 32] {
    let mut bytes = Vec::new();
    write_entry_fields(&mut bytes, entry, false);
    hash_domain(ENTRY_DOMAIN, &[&bytes])
}

fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn write_config(out: &mut Vec<u8>, config: &ReplayLedgerConfig) {
    let p = &config.identity;
    for value in [
        p.min_bond_units,
        p.bond_unit_units,
        p.work_proof_units_per_identity_epoch,
        p.bond_lock_epochs,
        p.slash_bps_on_fake,
        p.capital_cost_bps_per_epoch,
        p.credited_receipts_per_weight_unit_epoch,
        p.max_total_weight,
        config.dispute_lock_epochs,
    ] {
        write_u64(out, value);
    }
}

fn write_entry(out: &mut Vec<u8>, entry: &SettlementEntry) {
    write_entry_fields(out, entry, true);
}

fn write_entry_fields(out: &mut Vec<u8>, entry: &SettlementEntry, include_hash: bool) {
    write_u64(out, entry.epoch);
    out.extend_from_slice(&entry.prev_hash);
    if include_hash {
        out.extend_from_slice(&entry.entry_hash);
    }
    write_u64(out, entry.credit_pool_units);
    match entry.external_pool_minor_units {
        Some(amount) => {
            out.push(1);
            write_u64(out, amount);
        }
        None => out.push(0),
    }
    for value in [
        entry.allocated_credit_units,
        entry.credit_capped_units,
        entry.total_weight,
        entry.receipts_submitted,
        entry.receipts_zero_credit_filtered,
        entry.receipts_skipped_invalid,
        entry.receipts_replay_duplicates,
        entry.receipts_credited,
    ] {
        write_u64(out, value);
    }
    write_u64(out, entry.newly_quarantined.len() as u64);
    for operator_id in &entry.newly_quarantined {
        write_u64(out, *operator_id);
    }
    write_u64(out, entry.operators.len() as u64);
    for operator in &entry.operators {
        write_u64(out, operator.operator_id);
        write_u64(out, operator.weight);
        write_u64(out, operator.credit_cap_units);
        out.extend_from_slice(&operator.raw_score.to_be_bytes());
        write_u64(out, operator.credit_units);
        match operator.external_payment_if_paid_minor_units {
            Some(amount) => {
                out.push(1);
                write_u64(out, amount);
            }
            None => out.push(0),
        }
        write_u64(out, operator.receipts_credited);
        write_u64(out, operator.receipts_zero_credit_replication_cap);
        write_u64(out, operator.txs_verified_credited);
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, len: usize) -> Result<&[u8], LedgerError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(LedgerError::Decode("length overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(LedgerError::Decode("truncated"))?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, LedgerError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, LedgerError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64, LedgerError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }

    fn u128(&mut self) -> Result<u128, LedgerError> {
        Ok(u128::from_be_bytes(
            self.take(16)?.try_into().expect("16 bytes"),
        ))
    }

    fn hash(&mut self) -> Result<[u8; 32], LedgerError> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }

    fn option_u64(&mut self) -> Result<Option<u64>, LedgerError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err(LedgerError::Decode("bad option tag")),
        }
    }

    fn count(&mut self, max: usize, what: &'static str) -> Result<usize, LedgerError> {
        let value = self.u64()?;
        if value > max as u64 {
            return Err(LedgerError::Decode(what));
        }
        Ok(value as usize)
    }
}

fn read_config(reader: &mut Reader) -> Result<ReplayLedgerConfig, LedgerError> {
    Ok(ReplayLedgerConfig {
        identity: IdentityCostParams {
            min_bond_units: reader.u64()?,
            bond_unit_units: reader.u64()?,
            work_proof_units_per_identity_epoch: reader.u64()?,
            bond_lock_epochs: reader.u64()?,
            slash_bps_on_fake: reader.u64()?,
            capital_cost_bps_per_epoch: reader.u64()?,
            credited_receipts_per_weight_unit_epoch: reader.u64()?,
            max_total_weight: reader.u64()?,
        },
        dispute_lock_epochs: reader.u64()?,
    })
}

fn read_entry(reader: &mut Reader) -> Result<SettlementEntry, LedgerError> {
    let epoch = reader.u64()?;
    let prev_hash = reader.hash()?;
    let entry_hash = reader.hash()?;
    let credit_pool_units = reader.u64()?;
    let external_pool_minor_units = reader.option_u64()?;
    let allocated_credit_units = reader.u64()?;
    let credit_capped_units = reader.u64()?;
    let total_weight = reader.u64()?;
    let receipts_submitted = reader.u64()?;
    let receipts_zero_credit_filtered = reader.u64()?;
    let receipts_skipped_invalid = reader.u64()?;
    let receipts_replay_duplicates = reader.u64()?;
    let receipts_credited = reader.u64()?;
    let quarantine_count = reader.count(MAX_LEDGER_OPERATORS_PER_EPOCH, "quarantine count")?;
    let mut newly_quarantined = Vec::with_capacity(quarantine_count);
    for _ in 0..quarantine_count {
        newly_quarantined.push(reader.u64()?);
    }
    let operator_count = reader.count(MAX_LEDGER_OPERATORS_PER_EPOCH, "operator count")?;
    let mut operators = Vec::with_capacity(operator_count);
    for _ in 0..operator_count {
        operators.push(OperatorSettlement {
            operator_id: reader.u64()?,
            weight: reader.u64()?,
            credit_cap_units: reader.u64()?,
            raw_score: reader.u128()?,
            credit_units: reader.u64()?,
            external_payment_if_paid_minor_units: reader.option_u64()?,
            receipts_credited: reader.u64()?,
            receipts_zero_credit_replication_cap: reader.u64()?,
            txs_verified_credited: reader.u64()?,
        });
    }
    Ok(SettlementEntry {
        epoch,
        prev_hash,
        entry_hash,
        credit_pool_units,
        external_pool_minor_units,
        allocated_credit_units,
        credit_capped_units,
        total_weight,
        receipts_submitted,
        receipts_zero_credit_filtered,
        receipts_skipped_invalid,
        receipts_replay_duplicates,
        receipts_credited,
        newly_quarantined,
        operators,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitting_a_bond_budget_never_creates_weight_or_cap() {
        // Deterministic sweep: every split of a budget into pieces
        // has summed weight and summed pool cap no greater than the
        // single-identity values (floors/minimum only destroy).
        let config = ReplayLedgerConfig::illustrative();
        for budget in [0u64, 999, 1_000, 1_999, 10_000, 12_345, 100_000] {
            let single_weight = weight_for_bond(&config, budget);
            for pieces in 2u64..=20 {
                let piece = budget / pieces;
                let split_weight = pieces * weight_for_bond(&config, piece);
                assert!(
                    split_weight <= single_weight,
                    "budget {budget} split {pieces}x{piece}: weight {split_weight} > {single_weight}"
                );
                // Cap comparison with a fixed honest weight in the
                // denominator, as in a real epoch.
                let honest = 37u64;
                let pool = 10_000u64;
                let single_cap = credit_cap_units(pool, single_weight, honest + single_weight);
                let piece_weight = weight_for_bond(&config, piece);
                let split_cap =
                    pieces * credit_cap_units(pool, piece_weight, honest + pieces * piece_weight);
                assert!(
                    split_cap <= single_cap,
                    "budget {budget} split {pieces}: cap {split_cap} > {single_cap}"
                );
            }
        }
    }

    #[test]
    fn invalid_config_is_refused() {
        let mut config = ReplayLedgerConfig::illustrative();
        config.dispute_lock_epochs = 0;
        assert!(ReplayContributionLedger::new(config).is_err());
        let mut config = ReplayLedgerConfig::illustrative();
        config.identity.min_bond_units = 0;
        assert!(ReplayContributionLedger::new(config).is_err());
    }

    #[test]
    fn crafted_entry_count_overflow_is_refused_not_panicked() {
        // Per-operator credited/replication counts near
        // u64::MAX must overflow-check in verify_entry_accounting
        // (the decode path for a checksum/chain-recomputed entry),
        // never panic or wrap the accounting equation.
        let config = ReplayLedgerConfig::illustrative();
        let row = |operator_id: u64| OperatorSettlement {
            operator_id,
            weight: 0,
            credit_cap_units: 0,
            raw_score: 1,
            credit_units: 0,
            external_payment_if_paid_minor_units: None,
            receipts_credited: u64::MAX,
            receipts_zero_credit_replication_cap: u64::MAX,
            txs_verified_credited: u64::MAX,
        };
        let entry = SettlementEntry {
            epoch: 1,
            prev_hash: [0u8; 32],
            entry_hash: [0u8; 32],
            credit_pool_units: 0,
            external_pool_minor_units: None,
            allocated_credit_units: 0,
            credit_capped_units: 0,
            total_weight: 0,
            receipts_submitted: 0,
            receipts_zero_credit_filtered: 0,
            receipts_skipped_invalid: 0,
            receipts_replay_duplicates: 0,
            receipts_credited: 0,
            newly_quarantined: Vec::new(),
            operators: vec![row(1), row(2)],
        };
        assert!(matches!(
            verify_entry_accounting(&config, &entry, &BTreeSet::new()),
            Err(LedgerError::Overflow(_))
        ));
        // Zero / floor-to-zero slash pricing is refused at config.
        let mut no_slash = ReplayLedgerConfig::illustrative();
        no_slash.identity.slash_bps_on_fake = 0;
        assert!(ReplayContributionLedger::new(no_slash).is_err());
        let mut dust_slash = ReplayLedgerConfig::illustrative();
        dust_slash.identity.slash_bps_on_fake = 1; // 1bp of 1,000 floors to 0
        assert!(ReplayContributionLedger::new(dust_slash).is_err());
    }

    #[test]
    fn empty_ledger_roundtrips_and_head_is_config_bound() {
        let ledger = ReplayContributionLedger::new(ReplayLedgerConfig::illustrative()).unwrap();
        let restored = ReplayContributionLedger::decode(&ledger.encode()).unwrap();
        assert_eq!(restored.head_hash(), ledger.head_hash());
        assert_eq!(restored.entries().len(), 0);
        let mut other_config = ReplayLedgerConfig::illustrative();
        other_config.dispute_lock_epochs = 3;
        let other = ReplayContributionLedger::new(other_config).unwrap();
        assert_ne!(other.head_hash(), ledger.head_hash());
    }
}
