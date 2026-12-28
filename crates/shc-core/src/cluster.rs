//! Local multi-node cluster harness prototype.
//!
//! # Simulation only — read this first
//!
//! This module is a **deterministic, in-process simulation**. It opens no
//! sockets, speaks no network protocol, runs no consensus or fork choice,
//! contacts no validator, and makes **no mainnet claim of any kind**. A
//! "node" here is a struct in the same process; a "message" is a plain
//! data value handed from one struct to another; "finalized" below is a
//! simulation-local majority-applied count, not Solana cluster finality.
//! The state root is a non-cryptographic FNV-1a based commitment for
//! comparing simulated states, not a Solana bank hash and not evidence
//! about who produced a state.
//!
//! Purpose: prototype the *shape* of cluster behaviour Hypercore will
//! eventually need to reason about — batch distribution to N nodes,
//! state-diff sync messages as data, identical-root checking, missing /
//! duplicate transaction detection, and lag / drop / duplicate fault
//! injection under a deterministic seed — so those behaviours can be
//! tested locally before any real networking exists.
//!
//! # Model
//!
//! * The harness keeps a canonical log of submitted batches and a
//!   canonical ("oracle") state that applies each batch exactly once.
//!   The oracle is a simulation reference for expected roots and diffs;
//!   it is not a leader, a validator, or a source of truth a real node
//!   could consult.
//! * [`DistributionModel::ReplicatedExecution`]: every node receives the
//!   batch itself ([`SyncMessage::Batch`]) and executes it locally.
//! * [`DistributionModel::LeaderDiffSync`]: a nominal rotating leader
//!   (`batch_id % node_count`) receives the batch; every other node
//!   receives the resulting [`StateDiffMessage`] and applies its writes
//!   without re-executing. (The diff is computed by the oracle; a real
//!   leader computing and signing it is out of scope.)
//! * Nodes apply batches strictly in `batch_id` order. A batch that
//!   arrives ahead of a missing predecessor is buffered, not applied,
//!   so a gap is visible instead of silently reordered.
//! * Execution semantics are deliberately tiny: a transfer succeeds iff
//!   `from != to`, `lamports > 0`, and the source balance covers it.
//!   A transaction id already processed (committed *or* failed) is a
//!   duplicate and is never executed again.
//!
//! # Fault injection
//!
//! [`FaultPlan`] combines explicit faults ([`Fault::Drop`],
//! [`Fault::Duplicate`], [`Fault::Lag`]) with seeded probabilistic
//! faults (per-mille rates). Seeded decisions are a pure function of
//! `(seed, node, batch_id)`, so the same seed always reproduces the
//! same run regardless of submission timing. [`Cluster::inject_tamper`]
//! corrupts one node's balance directly to model divergence.
//!
//! # Five-number accounting (per node)
//!
//! Mirrors the pipeline definitions, adapted to the cluster:
//! `offered` = transactions in batches submitted to the cluster (every
//! node is intended to receive every batch, so a drop shows up as a gap
//! below `offered`, not as a smaller `offered`); `accepted` =
//! transactions in batches first delivered into the node's inbox
//! (duplicate deliveries do not count again); `executed` = transactions
//! the node processed in order (executed locally, or applied via a
//! state diff); `committed` = executed successfully; `finalized` =
//! committed transactions in batches a strict majority of nodes have
//! applied (simulation-local finality only). Invariants:
//! `offered >= accepted >= executed >= committed >= finalized`,
//! `executed == committed + failed_execution`, and
//! `accepted == executed + duplicate_txs + buffered_txs`.
//!
//! This file is intentionally self-contained (std only, no `crate::`
//! imports) so it can be verified standalone with `rustc --test` and
//! compiled directly into the multi-process harness driver that
//! `scripts/cluster-harness.sh` generates in a temp directory (the
//! harness section at the bottom of this file: sustained-run config,
//! hardware profile, five-number TPS, one-node-per-process simulation,
//! coordinator aggregation).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Label attached to every report this module produces.
pub const SIMULATION_LABEL: &str =
    "local cluster simulation only: no sockets, no consensus, no mainnet";

/// Simulated node identifier: `0..node_count`.
pub type NodeId = u32;
/// Simulated account identifier (32 bytes, as in the rest of shc-core).
pub type AccountId = [u8; 32];
/// Simulated transaction identifier (32 bytes).
pub type TxId = [u8; 32];
/// Non-cryptographic simulated state commitment. See module docs.
pub type StateRoot = [u8; 32];

/// Deterministic simulated account id for tests and synthetic workloads.
/// Not a key; carries no authorization.
pub fn sim_account(n: u64) -> AccountId {
    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&n.to_le_bytes());
    id[8] = 0xA0;
    id
}

/// One simulated transfer transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimTx {
    pub id: TxId,
    /// Canonical ordering key inside the submitted stream.
    pub seq: u64,
    pub from: AccountId,
    pub to: AccountId,
    pub lamports: u64,
}

/// Builds a simulated transaction with a deterministic id derived from
/// its fields (including `seq`, so reusing the same value is exactly
/// how a duplicate is modelled).
pub fn sim_tx(seq: u64, from: AccountId, to: AccountId, lamports: u64) -> SimTx {
    let mut buf = Vec::with_capacity(8 + 32 + 32 + 8);
    buf.extend_from_slice(b"shc-cluster-sim-tx-v1");
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&from);
    buf.extend_from_slice(&to);
    buf.extend_from_slice(&lamports.to_le_bytes());
    SimTx {
        id: hash32(&buf),
        seq,
        from,
        to,
        lamports,
    }
}

/// How a submitted batch reaches the nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistributionModel {
    /// Every node receives the batch and executes it locally.
    ReplicatedExecution,
    /// Rotating nominal leader executes; followers apply the state diff.
    LeaderDiffSync,
}

/// One explicit fault, targeted at one node's copy of one batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The node's copy is never delivered (until an explicit resync).
    Drop { node: NodeId, batch_id: u64 },
    /// The node's copy is delivered twice; the second must be detected.
    Duplicate { node: NodeId, batch_id: u64 },
    /// The node's copy is delayed by `rounds` simulation rounds.
    Lag {
        node: NodeId,
        batch_id: u64,
        rounds: u64,
    },
}

/// Fault-injection plan: explicit faults plus seeded per-mille rates.
///
/// Seeded decisions hash `(seed, node, batch_id, fault-kind)`, so they
/// are reproducible and independent of delivery order. A rate of 0
/// disables that fault kind; 1000 means it always fires.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultPlan {
    pub seed: u64,
    pub explicit: Vec<Fault>,
    pub drop_per_mille: u32,
    pub duplicate_per_mille: u32,
    pub lag_per_mille: u32,
    /// Delay applied when a seeded lag fires.
    pub lag_rounds: u64,
}

impl FaultPlan {
    /// No faults at all.
    pub fn none() -> Self {
        Self::default()
    }

    /// Seeded faults only; set the per-mille rates on the result.
    pub fn seeded(seed: u64) -> Self {
        Self {
            seed,
            ..Self::default()
        }
    }

    pub fn with_drop(mut self, node: NodeId, batch_id: u64) -> Self {
        self.explicit.push(Fault::Drop { node, batch_id });
        self
    }

    pub fn with_duplicate(mut self, node: NodeId, batch_id: u64) -> Self {
        self.explicit.push(Fault::Duplicate { node, batch_id });
        self
    }

    pub fn with_lag(mut self, node: NodeId, batch_id: u64, rounds: u64) -> Self {
        self.explicit.push(Fault::Lag {
            node,
            batch_id,
            rounds,
        });
        self
    }

    fn resolve(&self, node: NodeId, batch_id: u64) -> ResolvedFault {
        let mut resolved = ResolvedFault::default();
        for fault in &self.explicit {
            match *fault {
                Fault::Drop {
                    node: n,
                    batch_id: b,
                } if n == node && b == batch_id => resolved.drop = true,
                Fault::Duplicate {
                    node: n,
                    batch_id: b,
                } if n == node && b == batch_id => resolved.duplicate = true,
                Fault::Lag {
                    node: n,
                    batch_id: b,
                    rounds,
                } if n == node && b == batch_id => {
                    resolved.lag_rounds = resolved.lag_rounds.max(rounds)
                }
                _ => {}
            }
        }
        if seeded_hit(self.seed, node, batch_id, 1, self.drop_per_mille) {
            resolved.drop = true;
        }
        if seeded_hit(self.seed, node, batch_id, 2, self.duplicate_per_mille) {
            resolved.duplicate = true;
        }
        if seeded_hit(self.seed, node, batch_id, 3, self.lag_per_mille) {
            resolved.lag_rounds = resolved.lag_rounds.max(self.lag_rounds);
        }
        resolved
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct ResolvedFault {
    drop: bool,
    duplicate: bool,
    lag_rounds: u64,
}

/// Cluster construction parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterConfig {
    pub distribution: DistributionModel,
    pub faults: FaultPlan,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            distribution: DistributionModel::ReplicatedExecution,
            faults: FaultPlan::none(),
        }
    }
}

/// A batch of transactions as delivered to a node that executes locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchMessage {
    pub batch_id: u64,
    pub txs: Vec<SimTx>,
}

/// One account write inside a state diff: the full post-batch balance
/// and version, applied absolutely (not as a delta).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountWrite {
    pub account: AccountId,
    pub balance: u64,
    pub version: u64,
}

/// State-diff sync message, as plain data. A follower applies `writes`
/// and must land on `root_after`; landing elsewhere is divergence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDiffMessage {
    pub batch_id: u64,
    /// Nominal producer (rotating leader). Unsigned simulation data:
    /// nothing here authenticates the producer.
    pub producer: NodeId,
    /// Every transaction id in the batch, in batch order.
    pub tx_ids: Vec<TxId>,
    pub committed_tx_ids: Vec<TxId>,
    pub failed_tx_ids: Vec<TxId>,
    /// Ids already processed in an earlier batch; never re-executed.
    pub duplicate_tx_ids: Vec<TxId>,
    /// Sorted by account.
    pub writes: Vec<AccountWrite>,
    pub root_after: StateRoot,
}

/// Anything that can be delivered to a node. Data only; no transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncMessage {
    Batch(BatchMessage),
    StateDiff(StateDiffMessage),
}

impl SyncMessage {
    pub fn batch_id(&self) -> u64 {
        match self {
            SyncMessage::Batch(m) => m.batch_id,
            SyncMessage::StateDiff(m) => m.batch_id,
        }
    }

    pub fn tx_count(&self) -> usize {
        match self {
            SyncMessage::Batch(m) => m.txs.len(),
            SyncMessage::StateDiff(m) => m.tx_ids.len(),
        }
    }

    pub fn kind(&self) -> MessageKind {
        match self {
            SyncMessage::Batch(_) => MessageKind::Batch,
            SyncMessage::StateDiff(_) => MessageKind::StateDiff,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Batch,
    StateDiff,
}

/// What happened to one delivery attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// Delivered and applied (possibly draining buffered successors).
    Applied,
    /// Delivered but buffered behind a missing predecessor batch.
    Buffered,
    /// Delivered, but the batch was already applied or buffered.
    DuplicateDetected,
    /// Fault-injected drop: never delivered.
    Dropped,
    /// Fault-injected lag: scheduled for a later round.
    Delayed { deliver_at_round: u64 },
    /// Invalid diff shape/producer or inbox bound;
    /// not buffered, not applied.
    RejectedInvalid,
}

/// One entry in the cluster's message log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub round: u64,
    pub to: NodeId,
    pub batch_id: u64,
    pub kind: MessageKind,
    pub outcome: DeliveryOutcome,
}

/// Result of submitting one batch to the cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchReceipt {
    pub batch_id: u64,
    /// Nominal rotating leader for this batch.
    pub leader: NodeId,
    /// Canonical state diff for the batch (the sync message followers
    /// receive under [`DistributionModel::LeaderDiffSync`]).
    pub diff: StateDiffMessage,
    /// Delivery records created by this submission.
    pub deliveries: Vec<DeliveryRecord>,
    pub label: &'static str,
}

/// Five-number accounting for one node, plus the counters needed to
/// explain every gap between the five. See module docs for definitions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeAccounting {
    pub offered: usize,
    pub accepted: usize,
    pub executed: usize,
    pub committed: usize,
    pub finalized: usize,
    /// Executed but failed (e.g. insufficient balance).
    pub failed_execution: usize,
    /// Transaction ids rejected as already-processed duplicates.
    pub duplicate_txs: usize,
    /// Whole-batch duplicate deliveries detected.
    pub duplicate_deliveries: usize,
    /// Batches fault-dropped for this node (historical; a later resync
    /// does not erase the record).
    pub dropped_batches: usize,
    /// Batches currently buffered behind a missing predecessor.
    pub buffered_batches: usize,
    /// Transactions in those buffered batches.
    pub buffered_txs: usize,
    pub applied_batches: usize,
}

impl NodeAccounting {
    /// Checks the invariants from the module docs.
    pub fn reconciles(&self) -> bool {
        self.offered >= self.accepted
            && self.accepted >= self.executed
            && self.executed >= self.committed
            && self.committed >= self.finalized
            && self.executed == self.committed + self.failed_execution
            && self.accepted == self.executed + self.duplicate_txs + self.buffered_txs
    }
}

/// Health flags for one node. `InSync` appears only when nothing else
/// does; a node can carry several problem flags at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeFlag {
    InSync,
    /// Behind the submitted tip, but the missing batches are still in
    /// flight (lag) or buffered — not lost.
    Lagging {
        behind_batches: usize,
    },
    /// Batches are neither applied, buffered, nor in flight: dropped,
    /// and only an explicit resync will heal the node.
    MissingBatches {
        batch_ids: Vec<u64>,
    },
    /// Batches are buffered behind a missing predecessor.
    BufferedOutOfOrder {
        batch_ids: Vec<u64>,
    },
    /// Duplicate deliveries or duplicate transaction ids were detected
    /// (historical; roots may still be identical).
    DuplicateDetected {
        duplicate_txs: usize,
    },
    /// The node's root at its applied height differs from the canonical
    /// root at the same height. A merely lagging node is *not*
    /// divergent: its root is compared at its own height.
    Divergent {
        expected_root: StateRoot,
        actual_root: StateRoot,
    },
}

/// Audit view of one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAudit {
    pub node: NodeId,
    /// Batches applied, in order, from batch 0.
    pub applied_batches: usize,
    pub last_applied_batch: Option<u64>,
    pub root: StateRoot,
    /// Canonical root after the same number of batches.
    pub expected_root_at_height: StateRoot,
    pub flags: Vec<NodeFlag>,
    /// Submitted batches this node has not applied.
    pub missing_batch_ids: Vec<u64>,
    /// Transaction ids in those missing batches (deduplicated, sorted).
    pub missing_tx_ids: Vec<TxId>,
    /// Duplicate transaction ids this node has detected.
    pub duplicate_tx_ids: Vec<TxId>,
    pub accounting: NodeAccounting,
}

impl NodeAudit {
    pub fn is_divergent(&self) -> bool {
        self.flags
            .iter()
            .any(|f| matches!(f, NodeFlag::Divergent { .. }))
    }

    pub fn is_in_sync(&self) -> bool {
        self.flags == [NodeFlag::InSync]
    }
}

/// Audit view of the whole simulated cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterAudit {
    pub label: &'static str,
    pub submitted_batches: usize,
    pub submitted_txs: usize,
    /// True iff every node is at the same height with the same root.
    pub all_roots_identical: bool,
    /// Root held by a strict majority of nodes, if any. Simulation
    /// bookkeeping only; this is not consensus.
    pub consensus_root: Option<StateRoot>,
    pub nodes: Vec<NodeAudit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterError {
    ZeroNodes,
    DuplicateGenesisAccount(AccountId),
    EmptyBatch,
    UnknownNode(NodeId),
    /// Core cluster input over hard bound.
    TooLarge(&'static str),
}

impl fmt::Display for ClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClusterError::ZeroNodes => write!(f, "cluster needs at least one node"),
            ClusterError::DuplicateGenesisAccount(_) => {
                write!(f, "duplicate account in genesis balances")
            }
            ClusterError::EmptyBatch => write!(f, "cannot submit an empty batch"),
            ClusterError::UnknownNode(node) => write!(f, "unknown node {node}"),
            ClusterError::TooLarge(what) => write!(f, "cluster input too large: {what}"),
        }
    }
}

impl std::error::Error for ClusterError {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AccountSim {
    balance: u64,
    version: u64,
}

/// The tiny simulated state every node (and the oracle) carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SimState {
    accounts: BTreeMap<AccountId, AccountSim>,
    seen: BTreeSet<TxId>,
}

struct BatchOutcome {
    committed: Vec<TxId>,
    failed: Vec<TxId>,
    duplicates: Vec<TxId>,
    writes: Vec<AccountWrite>,
}

impl SimState {
    fn root(&self) -> StateRoot {
        let mut buf = Vec::with_capacity(32 + self.accounts.len() * 48);
        buf.extend_from_slice(b"shc-cluster-sim-root-v2");
        buf.extend_from_slice(&(self.accounts.len() as u64).to_le_bytes());
        for (account, state) in &self.accounts {
            buf.extend_from_slice(account);
            buf.extend_from_slice(&state.balance.to_le_bytes());
            buf.extend_from_slice(&state.version.to_le_bytes());
        }
        sha256_digest(&buf)
    }

    fn balance(&self, account: &AccountId) -> u64 {
        self.accounts.get(account).map_or(0, |a| a.balance)
    }

    /// Executes a batch in given order. Duplicate ids (already seen, or
    /// repeated inside this batch) are reported, never re-executed.
    fn execute_batch(&mut self, txs: &[SimTx]) -> BatchOutcome {
        let mut outcome = BatchOutcome {
            committed: Vec::new(),
            failed: Vec::new(),
            duplicates: Vec::new(),
            writes: Vec::new(),
        };
        let mut touched: BTreeSet<AccountId> = BTreeSet::new();
        for tx in txs {
            if !self.seen.insert(tx.id) {
                outcome.duplicates.push(tx.id);
                continue;
            }
            let from_balance = self.balance(&tx.from);
            let ok = tx.from != tx.to
                && tx.lamports > 0
                && from_balance >= tx.lamports
                && self.balance(&tx.to).checked_add(tx.lamports).is_some();
            if !ok {
                outcome.failed.push(tx.id);
                continue;
            }
            let from = self.accounts.entry(tx.from).or_default();
            from.balance -= tx.lamports;
            from.version += 1;
            let to = self.accounts.entry(tx.to).or_default();
            to.balance += tx.lamports;
            to.version += 1;
            touched.insert(tx.from);
            touched.insert(tx.to);
            outcome.committed.push(tx.id);
        }
        outcome.writes = touched
            .into_iter()
            .map(|account| {
                let state = self.accounts[&account];
                AccountWrite {
                    account,
                    balance: state.balance,
                    version: state.version,
                }
            })
            .collect();
        outcome
    }

    /// Applies a state diff absolutely. Returns the resulting root.
    fn apply_diff(&mut self, diff: &StateDiffMessage) -> StateRoot {
        for write in &diff.writes {
            self.accounts.insert(
                write.account,
                AccountSim {
                    balance: write.balance,
                    version: write.version,
                },
            );
        }
        for id in diff
            .committed_tx_ids
            .iter()
            .chain(diff.failed_tx_ids.iter())
        {
            self.seen.insert(*id);
        }
        self.root()
    }
}

#[derive(Debug)]
struct Node {
    id: NodeId,
    cluster_size: Option<usize>,
    state: SimState,
    /// Next batch the node may apply; batches apply strictly in order.
    next_batch: u64,
    inbox: BTreeMap<u64, SyncMessage>,
    accepted: usize,
    executed: usize,
    committed: usize,
    failed_execution: usize,
    duplicate_txs: usize,
    duplicate_tx_ids: Vec<TxId>,
    duplicate_tx_id_set: BTreeSet<TxId>,
    duplicate_deliveries: usize,
    dropped_batches: usize,
    committed_per_batch: BTreeMap<u64, usize>,
}

impl Node {
    fn new(id: NodeId, genesis: &BTreeMap<AccountId, u64>) -> Self {
        let mut state = SimState::default();
        for (account, balance) in genesis {
            state.accounts.insert(
                *account,
                AccountSim {
                    balance: *balance,
                    version: 0,
                },
            );
        }
        Self {
            id,
            cluster_size: None,
            state,
            next_batch: 0,
            inbox: BTreeMap::new(),
            accepted: 0,
            executed: 0,
            committed: 0,
            failed_execution: 0,
            duplicate_txs: 0,
            duplicate_tx_ids: Vec::new(),
            duplicate_tx_id_set: BTreeSet::new(),
            duplicate_deliveries: 0,
            dropped_batches: 0,
            committed_per_batch: BTreeMap::new(),
        }
    }

    fn root(&self) -> StateRoot {
        self.state.root()
    }

    /// Delivers one message. Duplicate batches are detected and dropped
    /// here; out-of-order batches are buffered until predecessors land.
    fn deliver(&mut self, message: SyncMessage) -> DeliveryOutcome {
        let batch_id = message.batch_id();
        if batch_id < self.next_batch || self.inbox.contains_key(&batch_id) {
            self.duplicate_deliveries += 1;
            // Every tx in a duplicate batch delivery is a duplicate tx
            // from this node's point of view, but it was never accepted
            // a second time, so it is recorded in the id list only and
            // kept out of the accounting identity (see module docs).
            let ids: Vec<TxId> = match &message {
                SyncMessage::Batch(m) => m.txs.iter().map(|tx| tx.id).collect(),
                SyncMessage::StateDiff(m) => m.tx_ids.clone(),
            };
            for id in ids {
                if self.duplicate_tx_id_set.insert(id) {
                    self.duplicate_tx_ids.push(id);
                }
            }
            return DeliveryOutcome::DuplicateDetected;
        }
        // Bound inbox and future distance; bound
        // producer to the cluster when its size is known.
        let shape_ok = match &message {
            SyncMessage::Batch(m) => m.txs.len() <= 100_000,
            SyncMessage::StateDiff(d) => {
                d.tx_ids.len() <= 100_000
                    && d.writes.len() <= 200_000
                    && self
                        .cluster_size
                        .is_none_or(|size| (d.producer as usize) < size)
            }
        };
        if !shape_ok
            || self.inbox.len() >= 8_192
            || batch_id.saturating_sub(self.next_batch) > 8_192
        {
            return DeliveryOutcome::RejectedInvalid;
        }
        self.accepted += message.tx_count();
        self.inbox.insert(batch_id, message);
        let applied_now = self.drain_inbox();
        if applied_now.contains(&batch_id) {
            DeliveryOutcome::Applied
        } else {
            DeliveryOutcome::Buffered
        }
    }

    fn drain_inbox(&mut self) -> Vec<u64> {
        let mut applied = Vec::new();
        while let Some(message) = self.inbox.remove(&self.next_batch) {
            let batch_id = message.batch_id();
            match message {
                SyncMessage::Batch(m) => {
                    let outcome = self.state.execute_batch(&m.txs);
                    self.record_outcome(batch_id, &outcome);
                }
                SyncMessage::StateDiff(diff) => {
                    // Validate transition + root on
                    // scratch; invalid diffs are dropped without
                    // advancing, so a corrected redelivery works.
                    let mut scratch = self.state.clone();
                    scratch.apply_diff(&diff);
                    if !diff_transition_valid(&self.state.accounts, &self.state.seen, &diff)
                        || scratch.root() != diff.root_after
                    {
                        self.accepted = self.accepted.saturating_sub(diff.tx_ids.len());
                        self.inbox.remove(&batch_id);
                        break;
                    }
                    self.state.apply_diff(&diff);
                    let outcome = BatchOutcome {
                        committed: diff.committed_tx_ids.clone(),
                        failed: diff.failed_tx_ids.clone(),
                        duplicates: diff.duplicate_tx_ids.clone(),
                        writes: Vec::new(),
                    };
                    self.record_outcome(batch_id, &outcome);
                }
            }
            self.next_batch += 1;
            applied.push(batch_id);
        }
        applied
    }

    fn record_outcome(&mut self, batch_id: u64, outcome: &BatchOutcome) {
        self.executed += outcome.committed.len() + outcome.failed.len();
        self.committed += outcome.committed.len();
        self.failed_execution += outcome.failed.len();
        self.duplicate_txs += outcome.duplicates.len();
        for id in &outcome.duplicates {
            if self.duplicate_tx_id_set.insert(*id) {
                self.duplicate_tx_ids.push(*id);
            }
        }
        self.committed_per_batch
            .insert(batch_id, outcome.committed.len());
    }
}

struct CanonicalBatch {
    txs: Vec<SimTx>,
    diff: StateDiffMessage,
}

struct PendingDelivery {
    deliver_at_round: u64,
    to: NodeId,
    message: SyncMessage,
    duplicate_copy: bool,
}

/// The simulated cluster. See module docs: simulation only.
pub struct Cluster {
    config: ClusterConfig,
    nodes: Vec<Node>,
    /// Simulation oracle: canonical state, expected roots, stored diffs.
    oracle: SimState,
    canonical: Vec<CanonicalBatch>,
    /// `expected_roots[h]` = canonical root after `h` batches.
    expected_roots: Vec<StateRoot>,
    offered_txs: usize,
    round: u64,
    pending: Vec<PendingDelivery>,
    log: Vec<DeliveryRecord>,
}

impl Cluster {
    /// Creates `node_count` nodes sharing the same genesis balances.
    pub fn new(
        node_count: usize,
        genesis: Vec<(AccountId, u64)>,
        config: ClusterConfig,
    ) -> Result<Self, ClusterError> {
        if node_count == 0 {
            return Err(ClusterError::ZeroNodes);
        }
        if node_count > 256 || genesis.len() > 1_000_000 {
            return Err(ClusterError::TooLarge("nodes/genesis"));
        }
        let mut genesis_map = BTreeMap::new();
        for (account, balance) in genesis {
            if genesis_map.insert(account, balance).is_some() {
                return Err(ClusterError::DuplicateGenesisAccount(account));
            }
        }
        let nodes: Vec<Node> = (0..node_count)
            .map(|i| {
                let mut node = Node::new(i as NodeId, &genesis_map);
                node.cluster_size = Some(node_count);
                node
            })
            .collect();
        let mut oracle = SimState::default();
        for (account, balance) in &genesis_map {
            oracle.accounts.insert(
                *account,
                AccountSim {
                    balance: *balance,
                    version: 0,
                },
            );
        }
        let genesis_root = oracle.root();
        Ok(Self {
            config,
            nodes,
            oracle,
            canonical: Vec::new(),
            expected_roots: vec![genesis_root],
            offered_txs: 0,
            round: 0,
            pending: Vec::new(),
            log: Vec::new(),
        })
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn round(&self) -> u64 {
        self.round
    }

    pub fn submitted_batches(&self) -> usize {
        self.canonical.len()
    }

    /// Every delivery record so far, in the order they happened.
    pub fn message_log(&self) -> &[DeliveryRecord] {
        &self.log
    }

    /// Submits one batch: records it canonically, computes its state
    /// diff, and distributes it per the configured model and fault
    /// plan. Each submission is one simulation round; lagged deliveries
    /// scheduled for this round or earlier are delivered before return.
    pub fn submit_batch(&mut self, txs: Vec<SimTx>) -> Result<BatchReceipt, ClusterError> {
        if txs.is_empty() {
            return Err(ClusterError::EmptyBatch);
        }
        if txs.len() > 100_000 || self.canonical.len() >= 100_000 {
            return Err(ClusterError::TooLarge("batch/batches"));
        }
        let batch_id = self.canonical.len() as u64;
        let leader = (batch_id % self.nodes.len() as u64) as NodeId;
        let outcome = self.oracle.execute_batch(&txs);
        let diff = StateDiffMessage {
            batch_id,
            producer: leader,
            tx_ids: txs.iter().map(|tx| tx.id).collect(),
            committed_tx_ids: outcome.committed,
            failed_tx_ids: outcome.failed,
            duplicate_tx_ids: outcome.duplicates,
            writes: outcome.writes,
            root_after: self.oracle.root(),
        };
        self.expected_roots.push(diff.root_after);
        self.offered_txs += txs.len();
        self.canonical.push(CanonicalBatch {
            txs: txs.clone(),
            diff: diff.clone(),
        });

        let mut deliveries = Vec::new();
        for node in 0..self.nodes.len() {
            let node_id = node as NodeId;
            let message = match self.config.distribution {
                DistributionModel::ReplicatedExecution => SyncMessage::Batch(BatchMessage {
                    batch_id,
                    txs: txs.clone(),
                }),
                DistributionModel::LeaderDiffSync => {
                    if node_id == leader {
                        SyncMessage::Batch(BatchMessage {
                            batch_id,
                            txs: txs.clone(),
                        })
                    } else {
                        SyncMessage::StateDiff(diff.clone())
                    }
                }
            };
            let fault = self.config.faults.resolve(node_id, batch_id);
            if fault.drop {
                self.nodes[node].dropped_batches += 1;
                deliveries.push(self.record(node_id, &message, DeliveryOutcome::Dropped));
                continue;
            }
            let copies = if fault.duplicate { 2 } else { 1 };
            for copy in 0..copies {
                if fault.lag_rounds > 0 {
                    let deliver_at_round = self.round.saturating_add(fault.lag_rounds);
                    self.pending.push(PendingDelivery {
                        deliver_at_round,
                        to: node_id,
                        message: message.clone(),
                        duplicate_copy: copy > 0,
                    });
                    deliveries.push(self.record(
                        node_id,
                        &message,
                        DeliveryOutcome::Delayed { deliver_at_round },
                    ));
                } else {
                    let outcome = self.nodes[node].deliver(message.clone());
                    deliveries.push(self.record(node_id, &message, outcome));
                }
            }
        }
        // Deliver anything that became due (lag 0 handled inline above;
        // this drains deliveries scheduled for the current round by
        // earlier submissions whose lag has now elapsed).
        deliveries.extend(self.deliver_due());
        self.round = self.round.saturating_add(1);
        Ok(BatchReceipt {
            batch_id,
            leader,
            diff,
            deliveries,
            label: SIMULATION_LABEL,
        })
    }

    /// Advances the simulation clock, delivering lagged messages as
    /// they come due. Returns the delivery records created.
    pub fn advance_rounds(&mut self, rounds: u64) -> Vec<DeliveryRecord> {
        // Jump directly between due rounds: a huge lag value must not
        // turn into a per-round loop (unbounded work from one number).
        let target = self.round.saturating_add(rounds);
        let mut records = Vec::new();
        loop {
            match self.pending.iter().map(|i| i.deliver_at_round).min() {
                Some(next) if next <= target => {
                    self.round = self.round.max(next);
                    records.extend(self.deliver_due());
                }
                _ => break,
            }
        }
        self.round = target;
        records
    }

    /// Advances rounds until no lagged deliveries remain. Bounded by
    /// the number of distinct due rounds, never by the lag magnitude.
    pub fn flush_pending(&mut self) -> Vec<DeliveryRecord> {
        let mut records = Vec::new();
        while let Some(next) = self.pending.iter().map(|i| i.deliver_at_round).min() {
            let step = next.saturating_sub(self.round).max(1);
            records.extend(self.advance_rounds(step));
        }
        records
    }

    fn deliver_due(&mut self) -> Vec<DeliveryRecord> {
        let mut due: Vec<PendingDelivery> = Vec::new();
        let mut future: Vec<PendingDelivery> = Vec::new();
        for item in self.pending.drain(..) {
            if item.deliver_at_round <= self.round {
                due.push(item);
            } else {
                future.push(item);
            }
        }
        self.pending = future;
        due.sort_by_key(|d| {
            (
                d.deliver_at_round,
                d.message.batch_id(),
                d.to,
                d.duplicate_copy,
            )
        });
        let mut records = Vec::new();
        for item in due {
            let outcome = self.nodes[item.to as usize].deliver(item.message.clone());
            records.push(self.record(item.to, &item.message, outcome));
        }
        records
    }

    fn record(
        &mut self,
        to: NodeId,
        message: &SyncMessage,
        outcome: DeliveryOutcome,
    ) -> DeliveryRecord {
        let record = DeliveryRecord {
            round: self.round,
            to,
            batch_id: message.batch_id(),
            kind: message.kind(),
            outcome,
        };
        if self.log.len() < 1_000_000 {
            self.log.push(record);
        }
        record
    }

    /// Sends the stored canonical state diffs for every batch the node
    /// is missing (dropped or otherwise never delivered), in order.
    /// Buffered successors drain automatically once the gap fills.
    /// Returns how many diffs were sent. Historical drop/duplicate
    /// counters are kept: healing does not rewrite the record. Note a
    /// *divergent* node is not guaranteed healed by diffs (writes only
    /// cover touched accounts); audit afterwards to check.
    pub fn sync_missing_diffs(&mut self, node: NodeId) -> Result<usize, ClusterError> {
        let idx = self.node_index(node)?;
        let missing: Vec<u64> = (0..self.canonical.len() as u64)
            .filter(|b| *b >= self.nodes[idx].next_batch && !self.nodes[idx].inbox.contains_key(b))
            .collect();
        // Cancel pending lagged copies resync supersedes.
        self.pending
            .retain(|item| !(item.to == node && missing.contains(&item.message.batch_id())));
        let mut sent = 0;
        for batch_id in missing {
            // An earlier diff may have drained this batch from the inbox.
            if batch_id < self.nodes[idx].next_batch
                || self.nodes[idx].inbox.contains_key(&batch_id)
            {
                continue;
            }
            let message = SyncMessage::StateDiff(self.canonical[batch_id as usize].diff.clone());
            let outcome = self.nodes[idx].deliver(message.clone());
            self.record(node, &message, outcome);
            sent += 1;
        }
        Ok(sent)
    }

    /// Fault injection: directly overwrites one node's balance for an
    /// account, modelling local corruption / divergence. The node's
    /// root no longer matches the canonical root at its height, which
    /// the audit flags as [`NodeFlag::Divergent`].
    pub fn inject_tamper(
        &mut self,
        node: NodeId,
        account: AccountId,
        new_balance: u64,
    ) -> Result<(), ClusterError> {
        let idx = self.node_index(node)?;
        let entry = self.nodes[idx].state.accounts.entry(account).or_default();
        entry.balance = new_balance;
        Ok(())
    }

    fn node_index(&self, node: NodeId) -> Result<usize, ClusterError> {
        if (node as usize) < self.nodes.len() {
            Ok(node as usize)
        } else {
            Err(ClusterError::UnknownNode(node))
        }
    }

    /// Current root of every node, in node order.
    pub fn roots(&self) -> Vec<(NodeId, StateRoot)> {
        self.nodes.iter().map(|n| (n.id, n.root())).collect()
    }

    /// True iff all nodes are at the same height with the same root.
    pub fn all_roots_identical(&self) -> bool {
        let first = &self.nodes[0];
        self.nodes
            .iter()
            .all(|n| n.next_batch == first.next_batch && n.root() == first.root())
    }

    /// Five-number accounting for one node. See module docs.
    pub fn accounting(&self, node: NodeId) -> Result<NodeAccounting, ClusterError> {
        let idx = self.node_index(node)?;
        Ok(self.accounting_at(idx))
    }

    fn accounting_at(&self, idx: usize) -> NodeAccounting {
        let node = &self.nodes[idx];
        // Simulation-local finality: committed txs in batches applied
        // by a strict majority of NON-DIVERGENT nodes (matching
        // aggregate_node_reports; a divergent node's height does not
        // credit finality). Majority height is the (n/2)-th largest
        // non-divergent height, or 0 when non-divergent nodes are
        // not themselves a strict majority.
        let mut heights: Vec<u64> = self
            .nodes
            .iter()
            .filter(|n| {
                self.expected_roots
                    .get(n.next_batch as usize)
                    .is_some_and(|expected| *expected == n.root())
            })
            .map(|n| n.next_batch)
            .collect();
        heights.sort_unstable_by(|a, b| b.cmp(a));
        let majority_height = if heights.len() > self.nodes.len() / 2 {
            heights.get(self.nodes.len() / 2).copied().unwrap_or(0)
        } else {
            0
        };
        let finalized = node
            .committed_per_batch
            .iter()
            .filter(|(batch_id, _)| **batch_id < majority_height)
            .map(|(_, committed)| *committed)
            .sum();
        NodeAccounting {
            offered: self.offered_txs,
            accepted: node.accepted,
            executed: node.executed,
            committed: node.committed,
            finalized,
            failed_execution: node.failed_execution,
            duplicate_txs: node.duplicate_txs,
            duplicate_deliveries: node.duplicate_deliveries,
            dropped_batches: node.dropped_batches,
            buffered_batches: node.inbox.len(),
            buffered_txs: node.inbox.values().map(|m| m.tx_count()).sum(),
            applied_batches: node.next_batch as usize,
        }
    }

    /// Full audit: identical-root check, majority root, and per-node
    /// flags, missing batches/transactions, duplicates, accounting.
    pub fn audit(&self) -> ClusterAudit {
        let submitted = self.canonical.len();
        // Majority root (strict), if any.
        // Majority must agree on height and root.
        let mut root_counts: BTreeMap<(u64, StateRoot), usize> = BTreeMap::new();
        for node in &self.nodes {
            *root_counts
                .entry((node.next_batch, node.root()))
                .or_default() += 1;
        }
        let consensus_root = root_counts
            .into_iter()
            .find(|(_, count)| *count > self.nodes.len() / 2)
            .map(|((_, root), _)| root);

        let nodes = (0..self.nodes.len())
            .map(|idx| self.audit_node(idx, submitted))
            .collect();
        ClusterAudit {
            label: SIMULATION_LABEL,
            submitted_batches: submitted,
            submitted_txs: self.offered_txs,
            all_roots_identical: self.all_roots_identical(),
            consensus_root,
            nodes,
        }
    }

    fn audit_node(&self, idx: usize, submitted: usize) -> NodeAudit {
        let node = &self.nodes[idx];
        let height = node.next_batch as usize;
        let root = node.root();
        let expected_root_at_height = self.expected_roots[height];
        let missing_batch_ids: Vec<u64> = (node.next_batch..submitted as u64).collect();
        let mut missing_tx_set: BTreeSet<TxId> = BTreeSet::new();
        for batch_id in &missing_batch_ids {
            for tx in &self.canonical[*batch_id as usize].txs {
                missing_tx_set.insert(tx.id);
            }
        }
        let in_flight: BTreeSet<u64> = self
            .pending
            .iter()
            .filter(|p| p.to == node.id)
            .map(|p| p.message.batch_id())
            .collect();
        let buffered: Vec<u64> = node.inbox.keys().copied().collect();
        // Missing and neither buffered nor in flight = dropped / lost.
        let lost: Vec<u64> = missing_batch_ids
            .iter()
            .copied()
            .filter(|b| !node.inbox.contains_key(b) && !in_flight.contains(b))
            .collect();

        let mut flags = Vec::new();
        if root != expected_root_at_height {
            flags.push(NodeFlag::Divergent {
                expected_root: expected_root_at_height,
                actual_root: root,
            });
        }
        if !lost.is_empty() {
            flags.push(NodeFlag::MissingBatches { batch_ids: lost });
        } else if height < submitted {
            flags.push(NodeFlag::Lagging {
                behind_batches: submitted - height,
            });
        }
        if !buffered.is_empty() {
            flags.push(NodeFlag::BufferedOutOfOrder {
                batch_ids: buffered,
            });
        }
        if node.duplicate_deliveries > 0 || node.duplicate_txs > 0 {
            flags.push(NodeFlag::DuplicateDetected {
                duplicate_txs: node.duplicate_tx_ids.len(),
            });
        }
        if flags.is_empty() {
            flags.push(NodeFlag::InSync);
        }

        NodeAudit {
            node: node.id,
            applied_batches: height,
            last_applied_batch: node.next_batch.checked_sub(1),
            root,
            expected_root_at_height,
            flags,
            missing_batch_ids,
            missing_tx_ids: missing_tx_set.into_iter().collect(),
            duplicate_tx_ids: node.duplicate_tx_ids.clone(),
            accounting: self.accounting_at(idx),
        }
    }
}

/// Non-cryptographic 32-byte commitment: four FNV-1a 64-bit lanes with
/// different offset bases over the same input. For comparing simulated
/// states only; not a security primitive.
/// SHA-256 (FIPS 180-4), one-shot. Duplicated in this
/// self-contained module (canonical implementation:
/// `crate::hash`) because this file must compile standalone
/// via `#[path]` inclusion; pinned by the known-answer test
/// in the regression suite.
fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// A diff is accepted only if it is an exact,
/// conserving state transition: tx partition is an exact
/// multiset split consistent with the seen set, writes are
/// sorted/unique, bounded by committed count, version deltas
/// are 1..=committed, and total balance is conserved. Root
/// equality is checked separately on a scratch copy. This
/// stops forged balance creation even with a matching root
/// for the forged state.
fn diff_transition_valid(
    accounts: &BTreeMap<AccountId, AccountSim>,
    seen: &BTreeSet<TxId>,
    diff: &StateDiffMessage,
) -> bool {
    if diff.tx_ids.len() > 100_000
        || diff.committed_tx_ids.len() + diff.failed_tx_ids.len() + diff.duplicate_tx_ids.len()
            != diff.tx_ids.len()
        || diff.writes.len() > 2 * diff.committed_tx_ids.len()
        || (diff.committed_tx_ids.is_empty() && !diff.writes.is_empty())
    {
        return false;
    }
    let mut counts: BTreeMap<TxId, [usize; 4]> = BTreeMap::new();
    for id in &diff.tx_ids {
        counts.entry(*id).or_default()[0] += 1;
    }
    for id in &diff.committed_tx_ids {
        counts.entry(*id).or_default()[1] += 1;
    }
    for id in &diff.failed_tx_ids {
        counts.entry(*id).or_default()[2] += 1;
    }
    for id in &diff.duplicate_tx_ids {
        counts.entry(*id).or_default()[3] += 1;
    }
    for (id, [tx, committed, failed, duplicate]) in &counts {
        let ok = if seen.contains(id) {
            *committed == 0 && *failed == 0 && *duplicate == *tx
        } else {
            committed + failed == 1 && *duplicate + 1 == *tx
        };
        if !ok {
            return false;
        }
    }
    let mut balance_delta: i128 = 0;
    let mut previous: Option<AccountId> = None;
    for write in &diff.writes {
        if previous.is_some_and(|p| p >= write.account) {
            return false;
        }
        previous = Some(write.account);
        let prior = accounts.get(&write.account).copied().unwrap_or_default();
        let version_delta = write.version.wrapping_sub(prior.version);
        if version_delta == 0
            || version_delta > diff.committed_tx_ids.len() as u64
            || write.version < prior.version
        {
            return false;
        }
        balance_delta += write.balance as i128 - prior.balance as i128;
    }
    balance_delta == 0
}

fn hash32(data: &[u8]) -> [u8; 32] {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut out = [0u8; 32];
    for lane in 0..4 {
        let mut hash: u64 =
            0xcbf2_9ce4_8422_2325 ^ (lane as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for &byte in data {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(PRIME);
            hash ^= hash >> 29;
        }
        // Final avalanche so similar inputs do not produce similar lanes.
        hash ^= hash >> 33;
        hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
        hash ^= hash >> 33;
        out[lane * 8..lane * 8 + 8].copy_from_slice(&hash.to_le_bytes());
    }
    out
}

/// SplitMix64 finalizer: deterministic seeded decision source.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn seeded_hit(seed: u64, node: NodeId, batch_id: u64, salt: u64, per_mille: u32) -> bool {
    if per_mille == 0 {
        return false;
    }
    if per_mille >= 1000 {
        return true;
    }
    let mixed = splitmix64(
        seed ^ (node as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ batch_id.wrapping_mul(0xbf58_476d_1ce4_e5b9)
            ^ salt.wrapping_mul(0x94d0_49bb_1331_11eb),
    );
    (mixed % 1000) < per_mille as u64
}

// ---------------------------------------------------------------------------
// Cluster harness: sustained-run config, hardware profile, five-number TPS,
// single-node-process simulation, and coordinator aggregation.
//
// Two execution modes share one deterministic workload and one accounting
// definition:
//
// * In-process ([`run_harness`]): drives [`Cluster`] directly. Both
//   distribution models work; this is the mode unit tests exercise.
// * Multi-process ([`run_node_process`] + [`aggregate_node_reports`]):
//   each OS process simulates exactly one node ([`NodeProcess`]) over the
//   same deterministic workload and prints one [`NodeProcessReport`] line;
//   a coordinator process aggregates the lines. `scripts/cluster-harness.sh`
//   spawns those processes on localhost. Node processes do not talk to
//   each other in this mode (no sockets between them; the coordinator
//   collects stdout lines), so only replicated execution is supported:
//   leader-diff sync needs diff transport between processes, which is
//   exactly the multi-machine work that remains. The localhost socket
//   runtime in `crate::net_runtime` (threads, not processes, and no
//   binary entry point owned by this module) is therefore not used here;
//   its root/workload semantics mirror this module, so results are
//   comparable.
//
// Honest TPS accounting: in replicated execution every node executes
// every transaction, so cluster TPS is the *slowest* node's rate, never
// the sum across nodes (summing would multiply-count the same work).
// A run is labelled sustained only when elapsed time, committed count,
// identical roots, and no missing/divergent nodes all meet the
// configured thresholds; otherwise it is a smoke run and the unmet
// reasons are listed. Meeting these harness-local thresholds is still
// not a cluster/mainnet throughput proof: one machine, synthetic
// transfers, no signatures, no consensus, no inter-node network.
// ---------------------------------------------------------------------------

/// Label attached to every harness report.
pub const HARNESS_LABEL: &str = "localhost cluster harness simulation only: \
    deterministic synthetic transfers, no consensus, no mainnet, \
    node processes do not network with each other in process mode";

/// Hard bounds so a harness run is always finite and local-sized.
/// The script imposes tighter smoke defaults on top of these.
pub const MAX_HARNESS_NODES: usize = 64;
pub const MAX_HARNESS_BATCHES: u64 = 100_000;
/// Mirrors `net_runtime::MAX_TXS_PER_BATCH` so a harness batch is also a
/// legal network batch.
pub const MAX_HARNESS_TXS_PER_BATCH: usize = 4_096;
pub const MAX_HARNESS_ACCOUNTS: u64 = 1_000_000;
pub const MAX_HARNESS_OFFERED_TXS: u64 = 20_000_000;

/// Lamports moved by every harness transaction. Genesis funding covers
/// the worst case (every transaction draining one account), so a
/// fault-free run commits everything it is offered.
pub const HARNESS_TX_LAMPORTS: u64 = 10;

/// What a run must achieve before this harness will call it sustained.
/// These are harness-local labelling thresholds, not an acceptance
/// proof for any TPS target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SustainedConfig {
    /// Minimum timed-phase elapsed seconds.
    pub min_elapsed_secs: u64,
    /// Minimum committed transactions on the slowest node.
    pub min_committed_txs: u64,
    /// In-process mode: record a sample every this many batches
    /// (0 disables sampling).
    pub sample_every_batches: u64,
}

impl Default for SustainedConfig {
    fn default() -> Self {
        Self {
            min_elapsed_secs: 60,
            min_committed_txs: 1_000_000,
            sample_every_batches: 100,
        }
    }
}

/// One harness run definition, shared by both execution modes so every
/// node process derives the identical workload from `seed` alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessConfig {
    pub nodes: usize,
    pub batches: u64,
    pub txs_per_batch: usize,
    pub accounts: u64,
    pub seed: u64,
    pub distribution: DistributionModel,
    pub faults: FaultPlan,
    /// Batches submitted before the timed phase. Their transactions are
    /// in the totals but excluded from TPS (delta accounting).
    pub warmup_batches: u64,
    /// Fault injection: corrupt this node's balance after the run so
    /// divergence detection can be exercised end to end.
    pub tamper_node: Option<NodeId>,
    pub sustained: SustainedConfig,
}

impl Default for HarnessConfig {
    /// Bounded smoke defaults (4 nodes, 10,000 offered txs).
    fn default() -> Self {
        Self {
            nodes: 4,
            batches: 50,
            txs_per_batch: 200,
            accounts: 1_024,
            seed: 1,
            distribution: DistributionModel::ReplicatedExecution,
            faults: FaultPlan::none(),
            warmup_batches: 0,
            tamper_node: None,
            sustained: SustainedConfig::default(),
        }
    }
}

impl HarnessConfig {
    pub fn offered_txs(&self) -> u64 {
        self.batches.saturating_mul(self.txs_per_batch as u64)
    }

    pub fn validate(&self) -> Result<(), HarnessError> {
        if self.nodes == 0 || self.nodes > MAX_HARNESS_NODES {
            return Err(HarnessError::InvalidConfig(format!(
                "nodes must be 1..={MAX_HARNESS_NODES}, got {}",
                self.nodes
            )));
        }
        if self.batches == 0 || self.batches > MAX_HARNESS_BATCHES {
            return Err(HarnessError::InvalidConfig(format!(
                "batches must be 1..={MAX_HARNESS_BATCHES}, got {}",
                self.batches
            )));
        }
        if self.txs_per_batch == 0 || self.txs_per_batch > MAX_HARNESS_TXS_PER_BATCH {
            return Err(HarnessError::InvalidConfig(format!(
                "txs_per_batch must be 1..={MAX_HARNESS_TXS_PER_BATCH}, got {}",
                self.txs_per_batch
            )));
        }
        if !(2..=MAX_HARNESS_ACCOUNTS).contains(&self.accounts) {
            return Err(HarnessError::InvalidConfig(format!(
                "accounts must be 2..={MAX_HARNESS_ACCOUNTS}, got {}",
                self.accounts
            )));
        }
        if self.offered_txs() > MAX_HARNESS_OFFERED_TXS {
            return Err(HarnessError::InvalidConfig(format!(
                "offered txs {} exceeds cap {MAX_HARNESS_OFFERED_TXS}",
                self.offered_txs()
            )));
        }
        if self.warmup_batches >= self.batches {
            return Err(HarnessError::InvalidConfig(format!(
                "warmup_batches {} must be < batches {}",
                self.warmup_batches, self.batches
            )));
        }
        if let Some(node) = self.tamper_node
            && node as usize >= self.nodes
        {
            return Err(HarnessError::InvalidConfig(format!(
                "tamper_node {node} out of range for {} nodes",
                self.nodes
            )));
        }
        if self.faults.drop_per_mille > 1000
            || self.faults.duplicate_per_mille > 1000
            || self.faults.lag_per_mille > 1000
        {
            return Err(HarnessError::InvalidConfig(
                "fault per-mille rates must be <= 1000".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessError {
    InvalidConfig(String),
    UnknownNode(NodeId),
    /// Leader-diff sync cannot run across node processes yet: there is
    /// no diff transport between them. Use in-process mode.
    UnsupportedDistributionForProcess,
    MalformedReportLine(String),
    DuplicateNodeReport(NodeId),
    MissingNodeReport(NodeId),
    InconsistentReport(String),
    Cluster(ClusterError),
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HarnessError::InvalidConfig(msg) => write!(f, "invalid harness config: {msg}"),
            HarnessError::UnknownNode(node) => write!(f, "unknown node {node}"),
            HarnessError::UnsupportedDistributionForProcess => write!(
                f,
                "leader-diff sync needs diff transport between node processes; \
                 process mode supports replicated execution only"
            ),
            HarnessError::MalformedReportLine(msg) => {
                write!(f, "malformed node report line: {msg}")
            }
            HarnessError::DuplicateNodeReport(node) => {
                write!(f, "duplicate report for node {node}")
            }
            HarnessError::MissingNodeReport(node) => write!(f, "missing report for node {node}"),
            HarnessError::InconsistentReport(msg) => {
                write!(f, "inconsistent node report: {msg}")
            }
            HarnessError::Cluster(err) => write!(f, "cluster error: {err}"),
        }
    }
}

impl std::error::Error for HarnessError {}

impl From<ClusterError> for HarnessError {
    fn from(err: ClusterError) -> Self {
        HarnessError::Cluster(err)
    }
}

/// Machine the harness ran on. `None` means "not measurable from std
/// here", never zero. RAM is read from `/proc/meminfo` (Linux); other
/// platforms report `None` and the script supplements its own capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareProfile {
    pub logical_cores: Option<usize>,
    pub total_ram_bytes: Option<u64>,
    pub os: &'static str,
    pub arch: &'static str,
}

impl HardwareProfile {
    pub fn capture() -> Self {
        Self {
            logical_cores: std::thread::available_parallelism().ok().map(|n| n.get()),
            total_ram_bytes: std::fs::read_to_string("/proc/meminfo")
                .ok()
                .and_then(|text| parse_meminfo_total_bytes(&text)),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
        }
    }
}

/// Parses `MemTotal: 12345 kB` from `/proc/meminfo` content.
pub fn parse_meminfo_total_bytes(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let mut fields = rest.split_whitespace();
            let kib: u64 = fields.next()?.parse().ok()?;
            return kib.checked_mul(1024);
        }
    }
    None
}

/// The five accounting numbers as rates. See module docs for the count
/// definitions; each rate is its timed-phase delta over elapsed time.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct FiveNumberTps {
    pub offered: f64,
    pub accepted: f64,
    pub executed: f64,
    pub committed: f64,
    pub finalized: f64,
}

impl FiveNumberTps {
    pub fn from_deltas(
        offered: usize,
        accepted: usize,
        executed: usize,
        committed: usize,
        finalized: usize,
        elapsed_secs: f64,
    ) -> Self {
        if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
            return Self::default();
        }
        let rate = |n: usize| n as f64 / elapsed_secs;
        Self {
            offered: rate(offered),
            accepted: rate(accepted),
            executed: rate(executed),
            committed: rate(committed),
            finalized: rate(finalized),
        }
    }

    /// Component-wise minimum: the cluster rate is its slowest node.
    fn min_with(self, other: Self) -> Self {
        Self {
            offered: self.offered.min(other.offered),
            accepted: self.accepted.min(other.accepted),
            executed: self.executed.min(other.executed),
            committed: self.committed.min(other.committed),
            finalized: self.finalized.min(other.finalized),
        }
    }
}

/// One in-process sampling point during a run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HarnessSample {
    /// Batches submitted when the sample was taken.
    pub batch: u64,
    pub elapsed_secs: f64,
    /// Committed txs on the slowest node, timed phase only.
    pub min_timed_committed: usize,
    pub min_committed_tps_since_start: f64,
}

/// Per-node harness outcome: totals, timed-phase TPS, detection flags.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeHarnessResult {
    pub node: NodeId,
    pub root: StateRoot,
    pub applied_batches: usize,
    pub accounting: NodeAccounting,
    pub tps: FiveNumberTps,
    /// Submitted batches not applied (includes buffered successors).
    pub missing_batch_ids: Vec<u64>,
    /// Missing and neither buffered nor in flight: dropped/lost.
    pub lost_batch_ids: Vec<u64>,
    pub duplicate_detected: bool,
    pub divergent: bool,
}

/// Whole-run harness report, either mode.
#[derive(Debug, Clone, PartialEq)]
pub struct HarnessReport {
    pub label: &'static str,
    /// "in-process" or "multi-process-localhost".
    pub mode: &'static str,
    pub nodes_configured: usize,
    pub batches: u64,
    pub txs_per_batch: usize,
    pub accounts: u64,
    pub seed: u64,
    pub warmup_batches: u64,
    pub hardware: HardwareProfile,
    /// Timed-phase elapsed. Multi-process mode: coordinator wall time
    /// for the parallel node phase (spawn overhead included, and each
    /// node's own elapsed is in its report line).
    pub elapsed_secs: f64,
    pub all_roots_identical: bool,
    pub missing_nodes: Vec<NodeId>,
    pub duplicate_nodes: Vec<NodeId>,
    pub divergent_nodes: Vec<NodeId>,
    /// Slowest-node rates; never summed across nodes.
    pub cluster_tps: FiveNumberTps,
    pub reconciles_all: bool,
    pub sustained: bool,
    /// Why the run is not sustained; empty iff `sustained`.
    pub sustained_unmet: Vec<String>,
    pub samples: Vec<HarnessSample>,
    pub nodes: Vec<NodeHarnessResult>,
}

impl HarnessReport {
    /// Stable `key=value` lines for scripts to assert on, plus one
    /// `node_result ...` line per node.
    pub fn to_lines(&self) -> Vec<String> {
        let ids = |v: &[NodeId]| {
            v.iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut lines = vec![
            format!("label={}", self.label),
            format!("mode={}", self.mode),
            format!("nodes={}", self.nodes_configured),
            format!("batches={}", self.batches),
            format!("txs_per_batch={}", self.txs_per_batch),
            format!("accounts={}", self.accounts),
            format!("seed={}", self.seed),
            format!("warmup_batches={}", self.warmup_batches),
            format!(
                "hardware_logical_cores={}",
                self.hardware
                    .logical_cores
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            ),
            format!(
                "hardware_total_ram_bytes={}",
                self.hardware
                    .total_ram_bytes
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            ),
            format!("hardware_os={}", self.hardware.os),
            format!("hardware_arch={}", self.hardware.arch),
            format!("elapsed_secs={:.6}", self.elapsed_secs),
            format!("all_roots_identical={}", self.all_roots_identical),
            format!("missing_nodes={}", ids(&self.missing_nodes)),
            format!("duplicate_nodes={}", ids(&self.duplicate_nodes)),
            format!("divergent_nodes={}", ids(&self.divergent_nodes)),
            format!("reconciles_all={}", self.reconciles_all),
            format!("cluster_offered_tps={:.1}", self.cluster_tps.offered),
            format!("cluster_accepted_tps={:.1}", self.cluster_tps.accepted),
            format!("cluster_executed_tps={:.1}", self.cluster_tps.executed),
            format!("cluster_committed_tps={:.1}", self.cluster_tps.committed),
            format!("cluster_finalized_tps={:.1}", self.cluster_tps.finalized),
            format!(
                "verdict={}",
                if self.sustained {
                    "sustained-harness-thresholds-met"
                } else {
                    "smoke"
                }
            ),
        ];
        for reason in &self.sustained_unmet {
            lines.push(format!("sustained_unmet={reason}"));
        }
        for node in &self.nodes {
            let a = &node.accounting;
            lines.push(format!(
                "node_result node={} root={} applied_batches={} offered={} \
                 accepted={} executed={} committed={} finalized={} \
                 failed={} duplicate_txs={} duplicate_deliveries={} \
                 dropped_batches={} buffered_batches={} missing_batches={} \
                 lost_batches={} duplicate_detected={} divergent={} \
                 committed_tps={:.1}",
                node.node,
                root_hex(&node.root),
                node.applied_batches,
                a.offered,
                a.accepted,
                a.executed,
                a.committed,
                a.finalized,
                a.failed_execution,
                a.duplicate_txs,
                a.duplicate_deliveries,
                a.dropped_batches,
                a.buffered_batches,
                node.missing_batch_ids.len(),
                node.lost_batch_ids.len(),
                node.duplicate_detected,
                node.divergent,
                node.tps.committed,
            ));
        }
        lines
    }
}

pub fn root_hex(root: &StateRoot) -> String {
    let mut out = String::with_capacity(64);
    for byte in root {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn parse_root_hex(text: &str) -> Option<StateRoot> {
    if text.len() != 64 {
        return None;
    }
    let mut root = [0u8; 32];
    for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        root[i] = ((hi << 4) | lo) as u8;
    }
    Some(root)
}

/// Genesis shared by every harness node: `sim_account(1..=accounts)`,
/// each funded for the worst-case outflow of the whole workload.
pub fn harness_genesis(config: &HarnessConfig) -> Vec<(AccountId, u64)> {
    let accounts = config.accounts.clamp(2, MAX_HARNESS_ACCOUNTS);
    let funding = config
        .offered_txs()
        .saturating_mul(HARNESS_TX_LAMPORTS)
        .saturating_add(1_000);
    (1..=accounts).map(|n| (sim_account(n), funding)).collect()
}

/// Deterministic batch `batch_id` of the harness workload. Every node
/// process derives the identical batch from `(seed, batch_id)` alone;
/// that determinism is what lets process mode run without inter-node
/// transport, and also why it is a simulation, not a network.
pub fn harness_batch(config: &HarnessConfig, batch_id: u64) -> Vec<SimTx> {
    // Validate/clamp in public helpers (accounts=0 no panic).
    let accounts = config.accounts.clamp(2, MAX_HARNESS_ACCOUNTS);
    let txs_per_batch = config.txs_per_batch.min(MAX_HARNESS_TXS_PER_BATCH);
    let mut txs = Vec::with_capacity(txs_per_batch);
    for i in 0..txs_per_batch as u64 {
        let seq = batch_id
            .saturating_mul(txs_per_batch as u64)
            .saturating_add(i);
        let mixed = splitmix64(
            config.seed ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5348_435f_4841_524e, // "SHC_HARN"
        );
        let from_idx = mixed % accounts;
        let mut to_idx = (mixed >> 32) % accounts;
        if to_idx == from_idx {
            to_idx = (to_idx + 1) % accounts;
        }
        txs.push(sim_tx(
            seq,
            sim_account(from_idx + 1),
            sim_account(to_idx + 1),
            HARNESS_TX_LAMPORTS,
        ));
    }
    txs
}

fn sustained_verdict(
    config: &HarnessConfig,
    elapsed_secs: f64,
    min_committed: usize,
    all_roots_identical: bool,
    missing_nodes: &[NodeId],
    divergent_nodes: &[NodeId],
) -> (bool, Vec<String>) {
    let mut unmet = Vec::new();
    // Non-finite elapsed / zero thresholds / single node
    // can never be sustained.
    if !elapsed_secs.is_finite() || elapsed_secs < 0.0 {
        unmet.push("elapsed is non-finite or negative".to_string());
    }
    // A zero threshold on ONE axis is a deliberate choice (the
    // other axis still has to be earned); zero on BOTH would label
    // any run sustained, so only that is refused.
    if config.sustained.min_elapsed_secs == 0 && config.sustained.min_committed_txs == 0 {
        unmet.push("sustained thresholds must be non-zero".to_string());
    }
    if config.nodes < 2 {
        unmet.push("single-node run cannot prove sustained cluster".to_string());
    }
    if elapsed_secs < config.sustained.min_elapsed_secs as f64 {
        unmet.push(format!(
            "elapsed {elapsed_secs:.3}s < sustained minimum {}s",
            config.sustained.min_elapsed_secs
        ));
    }
    if (min_committed as u64) < config.sustained.min_committed_txs {
        unmet.push(format!(
            "slowest-node committed {min_committed} < sustained minimum {}",
            config.sustained.min_committed_txs
        ));
    }
    if !all_roots_identical {
        unmet.push("roots are not identical across nodes".to_string());
    }
    if !missing_nodes.is_empty() {
        unmet.push(format!("nodes missing batches: {missing_nodes:?}"));
    }
    if !divergent_nodes.is_empty() {
        unmet.push(format!("divergent nodes: {divergent_nodes:?}"));
    }
    (unmet.is_empty(), unmet)
}

/// In-process harness run over [`Cluster`]. Both distribution models,
/// fault plan, warmup delta accounting, and sampling are honoured.
pub fn run_harness(config: &HarnessConfig) -> Result<HarnessReport, HarnessError> {
    config.validate()?;
    let mut cluster = Cluster::new(
        config.nodes,
        harness_genesis(config),
        ClusterConfig {
            distribution: config.distribution,
            faults: config.faults.clone(),
        },
    )?;

    let mut warmup_snapshot: Vec<NodeAccounting> = Vec::new();
    let mut started: Option<std::time::Instant> = None;
    let mut samples = Vec::new();
    for batch_id in 0..config.batches {
        if batch_id == config.warmup_batches {
            warmup_snapshot = (0..config.nodes)
                .map(|n| cluster.accounting(n as NodeId).expect("node exists"))
                .collect();
            started = Some(std::time::Instant::now());
        }
        cluster.submit_batch(harness_batch(config, batch_id))?;
        let submitted = batch_id + 1;
        let every = config.sustained.sample_every_batches;
        if every > 0 && submitted > config.warmup_batches && submitted % every == 0 {
            let elapsed = started
                .expect("timed phase started")
                .elapsed()
                .as_secs_f64();
            let min_timed_committed = (0..config.nodes)
                .map(|n| {
                    cluster
                        .accounting(n as NodeId)
                        .expect("node exists")
                        .committed
                        - warmup_snapshot[n].committed
                })
                .min()
                .unwrap_or(0);
            samples.push(HarnessSample {
                batch: submitted,
                elapsed_secs: elapsed,
                min_timed_committed,
                min_committed_tps_since_start: if elapsed > 0.0 {
                    min_timed_committed as f64 / elapsed
                } else {
                    0.0
                },
            });
        }
    }
    cluster.flush_pending();
    let elapsed_secs = started
        .expect("warmup_batches < batches, so timed phase started")
        .elapsed()
        .as_secs_f64();
    if let Some(node) = config.tamper_node {
        // Corrupt one balance far beyond any workload movement.
        cluster.inject_tamper(node, sim_account(1), u64::MAX / 2)?;
    }

    let audit = cluster.audit();
    let mut nodes = Vec::with_capacity(config.nodes);
    let mut cluster_tps: Option<FiveNumberTps> = None;
    for (idx, node_audit) in audit.nodes.iter().enumerate() {
        let a = node_audit.accounting;
        let base = warmup_snapshot[idx];
        let tps = FiveNumberTps::from_deltas(
            a.offered - base.offered,
            a.accepted - base.accepted,
            a.executed - base.executed,
            a.committed - base.committed,
            a.finalized - base.finalized,
            elapsed_secs,
        );
        cluster_tps = Some(match cluster_tps {
            None => tps,
            Some(current) => current.min_with(tps),
        });
        let lost_batch_ids = node_audit
            .flags
            .iter()
            .find_map(|flag| match flag {
                NodeFlag::MissingBatches { batch_ids } => Some(batch_ids.clone()),
                _ => None,
            })
            .unwrap_or_default();
        nodes.push(NodeHarnessResult {
            node: node_audit.node,
            root: node_audit.root,
            applied_batches: node_audit.applied_batches,
            accounting: a,
            tps,
            missing_batch_ids: node_audit.missing_batch_ids.clone(),
            lost_batch_ids,
            duplicate_detected: node_audit
                .flags
                .iter()
                .any(|f| matches!(f, NodeFlag::DuplicateDetected { .. })),
            divergent: node_audit.is_divergent(),
        });
    }
    let min_timed_committed = nodes
        .iter()
        .enumerate()
        .map(|(idx, n)| n.accounting.committed - warmup_snapshot[idx].committed)
        .min()
        .unwrap_or(0);
    Ok(finish_report(
        config,
        "in-process",
        elapsed_secs,
        audit.all_roots_identical,
        nodes,
        cluster_tps.unwrap_or_default(),
        samples,
        min_timed_committed,
    ))
}

#[allow(clippy::too_many_arguments)]
fn finish_report(
    config: &HarnessConfig,
    mode: &'static str,
    elapsed_secs: f64,
    all_roots_identical: bool,
    nodes: Vec<NodeHarnessResult>,
    cluster_tps: FiveNumberTps,
    samples: Vec<HarnessSample>,
    min_timed_committed: usize,
) -> HarnessReport {
    let missing_nodes: Vec<NodeId> = nodes
        .iter()
        .filter(|n| !n.missing_batch_ids.is_empty())
        .map(|n| n.node)
        .collect();
    let duplicate_nodes: Vec<NodeId> = nodes
        .iter()
        .filter(|n| n.duplicate_detected)
        .map(|n| n.node)
        .collect();
    let divergent_nodes: Vec<NodeId> = nodes
        .iter()
        .filter(|n| n.divergent)
        .map(|n| n.node)
        .collect();
    // Sustained on timed-phase committed, not warmup total.
    let min_committed = min_timed_committed;
    let reconciles = nodes.iter().all(|n| n.accounting.reconciles());
    let (mut sustained, mut sustained_unmet) = sustained_verdict(
        config,
        elapsed_secs,
        min_committed,
        all_roots_identical,
        &missing_nodes,
        &divergent_nodes,
    );
    if !reconciles {
        sustained = false;
        sustained_unmet.push("accounting does not reconcile on every node".to_string());
    }
    HarnessReport {
        label: HARNESS_LABEL,
        mode,
        nodes_configured: config.nodes,
        batches: config.batches,
        txs_per_batch: config.txs_per_batch,
        accounts: config.accounts,
        seed: config.seed,
        warmup_batches: config.warmup_batches,
        hardware: HardwareProfile::capture(),
        elapsed_secs,
        all_roots_identical,
        missing_nodes,
        duplicate_nodes,
        divergent_nodes,
        cluster_tps,
        reconciles_all: nodes.iter().all(|n| n.accounting.reconciles()),
        sustained,
        sustained_unmet,
        samples,
        nodes,
    }
}

/// One simulated node as an OS process would run it: own state, own
/// inbox, no shared memory with other nodes. Wraps the same private
/// `Node` the in-process cluster uses, so semantics cannot drift.
pub struct NodeProcess {
    inner: Node,
}

impl NodeProcess {
    pub fn new(node: NodeId, genesis: Vec<(AccountId, u64)>) -> Result<Self, HarnessError> {
        let mut map = BTreeMap::new();
        for (account, balance) in genesis {
            if map.insert(account, balance).is_some() {
                return Err(HarnessError::Cluster(
                    ClusterError::DuplicateGenesisAccount(account),
                ));
            }
        }
        Ok(Self {
            inner: Node::new(node, &map),
        })
    }

    pub fn node_id(&self) -> NodeId {
        self.inner.id
    }

    pub fn root(&self) -> StateRoot {
        self.inner.root()
    }

    pub fn next_batch(&self) -> u64 {
        self.inner.next_batch
    }

    /// Delivers one batch message; duplicates are detected and never
    /// re-applied, out-of-order batches buffer behind the gap.
    pub fn deliver_batch(&mut self, message: BatchMessage) -> DeliveryOutcome {
        self.inner.deliver(SyncMessage::Batch(message))
    }

    /// Delivers one state-diff message (same detection rules).
    pub fn deliver_diff(&mut self, message: StateDiffMessage) -> DeliveryOutcome {
        self.inner.deliver(SyncMessage::StateDiff(message))
    }
}

/// What one node process reports to the coordinator. `finalized` is
/// deliberately absent: majority finality is a coordinator computation
/// over all reports, not something one node can know alone.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeProcessReport {
    pub node: NodeId,
    pub root: StateRoot,
    pub next_batch: u64,
    pub offered: usize,
    pub accepted: usize,
    pub executed: usize,
    pub committed: usize,
    pub failed_execution: usize,
    pub duplicate_txs: usize,
    pub duplicate_deliveries: usize,
    pub dropped_batches: usize,
    pub buffered_batches: usize,
    pub buffered_txs: usize,
    pub buffered_batch_ids: Vec<u64>,
    /// Committed count per applied batch (coordinator derives
    /// majority-finalized from this). On the wire line this is encoded
    /// as deviations from `txs_per_batch` to stay compact.
    pub committed_per_batch: BTreeMap<u64, usize>,
    /// Timed-phase (post-warmup) deltas for TPS.
    pub timed_offered: usize,
    pub timed_accepted: usize,
    pub timed_executed: usize,
    pub timed_committed: usize,
    /// This process's own timed-phase elapsed seconds.
    pub elapsed_secs: f64,
}

const NODE_REPORT_PREFIX: &str = "SHC_NODE_REPORT_V1";

impl NodeProcessReport {
    pub fn to_line(&self, txs_per_batch: usize) -> String {
        let buffered_ids = self
            .buffered_batch_ids
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let deviations = self
            .committed_per_batch
            .iter()
            .filter(|(_, count)| **count != txs_per_batch)
            .map(|(batch, count)| format!("{batch}:{count}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{NODE_REPORT_PREFIX} node={} root={} next_batch={} offered={} \
             accepted={} executed={} committed={} failed={} duplicate_txs={} \
             duplicate_deliveries={} dropped_batches={} buffered_batches={} \
             buffered_txs={} buffered_ids={} cpb_dev={} timed_offered={} \
             timed_accepted={} timed_executed={} timed_committed={} elapsed_us={}",
            self.node,
            root_hex(&self.root),
            self.next_batch,
            self.offered,
            self.accepted,
            self.executed,
            self.committed,
            self.failed_execution,
            self.duplicate_txs,
            self.duplicate_deliveries,
            self.dropped_batches,
            self.buffered_batches,
            self.buffered_txs,
            buffered_ids,
            deviations,
            self.timed_offered,
            self.timed_accepted,
            self.timed_executed,
            self.timed_committed,
            (self.elapsed_secs * 1_000_000.0).round() as u64,
        )
    }

    /// Strict parser: exact prefix, known keys only, no duplicate keys,
    /// every required key present, 64-hex root. Anything else is a
    /// malformed line, never a best-effort guess.
    pub fn from_line(line: &str, txs_per_batch: usize) -> Result<Self, HarnessError> {
        let malformed = |msg: &str| HarnessError::MalformedReportLine(msg.to_string());
        // Bound line/config before any allocation.
        if line.len() > 1_000_000 || txs_per_batch > MAX_HARNESS_TXS_PER_BATCH {
            return Err(malformed("report line or txs_per_batch over bound"));
        }
        let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
        let mut parts = line.split_whitespace();
        if parts.next() != Some(NODE_REPORT_PREFIX) {
            return Err(malformed("missing SHC_NODE_REPORT_V1 prefix"));
        }
        for part in parts {
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| malformed("field without '='"))?;
            if fields.insert(key, value).is_some() {
                return Err(malformed("duplicate field"));
            }
        }
        let get = |key: &str| -> Result<&str, HarnessError> {
            fields
                .get(key)
                .copied()
                .ok_or_else(|| malformed("missing required field"))
        };
        let num = |key: &str| -> Result<u64, HarnessError> {
            get(key)?
                .parse::<u64>()
                .map_err(|_| malformed("non-numeric field"))
        };
        let root = parse_root_hex(get("root")?).ok_or_else(|| malformed("root is not 64 hex"))?;
        let next_batch = num("next_batch")?;
        if next_batch > MAX_HARNESS_BATCHES {
            return Err(malformed("next_batch over bound"));
        }
        let buffered_batch_ids = parse_id_list(get("buffered_ids")?)?;
        if buffered_batch_ids.len() > 100_000
            || buffered_batch_ids.iter().any(|id| *id < next_batch)
            || {
                let mut sorted = buffered_batch_ids.clone();
                sorted.sort_unstable();
                sorted.dedup();
                sorted.len() != buffered_batch_ids.len()
            }
            || num("buffered_batches")? != buffered_batch_ids.len() as u64
        {
            return Err(malformed("buffered_ids invalid"));
        }
        let mut committed_per_batch: BTreeMap<u64, usize> = (0..next_batch)
            .map(|batch| (batch, txs_per_batch))
            .collect();
        let deviations = get("cpb_dev")?;
        let mut seen_deviations: BTreeSet<u64> = BTreeSet::new();
        if !deviations.is_empty() {
            for entry in deviations.split(',') {
                let (batch, count) = entry
                    .split_once(':')
                    .ok_or_else(|| malformed("bad cpb_dev entry"))?;
                let batch: u64 = batch.parse().map_err(|_| malformed("bad cpb_dev batch"))?;
                let count: usize = count.parse().map_err(|_| malformed("bad cpb_dev count"))?;
                if batch >= next_batch || count > txs_per_batch {
                    return Err(malformed("cpb_dev batch/count out of range"));
                }
                if !seen_deviations.insert(batch) {
                    return Err(malformed("duplicate cpb_dev entry"));
                }
                committed_per_batch.insert(batch, count);
            }
        }
        let known = [
            "node",
            "root",
            "next_batch",
            "offered",
            "accepted",
            "executed",
            "committed",
            "failed",
            "duplicate_txs",
            "duplicate_deliveries",
            "dropped_batches",
            "buffered_batches",
            "buffered_txs",
            "buffered_ids",
            "cpb_dev",
            "timed_offered",
            "timed_accepted",
            "timed_executed",
            "timed_committed",
            "elapsed_us",
        ];
        if fields.keys().any(|key| !known.contains(key)) {
            return Err(malformed("unknown field"));
        }
        let num_usize = |key: &str| -> Result<usize, HarnessError> {
            usize::try_from(num(key)?).map_err(|_| malformed("count out of range"))
        };
        Ok(Self {
            node: NodeId::try_from(num("node")?).map_err(|_| malformed("node out of range"))?,
            root,
            next_batch,
            offered: num_usize("offered")?,
            accepted: num_usize("accepted")?,
            executed: num_usize("executed")?,
            committed: num_usize("committed")?,
            failed_execution: num_usize("failed")?,
            duplicate_txs: num_usize("duplicate_txs")?,
            duplicate_deliveries: num_usize("duplicate_deliveries")?,
            dropped_batches: num_usize("dropped_batches")?,
            buffered_batches: num_usize("buffered_batches")?,
            buffered_txs: num_usize("buffered_txs")?,
            buffered_batch_ids,
            committed_per_batch,
            timed_offered: num_usize("timed_offered")?,
            timed_accepted: num_usize("timed_accepted")?,
            timed_executed: num_usize("timed_executed")?,
            timed_committed: num_usize("timed_committed")?,
            elapsed_secs: num("elapsed_us")? as f64 / 1_000_000.0,
        })
    }
}

fn parse_id_list(text: &str) -> Result<Vec<u64>, HarnessError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    text.split(',')
        .map(|part| {
            part.parse::<u64>()
                .map_err(|_| HarnessError::MalformedReportLine("bad id list".to_string()))
        })
        .collect()
}

/// Runs one node process's whole workload: deterministic batches,
/// this node's fault plan (drop / duplicate / lag), warmup delta
/// accounting, optional tamper. Replicated execution only.
pub fn run_node_process(
    config: &HarnessConfig,
    node: NodeId,
) -> Result<NodeProcessReport, HarnessError> {
    config.validate()?;
    if node as usize >= config.nodes {
        return Err(HarnessError::UnknownNode(node));
    }
    if config.distribution != DistributionModel::ReplicatedExecution {
        return Err(HarnessError::UnsupportedDistributionForProcess);
    }
    let mut process = NodeProcess::new(node, harness_genesis(config))?;
    // (deliver_at_round, message) for lagged copies; rounds are batch
    // submissions, mirroring the in-process cluster.
    let mut pending: Vec<(u64, BatchMessage)> = Vec::new();
    let mut snapshot = (0usize, 0usize, 0usize); // accepted, executed, committed
    let mut started: Option<std::time::Instant> = None;
    for batch_id in 0..config.batches {
        if batch_id == config.warmup_batches {
            snapshot = (
                process.inner.accepted,
                process.inner.executed,
                process.inner.committed,
            );
            started = Some(std::time::Instant::now());
        }
        let message = BatchMessage {
            batch_id,
            txs: harness_batch(config, batch_id),
        };
        let fault = config.faults.resolve(node, batch_id);
        if fault.drop {
            process.inner.dropped_batches += 1;
        } else {
            let copies = if fault.duplicate { 2 } else { 1 };
            for _ in 0..copies {
                if fault.lag_rounds > 0 {
                    pending.push((batch_id + fault.lag_rounds, message.clone()));
                } else {
                    process.deliver_batch(message.clone());
                }
            }
        }
        // Deliver lagged copies whose round has arrived.
        let mut still_pending = Vec::new();
        for (deliver_at, pending_message) in pending.drain(..) {
            if deliver_at <= batch_id {
                process.deliver_batch(pending_message);
            } else {
                still_pending.push((deliver_at, pending_message));
            }
        }
        pending = still_pending;
    }
    // Flush remaining lagged copies in scheduled order.
    pending.sort_by_key(|(deliver_at, message)| (*deliver_at, message.batch_id));
    for (_, message) in pending {
        process.deliver_batch(message);
    }
    let elapsed_secs = started
        .expect("warmup_batches < batches, so timed phase started")
        .elapsed()
        .as_secs_f64();
    if config.tamper_node == Some(node) {
        let entry = process
            .inner
            .state
            .accounts
            .entry(sim_account(1))
            .or_default();
        entry.balance = u64::MAX / 2;
    }
    let inner = &process.inner;
    Ok(NodeProcessReport {
        node,
        root: inner.root(),
        next_batch: inner.next_batch,
        offered: config.offered_txs() as usize,
        accepted: inner.accepted,
        executed: inner.executed,
        committed: inner.committed,
        failed_execution: inner.failed_execution,
        duplicate_txs: inner.duplicate_txs,
        duplicate_deliveries: inner.duplicate_deliveries,
        dropped_batches: inner.dropped_batches,
        buffered_batches: inner.inbox.len(),
        buffered_txs: inner.inbox.values().map(|m| m.tx_count()).sum(),
        buffered_batch_ids: inner.inbox.keys().copied().collect(),
        committed_per_batch: inner.committed_per_batch.clone(),
        timed_offered: ((config.batches - config.warmup_batches) * config.txs_per_batch as u64)
            as usize,
        timed_accepted: inner.accepted - snapshot.0,
        timed_executed: inner.executed - snapshot.1,
        timed_committed: inner.committed - snapshot.2,
        elapsed_secs,
    })
}

/// Coordinator aggregation over node-process reports: identical-root
/// check, missing/duplicate/divergent detection, majority finalized,
/// five-number TPS (slowest node), sustained verdict.
///
/// Divergence rule without an oracle: group nodes by applied height;
/// within a height the largest root group is the reference. Nodes
/// outside it are divergent; a tie for largest flags every node at
/// that height (a root split nobody can adjudicate locally). A merely
/// lagging node at a lower height is missing, not divergent, unless
/// its root also loses at its own height.
pub fn aggregate_node_reports(
    config: &HarnessConfig,
    reports: Vec<NodeProcessReport>,
    coordinator_wall_secs: f64,
) -> Result<HarnessReport, HarnessError> {
    config.validate()?;
    if !coordinator_wall_secs.is_finite() || coordinator_wall_secs < 0.0 {
        return Err(HarnessError::InconsistentReport(
            "coordinator wall secs non-finite/negative".to_string(),
        ));
    }
    let mut by_node: BTreeMap<NodeId, NodeProcessReport> = BTreeMap::new();
    for report in reports {
        if report.offered as u64 != config.offered_txs() {
            return Err(HarnessError::InconsistentReport(format!(
                "node {} offered {} != configured {}",
                report.node,
                report.offered,
                config.offered_txs()
            )));
        }
        // Reconcile report arithmetic against config.
        let cpb_sum: usize = report
            .committed_per_batch
            .values()
            .try_fold(0usize, |a, b| a.checked_add(*b))
            .unwrap_or(usize::MAX);
        if !report.elapsed_secs.is_finite()
            || report.elapsed_secs < 0.0
            || report.committed_per_batch.len() as u64 != report.next_batch
            || report
                .committed_per_batch
                .iter()
                .any(|(b, c)| *b >= report.next_batch || *c > config.txs_per_batch)
            || cpb_sum != report.committed
            || report.executed != report.committed.saturating_add(report.failed_execution)
            || report.accepted
                != report
                    .executed
                    .saturating_add(report.duplicate_txs)
                    .saturating_add(report.buffered_txs)
            || report.offered < report.accepted
            || report.timed_offered > report.offered
            || report.timed_accepted > report.accepted
            || report.timed_executed > report.executed
            || report.timed_committed > report.committed
            || report.buffered_batches != report.buffered_batch_ids.len()
            || report
                .buffered_batch_ids
                .iter()
                .any(|id| *id < report.next_batch || *id >= config.batches)
        {
            return Err(HarnessError::InconsistentReport(format!(
                "node {} report arithmetic does not reconcile",
                report.node
            )));
        }
        if report.next_batch > config.batches {
            return Err(HarnessError::InconsistentReport(format!(
                "node {} next_batch {} beyond configured batches {}",
                report.node, report.next_batch, config.batches
            )));
        }
        let node = report.node;
        if by_node.insert(node, report).is_some() {
            return Err(HarnessError::DuplicateNodeReport(node));
        }
    }
    for node in 0..config.nodes as NodeId {
        if !by_node.contains_key(&node) {
            return Err(HarnessError::MissingNodeReport(node));
        }
    }
    if by_node.len() != config.nodes {
        let extra = *by_node.keys().max().expect("non-empty");
        return Err(HarnessError::UnknownNode(extra));
    }
    let reports: Vec<NodeProcessReport> = by_node.into_values().collect();

    let all_roots_identical = reports
        .iter()
        .all(|r| r.next_batch == reports[0].next_batch && r.root == reports[0].root);
    // Divergence: largest root group per height; tie flags the height.
    let mut divergent: BTreeSet<NodeId> = BTreeSet::new();
    let mut heights: BTreeMap<u64, Vec<&NodeProcessReport>> = BTreeMap::new();
    for report in &reports {
        heights.entry(report.next_batch).or_default().push(report);
    }
    for group in heights.values() {
        let mut root_counts: BTreeMap<StateRoot, usize> = BTreeMap::new();
        for report in group {
            *root_counts.entry(report.root).or_default() += 1;
        }
        let largest = root_counts.values().copied().max().unwrap_or(0);
        let leaders: Vec<StateRoot> = root_counts
            .iter()
            .filter(|(_, count)| **count == largest)
            .map(|(root, _)| *root)
            .collect();
        for report in group {
            if leaders.len() > 1 || report.root != leaders[0] {
                divergent.insert(report.node);
            }
        }
    }

    let majority = config.nodes / 2;
    // Divergent nodes do not credit majority finality.
    let applied_by_majority = |batch_id: u64| {
        reports
            .iter()
            .filter(|r| !divergent.contains(&r.node) && r.next_batch > batch_id)
            .count()
            > majority
    };
    let mut nodes = Vec::with_capacity(reports.len());
    let mut cluster_tps: Option<FiveNumberTps> = None;
    for report in &reports {
        let finalized: usize = report
            .committed_per_batch
            .iter()
            .filter(|(batch_id, _)| applied_by_majority(**batch_id))
            .map(|(_, committed)| *committed)
            .sum();
        let timed_finalized: usize = report
            .committed_per_batch
            .iter()
            .filter(|(batch_id, _)| {
                **batch_id >= config.warmup_batches && applied_by_majority(**batch_id)
            })
            .map(|(_, committed)| *committed)
            .sum();
        let accounting = NodeAccounting {
            offered: report.offered,
            accepted: report.accepted,
            executed: report.executed,
            committed: report.committed,
            finalized,
            failed_execution: report.failed_execution,
            duplicate_txs: report.duplicate_txs,
            duplicate_deliveries: report.duplicate_deliveries,
            dropped_batches: report.dropped_batches,
            buffered_batches: report.buffered_batches,
            buffered_txs: report.buffered_txs,
            applied_batches: report.next_batch as usize,
        };
        // Node TPS uses the node's own timed elapsed; the coordinator
        // wall time (spawn overhead included) is the report elapsed.
        let tps = FiveNumberTps::from_deltas(
            report.timed_offered,
            report.timed_accepted,
            report.timed_executed,
            report.timed_committed,
            timed_finalized,
            report.elapsed_secs,
        );
        cluster_tps = Some(match cluster_tps {
            None => tps,
            Some(current) => current.min_with(tps),
        });
        let missing_batch_ids: Vec<u64> = (report.next_batch..config.batches).collect();
        let lost_batch_ids: Vec<u64> = missing_batch_ids
            .iter()
            .copied()
            .filter(|b| !report.buffered_batch_ids.contains(b))
            .collect();
        nodes.push(NodeHarnessResult {
            node: report.node,
            root: report.root,
            applied_batches: report.next_batch as usize,
            accounting,
            tps,
            missing_batch_ids,
            lost_batch_ids,
            duplicate_detected: report.duplicate_deliveries > 0 || report.duplicate_txs > 0,
            divergent: divergent.contains(&report.node),
        });
    }
    let min_timed_committed = reports.iter().map(|r| r.timed_committed).min().unwrap_or(0);
    Ok(finish_report(
        config,
        "multi-process-localhost",
        coordinator_wall_secs,
        all_roots_identical,
        nodes,
        cluster_tps.unwrap_or_default(),
        Vec::new(),
        min_timed_committed,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn genesis() -> Vec<(AccountId, u64)> {
        vec![
            (sim_account(1), 1_000),
            (sim_account(2), 1_000),
            (sim_account(3), 1_000),
            (sim_account(4), 1_000),
        ]
    }

    fn cluster(config: ClusterConfig) -> Cluster {
        Cluster::new(4, genesis(), config).expect("valid cluster")
    }

    fn batch(start_seq: u64, count: u64) -> Vec<SimTx> {
        (0..count)
            .map(|i| {
                let seq = start_seq + i;
                sim_tx(
                    seq,
                    sim_account(1 + (seq % 4)),
                    sim_account(1 + ((seq + 1) % 4)),
                    10,
                )
            })
            .collect()
    }

    #[test]
    fn four_nodes_identical_roots_replicated() {
        let mut c = cluster(ClusterConfig::default());
        for b in 0..5 {
            c.submit_batch(batch(b * 10, 10)).unwrap();
        }
        let audit = c.audit();
        assert_eq!(audit.label, SIMULATION_LABEL);
        assert!(audit.all_roots_identical);
        assert!(c.all_roots_identical());
        let roots = c.roots();
        assert_eq!(roots.len(), 4);
        assert!(roots.iter().all(|(_, r)| *r == roots[0].1));
        assert_eq!(audit.consensus_root, Some(roots[0].1));
        for node in &audit.nodes {
            assert!(
                node.is_in_sync(),
                "node {} flags: {:?}",
                node.node,
                node.flags
            );
            assert_eq!(node.applied_batches, 5);
            assert_eq!(node.last_applied_batch, Some(4));
            assert!(node.missing_tx_ids.is_empty());
            let a = node.accounting;
            assert_eq!(
                (a.offered, a.accepted, a.executed, a.committed, a.finalized),
                (50, 50, 50, 50, 50)
            );
            assert!(a.reconciles());
        }
    }

    #[test]
    fn leader_diff_sync_identical_roots() {
        let mut c = cluster(ClusterConfig {
            distribution: DistributionModel::LeaderDiffSync,
            faults: FaultPlan::none(),
        });
        let receipt = c.submit_batch(batch(0, 4)).unwrap();
        assert_eq!(receipt.leader, 0);
        // Leader got the batch; the three followers got state diffs.
        let kinds: Vec<MessageKind> = receipt.deliveries.iter().map(|d| d.kind).collect();
        assert_eq!(
            kinds,
            vec![
                MessageKind::Batch,
                MessageKind::StateDiff,
                MessageKind::StateDiff,
                MessageKind::StateDiff
            ]
        );
        assert_eq!(receipt.diff.producer, 0);
        assert_eq!(receipt.diff.committed_tx_ids.len(), 4);
        for b in 1..4 {
            let r = c.submit_batch(batch(b * 10, 10)).unwrap();
            assert_eq!(r.leader, b as NodeId % 4);
        }
        assert!(c.all_roots_identical());
        assert!(c.audit().nodes.iter().all(|n| n.is_in_sync()));
    }

    #[test]
    fn dropped_batch_detected_and_resync_heals() {
        let mut c = cluster(ClusterConfig {
            distribution: DistributionModel::ReplicatedExecution,
            faults: FaultPlan::none().with_drop(2, 1),
        });
        c.submit_batch(batch(0, 5)).unwrap();
        let dropped = batch(10, 5);
        let dropped_ids: BTreeSet<TxId> = dropped.iter().map(|tx| tx.id).collect();
        c.submit_batch(dropped).unwrap();
        c.submit_batch(batch(20, 5)).unwrap();

        let audit = c.audit();
        assert!(!audit.all_roots_identical);
        let node2 = &audit.nodes[2];
        assert_eq!(node2.applied_batches, 1);
        assert_eq!(node2.missing_batch_ids, vec![1, 2]);
        // Missing txs are exactly the dropped batch plus the buffered
        // successor that cannot apply past the gap.
        assert!(
            dropped_ids
                .iter()
                .all(|id| node2.missing_tx_ids.contains(id))
        );
        assert_eq!(node2.missing_tx_ids.len(), 10);
        assert!(
            node2
                .flags
                .contains(&NodeFlag::MissingBatches { batch_ids: vec![1] })
        );
        assert!(
            node2
                .flags
                .contains(&NodeFlag::BufferedOutOfOrder { batch_ids: vec![2] })
        );
        // Behind, but not divergent: root matches canonical at height 1.
        assert!(!node2.is_divergent());
        assert_eq!(node2.accounting.dropped_batches, 1);
        assert!(node2.accounting.reconciles());
        for other in [0usize, 1, 3] {
            assert!(audit.nodes[other].is_in_sync());
        }

        // State-diff resync sends only the lost batch; buffered batch 2
        // then drains on its own.
        assert_eq!(c.sync_missing_diffs(2).unwrap(), 1);
        let audit = c.audit();
        assert!(audit.all_roots_identical);
        assert_eq!(audit.nodes[2].applied_batches, 3);
        assert!(audit.nodes[2].missing_tx_ids.is_empty());
        // History is kept even though the node healed.
        assert_eq!(audit.nodes[2].accounting.dropped_batches, 1);
        assert!(audit.nodes[2].accounting.reconciles());
    }

    #[test]
    fn duplicate_delivery_detected_not_reapplied() {
        let mut c = cluster(ClusterConfig {
            distribution: DistributionModel::LeaderDiffSync,
            faults: FaultPlan::none().with_duplicate(3, 0),
        });
        let receipt = c.submit_batch(batch(0, 6)).unwrap();
        let dup_records: Vec<_> = receipt.deliveries.iter().filter(|d| d.to == 3).collect();
        assert_eq!(dup_records.len(), 2);
        assert_eq!(dup_records[0].outcome, DeliveryOutcome::Applied);
        assert_eq!(dup_records[1].outcome, DeliveryOutcome::DuplicateDetected);

        // Balances/roots prove the batch was not applied twice.
        assert!(c.all_roots_identical());
        let audit = c.audit();
        let node3 = &audit.nodes[3];
        assert_eq!(node3.accounting.duplicate_deliveries, 1);
        assert_eq!(node3.duplicate_tx_ids.len(), 6);
        assert!(
            node3
                .flags
                .iter()
                .any(|f| matches!(f, NodeFlag::DuplicateDetected { duplicate_txs: 6 }))
        );
        // Accepted/executed count the batch once.
        assert_eq!(node3.accounting.accepted, 6);
        assert_eq!(node3.accounting.committed, 6);
        assert!(node3.accounting.reconciles());
    }

    #[test]
    fn duplicate_tx_across_batches_detected() {
        let mut c = cluster(ClusterConfig::default());
        let first = batch(0, 3);
        let replayed = first[0].clone();
        c.submit_batch(first).unwrap();
        let receipt = c
            .submit_batch(vec![
                replayed.clone(),
                sim_tx(99, sim_account(1), sim_account(2), 5),
            ])
            .unwrap();
        assert_eq!(receipt.diff.duplicate_tx_ids, vec![replayed.id]);
        assert_eq!(receipt.diff.committed_tx_ids.len(), 1);
        assert!(c.all_roots_identical());
        for node in &c.audit().nodes {
            assert_eq!(node.accounting.duplicate_txs, 1);
            assert_eq!(node.duplicate_tx_ids, vec![replayed.id]);
            assert!(node.accounting.reconciles());
        }
    }

    #[test]
    fn divergent_node_flagged() {
        let mut c = cluster(ClusterConfig::default());
        for b in 0..3 {
            c.submit_batch(batch(b * 10, 5)).unwrap();
        }
        assert!(c.all_roots_identical());
        c.inject_tamper(1, sim_account(1), 999_999).unwrap();

        let audit = c.audit();
        assert!(!audit.all_roots_identical);
        let node1 = &audit.nodes[1];
        assert!(node1.is_divergent());
        assert_ne!(node1.root, node1.expected_root_at_height);
        // Same height as everyone else: divergence, not lag.
        assert_eq!(node1.applied_batches, 3);
        assert!(node1.missing_batch_ids.is_empty());
        // The other three still agree and form the majority root.
        assert_eq!(audit.consensus_root, Some(audit.nodes[0].root));
        for other in [0usize, 2, 3] {
            assert!(audit.nodes[other].is_in_sync());
            assert!(!audit.nodes[other].is_divergent());
        }
    }

    #[test]
    fn lagging_node_catches_up_and_is_not_divergent() {
        let mut c = cluster(ClusterConfig {
            distribution: DistributionModel::ReplicatedExecution,
            faults: FaultPlan::none().with_lag(0, 0, 2),
        });
        c.submit_batch(batch(0, 4)).unwrap();
        c.submit_batch(batch(10, 4)).unwrap();

        let audit = c.audit();
        let node0 = &audit.nodes[0];
        assert_eq!(node0.applied_batches, 0);
        assert!(!node0.is_divergent());
        assert!(
            node0
                .flags
                .iter()
                .any(|f| matches!(f, NodeFlag::Lagging { behind_batches: 2 }))
        );
        // Majority applied both batches, so others see them finalized;
        // the lagging node has committed (and finalized) nothing yet.
        assert_eq!(audit.nodes[1].accounting.finalized, 8);
        assert_eq!(node0.accounting.committed, 0);
        assert_eq!(node0.accounting.finalized, 0);
        assert!(node0.accounting.reconciles());

        c.flush_pending();
        assert!(c.all_roots_identical());
        assert!(c.audit().nodes.iter().all(|n| n.is_in_sync()));
    }

    #[test]
    fn seeded_faults_are_deterministic() {
        let run = || {
            let mut faults = FaultPlan::seeded(42);
            faults.drop_per_mille = 200;
            faults.duplicate_per_mille = 200;
            faults.lag_per_mille = 200;
            faults.lag_rounds = 1;
            let mut c = cluster(ClusterConfig {
                distribution: DistributionModel::LeaderDiffSync,
                faults,
            });
            for b in 0..12 {
                c.submit_batch(batch(b * 10, 5)).unwrap();
            }
            c.flush_pending();
            (c.audit(), c.message_log().to_vec())
        };
        let (audit_a, log_a) = run();
        let (audit_b, log_b) = run();
        assert_eq!(audit_a, audit_b);
        assert_eq!(log_a, log_b);
        // The seed actually injected faults (otherwise this test would
        // be comparing two fault-free runs).
        assert!(log_a.iter().any(|r| matches!(
            r.outcome,
            DeliveryOutcome::Dropped
                | DeliveryOutcome::DuplicateDetected
                | DeliveryOutcome::Delayed { .. }
        )));
        for node in &audit_a.nodes {
            assert!(node.accounting.reconciles(), "node {}", node.node);
        }
    }

    #[test]
    fn five_number_accounting_with_failures_and_drop() {
        let mut c = cluster(ClusterConfig {
            distribution: DistributionModel::ReplicatedExecution,
            faults: FaultPlan::none().with_drop(3, 1),
        });
        // 2 succeed, 1 fails (insufficient), 1 fails (zero amount).
        c.submit_batch(vec![
            sim_tx(0, sim_account(1), sim_account(2), 100),
            sim_tx(1, sim_account(2), sim_account(3), 50),
            sim_tx(2, sim_account(3), sim_account(4), 999_999),
            sim_tx(3, sim_account(4), sim_account(1), 0),
        ])
        .unwrap();
        c.submit_batch(batch(10, 4)).unwrap();

        let audit = c.audit();
        let healthy = audit.nodes[0].accounting;
        assert_eq!(
            (
                healthy.offered,
                healthy.accepted,
                healthy.executed,
                healthy.committed,
                healthy.finalized
            ),
            (8, 8, 8, 6, 6)
        );
        assert_eq!(healthy.failed_execution, 2);
        // Node 3 never accepted batch 1: the gap is visible under
        // `offered`, and its finalized count only covers batch 0.
        let dropped = audit.nodes[3].accounting;
        assert_eq!(
            (
                dropped.offered,
                dropped.accepted,
                dropped.executed,
                dropped.committed,
                dropped.finalized
            ),
            (8, 4, 4, 2, 2)
        );
        for node in &audit.nodes {
            assert!(node.accounting.reconciles(), "node {}", node.node);
        }
    }

    #[test]
    fn construction_and_input_errors() {
        assert_eq!(
            Cluster::new(0, genesis(), ClusterConfig::default()).err(),
            Some(ClusterError::ZeroNodes)
        );
        assert_eq!(
            Cluster::new(
                2,
                vec![(sim_account(1), 1), (sim_account(1), 2)],
                ClusterConfig::default()
            )
            .err(),
            Some(ClusterError::DuplicateGenesisAccount(sim_account(1)))
        );
        let mut c = cluster(ClusterConfig::default());
        assert_eq!(c.submit_batch(vec![]).err(), Some(ClusterError::EmptyBatch));
        assert_eq!(c.accounting(9).err(), Some(ClusterError::UnknownNode(9)));
        assert_eq!(
            c.sync_missing_diffs(9).err(),
            Some(ClusterError::UnknownNode(9))
        );
    }

    fn harness_config() -> HarnessConfig {
        HarnessConfig {
            nodes: 4,
            batches: 20,
            txs_per_batch: 50,
            accounts: 64,
            seed: 7,
            ..HarnessConfig::default()
        }
    }

    #[test]
    fn harness_config_validation_bounds() {
        assert!(harness_config().validate().is_ok());
        for bad in [
            HarnessConfig {
                nodes: 0,
                ..harness_config()
            },
            HarnessConfig {
                nodes: MAX_HARNESS_NODES + 1,
                ..harness_config()
            },
            HarnessConfig {
                batches: 0,
                ..harness_config()
            },
            HarnessConfig {
                txs_per_batch: MAX_HARNESS_TXS_PER_BATCH + 1,
                ..harness_config()
            },
            HarnessConfig {
                accounts: 1,
                ..harness_config()
            },
            HarnessConfig {
                warmup_batches: 20,
                ..harness_config()
            },
            HarnessConfig {
                tamper_node: Some(4),
                ..harness_config()
            },
            HarnessConfig {
                batches: MAX_HARNESS_BATCHES,
                txs_per_batch: MAX_HARNESS_TXS_PER_BATCH,
                ..harness_config()
            },
        ] {
            assert!(
                matches!(bad.validate(), Err(HarnessError::InvalidConfig(_))),
                "config should be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn harness_workload_deterministic_and_fully_commits() {
        let config = harness_config();
        assert_eq!(harness_batch(&config, 3), harness_batch(&config, 3));
        assert_ne!(harness_batch(&config, 3), harness_batch(&config, 4));
        let report = run_harness(&config).unwrap();
        assert_eq!(report.label, HARNESS_LABEL);
        assert_eq!(report.mode, "in-process");
        assert!(report.all_roots_identical);
        assert!(report.reconciles_all);
        assert!(report.missing_nodes.is_empty());
        assert!(report.duplicate_nodes.is_empty());
        assert!(report.divergent_nodes.is_empty());
        // 20 batches x 50 txs, all commit on every node.
        for node in &report.nodes {
            let a = node.accounting;
            assert_eq!(
                (a.offered, a.accepted, a.executed, a.committed, a.finalized),
                (1000, 1000, 1000, 1000, 1000)
            );
            assert!(node.tps.committed > 0.0);
        }
        // Cluster TPS is the slowest node, never the sum across nodes.
        let slowest = report
            .nodes
            .iter()
            .map(|n| n.tps.committed)
            .fold(f64::INFINITY, f64::min);
        assert_eq!(report.cluster_tps.committed, slowest);
        // Default thresholds: this is a smoke run, with reasons named.
        assert!(!report.sustained);
        assert!(!report.sustained_unmet.is_empty());
        let lines = report.to_lines();
        assert!(lines.iter().any(|l| l == "all_roots_identical=true"));
        assert!(lines.iter().any(|l| l == "verdict=smoke"));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("hardware_logical_cores="))
        );
    }

    #[test]
    fn harness_leader_diff_sync_identical_roots() {
        let config = HarnessConfig {
            distribution: DistributionModel::LeaderDiffSync,
            ..harness_config()
        };
        let report = run_harness(&config).unwrap();
        assert!(report.all_roots_identical);
        assert!(report.nodes.iter().all(|n| n.accounting.committed == 1000));
    }

    #[test]
    fn harness_detects_missing_duplicate_divergent() {
        let config = HarnessConfig {
            faults: FaultPlan::none().with_drop(1, 2).with_duplicate(2, 0),
            tamper_node: Some(3),
            ..harness_config()
        };
        let report = run_harness(&config).unwrap();
        assert!(!report.all_roots_identical);
        assert_eq!(report.missing_nodes, vec![1]);
        assert_eq!(report.duplicate_nodes, vec![2]);
        assert_eq!(report.divergent_nodes, vec![3]);
        // Node 1 lost batch 2; successors buffer behind the gap.
        assert_eq!(report.nodes[1].lost_batch_ids, vec![2]);
        assert_eq!(report.nodes[1].applied_batches, 2);
        // Duplicate node still lands on the healthy root.
        assert_eq!(report.nodes[2].root, report.nodes[0].root);
        assert!(!report.sustained);
    }

    #[test]
    fn harness_warmup_excluded_from_tps_and_samples_monotonic() {
        let config = HarnessConfig {
            warmup_batches: 5,
            sustained: SustainedConfig {
                sample_every_batches: 5,
                ..SustainedConfig::default()
            },
            ..harness_config()
        };
        let report = run_harness(&config).unwrap();
        // Totals include warmup; timed committed is 15 batches x 50.
        assert_eq!(report.nodes[0].accounting.committed, 1000);
        let expected_tps = 750.0 / report.elapsed_secs;
        assert!((report.nodes[0].tps.committed - expected_tps).abs() < 0.01);
        assert_eq!(report.samples.len(), 3); // batches 10, 15, 20
        assert!(
            report
                .samples
                .windows(2)
                .all(|w| w[1].min_timed_committed >= w[0].min_timed_committed)
        );
        assert_eq!(report.samples[2].min_timed_committed, 750);
    }

    #[test]
    fn sustained_verdict_requires_every_threshold() {
        // Thresholds set to what this run actually achieves: sustained
        // label is earned by the numbers, not by the config name.
        let config = HarnessConfig {
            sustained: SustainedConfig {
                min_elapsed_secs: 0,
                min_committed_txs: 1000,
                sample_every_batches: 0,
            },
            ..harness_config()
        };
        let report = run_harness(&config).unwrap();
        assert!(report.sustained, "unmet: {:?}", report.sustained_unmet);
        assert!(report.sustained_unmet.is_empty());
        // One committed tx short of the threshold: back to smoke.
        let config = HarnessConfig {
            sustained: SustainedConfig {
                min_committed_txs: 1001,
                ..config.sustained
            },
            ..config
        };
        let report = run_harness(&config).unwrap();
        assert!(!report.sustained);
        assert_eq!(report.sustained_unmet.len(), 1);
    }

    #[test]
    fn hardware_profile_capture_and_meminfo_parse() {
        assert_eq!(
            parse_meminfo_total_bytes("MemTotal:       16384000 kB\nMemFree: 1 kB\n"),
            Some(16_384_000 * 1024)
        );
        assert_eq!(parse_meminfo_total_bytes("MemFree: 1 kB\n"), None);
        assert_eq!(parse_meminfo_total_bytes("MemTotal: bogus kB\n"), None);
        assert_eq!(parse_meminfo_total_bytes(""), None);
        let profile = HardwareProfile::capture();
        assert!(profile.logical_cores.is_some_and(|n| n >= 1));
        assert!(!profile.os.is_empty() && !profile.arch.is_empty());
        // RAM is Some on Linux, honestly None elsewhere.
        if profile.os == "linux" {
            assert!(profile.total_ram_bytes.is_some_and(|n| n > 0));
        }
    }

    #[test]
    fn five_number_tps_math_and_zero_elapsed() {
        let tps = FiveNumberTps::from_deltas(100, 90, 80, 70, 60, 2.0);
        assert_eq!(
            (
                tps.offered,
                tps.accepted,
                tps.executed,
                tps.committed,
                tps.finalized
            ),
            (50.0, 45.0, 40.0, 35.0, 30.0)
        );
        assert_eq!(
            FiveNumberTps::from_deltas(100, 100, 100, 100, 100, 0.0),
            FiveNumberTps::default()
        );
        assert_eq!(
            FiveNumberTps::from_deltas(100, 100, 100, 100, 100, f64::NAN),
            FiveNumberTps::default()
        );
    }

    #[test]
    fn node_process_reports_aggregate_identical_roots() {
        let config = harness_config();
        let reports: Vec<NodeProcessReport> = (0..4)
            .map(|node| run_node_process(&config, node).unwrap())
            .collect();
        // Report lines round-trip exactly (elapsed_us quantisation
        // aside, compare after a round-trip).
        for report in &reports {
            let line = report.to_line(config.txs_per_batch);
            let parsed = NodeProcessReport::from_line(&line, config.txs_per_batch).unwrap();
            assert_eq!(parsed.node, report.node);
            assert_eq!(parsed.root, report.root);
            assert_eq!(parsed.committed_per_batch, report.committed_per_batch);
            assert_eq!(parsed.committed, 1000);
        }
        let report = aggregate_node_reports(&config, reports, 0.5).unwrap();
        assert_eq!(report.mode, "multi-process-localhost");
        assert!(report.all_roots_identical);
        assert!(report.reconciles_all);
        assert!(report.missing_nodes.is_empty());
        assert!(report.divergent_nodes.is_empty());
        for node in &report.nodes {
            assert_eq!(node.accounting.finalized, 1000);
            assert!(node.tps.committed > 0.0);
            assert!(node.tps.finalized > 0.0);
        }
    }

    #[test]
    fn aggregate_detects_missing_duplicate_divergent() {
        let config = HarnessConfig {
            faults: FaultPlan::none().with_drop(1, 2).with_duplicate(2, 0),
            tamper_node: Some(3),
            ..harness_config()
        };
        let reports: Vec<NodeProcessReport> = (0..4)
            .map(|node| run_node_process(&config, node).unwrap())
            .collect();
        let report = aggregate_node_reports(&config, reports, 0.5).unwrap();
        assert!(!report.all_roots_identical);
        assert_eq!(report.missing_nodes, vec![1]);
        assert_eq!(report.duplicate_nodes, vec![2]);
        assert_eq!(report.divergent_nodes, vec![3]);
        assert_eq!(report.nodes[1].lost_batch_ids, vec![2]);
        assert_eq!(report.nodes[1].applied_batches, 2);
        // Only 2 of 4 nodes are non-divergent past batch 2 (node 1
        // stuck, node 3 divergent), so no strict majority credits
        // batches >= 2 as finalized: every node sees only the first
        // 2 batches (100 txs) finalized. Same rule as in-process.
        assert_eq!(report.nodes[0].accounting.finalized, 100);
        assert_eq!(report.nodes[1].accounting.finalized, 100);
        assert!(report.reconciles_all);
    }

    #[test]
    fn node_process_lag_catches_up_drop_stays_missing() {
        let lagging = HarnessConfig {
            faults: FaultPlan::none().with_lag(0, 0, 3),
            ..harness_config()
        };
        let report = run_node_process(&lagging, 0).unwrap();
        assert_eq!(report.next_batch, 20);
        assert_eq!(report.committed, 1000);
        assert!(report.buffered_batch_ids.is_empty());

        let dropped = HarnessConfig {
            faults: FaultPlan::none().with_drop(0, 0),
            ..harness_config()
        };
        let report = run_node_process(&dropped, 0).unwrap();
        assert_eq!(report.next_batch, 0);
        assert_eq!(report.committed, 0);
        assert_eq!(report.dropped_batches, 1);
        assert_eq!(report.buffered_batches, 19);
    }

    #[test]
    fn aggregate_rejects_bad_report_sets() {
        let config = harness_config();
        let one = run_node_process(&config, 0).unwrap();
        // Missing nodes.
        assert_eq!(
            aggregate_node_reports(&config, vec![one.clone()], 0.1).err(),
            Some(HarnessError::MissingNodeReport(1))
        );
        // Duplicate node.
        let mut reports: Vec<NodeProcessReport> = (0..4)
            .map(|node| run_node_process(&config, node).unwrap())
            .collect();
        reports.push(one.clone());
        assert_eq!(
            aggregate_node_reports(&config, reports, 0.1).err(),
            Some(HarnessError::DuplicateNodeReport(0))
        );
        // Inconsistent offered count.
        let mut reports: Vec<NodeProcessReport> = (0..4)
            .map(|node| run_node_process(&config, node).unwrap())
            .collect();
        reports[2].offered += 1;
        assert!(matches!(
            aggregate_node_reports(&config, reports, 0.1).err(),
            Some(HarnessError::InconsistentReport(_))
        ));
        // Leader-diff sync is not a process-mode distribution.
        let diff_config = HarnessConfig {
            distribution: DistributionModel::LeaderDiffSync,
            ..harness_config()
        };
        assert_eq!(
            run_node_process(&diff_config, 0).err(),
            Some(HarnessError::UnsupportedDistributionForProcess)
        );
    }

    #[test]
    fn node_report_line_parser_is_strict() {
        let config = harness_config();
        let report = run_node_process(&config, 0).unwrap();
        let line = report.to_line(config.txs_per_batch);
        assert!(NodeProcessReport::from_line(&line, 50).is_ok());
        for bad in [
            line.replace("SHC_NODE_REPORT_V1", "SHC_NODE_REPORT_V2"),
            format!("{line} node=9"),     // duplicate field
            format!("{line} surprise=1"), // unknown field
            line.replace("committed=1000", "committed=many"),
            line.replace(&root_hex(&report.root), "abcd"),
            line.replace(" offered=1000", ""), // missing field
            "SHC_NODE_REPORT_V1 node=0".to_string(),
            String::new(),
        ] {
            assert!(
                matches!(
                    NodeProcessReport::from_line(&bad, 50),
                    Err(HarnessError::MalformedReportLine(_))
                ),
                "line should be rejected: {bad}"
            );
        }
        // Root hex helpers round-trip and reject junk.
        assert_eq!(parse_root_hex(&root_hex(&report.root)), Some(report.root));
        assert_eq!(parse_root_hex("zz"), None);
    }
}
