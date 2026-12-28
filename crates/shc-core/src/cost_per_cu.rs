//! Cost-per-CU ledger and open benchmark corpus.
//!
//! In simple words: TPS alone does not say what work was done or what
//! it cost. Example: 100,000 transfers that each burn 150 compute
//! units (CU) are 15,000,000 CU of work; the same 100,000 transfers
//! labelled 200 CU each are 20,000,000 labelled CU. Dividing a
//! machine price by the wrong CU number invents a cheaper result.
//! This module therefore records, for every benchmark run, the exact
//! counters and CU accounting first, and only then normalizes cost —
//! and it refuses to compare runs whose CU accounting differs.
//!
//! # What a ledger entry is
//!
//! One [`LedgerEntry`] is one run: which workload (id + digest of its
//! definition), which client and hardware class, the transaction
//! funnel (`offered = rejected_pre_execution + executed`,
//! `executed = committed + failed_execution`), the CU funnel
//! (`cu_consumed_total = cu_consumed_committed + cu_consumed_failed`,
//! and consumed never exceeds the requested limit sum when that sum
//! was recorded), wall/CPU time, and the resulting state root.
//! [`LedgerEntry::validate`] enforces every identity with checked
//! arithmetic; an entry that does not reconcile is rejected, never
//! repaired or rounded into consistency.
//!
//! # CU models must not be mixed
//!
//! [`CuModel`] names where the CU numbers came from. Canonical
//! metered consumption (for example 150 CU per System instruction,
//! see `compute_budget`) and a synthetic workload label (for example
//! the unsigned bench stamping 200 CU per generated transaction) are
//! different quantities. [`compare_cost`] returns `NotComparable`
//! across models, workloads, scopes, or committed outcomes — a
//! cheaper-looking number from a different denominator is not a win.
//!
//! # Prices are the operator's, never invented here
//!
//! [`OperatorPrices`] is supplied by the caller at analysis time and
//! is deliberately **not** stored in the corpus, so a third party can
//! reprice the same open entries with their own machine prices.
//! Exactly one pricing basis is allowed — per-core-hour (needs
//! measured CPU time) or per-machine-hour (uses wall time) — because
//! charging both would double-count the same run. There are no
//! default prices in this module: no price supplied, no cost figure.
//!
//! # Open corpus and third-party reproduction
//!
//! [`BenchmarkCorpus`] renders to a strict canonical text format
//! (fixed key order, no floats, unknown/duplicate/missing keys
//! rejected) with a SHA-256 corpus digest, so any tampering with a
//! published entry changes the digest. [`verify_reproduction`] is
//! the third-party check: a rerun on different hardware must match
//! every counter, every CU figure, and the state root exactly;
//! timing and cost are expected to differ and are not mismatches.
//! Matching counters prove the same work was done; they do not by
//! themselves prove the original timing was honest.
//!
//! All arithmetic is exact integer arithmetic (`u128` intermediates,
//! checked narrowing). Scaled outputs state their rounding: rates
//! and shares are floored, money is ceiled so a run never prices to
//! zero by truncation. See `docs/BENCHMARKS.md`.

use std::collections::BTreeMap;
use std::fmt;

use crate::compute_budget::{ComputeMeter, ConsumedVsCharged, SchedulerCost, TxCuRecord};
use crate::hash::{from_hex, hash_domain, to_hex};

/// Corpus format version rendered/parsed by this module.
pub const CORPUS_FORMAT_VERSION: u64 = 1;
/// Header line of the canonical corpus text format.
pub const CORPUS_HEADER: &str = "shc-cost-per-cu-corpus v1";
/// Maximum entries in one corpus (bounds parse work on untrusted text).
pub const MAX_CORPUS_ENTRIES: usize = 10_000;
/// Maximum corpus text size accepted by the parser (16 MiB).
pub const MAX_CORPUS_BYTES: usize = 16 * 1024 * 1024;
/// A cost advantage below this margin (500 bps = 5%) is reported as
/// within margin, not cheaper — the same threshold `replay_cost`
/// uses, because single-run timings on shared machines move by more.
pub const MIN_CHEAPER_MARGIN_BPS: u64 = 500;

const NANOS_PER_HOUR: u128 = 3_600_000_000_000;
const BPS: u128 = 10_000;

/// Where a workload's transactions came from. The label is part of
/// comparability: synthetic and recorded work are never blended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkloadKind {
    /// Generated locally from a seed/profile.
    Synthetic,
    /// Recorded real blocks replayed offline.
    RecordedRealBlock,
    /// Recorded live-cluster traffic.
    RecordedCluster,
}

impl WorkloadKind {
    /// Canonical text token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Synthetic => "synthetic",
            Self::RecordedRealBlock => "recorded-real-block",
            Self::RecordedCluster => "recorded-cluster",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "synthetic" => Some(Self::Synthetic),
            "recorded-real-block" => Some(Self::RecordedRealBlock),
            "recorded-cluster" => Some(Self::RecordedCluster),
            _ => None,
        }
    }
}

/// Where the run executed. Local numbers are never comparable to
/// cluster numbers, even for the same workload digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunScope {
    /// One process on one machine.
    LocalSingleNode,
    /// Several local processes/machines, no live cluster.
    LocalCluster,
    /// Devnet participation or replay.
    Devnet,
    /// Mainnet block replay (offline or observer).
    MainnetReplay,
}

impl RunScope {
    /// Canonical text token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalSingleNode => "local-single-node",
            Self::LocalCluster => "local-cluster",
            Self::Devnet => "devnet",
            Self::MainnetReplay => "mainnet-replay",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "local-single-node" => Some(Self::LocalSingleNode),
            "local-cluster" => Some(Self::LocalCluster),
            "devnet" => Some(Self::Devnet),
            "mainnet-replay" => Some(Self::MainnetReplay),
            _ => None,
        }
    }
}

/// Where the CU figures in an entry came from. This is the single
/// most important comparability field: cost per CU is meaningless
/// unless both sides counted CU the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CuModel {
    /// Consumption metered under canonical Solana rules (e.g. the
    /// fixed 150 CU per covered builtin instruction, sBPF metering).
    CanonicalMetered,
    /// A flat synthetic label stamped on generated transactions
    /// (e.g. 200 CU/tx in the unsigned bench). A workload label,
    /// not measured Solana compute.
    SyntheticLabel,
    /// Only requested limits were recorded; consumption is the
    /// requested sum, so cost per CU is a lower bound on density,
    /// never a consumption measurement.
    RequestedLimitOnly,
}

impl CuModel {
    /// Canonical text token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CanonicalMetered => "canonical-metered",
            Self::SyntheticLabel => "synthetic-label",
            Self::RequestedLimitOnly => "requested-limit-only",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "canonical-metered" => Some(Self::CanonicalMetered),
            "synthetic-label" => Some(Self::SyntheticLabel),
            "requested-limit-only" => Some(Self::RequestedLimitOnly),
            _ => None,
        }
    }
}

/// Why a ledger entry, price set, or corpus text was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// An id/label field failed the charset or length rules.
    InvalidField(&'static str),
    /// A digest/root was all zero (a placeholder, not a measurement).
    ZeroDigest(&'static str),
    /// A counter that must be positive was zero.
    ZeroCounter(&'static str),
    /// `offered != rejected_pre_execution + executed`.
    OfferedDoesNotReconcile,
    /// `executed != committed + failed_execution`.
    ExecutedDoesNotReconcile,
    /// `cu_consumed_total != committed + failed CU`.
    CuDoesNotReconcile,
    /// Consumed CU exceeded the recorded requested-limit sum.
    CuExceedsRequested,
    /// Failed CU recorded with zero failed transactions (or the
    /// committed mirror): CU attributed to transactions that do
    /// not exist in the funnel.
    CuWithoutTransactions(&'static str),
    /// Checked arithmetic overflowed.
    Overflow(&'static str),
    /// No pricing basis supplied; cost is unknown, not zero.
    MissingPrice,
    /// Both per-core and per-machine prices supplied: charging both
    /// double-counts one run.
    DoubleCountingPrices,
    /// A supplied price was zero.
    ZeroPrice,
    /// Currency was not a 3-letter uppercase code.
    InvalidCurrency,
    /// Per-core pricing requested but CPU time was not measured.
    MissingCpuTime,
    /// Two entries share a `run_id`.
    DuplicateRunId(String),
    /// Two CU parity entries share a transaction index.
    DuplicateTxIndex(usize),
    /// Corpus had no entries.
    EmptyCorpus,
    /// Corpus text failed strict parsing; the message names the line.
    Parse(String),
    /// Corpus digest in the text did not match the recomputed digest.
    CorpusDigestMismatch,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(field) => write!(f, "invalid {field}"),
            Self::ZeroDigest(field) => write!(f, "{field} is all zero (placeholder)"),
            Self::ZeroCounter(field) => write!(f, "{field} must be non-zero"),
            Self::OfferedDoesNotReconcile => {
                write!(f, "offered != rejected_pre_execution + executed")
            }
            Self::ExecutedDoesNotReconcile => {
                write!(f, "executed != committed + failed_execution")
            }
            Self::CuDoesNotReconcile => {
                write!(
                    f,
                    "cu_consumed_total != cu_consumed_committed + cu_consumed_failed"
                )
            }
            Self::CuExceedsRequested => {
                write!(f, "consumed CU exceeds requested-limit sum")
            }
            Self::CuWithoutTransactions(field) => {
                write!(f, "{field} CU recorded with zero such transactions")
            }
            Self::Overflow(field) => write!(f, "checked arithmetic overflow in {field}"),
            Self::MissingPrice => write!(f, "no operator price supplied; cost is unknown"),
            Self::DoubleCountingPrices => {
                write!(
                    f,
                    "per-core and per-machine prices both supplied (double count)"
                )
            }
            Self::ZeroPrice => write!(f, "operator price must be non-zero"),
            Self::InvalidCurrency => write!(f, "currency must be 3 uppercase letters"),
            Self::MissingCpuTime => {
                write!(
                    f,
                    "per-core pricing needs measured cpu_nanos, which is unknown"
                )
            }
            Self::DuplicateRunId(id) => write!(f, "duplicate run_id {id}"),
            Self::DuplicateTxIndex(index) => {
                write!(f, "duplicate cu parity tx_index {index}")
            }
            Self::EmptyCorpus => write!(f, "corpus has no entries"),
            Self::Parse(msg) => write!(f, "corpus parse error: {msg}"),
            Self::CorpusDigestMismatch => write!(f, "corpus digest does not match entries"),
        }
    }
}

impl std::error::Error for LedgerError {}

type Result<T> = std::result::Result<T, LedgerError>;

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && !s.starts_with(['.', '_', '-'])
        && !s.ends_with(['.', '_', '-'])
}

fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b' ' | b'.' | b'_' | b'-' | b'/' | b'+' | b'(' | b')')
        })
}

/// One benchmark run, recorded so a third party can rerun it and
/// reprice it. See module docs for the reconciliation identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    /// Unique run identifier within a corpus (`[a-z0-9._-]`, ≤64).
    pub run_id: String,
    /// Workload identifier (`[a-z0-9._-]`, ≤64).
    pub workload_id: String,
    /// Digest of the workload definition (profile, sizes, seed, CU
    /// label, generator version). Same digest = same work claimed.
    pub workload_digest: [u8; 32],
    /// Client name/version label, e.g. `hypercore 0.1.0`.
    pub client: String,
    /// Hardware class label, e.g. `4-vcpu shared vm`. A label for
    /// quoting context, never a normalization input.
    pub hardware_class: String,
    /// Synthetic vs recorded work.
    pub kind: WorkloadKind,
    /// Where the run executed.
    pub scope: RunScope,
    /// Where the CU figures came from.
    pub cu_model: CuModel,
    /// Transactions offered to the run.
    pub offered: u64,
    /// Offered transactions rejected before execution (sanitize,
    /// authorization, admission). These burn no execution CU here.
    pub rejected_pre_execution: u64,
    /// Transactions that entered execution.
    pub executed: u64,
    /// Executed transactions that committed.
    pub committed: u64,
    /// Executed transactions that failed during execution.
    pub failed_execution: u64,
    /// Sum of requested CU limits over executed transactions, when
    /// recorded. `None` = not recorded (unknown, not zero).
    pub cu_requested_executed: Option<u64>,
    /// CU consumed by committed transactions.
    pub cu_consumed_committed: u64,
    /// CU consumed by failed-execution transactions (wasted work
    /// that still cost money; it stays in every cost numerator).
    pub cu_consumed_failed: u64,
    /// Total CU consumed: committed + failed, exactly.
    pub cu_consumed_total: u64,
    /// Signatures verified during the run (0 for unsigned benches).
    pub signatures_verified: u64,
    /// Instructions executed (committed + failed).
    pub instructions_executed: u64,
    /// Measured wall time of the timed region, nanoseconds.
    pub wall_nanos: u64,
    /// Measured CPU time summed across threads, nanoseconds.
    /// `None` = not measured; per-core pricing then refuses.
    pub cpu_nanos: Option<u64>,
    /// Worker threads used by the timed region.
    pub workers: u64,
    /// State root after the run. The reproduction anchor.
    pub state_root: [u8; 32],
}

impl LedgerEntry {
    /// Enforce every reconciliation identity. An entry that fails
    /// is not a measurement and must not enter a corpus or a cost
    /// comparison.
    pub fn validate(&self) -> Result<()> {
        if !valid_id(&self.run_id) {
            return Err(LedgerError::InvalidField("run_id"));
        }
        if !valid_id(&self.workload_id) {
            return Err(LedgerError::InvalidField("workload_id"));
        }
        if !valid_label(&self.client) {
            return Err(LedgerError::InvalidField("client"));
        }
        if !valid_label(&self.hardware_class) {
            return Err(LedgerError::InvalidField("hardware_class"));
        }
        if self.workload_digest == [0u8; 32] {
            return Err(LedgerError::ZeroDigest("workload_digest"));
        }
        if self.state_root == [0u8; 32] {
            return Err(LedgerError::ZeroDigest("state_root"));
        }
        if self.offered == 0 {
            return Err(LedgerError::ZeroCounter("offered"));
        }
        if self.executed == 0 {
            return Err(LedgerError::ZeroCounter("executed"));
        }
        if self.committed == 0 {
            return Err(LedgerError::ZeroCounter("committed"));
        }
        if self.cu_consumed_total == 0 {
            return Err(LedgerError::ZeroCounter("cu_consumed_total"));
        }
        if self.cu_consumed_committed == 0 {
            return Err(LedgerError::ZeroCounter("cu_consumed_committed"));
        }
        if self.wall_nanos == 0 {
            return Err(LedgerError::ZeroCounter("wall_nanos"));
        }
        if self.workers == 0 {
            return Err(LedgerError::ZeroCounter("workers"));
        }
        if self.cpu_nanos == Some(0) {
            return Err(LedgerError::ZeroCounter("cpu_nanos"));
        }
        if self.cu_requested_executed == Some(0) {
            return Err(LedgerError::ZeroCounter("cu_requested_executed"));
        }
        let offered_sum = self
            .rejected_pre_execution
            .checked_add(self.executed)
            .ok_or(LedgerError::Overflow("offered"))?;
        if offered_sum != self.offered {
            return Err(LedgerError::OfferedDoesNotReconcile);
        }
        let executed_sum = self
            .committed
            .checked_add(self.failed_execution)
            .ok_or(LedgerError::Overflow("executed"))?;
        if executed_sum != self.executed {
            return Err(LedgerError::ExecutedDoesNotReconcile);
        }
        let cu_sum = self
            .cu_consumed_committed
            .checked_add(self.cu_consumed_failed)
            .ok_or(LedgerError::Overflow("cu_consumed_total"))?;
        if cu_sum != self.cu_consumed_total {
            return Err(LedgerError::CuDoesNotReconcile);
        }
        if self.failed_execution == 0 && self.cu_consumed_failed != 0 {
            return Err(LedgerError::CuWithoutTransactions("failed"));
        }
        if let Some(requested) = self.cu_requested_executed
            && self.cu_consumed_total > requested
        {
            return Err(LedgerError::CuExceedsRequested);
        }
        Ok(())
    }

    /// Canonical `key=value` rendering, fixed key order, trailing
    /// newline. This byte string is what the entry digest commits to.
    pub fn to_canonical(&self) -> String {
        let opt = |v: Option<u64>| v.map_or_else(|| "unknown".to_string(), |n| n.to_string());
        format!(
            "run_id={}\nworkload_id={}\nworkload_digest={}\nclient={}\nhardware_class={}\n\
             kind={}\nscope={}\ncu_model={}\noffered={}\nrejected_pre_execution={}\n\
             executed={}\ncommitted={}\nfailed_execution={}\ncu_requested_executed={}\n\
             cu_consumed_committed={}\ncu_consumed_failed={}\ncu_consumed_total={}\n\
             signatures_verified={}\ninstructions_executed={}\nwall_nanos={}\n\
             cpu_nanos={}\nworkers={}\nstate_root={}\n",
            self.run_id,
            self.workload_id,
            to_hex(&self.workload_digest),
            self.client,
            self.hardware_class,
            self.kind.as_str(),
            self.scope.as_str(),
            self.cu_model.as_str(),
            self.offered,
            self.rejected_pre_execution,
            self.executed,
            self.committed,
            self.failed_execution,
            opt(self.cu_requested_executed),
            self.cu_consumed_committed,
            self.cu_consumed_failed,
            self.cu_consumed_total,
            self.signatures_verified,
            self.instructions_executed,
            self.wall_nanos,
            opt(self.cpu_nanos),
            self.workers,
            to_hex(&self.state_root),
        )
    }

    /// Domain-separated SHA-256 of the canonical rendering.
    pub fn digest(&self) -> [u8; 32] {
        hash_domain(
            b"shc-cost-per-cu-entry-v1",
            &[self.to_canonical().as_bytes()],
        )
    }

    /// Strict parse of one canonical entry block. Unknown, duplicate,
    /// or missing keys, floats, signs, and stray whitespace are all
    /// rejected; the parsed entry must also [`validate`](Self::validate).
    pub fn from_canonical(text: &str) -> Result<Self> {
        let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
        for line in text.lines() {
            if line.is_empty() {
                return Err(LedgerError::Parse("blank line in entry".into()));
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| LedgerError::Parse(format!("no '=' in line {line:?}")))?;
            if fields.insert(key, value).is_some() {
                return Err(LedgerError::Parse(format!("duplicate key {key}")));
            }
        }
        const KEYS: [&str; 23] = [
            "run_id",
            "workload_id",
            "workload_digest",
            "client",
            "hardware_class",
            "kind",
            "scope",
            "cu_model",
            "offered",
            "rejected_pre_execution",
            "executed",
            "committed",
            "failed_execution",
            "cu_requested_executed",
            "cu_consumed_committed",
            "cu_consumed_failed",
            "cu_consumed_total",
            "signatures_verified",
            "instructions_executed",
            "wall_nanos",
            "cpu_nanos",
            "workers",
            "state_root",
        ];
        for key in fields.keys() {
            if !KEYS.contains(key) {
                return Err(LedgerError::Parse(format!("unknown key {key}")));
            }
        }
        let get = |key: &str| -> Result<&str> {
            fields
                .get(key)
                .copied()
                .ok_or_else(|| LedgerError::Parse(format!("missing key {key}")))
        };
        let num = |key: &str| -> Result<u64> {
            let raw = get(key)?;
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(LedgerError::Parse(format!(
                    "{key} is not an unsigned integer"
                )));
            }
            raw.parse::<u64>()
                .map_err(|_| LedgerError::Parse(format!("{key} overflows u64")))
        };
        let opt_num = |key: &str| -> Result<Option<u64>> {
            if get(key)? == "unknown" {
                Ok(None)
            } else {
                num(key).map(Some)
            }
        };
        let digest32 = |key: &str| -> Result<[u8; 32]> {
            let bytes =
                from_hex(get(key)?).map_err(|e| LedgerError::Parse(format!("{key}: {e}")))?;
            bytes
                .try_into()
                .map_err(|_| LedgerError::Parse(format!("{key} is not 32 bytes")))
        };
        let entry = Self {
            run_id: get("run_id")?.to_string(),
            workload_id: get("workload_id")?.to_string(),
            workload_digest: digest32("workload_digest")?,
            client: get("client")?.to_string(),
            hardware_class: get("hardware_class")?.to_string(),
            kind: WorkloadKind::parse(get("kind")?)
                .ok_or_else(|| LedgerError::Parse("unknown kind".into()))?,
            scope: RunScope::parse(get("scope")?)
                .ok_or_else(|| LedgerError::Parse("unknown scope".into()))?,
            cu_model: CuModel::parse(get("cu_model")?)
                .ok_or_else(|| LedgerError::Parse("unknown cu_model".into()))?,
            offered: num("offered")?,
            rejected_pre_execution: num("rejected_pre_execution")?,
            executed: num("executed")?,
            committed: num("committed")?,
            failed_execution: num("failed_execution")?,
            cu_requested_executed: opt_num("cu_requested_executed")?,
            cu_consumed_committed: num("cu_consumed_committed")?,
            cu_consumed_failed: num("cu_consumed_failed")?,
            cu_consumed_total: num("cu_consumed_total")?,
            signatures_verified: num("signatures_verified")?,
            instructions_executed: num("instructions_executed")?,
            wall_nanos: num("wall_nanos")?,
            cpu_nanos: opt_num("cpu_nanos")?,
            workers: num("workers")?,
            state_root: digest32("state_root")?,
        };
        // Canonical form is unique: a text that parses but is not the
        // canonical rendering (reordered keys, leading zeros,
        // uppercase hex) is rejected, so digests cannot be gamed by
        // respelling the same entry.
        if entry.to_canonical() != text {
            return Err(LedgerError::Parse("entry is not in canonical form".into()));
        }
        entry.validate()?;
        Ok(entry)
    }

    /// CU-normalized cost of this run at the operator's prices.
    pub fn normalize(&self, prices: &OperatorPrices) -> Result<NormalizedCost> {
        self.validate()?;
        prices.validate()?;
        let (basis_nanos, price) = match (prices.micro_per_core_hour, prices.micro_per_machine_hour)
        {
            (Some(p), None) => (self.cpu_nanos.ok_or(LedgerError::MissingCpuTime)?, p),
            (None, Some(p)) => (self.wall_nanos, p),
            (Some(_), Some(_)) => return Err(LedgerError::DoubleCountingPrices),
            (None, None) => return Err(LedgerError::MissingPrice),
        };
        // Money ceils: a real run never prices to zero by truncation.
        let time_cost = ceil_div_u128(basis_nanos as u128 * price as u128, NANOS_PER_HOUR);
        let run_cost_micro = narrow(time_cost + prices.fixed_micro as u128, "run_cost_micro")?;
        let per_million = |cu: u64| -> Result<u64> {
            narrow(
                ceil_div_u128(run_cost_micro as u128 * 1_000_000, cu as u128),
                "micro_per_million_cu",
            )
        };
        Ok(NormalizedCost {
            currency: prices.currency.clone(),
            run_cost_micro,
            micro_per_million_cu_total: per_million(self.cu_consumed_total)?,
            micro_per_million_cu_committed: per_million(self.cu_consumed_committed)?,
            micro_per_1000_committed_tx: narrow(
                ceil_div_u128(run_cost_micro as u128 * 1_000, self.committed as u128),
                "micro_per_1000_committed_tx",
            )?,
            cu_per_wall_second_milli: narrow(
                self.cu_consumed_total as u128 * 1_000_000_000_000 / self.wall_nanos as u128,
                "cu_per_wall_second_milli",
            )?,
            committed_cu_per_wall_second_milli: narrow(
                self.cu_consumed_committed as u128 * 1_000_000_000_000 / self.wall_nanos as u128,
                "committed_cu_per_wall_second_milli",
            )?,
            wall_pico_per_cu: narrow(
                self.wall_nanos as u128 * 1_000 / self.cu_consumed_total as u128,
                "wall_pico_per_cu",
            )?,
            cpu_pico_per_cu: match self.cpu_nanos {
                Some(cpu) => Some(narrow(
                    cpu as u128 * 1_000 / self.cu_consumed_total as u128,
                    "cpu_pico_per_cu",
                )?),
                None => None,
            },
            worker_utilization_permille: match self.cpu_nanos {
                Some(cpu) => Some(narrow(
                    cpu as u128 * 1_000 / (self.wall_nanos as u128 * self.workers as u128),
                    "worker_utilization_permille",
                )?),
                None => None,
            },
            cu_waste_bps: (self.cu_consumed_failed as u128 * BPS / self.cu_consumed_total as u128)
                as u64,
            cu_of_requested_bps: self
                .cu_requested_executed
                .map(|requested| (self.cu_consumed_total as u128 * BPS / requested as u128) as u64),
            synthetic_cu_label: self.cu_model == CuModel::SyntheticLabel,
        })
    }
}

fn ceil_div_u128(numerator: u128, denominator: u128) -> u128 {
    numerator / denominator + u128::from(!numerator.is_multiple_of(denominator))
}

fn narrow(value: u128, field: &'static str) -> Result<u64> {
    u64::try_from(value).map_err(|_| LedgerError::Overflow(field))
}

/// Operator-supplied machine prices, in micro-units of `currency`
/// (1,000,000 micro = 1 unit). Exactly one basis must be set; see
/// module docs. No defaults exist anywhere in this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorPrices {
    /// 3-letter uppercase currency code, e.g. `USD`.
    pub currency: String,
    /// Price per core-hour. Requires measured `cpu_nanos`.
    pub micro_per_core_hour: Option<u64>,
    /// Price per whole-machine-hour. Uses wall time.
    pub micro_per_machine_hour: Option<u64>,
    /// Fixed per-run cost added once (e.g. storage egress), micro-units.
    pub fixed_micro: u64,
}

impl OperatorPrices {
    fn validate(&self) -> Result<()> {
        if self.currency.len() != 3 || !self.currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(LedgerError::InvalidCurrency);
        }
        match (self.micro_per_core_hour, self.micro_per_machine_hour) {
            (None, None) => Err(LedgerError::MissingPrice),
            (Some(_), Some(_)) => Err(LedgerError::DoubleCountingPrices),
            (Some(0), None) | (None, Some(0)) => Err(LedgerError::ZeroPrice),
            _ => Ok(()),
        }
    }
}

/// CU-normalized cost of one run. Money fields are micro-units of
/// `currency`, ceiled; rate/share fields are floored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedCost {
    /// Currency of every money field.
    pub currency: String,
    /// Total priced cost of the run, micro-units.
    pub run_cost_micro: u64,
    /// Cost per 1,000,000 CU consumed in total (incl. failed CU).
    pub micro_per_million_cu_total: u64,
    /// Cost per 1,000,000 committed CU. The numerator still includes
    /// the cost of failed CU: producing committed work paid for the
    /// waste too, and hiding it would flatter the number.
    pub micro_per_million_cu_committed: u64,
    /// Cost per 1,000 committed transactions.
    pub micro_per_1000_committed_tx: u64,
    /// Total CU per wall second, ×1000 (milli-CU/s), floored.
    pub cu_per_wall_second_milli: u64,
    /// Committed CU per wall second, ×1000, floored.
    pub committed_cu_per_wall_second_milli: u64,
    /// Wall picoseconds per total CU, floored.
    pub wall_pico_per_cu: u64,
    /// CPU picoseconds per total CU, floored; `None` if CPU time
    /// was not measured.
    pub cpu_pico_per_cu: Option<u64>,
    /// `cpu / (wall × workers)` in permille, floored. Above 1000
    /// means more threads ran than `workers` declares.
    pub worker_utilization_permille: Option<u64>,
    /// Failed CU as a share of total CU, basis points, floored.
    pub cu_waste_bps: u64,
    /// Consumed CU as a share of requested CU, basis points,
    /// floored; `None` when requested was not recorded.
    pub cu_of_requested_bps: Option<u64>,
    /// True when the CU denominator is a synthetic label, so any
    /// quote of these figures must carry that label with it.
    pub synthetic_cu_label: bool,
}

/// Why two entries may not be cost-compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Incomparable {
    /// Different workload id or digest: different work.
    Workload,
    /// Synthetic vs recorded work.
    Kind,
    /// Local vs cluster/devnet/mainnet-replay scope.
    Scope,
    /// Different CU accounting: different denominator.
    CuModel,
    /// Offered counts differ despite the same workload digest.
    Offered,
    /// Committed counts or state roots differ: the runs did not
    /// produce the same outcome, so cheaper may mean less work done.
    CommittedOutcome,
    /// Prices are in different currencies.
    Currency,
}

/// Verdict of a CU-normalized cost comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CostVerdict {
    /// Comparison refused; every reason found is listed.
    NotComparable(Vec<Incomparable>),
    /// Costs differ by less than [`MIN_CHEAPER_MARGIN_BPS`].
    WithinMargin,
    /// First entry is cheaper per committed CU by this many bps.
    FirstCheaper { cheaper_bps: u64 },
    /// Second entry is cheaper per committed CU by this many bps.
    SecondCheaper { cheaper_bps: u64 },
}

/// A cost comparison plus the labels a quote must carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostComparison {
    /// The verdict.
    pub verdict: CostVerdict,
    /// Normalized cost of the first entry (`None` if not comparable
    /// for a reason found before pricing, e.g. currency).
    pub first: Option<NormalizedCost>,
    /// Normalized cost of the second entry.
    pub second: Option<NormalizedCost>,
    /// True when the shared CU denominator is a synthetic label.
    pub synthetic_cu_label: bool,
}

/// Compare cost per committed CU of two runs, each at its own
/// operator's prices (same currency required). The comparison uses
/// exact rationals (`run_cost / committed_cu` cross-multiplied), so
/// the ceiled per-million display figures cannot flip a verdict.
/// Anything that makes the denominators or outcomes differ is
/// `NotComparable`, never a win for either side.
pub fn compare_cost(
    a: &LedgerEntry,
    prices_a: &OperatorPrices,
    b: &LedgerEntry,
    prices_b: &OperatorPrices,
) -> Result<CostComparison> {
    a.validate()?;
    b.validate()?;
    let mut reasons = Vec::new();
    if a.workload_id != b.workload_id || a.workload_digest != b.workload_digest {
        reasons.push(Incomparable::Workload);
    }
    if a.kind != b.kind {
        reasons.push(Incomparable::Kind);
    }
    if a.scope != b.scope {
        reasons.push(Incomparable::Scope);
    }
    if a.cu_model != b.cu_model {
        reasons.push(Incomparable::CuModel);
    }
    if a.offered != b.offered {
        reasons.push(Incomparable::Offered);
    }
    if a.committed != b.committed || a.state_root != b.state_root {
        reasons.push(Incomparable::CommittedOutcome);
    }
    if prices_a.currency != prices_b.currency {
        reasons.push(Incomparable::Currency);
    }
    let synthetic_cu_label = a.cu_model == CuModel::SyntheticLabel;
    if !reasons.is_empty() {
        return Ok(CostComparison {
            verdict: CostVerdict::NotComparable(reasons),
            first: None,
            second: None,
            synthetic_cu_label,
        });
    }
    let first = a.normalize(prices_a)?;
    let second = b.normalize(prices_b)?;
    // Exact: a cheaper iff cost_a * cu_b < cost_b * cu_a.
    let lhs = first.run_cost_micro as u128 * b.cu_consumed_committed as u128;
    let rhs = second.run_cost_micro as u128 * a.cu_consumed_committed as u128;
    let verdict = if lhs == rhs {
        CostVerdict::WithinMargin
    } else {
        let (cheaper, pricier, first_wins) = if lhs < rhs {
            (lhs, rhs, true)
        } else {
            (rhs, lhs, false)
        };
        let cheaper_bps = ((pricier - cheaper) * BPS / pricier) as u64;
        if cheaper_bps < MIN_CHEAPER_MARGIN_BPS {
            CostVerdict::WithinMargin
        } else if first_wins {
            CostVerdict::FirstCheaper { cheaper_bps }
        } else {
            CostVerdict::SecondCheaper { cheaper_bps }
        }
    };
    Ok(CostComparison {
        verdict,
        first: Some(first),
        second: Some(second),
        synthetic_cu_label,
    })
}

/// Result of a third-party rerun against a published entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReproductionVerdict {
    /// Every counter, CU figure, and the state root matched exactly.
    /// Timing/cost differences are expected and ignored.
    Reproduced,
    /// The rerun did different work; mismatching fields are named.
    Mismatch(Vec<&'static str>),
}

/// Check a rerun against the published entry it claims to reproduce.
/// Client, hardware, workers, and timing may differ (that is the
/// point of a third-party rerun); the work itself may not.
pub fn verify_reproduction(original: &LedgerEntry, rerun: &LedgerEntry) -> ReproductionVerdict {
    let mut fields: Vec<&'static str> = Vec::new();
    let mut check = |name: &'static str, same: bool| {
        if !same {
            fields.push(name);
        }
    };
    check("workload_id", original.workload_id == rerun.workload_id);
    check(
        "workload_digest",
        original.workload_digest == rerun.workload_digest,
    );
    check("kind", original.kind == rerun.kind);
    check("scope", original.scope == rerun.scope);
    check("cu_model", original.cu_model == rerun.cu_model);
    check("offered", original.offered == rerun.offered);
    check(
        "rejected_pre_execution",
        original.rejected_pre_execution == rerun.rejected_pre_execution,
    );
    check("executed", original.executed == rerun.executed);
    check("committed", original.committed == rerun.committed);
    check(
        "failed_execution",
        original.failed_execution == rerun.failed_execution,
    );
    check(
        "cu_requested_executed",
        original.cu_requested_executed == rerun.cu_requested_executed,
    );
    check(
        "cu_consumed_committed",
        original.cu_consumed_committed == rerun.cu_consumed_committed,
    );
    check(
        "cu_consumed_failed",
        original.cu_consumed_failed == rerun.cu_consumed_failed,
    );
    check(
        "cu_consumed_total",
        original.cu_consumed_total == rerun.cu_consumed_total,
    );
    check(
        "signatures_verified",
        original.signatures_verified == rerun.signatures_verified,
    );
    check(
        "instructions_executed",
        original.instructions_executed == rerun.instructions_executed,
    );
    check("state_root", original.state_root == rerun.state_root);
    if fields.is_empty() {
        ReproductionVerdict::Reproduced
    } else {
        ReproductionVerdict::Mismatch(fields)
    }
}

/// An open benchmark corpus: validated entries in canonical
/// (`run_id`) order, with a digest committing to all of them.
/// Insertion order never affects the digest or the rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchmarkCorpus {
    entries: Vec<LedgerEntry>,
}

impl BenchmarkCorpus {
    /// Validate, deduplicate by `run_id`, and sort canonically.
    pub fn new(mut entries: Vec<LedgerEntry>) -> Result<Self> {
        if entries.is_empty() {
            return Err(LedgerError::EmptyCorpus);
        }
        if entries.len() > MAX_CORPUS_ENTRIES {
            return Err(LedgerError::Parse(format!(
                "corpus exceeds {MAX_CORPUS_ENTRIES} entries"
            )));
        }
        for entry in &entries {
            entry.validate()?;
        }
        entries.sort_by(|x, y| x.run_id.cmp(&y.run_id));
        for pair in entries.windows(2) {
            if pair[0].run_id == pair[1].run_id {
                return Err(LedgerError::DuplicateRunId(pair[0].run_id.clone()));
            }
        }
        Ok(Self { entries })
    }

    /// Entries in canonical order.
    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    /// Domain-separated digest over the sorted entry digests.
    pub fn digest(&self) -> [u8; 32] {
        let digests: Vec<[u8; 32]> = self.entries.iter().map(LedgerEntry::digest).collect();
        let parts: Vec<&[u8]> = digests.iter().map(|d| d.as_slice()).collect();
        hash_domain(b"shc-cost-per-cu-corpus-v1", &parts)
    }

    /// Canonical corpus text: header, entry count, corpus digest,
    /// then each entry block separated by a `---` line.
    pub fn render(&self) -> String {
        let mut out = format!(
            "{CORPUS_HEADER}\nentries={}\ncorpus_digest={}\n",
            self.entries.len(),
            to_hex(&self.digest())
        );
        for entry in &self.entries {
            out.push_str("---\n");
            out.push_str(&entry.to_canonical());
        }
        out
    }

    /// Strict parse of canonical corpus text. The embedded digest
    /// must match the recomputed digest, so a tampered or truncated
    /// corpus fails instead of quietly repricing.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_CORPUS_BYTES {
            return Err(LedgerError::Parse("corpus text too large".into()));
        }
        if !text.ends_with('\n') || text.contains('\r') {
            return Err(LedgerError::Parse(
                "corpus must end with a newline and use LF only".into(),
            ));
        }
        let mut lines = text.lines();
        if lines.next() != Some(CORPUS_HEADER) {
            return Err(LedgerError::Parse("bad corpus header".into()));
        }
        let count_line = lines
            .next()
            .ok_or_else(|| LedgerError::Parse("missing entries count".into()))?;
        let declared: usize = count_line
            .strip_prefix("entries=")
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| LedgerError::Parse("bad entries count".into()))?;
        let digest_line = lines
            .next()
            .ok_or_else(|| LedgerError::Parse("missing corpus_digest".into()))?;
        let declared_digest = digest_line
            .strip_prefix("corpus_digest=")
            .ok_or_else(|| LedgerError::Parse("bad corpus_digest line".into()))?
            .to_string();
        let rest: Vec<&str> = lines.collect();
        let mut blocks: Vec<String> = Vec::new();
        let mut current: Vec<&str> = Vec::new();
        for line in rest {
            if line == "---" {
                if !current.is_empty() {
                    blocks.push(current.join("\n") + "\n");
                    current = Vec::new();
                }
            } else {
                current.push(line);
            }
        }
        if !current.is_empty() {
            blocks.push(current.join("\n") + "\n");
        }
        if blocks.len() != declared {
            return Err(LedgerError::Parse(format!(
                "declared {declared} entries, found {} blocks",
                blocks.len()
            )));
        }
        let mut entries = Vec::with_capacity(blocks.len());
        for block in &blocks {
            entries.push(LedgerEntry::from_canonical(block)?);
        }
        let corpus = Self::new(entries)?;
        if to_hex(&corpus.digest()) != declared_digest {
            return Err(LedgerError::CorpusDigestMismatch);
        }
        // Unique canonical form, as with entries.
        if corpus.render() != text {
            return Err(LedgerError::Parse("corpus is not in canonical form".into()));
        }
        Ok(corpus)
    }

    /// Rank entries within each comparable group (same workload
    /// digest, kind, scope, and CU model) by exact cost per
    /// committed CU at one operator's prices, cheapest first.
    /// Entries from different groups are never ranked against each
    /// other; groups are returned in workload-id order.
    pub fn rank_within_workload(&self, prices: &OperatorPrices) -> Result<Vec<RankedGroup>> {
        prices.validate()?;
        let mut groups: BTreeMap<
            (String, [u8; 32], &'static str, &'static str, &'static str),
            Vec<RankedEntry>,
        > = BTreeMap::new();
        for entry in &self.entries {
            let cost = entry.normalize(prices)?;
            groups
                .entry((
                    entry.workload_id.clone(),
                    entry.workload_digest,
                    entry.kind.as_str(),
                    entry.scope.as_str(),
                    entry.cu_model.as_str(),
                ))
                .or_default()
                .push(RankedEntry {
                    run_id: entry.run_id.clone(),
                    micro_per_million_cu_committed: cost.micro_per_million_cu_committed,
                    run_cost_micro: cost.run_cost_micro,
                    cu_consumed_committed: entry.cu_consumed_committed,
                });
        }
        Ok(groups
            .into_iter()
            .map(|((workload_id, _, _, _, _), mut ranked)| {
                // Exact rational order, run_id tiebreak: deterministic
                // even when display figures collide.
                ranked.sort_by(|x, y| {
                    let lhs = x.run_cost_micro as u128 * y.cu_consumed_committed as u128;
                    let rhs = y.run_cost_micro as u128 * x.cu_consumed_committed as u128;
                    lhs.cmp(&rhs).then_with(|| x.run_id.cmp(&y.run_id))
                });
                RankedGroup {
                    workload_id,
                    ranked,
                }
            })
            .collect())
    }
}

/// One comparable group from [`BenchmarkCorpus::rank_within_workload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedGroup {
    /// Workload shared by every entry in the group.
    pub workload_id: String,
    /// Entries cheapest-first by exact cost per committed CU.
    pub ranked: Vec<RankedEntry>,
}

/// One ranked entry; display figure plus the exact inputs behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedEntry {
    /// Run identifier.
    pub run_id: String,
    /// Ceiled cost per 1,000,000 committed CU, micro-units.
    pub micro_per_million_cu_committed: u64,
    /// Total run cost, micro-units (exact-order numerator).
    pub run_cost_micro: u64,
    /// Committed CU (exact-order denominator).
    pub cu_consumed_committed: u64,
}

// ---------------------------------------------------------------------------
// Per-transaction CU parity: modelled local vs measured reference
// ---------------------------------------------------------------------------

/// Replay outcome paired with a [`TxCuRecord`] for parity accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxCuOutcome {
    Committed,
    FailedExecution,
    /// Rejected before execution: no fee, no execution CU, and no
    /// on-chain CU record should exist for it.
    RejectedPreExecution,
}

impl TxCuOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::FailedExecution => "failed-execution",
            Self::RejectedPreExecution => "rejected-pre-execution",
        }
    }
}

/// Comparison state of one transaction's CU parity entry. Exactly
/// one holds; `Matched` requires both a modelled local value and a
/// measured reference value, equal to the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CuParityStatus {
    /// Modelled local == measured reference, exactly.
    Matched,
    /// Both present, not equal; see the entry's exact delta.
    Diverged,
    /// Local value modelled, but the saved bundle recorded no
    /// reference CU (`cu=` absent): nothing was compared. This is
    /// the state of every transaction in the currently saved
    /// devnet/mainnet bundles, whose exporter ran with
    /// `include_compute_units` off.
    ReferenceMissing,
    /// Reference recorded, but local consumption is not modelled
    /// for this transaction: nothing was compared.
    LocalNotModelled,
    /// Neither side has a value.
    BothMissing,
}

impl CuParityStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Diverged => "diverged",
            Self::ReferenceMissing => "reference-missing",
            Self::LocalNotModelled => "local-not-modelled",
            Self::BothMissing => "both-missing",
        }
    }
}

/// One transaction's CU parity record: the local modelled record,
/// the measured reference CU from the saved bundle where present,
/// and the replay outcome. The two CU sides keep their provenance:
/// `local.modelled_consumed_cu` is modelled, `reference_cu` is the
/// cluster-measured `meta.computeUnitsConsumed` as exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CuParityEntry {
    pub tx_index: usize,
    pub outcome: TxCuOutcome,
    pub local: TxCuRecord,
    /// Measured reference CU recorded in the bundle (`cu=`), or
    /// `None` when the bundle recorded none (unknown, not zero).
    pub reference_cu: Option<u64>,
}

impl CuParityEntry {
    pub fn status(&self) -> CuParityStatus {
        match (self.local.modelled_consumed_cu, self.reference_cu) {
            (Some(local), Some(reference)) => {
                if local == reference {
                    CuParityStatus::Matched
                } else {
                    CuParityStatus::Diverged
                }
            }
            (Some(_), None) => CuParityStatus::ReferenceMissing,
            (None, Some(_)) => CuParityStatus::LocalNotModelled,
            (None, None) => CuParityStatus::BothMissing,
        }
    }

    /// Exact signed delta `modelled_local - measured_reference`,
    /// present only when both sides exist. Positive means the local
    /// model overstates consumption vs the cluster record.
    pub fn delta(&self) -> Option<i128> {
        Some(i128::from(self.local.modelled_consumed_cu?) - i128::from(self.reference_cu?))
    }

    /// True when the model says consumption exceeds the charged
    /// limit yet the reference outcome committed — a divergence
    /// signal even when no reference CU was recorded.
    pub fn modelled_exceeds_limit_but_committed(&self) -> bool {
        self.outcome == TxCuOutcome::Committed && self.local.exceeds_limit_at.is_some()
    }

    /// True when an allocation bound above the limit is the named
    /// miss cause for a transaction that committed on chain: the
    /// bound (not consumption) exceeded the limit, by
    /// `allocation_bound_cu - charged_cu_limit` CU.
    pub fn bound_exceeds_limit_but_committed(&self) -> bool {
        self.outcome == TxCuOutcome::Committed && self.local.bound_exceeds_limit_at.is_some()
    }

    /// One deterministic log line, provenance labels included so a
    /// quoted line cannot pass modelled CU off as measured.
    pub fn to_log_line(&self) -> String {
        let opt = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |n| n.to_string());
        format!(
            "cu-parity tx={} outcome={} status={} modelled_consumed={} ({}) \
             charged_limit={} reference_measured={} delta={}",
            self.tx_index,
            self.outcome.as_str(),
            self.status().as_str(),
            opt(self.local.modelled_consumed_cu),
            self.local.provenance.as_str(),
            self.local.charged_cu_limit,
            opt(self.reference_cu),
            self.delta()
                .map_or_else(|| "-".to_string(), |d| d.to_string()),
        )
    }
}

/// Exact aggregate CU parity over one replayed block/bundle.
/// Counts reconcile: `total == matched + diverged +
/// reference_missing + local_not_modelled + both_missing`, and
/// `compared == matched + diverged`. A report with `compared == 0`
/// proves nothing about parity, however many transactions it lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuParityReport {
    pub entries: Vec<CuParityEntry>,
    pub total: usize,
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub reference_missing: usize,
    pub local_not_modelled: usize,
    pub both_missing: usize,
    /// Sum of exact deltas over compared transactions (signed).
    pub total_delta: i128,
    /// Largest absolute delta over compared transactions.
    pub max_abs_delta: u64,
    /// Modelled consumed sum over committed transactions whose
    /// consumption is modelled (excludes unmodelled; see
    /// `unmodelled_executed`).
    pub modelled_cu_committed: u64,
    /// Modelled consumed sum over failed-execution transactions
    /// whose consumption is modelled.
    pub modelled_cu_failed: u64,
    /// Charged-limit sum over executed (committed + failed)
    /// transactions: the fee-charged CU basis, recorded whether
    /// or not consumption is modelled.
    pub charged_cu_limit_executed: u64,
    /// Executed transactions whose consumption is not modelled, so
    /// the modelled sums above are partial whenever this is > 0.
    pub unmodelled_executed: usize,
    /// Committed transactions the model says exceed their limit.
    pub modelled_exceeds_limit_committed: usize,
    /// Committed transactions missed because an allocation bound
    /// exceeded their limit (bound-caused misses, not divergences).
    pub bound_exceeds_limit_committed: usize,
}

impl CuParityReport {
    /// Build from per-transaction entries in any order; entries are
    /// sorted by `tx_index`, duplicates are rejected (one record
    /// per transaction, never silently merged), and every sum is
    /// checked.
    pub fn build(mut entries: Vec<CuParityEntry>) -> Result<Self> {
        entries.sort_by_key(|e| e.tx_index);
        for pair in entries.windows(2) {
            if pair[0].tx_index == pair[1].tx_index {
                return Err(LedgerError::DuplicateTxIndex(pair[0].tx_index));
            }
        }
        let mut report = Self {
            total: entries.len(),
            entries,
            compared: 0,
            matched: 0,
            diverged: 0,
            reference_missing: 0,
            local_not_modelled: 0,
            both_missing: 0,
            total_delta: 0,
            max_abs_delta: 0,
            modelled_cu_committed: 0,
            modelled_cu_failed: 0,
            charged_cu_limit_executed: 0,
            unmodelled_executed: 0,
            modelled_exceeds_limit_committed: 0,
            bound_exceeds_limit_committed: 0,
        };
        for entry in &report.entries {
            match entry.status() {
                CuParityStatus::Matched => report.matched += 1,
                CuParityStatus::Diverged => report.diverged += 1,
                CuParityStatus::ReferenceMissing => report.reference_missing += 1,
                CuParityStatus::LocalNotModelled => report.local_not_modelled += 1,
                CuParityStatus::BothMissing => report.both_missing += 1,
            }
            if let Some(delta) = entry.delta() {
                report.total_delta = report
                    .total_delta
                    .checked_add(delta)
                    .ok_or(LedgerError::Overflow("cu_parity_total_delta"))?;
                let abs = u64::try_from(delta.unsigned_abs())
                    .map_err(|_| LedgerError::Overflow("cu_parity_max_abs_delta"))?;
                report.max_abs_delta = report.max_abs_delta.max(abs);
            }
            if entry.modelled_exceeds_limit_but_committed() {
                report.modelled_exceeds_limit_committed += 1;
            }
            if entry.bound_exceeds_limit_but_committed() {
                report.bound_exceeds_limit_committed += 1;
            }
            match entry.outcome {
                TxCuOutcome::Committed | TxCuOutcome::FailedExecution => {
                    report.charged_cu_limit_executed = report
                        .charged_cu_limit_executed
                        .checked_add(u64::from(entry.local.charged_cu_limit))
                        .ok_or(LedgerError::Overflow("charged_cu_limit_executed"))?;
                    match entry.local.modelled_consumed_cu {
                        Some(consumed) => {
                            let bucket = if entry.outcome == TxCuOutcome::Committed {
                                &mut report.modelled_cu_committed
                            } else {
                                &mut report.modelled_cu_failed
                            };
                            *bucket = bucket
                                .checked_add(consumed)
                                .ok_or(LedgerError::Overflow("modelled_cu_sum"))?;
                        }
                        None => report.unmodelled_executed += 1,
                    }
                }
                TxCuOutcome::RejectedPreExecution => {}
            }
        }
        report.compared = report.matched + report.diverged;
        Ok(report)
    }

    /// True only when at least one transaction was actually
    /// compared and every compared transaction matched exactly,
    /// with no modelled-exceeds-limit committed divergence.
    /// Zero compared is **not** parity.
    pub fn parity_proven_for_compared(&self) -> bool {
        self.compared > 0 && self.diverged == 0 && self.modelled_exceeds_limit_committed == 0
    }

    /// Deterministic multi-line report: summary first, then one
    /// line per transaction. Modelled vs measured labels are in
    /// every line.
    pub fn render(&self) -> String {
        let mut out = format!(
            "cu-parity total={} compared={} matched={} diverged={} \
             reference_missing={} local_not_modelled={} both_missing={} \
             total_delta={} max_abs_delta={} modelled_cu_committed={} \
             modelled_cu_failed={} charged_cu_limit_executed={} \
             unmodelled_executed={} modelled_exceeds_limit_committed={} \
             bound_exceeds_limit_committed={}\n",
            self.total,
            self.compared,
            self.matched,
            self.diverged,
            self.reference_missing,
            self.local_not_modelled,
            self.both_missing,
            self.total_delta,
            self.max_abs_delta,
            self.modelled_cu_committed,
            self.modelled_cu_failed,
            self.charged_cu_limit_executed,
            self.unmodelled_executed,
            self.modelled_exceeds_limit_committed,
            self.bound_exceeds_limit_committed,
        );
        for entry in &self.entries {
            out.push_str(&entry.to_log_line());
            out.push('\n');
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Metered consumed-vs-charged accounting
// ---------------------------------------------------------------------------

/// One transaction accounted through the canonical execution meter
/// ([`crate::compute_budget::ComputeMeter`]), as opposed to the
/// builtin-150 model in [`CuParityEntry`]. Consumed, charged-limit,
/// and scheduler-cost CU stay three separate quantities (see
/// [`ConsumedVsCharged`]); `reference_cu` is the cluster-measured
/// `meta.computeUnitsConsumed` where a bundle recorded one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeteredTxAccounting {
    pub tx_index: usize,
    pub outcome: TxCuOutcome,
    pub accounting: ConsumedVsCharged,
    pub reference_cu: Option<u64>,
}

impl MeteredTxAccounting {
    /// Build from a finished meter. The scheduler cost must already
    /// carry the caller's chosen estimate-or-final execution/loaded
    /// terms; this constructor never substitutes one for the other.
    pub fn from_meter(
        tx_index: usize,
        outcome: TxCuOutcome,
        meter: &ComputeMeter,
        charged_cu_limit: u32,
        compute_unit_price_micro_lamports: u64,
        scheduler: &SchedulerCost,
        reference_cu: Option<u64>,
    ) -> Result<Self> {
        let accounting = ConsumedVsCharged::from_meter(
            meter,
            charged_cu_limit,
            compute_unit_price_micro_lamports,
            scheduler,
        )
        .map_err(|_| LedgerError::Overflow("priority_fee_lamports"))?;
        Ok(Self {
            tx_index,
            outcome,
            accounting,
            reference_cu,
        })
    }

    pub fn status(&self) -> CuParityStatus {
        match self.reference_cu {
            Some(reference) if reference == self.accounting.consumed_cu => CuParityStatus::Matched,
            Some(_) => CuParityStatus::Diverged,
            None => CuParityStatus::ReferenceMissing,
        }
    }

    /// Exact signed delta `modelled_consumed - measured_reference`.
    pub fn delta(&self) -> Option<i128> {
        Some(i128::from(self.accounting.consumed_cu) - i128::from(self.reference_cu?))
    }

    pub fn to_log_line(&self) -> String {
        let opt = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |n| n.to_string());
        format!(
            "cu-metered tx={} outcome={} status={} modelled_consumed={} \
             charged_limit={} scheduler_cost={} priority_fee_lamports={} \
             reference_measured={} delta={}",
            self.tx_index,
            self.outcome.as_str(),
            self.status().as_str(),
            self.accounting.consumed_cu,
            self.accounting.charged_cu_limit,
            self.accounting.scheduler_cost_cu,
            self.accounting.priority_fee_lamports,
            opt(self.reference_cu),
            self.delta()
                .map_or_else(|| "-".to_string(), |d| d.to_string()),
        )
    }
}

/// Aggregate metered parity over one replayed block/bundle.
/// `compared == matched + diverged`; a report with `compared == 0`
/// (the current state: reference CU sample 0) proves nothing about
/// parity, however exact the local schedule arithmetic is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeteredParityReport {
    pub entries: Vec<MeteredTxAccounting>,
    pub total: usize,
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub reference_missing: usize,
    pub total_delta: i128,
    pub max_abs_delta: u64,
    /// Modelled consumed sum over executed transactions.
    pub modelled_consumed_executed: u64,
    /// Charged-limit sum over executed transactions (fee basis).
    pub charged_cu_limit_executed: u64,
    /// Scheduler-cost sum over executed transactions. Includes
    /// signature/precompile/write-lock/data/loaded terms; never
    /// comparable to consumed CU as if it were consumption.
    pub scheduler_cost_executed: u64,
    /// Priority-fee sum over executed transactions, lamports.
    pub priority_fee_lamports_executed: u64,
}

impl MeteredParityReport {
    pub fn build(mut entries: Vec<MeteredTxAccounting>) -> Result<Self> {
        entries.sort_by_key(|e| e.tx_index);
        for pair in entries.windows(2) {
            if pair[0].tx_index == pair[1].tx_index {
                return Err(LedgerError::DuplicateTxIndex(pair[0].tx_index));
            }
        }
        let mut report = Self {
            total: entries.len(),
            entries,
            compared: 0,
            matched: 0,
            diverged: 0,
            reference_missing: 0,
            total_delta: 0,
            max_abs_delta: 0,
            modelled_consumed_executed: 0,
            charged_cu_limit_executed: 0,
            scheduler_cost_executed: 0,
            priority_fee_lamports_executed: 0,
        };
        for entry in &report.entries {
            match entry.status() {
                CuParityStatus::Matched => report.matched += 1,
                CuParityStatus::Diverged => report.diverged += 1,
                _ => report.reference_missing += 1,
            }
            if let Some(delta) = entry.delta() {
                report.total_delta = report
                    .total_delta
                    .checked_add(delta)
                    .ok_or(LedgerError::Overflow("metered_total_delta"))?;
                let abs = u64::try_from(delta.unsigned_abs())
                    .map_err(|_| LedgerError::Overflow("metered_max_abs_delta"))?;
                report.max_abs_delta = report.max_abs_delta.max(abs);
            }
            if entry.outcome != TxCuOutcome::RejectedPreExecution {
                let add = |slot: &mut u64, value: u64, field: &'static str| -> Result<()> {
                    *slot = slot
                        .checked_add(value)
                        .ok_or(LedgerError::Overflow(field))?;
                    Ok(())
                };
                add(
                    &mut report.modelled_consumed_executed,
                    entry.accounting.consumed_cu,
                    "modelled_consumed_executed",
                )?;
                add(
                    &mut report.charged_cu_limit_executed,
                    u64::from(entry.accounting.charged_cu_limit),
                    "charged_cu_limit_executed",
                )?;
                add(
                    &mut report.scheduler_cost_executed,
                    entry.accounting.scheduler_cost_cu,
                    "scheduler_cost_executed",
                )?;
                add(
                    &mut report.priority_fee_lamports_executed,
                    entry.accounting.priority_fee_lamports,
                    "priority_fee_lamports_executed",
                )?;
            }
        }
        report.compared = report.matched + report.diverged;
        Ok(report)
    }

    /// True only when at least one transaction was compared against
    /// a measured reference and every compared transaction matched
    /// exactly. Zero compared is **not** parity.
    pub fn parity_proven_for_compared(&self) -> bool {
        self.compared > 0 && self.diverged == 0
    }

    pub fn render(&self) -> String {
        let mut out = format!(
            "cu-metered-parity total={} compared={} matched={} diverged={} \
             reference_missing={} total_delta={} max_abs_delta={} \
             modelled_consumed_executed={} charged_cu_limit_executed={} \
             scheduler_cost_executed={} priority_fee_lamports_executed={}\n",
            self.total,
            self.compared,
            self.matched,
            self.diverged,
            self.reference_missing,
            self.total_delta,
            self.max_abs_delta,
            self.modelled_consumed_executed,
            self.charged_cu_limit_executed,
            self.scheduler_cost_executed,
            self.priority_fee_lamports_executed,
        );
        for entry in &self.entries {
            out.push_str(&entry.to_log_line());
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> LedgerEntry {
        LedgerEntry {
            run_id: "run-a".into(),
            workload_id: "signed-transfers".into(),
            workload_digest: [7u8; 32],
            client: "hypercore 0.1.0".into(),
            hardware_class: "4-vcpu shared vm".into(),
            kind: WorkloadKind::Synthetic,
            scope: RunScope::LocalSingleNode,
            cu_model: CuModel::CanonicalMetered,
            offered: 1_000,
            rejected_pre_execution: 0,
            executed: 1_000,
            committed: 1_000,
            failed_execution: 0,
            cu_requested_executed: Some(200_000_000),
            cu_consumed_committed: 150_000,
            cu_consumed_failed: 0,
            cu_consumed_total: 150_000,
            signatures_verified: 1_000,
            instructions_executed: 1_000,
            wall_nanos: 1_000_000_000,
            cpu_nanos: Some(3_600_000_000_000),
            workers: 4,
            state_root: [9u8; 32],
        }
    }

    fn core_prices() -> OperatorPrices {
        OperatorPrices {
            currency: "USD".into(),
            micro_per_core_hour: Some(50_000),
            micro_per_machine_hour: None,
            fixed_micro: 0,
        }
    }

    #[test]
    fn reconciling_entry_validates_and_roundtrips() {
        let e = entry();
        e.validate().unwrap();
        assert_eq!(LedgerEntry::from_canonical(&e.to_canonical()).unwrap(), e);
    }

    #[test]
    fn funnel_and_cu_mismatches_are_rejected() {
        let mut e = entry();
        e.offered += 1;
        assert_eq!(e.validate(), Err(LedgerError::OfferedDoesNotReconcile));
        let mut e = entry();
        e.committed -= 1;
        assert_eq!(e.validate(), Err(LedgerError::ExecutedDoesNotReconcile));
        let mut e = entry();
        e.cu_consumed_total += 1;
        assert_eq!(e.validate(), Err(LedgerError::CuDoesNotReconcile));
        let mut e = entry();
        e.cu_requested_executed = Some(149_999);
        assert_eq!(e.validate(), Err(LedgerError::CuExceedsRequested));
        let mut e = entry();
        e.cu_consumed_failed = 150;
        e.cu_consumed_committed -= 150;
        assert_eq!(
            e.validate(),
            Err(LedgerError::CuWithoutTransactions("failed"))
        );
    }

    #[test]
    fn normalize_exact_figures() {
        // 1 core-hour at 50_000 micro/hour = 50_000 micro for
        // 150_000 committed CU => ceil(50_000*1e6/150_000)=333_334.
        let cost = entry().normalize(&core_prices()).unwrap();
        assert_eq!(cost.run_cost_micro, 50_000);
        assert_eq!(cost.micro_per_million_cu_committed, 333_334);
        assert_eq!(cost.micro_per_1000_committed_tx, 50_000);
        assert_eq!(cost.cu_per_wall_second_milli, 150_000_000);
        assert_eq!(cost.wall_pico_per_cu, 6_666_666);
        assert_eq!(cost.cu_waste_bps, 0);
        assert_eq!(cost.cu_of_requested_bps, Some(7));
        assert!(!cost.synthetic_cu_label);
    }

    #[test]
    fn prices_are_never_invented_or_double_counted() {
        let mut p = core_prices();
        p.micro_per_core_hour = None;
        assert_eq!(entry().normalize(&p), Err(LedgerError::MissingPrice));
        let mut p = core_prices();
        p.micro_per_machine_hour = Some(1);
        assert_eq!(
            entry().normalize(&p),
            Err(LedgerError::DoubleCountingPrices)
        );
        let mut e = entry();
        e.cpu_nanos = None;
        assert_eq!(
            e.normalize(&core_prices()),
            Err(LedgerError::MissingCpuTime)
        );
    }

    #[test]
    fn failed_cu_stays_in_committed_cost() {
        let mut e = entry();
        e.committed = 900;
        e.failed_execution = 100;
        e.cu_consumed_committed = 135_000;
        e.cu_consumed_failed = 15_000;
        let cost = e.normalize(&core_prices()).unwrap();
        assert_eq!(cost.cu_waste_bps, 1_000);
        // Same run cost over fewer committed CU: strictly pricier.
        assert!(cost.micro_per_million_cu_committed > 333_334);
        assert_eq!(cost.micro_per_million_cu_total, 333_334);
    }

    #[test]
    fn comparison_gates_and_margin() {
        let a = entry();
        let mut b = entry();
        b.run_id = "run-b".into();
        b.cpu_nanos = Some(1_800_000_000_000); // half the CPU: 50% cheaper
        let cmp = compare_cost(&a, &core_prices(), &b, &core_prices()).unwrap();
        assert_eq!(
            cmp.verdict,
            CostVerdict::SecondCheaper { cheaper_bps: 5_000 }
        );
        // Different CU model: refused, however cheap it looks.
        b.cu_model = CuModel::SyntheticLabel;
        let cmp = compare_cost(&a, &core_prices(), &b, &core_prices()).unwrap();
        assert_eq!(
            cmp.verdict,
            CostVerdict::NotComparable(vec![Incomparable::CuModel])
        );
        // 1% cheaper is within margin, not a win.
        let mut b = entry();
        b.run_id = "run-b".into();
        b.cpu_nanos = Some(3_564_000_000_000);
        let cmp = compare_cost(&a, &core_prices(), &b, &core_prices()).unwrap();
        assert_eq!(cmp.verdict, CostVerdict::WithinMargin);
    }

    #[test]
    fn reproduction_ignores_timing_but_not_work() {
        let a = entry();
        let mut rerun = entry();
        rerun.run_id = "third-party-rerun".into();
        rerun.client = "other-client 1.0".into();
        rerun.hardware_class = "8-vcpu dedicated".into();
        rerun.wall_nanos *= 3;
        rerun.cpu_nanos = None;
        assert_eq!(
            verify_reproduction(&a, &rerun),
            ReproductionVerdict::Reproduced
        );
        rerun.cu_consumed_committed -= 150;
        rerun.cu_consumed_total -= 150;
        assert_eq!(
            verify_reproduction(&a, &rerun),
            ReproductionVerdict::Mismatch(vec!["cu_consumed_committed", "cu_consumed_total"])
        );
    }

    #[test]
    fn corpus_digest_is_order_independent_and_tamper_evident() {
        let a = entry();
        let mut b = entry();
        b.run_id = "run-b".into();
        let c1 = BenchmarkCorpus::new(vec![a.clone(), b.clone()]).unwrap();
        let c2 = BenchmarkCorpus::new(vec![b, a]).unwrap();
        assert_eq!(c1.digest(), c2.digest());
        assert_eq!(BenchmarkCorpus::parse(&c1.render()).unwrap(), c1);
        let tampered = c1
            .render()
            .replace("wall_nanos=1000000000", "wall_nanos=999999999");
        assert_eq!(
            BenchmarkCorpus::parse(&tampered),
            Err(LedgerError::CorpusDigestMismatch)
        );
        let dup = BenchmarkCorpus::new(vec![entry(), entry()]);
        assert_eq!(dup, Err(LedgerError::DuplicateRunId("run-a".into())));
    }

    #[test]
    fn strict_parse_rejects_respelling() {
        let text = entry()
            .to_canonical()
            .replace("offered=1000", "offered=01000");
        assert!(matches!(
            LedgerEntry::from_canonical(&text),
            Err(LedgerError::Parse(_))
        ));
        let text = entry().to_canonical() + "extra=1\n";
        assert!(matches!(
            LedgerEntry::from_canonical(&text),
            Err(LedgerError::Parse(_))
        ));
    }
}
