//! Devnet observer performance harness (pure, read-only accounting).
//!
//! In simple words: an observer watches devnet from the outside and
//! writes down numbers — how far behind the tip it is, how many
//! slots and shreds arrive per second, how fast local replay runs,
//! how much CPU/RAM/bandwidth it uses, and whether locally computed
//! roots match, mismatch, or are unknown. Example: the tip is at
//! slot 1,000, the observer has processed slot 990, so the slot lag
//! is 10; over 4 seconds it received 8,000 shreds, so the input rate
//! is 2,000 shreds/sec. This module only does that arithmetic on
//! samples the caller supplies. It opens no sockets, reads no files,
//! and loads no keys.
//!
//! What this is not: observing is not validating. Nothing here joins
//! devnet, votes, stakes, holds funds, or sends transactions, and
//! every verdict label says so ([`OBSERVER_ONLY_LABEL`]). A good
//! observer report is evidence about local catch-up and replay
//! speed only; it is never evidence of validator participation or
//! of mainnet readiness.
//!
//! Honesty rules, enforced by construction:
//! - Unknown roots are counted as unknown, never folded into
//!   matches. Match ratios are computed over known roots only, and
//!   the unknown share is reported separately.
//! - A single root mismatch outranks every healthy signal in the
//!   verdict; lag and throughput cannot hide it.
//! - Rates need a non-zero time window and monotonic counters.
//!   Counter resets, slot regressions, and a local slot ahead of
//!   the reported tip are surfaced as errors or flags, never
//!   silently clamped into a flattering number.
//! - All inputs are bounded (sample count, slot magnitude, counter
//!   deltas, `/proc` text size) and every parse/validation failure
//!   is a typed [`ObserverError`]. No input can panic this module.
//!
//! Resource samples come from text parsers for Linux `/proc`
//! (`/proc/stat`, `/proc/self/status`, `/proc/meminfo`,
//! `/proc/net/dev`). The caller reads the files; the parsers here
//! are pure functions over `&str`, so they are testable offline and
//! cannot touch the filesystem themselves.

use std::fmt;

/// Label attached to every verdict. Observer performance is not
/// validator participation, and reports must never imply otherwise.
pub const OBSERVER_ONLY_LABEL: &str =
    "observer-only (read-only): not a validator; no voting, no stake, no keys, no funds";

/// Most samples one harness retains. Bounds memory: each sample is a
/// small fixed-size struct, so the cap keeps a run's footprint in
/// the low megabytes even if a caller feeds it forever.
pub const MAX_SAMPLES: usize = 100_000;

/// Largest sample slice accepted by the percentile helpers.
pub const MAX_PERCENTILE_SAMPLES: usize = 1_000_000;

/// Longest observation window accepted, in milliseconds (30 days).
/// Longer spans are treated as caller clock errors, not data.
pub const MAX_WINDOW_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Largest plausible slot number accepted. Devnet/mainnet slots are
/// far below this; larger values indicate corrupt input.
pub const MAX_SLOT: u64 = 1_000_000_000_000;

/// Largest shred-counter increase accepted between two samples.
pub const MAX_SHRED_DELTA: u64 = 100_000_000;

/// Largest byte-counter increase accepted between two samples
/// (1 TiB per interval; far above any real observer link).
pub const MAX_BYTE_DELTA: u64 = 1 << 40;

/// Largest replayed-transaction increase accepted between samples.
pub const MAX_TX_DELTA: u64 = 100_000_000;

/// Largest root-count increase accepted per category per interval.
pub const MAX_ROOT_DELTA: u64 = 1_000_000;

/// Largest `/proc` text accepted by the parsers, in bytes.
pub const MAX_PROC_TEXT_BYTES: usize = 65_536;

/// Most lines accepted in one `/proc` text.
pub const MAX_PROC_LINES: usize = 4_096;

/// Most whitespace-separated fields accepted on one `/proc` line.
pub const MAX_PROC_FIELDS: usize = 64;

/// Largest memory figure accepted from `/proc`, in KiB (1 PiB).
pub const MAX_MEMORY_KIB: u64 = 1 << 40;

/// Default healthy-lag ceiling: a local slot more than this many
/// slots behind the tip is reported as lagging. Configurable via
/// [`ObserverConfig`]; it is a reporting threshold, not a protocol
/// parameter.
pub const DEFAULT_MAX_HEALTHY_LAG_SLOTS: u64 = 64;

/// Everything that can go wrong feeding or parsing observer data.
/// Failures are data: callers report them, they are never hidden.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserverError {
    /// The harness already holds [`MAX_SAMPLES`] samples.
    SampleCapacityExceeded,
    /// A sample's timestamp is earlier than the previous sample's.
    NonMonotonicTime {
        /// Timestamp of the previous accepted sample.
        previous_ms: u64,
        /// Timestamp of the rejected sample.
        received_ms: u64,
    },
    /// First-to-last span exceeds [`MAX_WINDOW_MS`].
    WindowTooLong {
        /// Observed span in milliseconds.
        span_ms: u64,
    },
    /// A slot number exceeds [`MAX_SLOT`].
    SlotTooLarge {
        /// The offending slot value.
        slot: u64,
    },
    /// A cumulative counter went backwards (reset or wrap). The
    /// interval is rejected rather than guessed at.
    CounterReset {
        /// Which counter regressed (`"shreds_received"`, ...).
        counter: &'static str,
        /// Previous cumulative value.
        previous: u64,
        /// Rejected cumulative value.
        received: u64,
    },
    /// A counter increased by more than its per-interval cap.
    CounterDeltaTooLarge {
        /// Which counter jumped.
        counter: &'static str,
        /// Observed increase.
        delta: u64,
        /// Cap that was exceeded.
        cap: u64,
    },
    /// Replay-busy time exceeds the wall-clock interval, which
    /// cannot happen for a single-threaded replay accounting.
    ReplayBusyExceedsWall {
        /// Replay-busy increase in milliseconds.
        busy_ms: u64,
        /// Wall-clock interval in milliseconds.
        wall_ms: u64,
    },
    /// A `/proc` text exceeds [`MAX_PROC_TEXT_BYTES`] or
    /// [`MAX_PROC_LINES`].
    ProcTextTooLarge,
    /// A required `/proc` line or field is absent.
    ProcFieldMissing {
        /// What was looked for (`"cpu"`, `"VmRSS"`, interface name).
        field: &'static str,
    },
    /// A `/proc` field is present but malformed (non-numeric,
    /// negative, overflowing, wrong unit, duplicated, ...).
    ProcFieldMalformed {
        /// Which field failed to parse.
        field: &'static str,
    },
    /// The requested network interface name is not a plausible
    /// kernel interface name.
    InvalidInterfaceName,
    /// A configuration value is outside its accepted range.
    InvalidConfig {
        /// Which setting was rejected.
        setting: &'static str,
    },
}

impl fmt::Display for ObserverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SampleCapacityExceeded => {
                write!(f, "observer harness already holds {MAX_SAMPLES} samples")
            }
            Self::NonMonotonicTime {
                previous_ms,
                received_ms,
            } => write!(
                f,
                "sample time {received_ms}ms is before previous sample {previous_ms}ms"
            ),
            Self::WindowTooLong { span_ms } => {
                write!(
                    f,
                    "observation window {span_ms}ms exceeds {MAX_WINDOW_MS}ms"
                )
            }
            Self::SlotTooLarge { slot } => {
                write!(f, "slot {slot} exceeds maximum plausible slot {MAX_SLOT}")
            }
            Self::CounterReset {
                counter,
                previous,
                received,
            } => write!(
                f,
                "counter {counter} went backwards: {previous} -> {received}"
            ),
            Self::CounterDeltaTooLarge {
                counter,
                delta,
                cap,
            } => write!(f, "counter {counter} jumped by {delta}, cap is {cap}"),
            Self::ReplayBusyExceedsWall { busy_ms, wall_ms } => write!(
                f,
                "replay-busy {busy_ms}ms exceeds wall-clock interval {wall_ms}ms"
            ),
            Self::ProcTextTooLarge => write!(
                f,
                "/proc text exceeds {MAX_PROC_TEXT_BYTES} bytes or {MAX_PROC_LINES} lines"
            ),
            Self::ProcFieldMissing { field } => write!(f, "/proc field {field} is missing"),
            Self::ProcFieldMalformed { field } => {
                write!(f, "/proc field {field} is malformed")
            }
            Self::InvalidInterfaceName => write!(f, "invalid network interface name"),
            Self::InvalidConfig { setting } => {
                write!(f, "observer config setting {setting} is out of range")
            }
        }
    }
}

impl std::error::Error for ObserverError {}

/// Reporting thresholds for [`ObserverHarness::summarize`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObserverConfig {
    /// Latest lag above this many slots yields a lagging verdict.
    pub max_healthy_lag_slots: u64,
    /// Minimum samples before any non-insufficient verdict. At
    /// least 2 are needed for any rate; the default is 2.
    pub min_samples: usize,
}

impl Default for ObserverConfig {
    fn default() -> Self {
        Self {
            max_healthy_lag_slots: DEFAULT_MAX_HEALTHY_LAG_SLOTS,
            min_samples: 2,
        }
    }
}

impl ObserverConfig {
    /// Validate ranges; called by [`ObserverHarness::new`].
    pub fn validate(&self) -> Result<(), ObserverError> {
        if self.max_healthy_lag_slots > MAX_SLOT {
            return Err(ObserverError::InvalidConfig {
                setting: "max_healthy_lag_slots",
            });
        }
        if self.min_samples == 0 || self.min_samples > MAX_SAMPLES {
            return Err(ObserverError::InvalidConfig {
                setting: "min_samples",
            });
        }
        Ok(())
    }
}

/// Aggregate CPU jiffies from the `cpu` line of `/proc/stat`.
/// Units are kernel clock ticks (usually 100/sec); only ratios
/// between two snapshots are meaningful, so no tick rate is assumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuTimes {
    /// User-mode ticks.
    pub user: u64,
    /// Niced user-mode ticks.
    pub nice: u64,
    /// Kernel-mode ticks.
    pub system: u64,
    /// Idle ticks.
    pub idle: u64,
    /// Ticks waiting on I/O.
    pub iowait: u64,
    /// Hardware-interrupt ticks.
    pub irq: u64,
    /// Software-interrupt ticks.
    pub softirq: u64,
    /// Ticks stolen by a hypervisor.
    pub steal: u64,
    /// Number of per-core `cpuN` lines seen (0 if none present).
    pub cpu_count: u32,
}

impl CpuTimes {
    /// Busy ticks: everything except idle and iowait. Saturating;
    /// parser bounds keep real values far from overflow.
    pub fn busy_ticks(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    /// Total ticks across all accounted states.
    pub fn total_ticks(&self) -> u64 {
        self.busy_ticks()
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
    }
}

/// CPU busy share between two snapshots, in basis points
/// (10,000 = 100% of all cores combined). Returns `None` when the
/// counters reset, did not advance, or the snapshots are out of
/// order — an unknown, never a fabricated 0%.
pub fn cpu_basis_points_between(earlier: &CpuTimes, later: &CpuTimes) -> Option<u32> {
    let busy_delta = later.busy_ticks().checked_sub(earlier.busy_ticks())?;
    let total_delta = later.total_ticks().checked_sub(earlier.total_ticks())?;
    if total_delta == 0 || busy_delta > total_delta {
        return None;
    }
    let bp = (u128::from(busy_delta) * 10_000) / u128::from(total_delta);
    u32::try_from(bp).ok()
}

/// Memory figures from `/proc/self/status` (or any `status` file).
/// `None` means the kernel did not report the field; it is never
/// reported as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemorySample {
    /// Resident set size in KiB (`VmRSS`).
    pub vm_rss_kib: Option<u64>,
    /// Virtual memory size in KiB (`VmSize`).
    pub vm_size_kib: Option<u64>,
    /// Peak resident set size in KiB (`VmHWM`).
    pub vm_hwm_kib: Option<u64>,
    /// Thread count (`Threads`).
    pub threads: Option<u64>,
}

/// System memory figures from `/proc/meminfo`, in KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemInfo {
    /// Total usable RAM (`MemTotal`).
    pub mem_total_kib: Option<u64>,
    /// Estimated available RAM (`MemAvailable`).
    pub mem_available_kib: Option<u64>,
    /// Free RAM (`MemFree`).
    pub mem_free_kib: Option<u64>,
}

impl MemInfo {
    /// Used share in basis points, from total and available.
    /// `None` unless both are present and consistent.
    pub fn used_basis_points(&self) -> Option<u32> {
        let total = self.mem_total_kib?;
        let available = self.mem_available_kib?;
        if total == 0 || available > total {
            return None;
        }
        let bp = (u128::from(total - available) * 10_000) / u128::from(total);
        u32::try_from(bp).ok()
    }
}

/// Cumulative byte counters for one interface from `/proc/net/dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetCounters {
    /// Bytes received since boot/interface creation.
    pub rx_bytes: u64,
    /// Bytes transmitted since boot/interface creation.
    pub tx_bytes: u64,
}

/// Bandwidth between two counter snapshots, in milli-bytes/sec
/// (divide by 1,000 for bytes/sec). `None` on reset, zero elapsed
/// time, or an implausibly large jump.
pub fn bandwidth_milli_bytes_per_sec(
    earlier: &NetCounters,
    later: &NetCounters,
    elapsed_ms: u64,
) -> Option<(u64, u64)> {
    let rx = rate_milli(
        later.rx_bytes.checked_sub(earlier.rx_bytes)?,
        elapsed_ms,
        MAX_BYTE_DELTA,
    )?;
    let tx = rate_milli(
        later.tx_bytes.checked_sub(earlier.tx_bytes)?,
        elapsed_ms,
        MAX_BYTE_DELTA,
    )?;
    Some((rx, tx))
}

/// One observer observation. Counters are cumulative since the
/// observer started (or since boot for `/proc` figures); the
/// harness derives interval deltas and rejects resets. Optional
/// fields are genuinely optional: absent slot/root/resource data is
/// reported as unknown, not zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ObserverSample {
    /// Monotonic timestamp in milliseconds (caller's clock; only
    /// differences are used).
    pub monotonic_ms: u64,
    /// Highest slot the network tip is known to have reached.
    pub tip_slot: Option<u64>,
    /// Highest slot the observer has locally processed.
    pub local_slot: Option<u64>,
    /// Cumulative shreds received.
    pub shreds_received_total: u64,
    /// Cumulative shreds expected, if the caller can account for
    /// them (e.g. from slot metadata). Enables completeness
    /// accounting; `None` leaves completeness unknown.
    pub shreds_expected_total: Option<u64>,
    /// Cumulative bytes received (observer traffic accounting).
    pub bytes_received_total: u64,
    /// Cumulative bytes sent.
    pub bytes_sent_total: u64,
    /// Cumulative transactions replayed locally.
    pub tx_replayed_total: u64,
    /// Cumulative milliseconds spent inside replay. Enables a
    /// replay-busy TPS distinct from wall-clock TPS.
    pub replay_busy_ms_total: u64,
    /// Cumulative roots that matched the network's root.
    pub roots_matched_total: u64,
    /// Cumulative roots that mismatched.
    pub roots_mismatched_total: u64,
    /// Cumulative roots that could not be compared.
    pub roots_unknown_total: u64,
    /// CPU snapshot at sample time, if collected.
    pub cpu: Option<CpuTimes>,
    /// Memory snapshot at sample time, if collected.
    pub memory: Option<MemorySample>,
}

impl ObserverSample {
    /// A zeroed sample at `monotonic_ms`; set fields as available.
    pub fn new(monotonic_ms: u64) -> Self {
        Self {
            monotonic_ms,
            ..Self::default()
        }
    }

    /// Slot lag at this sample: tip minus local. `None` when either
    /// slot is unknown or local is ahead of the tip (an
    /// inconsistency the report flags separately; a negative lag is
    /// never presented as catching up).
    pub fn slot_lag(&self) -> Option<u64> {
        match (self.tip_slot, self.local_slot) {
            (Some(tip), Some(local)) => tip.checked_sub(local),
            _ => None,
        }
    }

    /// True when both slots are known and local exceeds tip.
    pub fn local_ahead_of_tip(&self) -> bool {
        matches!((self.tip_slot, self.local_slot), (Some(tip), Some(local)) if local > tip)
    }
}

/// Root comparison accounting over a window. Unknown is its own
/// category forever; it is never evidence for or against a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RootAccounting {
    /// Roots that matched.
    pub matched: u64,
    /// Roots that mismatched.
    pub mismatched: u64,
    /// Roots that could not be compared.
    pub unknown: u64,
}

impl RootAccounting {
    /// All roots accounted for.
    pub fn total(&self) -> u64 {
        self.matched
            .saturating_add(self.mismatched)
            .saturating_add(self.unknown)
    }

    /// Roots that could actually be compared.
    pub fn known(&self) -> u64 {
        self.matched.saturating_add(self.mismatched)
    }

    /// Match share among known roots, in basis points. `None` when
    /// no root could be compared — unknown is not 100% and not 0%.
    pub fn match_basis_points_of_known(&self) -> Option<u32> {
        let known = self.known();
        if known == 0 {
            return None;
        }
        let bp = (u128::from(self.matched) * 10_000) / u128::from(known);
        u32::try_from(bp).ok()
    }

    /// Unknown share among all roots, in basis points.
    pub fn unknown_basis_points_of_total(&self) -> Option<u32> {
        let total = self.total();
        if total == 0 {
            return None;
        }
        let bp = (u128::from(self.unknown) * 10_000) / u128::from(total);
        u32::try_from(bp).ok()
    }
}

/// Distribution summary over a bounded set of `u64` values
/// (lags, latencies, ...). Percentiles are nearest-rank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distribution {
    /// Number of values summarized.
    pub count: usize,
    /// Smallest value.
    pub min: u64,
    /// Median (50th percentile, nearest-rank).
    pub p50: u64,
    /// 95th percentile, nearest-rank.
    pub p95: u64,
    /// 99th percentile, nearest-rank.
    pub p99: u64,
    /// Largest value.
    pub max: u64,
    /// Mean multiplied by 1,000 (milli-units), so fractional means
    /// survive without floating point.
    pub mean_milli: u64,
}

/// Nearest-rank percentile of `values`. `percent` must be
/// 0..=100 (0 = min, 100 = max). Returns `None` for an empty or
/// oversized slice or an out-of-range percent. Input is copied
/// before sorting; the caller's slice is untouched.
pub fn percentile_nearest_rank(values: &[u64], percent: u32) -> Option<u64> {
    if values.is_empty() || values.len() > MAX_PERCENTILE_SAMPLES || percent > 100 {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    percentile_of_sorted(&sorted, percent)
}

fn percentile_of_sorted(sorted: &[u64], percent: u32) -> Option<u64> {
    let n = sorted.len();
    if n == 0 || percent > 100 {
        return None;
    }
    // Nearest-rank: rank = ceil(percent/100 * n), clamped to 1..=n.
    // percent=0 is defined as the minimum (rank 1).
    let rank = ((u128::from(percent) * n as u128).div_ceil(100)).clamp(1, n as u128);
    let index = usize::try_from(rank - 1).ok()?;
    sorted.get(index).copied()
}

/// Summarize `values` as a [`Distribution`]. `None` for an empty or
/// oversized slice.
pub fn summarize_distribution(values: &[u64]) -> Option<Distribution> {
    if values.is_empty() || values.len() > MAX_PERCENTILE_SAMPLES {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let sum: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
    let mean_milli = u64::try_from((sum * 1_000) / sorted.len() as u128).unwrap_or(u64::MAX);
    Some(Distribution {
        count: sorted.len(),
        min: *sorted.first()?,
        p50: percentile_of_sorted(&sorted, 50)?,
        p95: percentile_of_sorted(&sorted, 95)?,
        p99: percentile_of_sorted(&sorted, 99)?,
        max: *sorted.last()?,
        mean_milli,
    })
}

/// The verdict for an observation window. Every variant is an
/// observer statement; none claims validator participation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserverVerdict {
    /// Too few samples (or no usable window) to say anything.
    InsufficientData,
    /// At least one root mismatched. Outranks all other signals.
    RootMismatchObserved,
    /// Latest lag exceeds the configured healthy ceiling, or the
    /// local slot regressed / ran ahead of the reported tip.
    LaggingOrInconsistent,
    /// Roots were observed but none could be compared; catch-up
    /// looks fine yet correctness is unverified.
    RootsUnverified,
    /// No sample carried both tip and local slots, so catch-up
    /// itself is unmeasured even if roots matched.
    SlotDataUnknown,
    /// Lag within ceiling and every compared root matched. Still
    /// observer-only evidence.
    KeepingUpObserverOnly,
}

impl ObserverVerdict {
    /// Human-readable label, always carrying [`OBSERVER_ONLY_LABEL`].
    pub fn label(&self) -> String {
        let head = match self {
            Self::InsufficientData => "insufficient observer data",
            Self::RootMismatchObserved => "root mismatch observed while observing",
            Self::LaggingOrInconsistent => "observer lagging or slot data inconsistent",
            Self::RootsUnverified => "observer keeping up but roots unverified",
            Self::SlotDataUnknown => "observer slot lag unmeasured",
            Self::KeepingUpObserverOnly => "observer keeping up, compared roots matched",
        };
        format!("{head} — {OBSERVER_ONLY_LABEL}")
    }
}

/// Full accounting for one observation window. Rates are in
/// milli-units per second (divide by 1,000); `None` means the rate
/// could not be honestly computed from the samples, never zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserverReport {
    /// Samples in the window.
    pub sample_count: usize,
    /// First-to-last span in milliseconds.
    pub duration_ms: u64,
    /// Latest known slot lag.
    pub latest_slot_lag: Option<u64>,
    /// Lag distribution over samples with both slots known and
    /// local not ahead of tip.
    pub slot_lag: Option<Distribution>,
    /// Samples where local slot exceeded the reported tip.
    pub local_ahead_samples: usize,
    /// Samples whose tip slot regressed versus the previous known
    /// tip (source inconsistency; tip rate is then withheld).
    pub tip_regressions: usize,
    /// Samples whose local slot regressed versus the previous
    /// known local slot (local rate is then withheld).
    pub local_regressions: usize,
    /// Tip advance rate, milli-slots/sec.
    pub tip_slots_per_sec_milli: Option<u64>,
    /// Local processing advance rate, milli-slots/sec.
    pub local_slots_per_sec_milli: Option<u64>,
    /// Shreds received across the window.
    pub shreds_received: u64,
    /// Shred input rate, milli-shreds/sec.
    pub shreds_per_sec_milli: Option<u64>,
    /// Shreds expected across the window, if accounted.
    pub shreds_expected: Option<u64>,
    /// Expected minus received (saturating), if accounted.
    pub shreds_missing: Option<u64>,
    /// Received share of expected, basis points capped at 10,000.
    pub shred_completeness_basis_points: Option<u32>,
    /// True when more shreds arrived than were expected
    /// (duplicate/retransmit accounting or a bad expectation).
    pub shreds_excess: bool,
    /// Bytes received across the window.
    pub bytes_received: u64,
    /// Bytes sent across the window.
    pub bytes_sent: u64,
    /// Receive bandwidth, milli-bytes/sec.
    pub rx_milli_bytes_per_sec: Option<u64>,
    /// Send bandwidth, milli-bytes/sec.
    pub tx_milli_bytes_per_sec: Option<u64>,
    /// Transactions replayed across the window.
    pub tx_replayed: u64,
    /// Replay throughput over wall time, milli-TPS.
    pub replay_tps_wall_milli: Option<u64>,
    /// Replay throughput over replay-busy time, milli-TPS. `None`
    /// when no busy time was recorded.
    pub replay_tps_busy_milli: Option<u64>,
    /// Root match/mismatch/unknown accounting.
    pub roots: RootAccounting,
    /// CPU busy share across the window, basis points of all cores.
    pub cpu_basis_points: Option<u32>,
    /// Latest reported resident set size, KiB.
    pub latest_rss_kib: Option<u64>,
    /// Largest reported resident set size, KiB.
    pub max_rss_kib: Option<u64>,
    /// Window verdict (observer-only, always).
    pub verdict: ObserverVerdict,
}

impl ObserverReport {
    /// Verdict label with the observer-only disclaimer attached.
    pub fn verdict_label(&self) -> String {
        self.verdict.label()
    }
}

/// Bounded collector for [`ObserverSample`]s. Validation happens on
/// [`push`](Self::push): a rejected sample changes nothing.
#[derive(Debug, Clone)]
pub struct ObserverHarness {
    config: ObserverConfig,
    samples: Vec<ObserverSample>,
}

impl ObserverHarness {
    /// Create an empty harness with validated thresholds.
    pub fn new(config: ObserverConfig) -> Result<Self, ObserverError> {
        config.validate()?;
        Ok(Self {
            config,
            samples: Vec::new(),
        })
    }

    /// Number of accepted samples.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// True when no sample has been accepted yet.
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Accepted samples, in arrival order.
    pub fn samples(&self) -> &[ObserverSample] {
        &self.samples
    }

    /// Validate and append one sample.
    ///
    /// Rejects: capacity overflow, time going backwards, windows
    /// over [`MAX_WINDOW_MS`], implausible slots, cumulative
    /// counters resetting or jumping past their caps, and
    /// replay-busy time exceeding the wall interval. Slot
    /// regressions and local-ahead-of-tip are accepted as data and
    /// flagged in the report, because a real observer must surface
    /// them rather than refuse to record them.
    pub fn push(&mut self, sample: ObserverSample) -> Result<(), ObserverError> {
        if self.samples.len() >= MAX_SAMPLES {
            return Err(ObserverError::SampleCapacityExceeded);
        }
        for slot in [sample.tip_slot, sample.local_slot].into_iter().flatten() {
            if slot > MAX_SLOT {
                return Err(ObserverError::SlotTooLarge { slot });
            }
        }
        if let Some(first) = self.samples.first() {
            let span = sample.monotonic_ms.checked_sub(first.monotonic_ms).ok_or(
                ObserverError::NonMonotonicTime {
                    previous_ms: first.monotonic_ms,
                    received_ms: sample.monotonic_ms,
                },
            )?;
            if span > MAX_WINDOW_MS {
                return Err(ObserverError::WindowTooLong { span_ms: span });
            }
        }
        if let Some(prev) = self.samples.last() {
            if sample.monotonic_ms < prev.monotonic_ms {
                return Err(ObserverError::NonMonotonicTime {
                    previous_ms: prev.monotonic_ms,
                    received_ms: sample.monotonic_ms,
                });
            }
            let wall_ms = sample.monotonic_ms - prev.monotonic_ms;
            check_counter(
                "shreds_received",
                prev.shreds_received_total,
                sample.shreds_received_total,
                MAX_SHRED_DELTA,
            )?;
            if let (Some(p), Some(s)) = (prev.shreds_expected_total, sample.shreds_expected_total) {
                check_counter("shreds_expected", p, s, MAX_SHRED_DELTA)?;
            }
            check_counter(
                "bytes_received",
                prev.bytes_received_total,
                sample.bytes_received_total,
                MAX_BYTE_DELTA,
            )?;
            check_counter(
                "bytes_sent",
                prev.bytes_sent_total,
                sample.bytes_sent_total,
                MAX_BYTE_DELTA,
            )?;
            check_counter(
                "tx_replayed",
                prev.tx_replayed_total,
                sample.tx_replayed_total,
                MAX_TX_DELTA,
            )?;
            let busy_delta = check_counter(
                "replay_busy_ms",
                prev.replay_busy_ms_total,
                sample.replay_busy_ms_total,
                MAX_WINDOW_MS,
            )?;
            if busy_delta > wall_ms {
                return Err(ObserverError::ReplayBusyExceedsWall {
                    busy_ms: busy_delta,
                    wall_ms,
                });
            }
            check_counter(
                "roots_matched",
                prev.roots_matched_total,
                sample.roots_matched_total,
                MAX_ROOT_DELTA,
            )?;
            check_counter(
                "roots_mismatched",
                prev.roots_mismatched_total,
                sample.roots_mismatched_total,
                MAX_ROOT_DELTA,
            )?;
            check_counter(
                "roots_unknown",
                prev.roots_unknown_total,
                sample.roots_unknown_total,
                MAX_ROOT_DELTA,
            )?;
        }
        self.samples.push(sample);
        Ok(())
    }

    /// Account for the whole window. Pure: callable repeatedly,
    /// and safe on an empty harness (insufficient-data report).
    pub fn summarize(&self) -> ObserverReport {
        let samples = &self.samples;
        let (first, last) = match (samples.first(), samples.last()) {
            (Some(f), Some(l)) => (*f, *l),
            _ => return empty_report(),
        };
        let duration_ms = last.monotonic_ms.saturating_sub(first.monotonic_ms);

        let lags: Vec<u64> = samples
            .iter()
            .filter_map(ObserverSample::slot_lag)
            .collect();
        let latest_slot_lag = samples.iter().rev().find_map(ObserverSample::slot_lag);
        let local_ahead_samples = samples.iter().filter(|s| s.local_ahead_of_tip()).count();
        let (tip_regressions, tip_rate) = slot_rate(samples, duration_ms, |s| s.tip_slot);
        let (local_regressions, local_rate) = slot_rate(samples, duration_ms, |s| s.local_slot);

        let shreds_received = last
            .shreds_received_total
            .saturating_sub(first.shreds_received_total);
        let (shreds_expected, shreds_missing, shred_completeness, shreds_excess) =
            match (first.shreds_expected_total, last.shreds_expected_total) {
                (Some(f), Some(l)) => {
                    let expected = l.saturating_sub(f);
                    let completeness = if expected == 0 {
                        None
                    } else {
                        let bp = (u128::from(shreds_received.min(expected)) * 10_000)
                            / u128::from(expected);
                        u32::try_from(bp).ok()
                    };
                    (
                        Some(expected),
                        Some(expected.saturating_sub(shreds_received)),
                        completeness,
                        shreds_received > expected,
                    )
                }
                _ => (None, None, None, false),
            };

        let bytes_received = last
            .bytes_received_total
            .saturating_sub(first.bytes_received_total);
        let bytes_sent = last.bytes_sent_total.saturating_sub(first.bytes_sent_total);
        let tx_replayed = last
            .tx_replayed_total
            .saturating_sub(first.tx_replayed_total);
        let busy_ms = last
            .replay_busy_ms_total
            .saturating_sub(first.replay_busy_ms_total);

        let roots = RootAccounting {
            matched: last
                .roots_matched_total
                .saturating_sub(first.roots_matched_total),
            mismatched: last
                .roots_mismatched_total
                .saturating_sub(first.roots_mismatched_total),
            unknown: last
                .roots_unknown_total
                .saturating_sub(first.roots_unknown_total),
        };

        let first_cpu = samples.iter().find_map(|s| s.cpu);
        let last_cpu = samples.iter().rev().find_map(|s| s.cpu);
        let cpu_basis_points = match (first_cpu, last_cpu) {
            (Some(a), Some(b)) if samples.len() >= 2 => cpu_basis_points_between(&a, &b),
            _ => None,
        };
        let rss_values: Vec<u64> = samples
            .iter()
            .filter_map(|s| s.memory.and_then(|m| m.vm_rss_kib))
            .collect();

        let verdict = self.verdict(
            duration_ms,
            latest_slot_lag,
            local_ahead_samples,
            tip_regressions + local_regressions,
            &roots,
        );

        ObserverReport {
            sample_count: samples.len(),
            duration_ms,
            latest_slot_lag,
            slot_lag: summarize_distribution(&lags),
            local_ahead_samples,
            tip_regressions,
            local_regressions,
            tip_slots_per_sec_milli: tip_rate,
            local_slots_per_sec_milli: local_rate,
            shreds_received,
            shreds_per_sec_milli: rate_milli(shreds_received, duration_ms, u64::MAX),
            shreds_expected,
            shreds_missing,
            shred_completeness_basis_points: shred_completeness,
            shreds_excess,
            bytes_received,
            bytes_sent,
            rx_milli_bytes_per_sec: rate_milli(bytes_received, duration_ms, u64::MAX),
            tx_milli_bytes_per_sec: rate_milli(bytes_sent, duration_ms, u64::MAX),
            tx_replayed,
            replay_tps_wall_milli: rate_milli(tx_replayed, duration_ms, u64::MAX),
            replay_tps_busy_milli: rate_milli(tx_replayed, busy_ms, u64::MAX),
            roots,
            cpu_basis_points,
            latest_rss_kib: rss_values.last().copied(),
            max_rss_kib: rss_values.iter().max().copied(),
            verdict,
        }
    }

    fn verdict(
        &self,
        duration_ms: u64,
        latest_slot_lag: Option<u64>,
        local_ahead_samples: usize,
        regressions: usize,
        roots: &RootAccounting,
    ) -> ObserverVerdict {
        // A mismatch is decisive evidence even in a short window;
        // it is checked before sufficiency so it can never be
        // downgraded to "insufficient data".
        if roots.mismatched > 0 {
            return ObserverVerdict::RootMismatchObserved;
        }
        if self.samples.len() < self.config.min_samples || duration_ms == 0 {
            return ObserverVerdict::InsufficientData;
        }
        let lagging = latest_slot_lag.is_some_and(|lag| lag > self.config.max_healthy_lag_slots);
        if lagging || local_ahead_samples > 0 || regressions > 0 {
            return ObserverVerdict::LaggingOrInconsistent;
        }
        if latest_slot_lag.is_none() {
            return ObserverVerdict::SlotDataUnknown;
        }
        if roots.known() == 0 {
            // Keeping up in slots with no comparable root is not
            // verified correctness, whether roots were unknown or
            // simply never observed.
            return ObserverVerdict::RootsUnverified;
        }
        ObserverVerdict::KeepingUpObserverOnly
    }
}

fn empty_report() -> ObserverReport {
    ObserverReport {
        sample_count: 0,
        duration_ms: 0,
        latest_slot_lag: None,
        slot_lag: None,
        local_ahead_samples: 0,
        tip_regressions: 0,
        local_regressions: 0,
        tip_slots_per_sec_milli: None,
        local_slots_per_sec_milli: None,
        shreds_received: 0,
        shreds_per_sec_milli: None,
        shreds_expected: None,
        shreds_missing: None,
        shred_completeness_basis_points: None,
        shreds_excess: false,
        bytes_received: 0,
        bytes_sent: 0,
        rx_milli_bytes_per_sec: None,
        tx_milli_bytes_per_sec: None,
        tx_replayed: 0,
        replay_tps_wall_milli: None,
        replay_tps_busy_milli: None,
        roots: RootAccounting::default(),
        cpu_basis_points: None,
        latest_rss_kib: None,
        max_rss_kib: None,
        verdict: ObserverVerdict::InsufficientData,
    }
}

/// Validate one cumulative counter step; returns the delta.
fn check_counter(
    counter: &'static str,
    previous: u64,
    received: u64,
    cap: u64,
) -> Result<u64, ObserverError> {
    let delta = received
        .checked_sub(previous)
        .ok_or(ObserverError::CounterReset {
            counter,
            previous,
            received,
        })?;
    if delta > cap {
        return Err(ObserverError::CounterDeltaTooLarge {
            counter,
            delta,
            cap,
        });
    }
    Ok(delta)
}

/// Milli-units per second for `delta` over `elapsed_ms`. `None`
/// for a zero window or a delta above `cap`. Saturates at
/// `u64::MAX` rather than overflowing (unreachable under the
/// harness caps, but the function stays total regardless).
fn rate_milli(delta: u64, elapsed_ms: u64, cap: u64) -> Option<u64> {
    if elapsed_ms == 0 || delta > cap {
        return None;
    }
    let milli = (u128::from(delta) * 1_000_000) / u128::from(elapsed_ms);
    Some(u64::try_from(milli).unwrap_or(u64::MAX))
}

/// Count regressions in a slot series and, only if there were
/// none, compute its advance rate over the window. First and last
/// known values anchor the rate; unknown samples are skipped, and
/// a single known value yields no rate.
fn slot_rate(
    samples: &[ObserverSample],
    duration_ms: u64,
    pick: impl Fn(&ObserverSample) -> Option<u64>,
) -> (usize, Option<u64>) {
    let mut regressions = 0usize;
    let mut first_known: Option<u64> = None;
    let mut previous_known: Option<u64> = None;
    let mut last_known: Option<u64> = None;
    let mut known_count = 0usize;
    for sample in samples {
        if let Some(slot) = pick(sample) {
            known_count += 1;
            if first_known.is_none() {
                first_known = Some(slot);
            }
            if let Some(prev) = previous_known
                && slot < prev
            {
                regressions += 1;
            }
            previous_known = Some(slot);
            last_known = Some(slot);
        }
    }
    let rate = if regressions > 0 || known_count < 2 {
        None
    } else {
        match (first_known, last_known) {
            (Some(f), Some(l)) => rate_milli(l.saturating_sub(f), duration_ms, MAX_SLOT),
            _ => None,
        }
    };
    (regressions, rate)
}

// Linux /proc text parsers (pure; the caller reads the files)

fn check_proc_text(text: &str) -> Result<(), ObserverError> {
    if text.len() > MAX_PROC_TEXT_BYTES || text.lines().count() > MAX_PROC_LINES {
        return Err(ObserverError::ProcTextTooLarge);
    }
    Ok(())
}

/// Parse a strict unsigned decimal: digits only, no sign, no
/// whitespace, no overflow. Kernel counters never need more.
fn parse_u64_strict(raw: &str, field: &'static str) -> Result<u64, ObserverError> {
    if raw.is_empty() || raw.len() > 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ObserverError::ProcFieldMalformed { field });
    }
    raw.parse::<u64>()
        .map_err(|_| ObserverError::ProcFieldMalformed { field })
}

fn fields_of<'a>(line: &'a str, field: &'static str) -> Result<Vec<&'a str>, ObserverError> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() > MAX_PROC_FIELDS {
        return Err(ObserverError::ProcFieldMalformed { field });
    }
    Ok(fields)
}

/// Parse the aggregate `cpu` line of `/proc/stat` text, counting
/// per-core `cpuN` lines. Requires at least the eight classic
/// fields (user..steal); guest fields, when present, are ignored
/// because the kernel already includes them in user/nice.
pub fn parse_proc_stat(text: &str) -> Result<CpuTimes, ObserverError> {
    check_proc_text(text)?;
    let mut aggregate: Option<CpuTimes> = None;
    let mut cpu_count: u32 = 0;
    for line in text.lines() {
        let mut split = line.split_whitespace();
        let Some(name) = split.next() else { continue };
        if name == "cpu" {
            if aggregate.is_some() {
                return Err(ObserverError::ProcFieldMalformed { field: "cpu" });
            }
            let fields = fields_of(line, "cpu")?;
            // fields[0] == "cpu"; need user..steal = 8 numbers.
            if fields.len() < 9 {
                return Err(ObserverError::ProcFieldMalformed { field: "cpu" });
            }
            let num = |i: usize| -> Result<u64, ObserverError> {
                fields
                    .get(i)
                    .ok_or(ObserverError::ProcFieldMalformed { field: "cpu" })
                    .and_then(|raw| parse_u64_strict(raw, "cpu"))
            };
            aggregate = Some(CpuTimes {
                user: num(1)?,
                nice: num(2)?,
                system: num(3)?,
                idle: num(4)?,
                iowait: num(5)?,
                irq: num(6)?,
                softirq: num(7)?,
                steal: num(8)?,
                cpu_count: 0,
            });
        } else if name.len() > 3
            && name.starts_with("cpu")
            && name[3..].bytes().all(|b| b.is_ascii_digit())
        {
            cpu_count = cpu_count.saturating_add(1);
            if cpu_count > 16_384 {
                return Err(ObserverError::ProcFieldMalformed { field: "cpu" });
            }
        }
    }
    let mut times = aggregate.ok_or(ObserverError::ProcFieldMissing { field: "cpu" })?;
    times.cpu_count = cpu_count;
    Ok(times)
}

/// Parse `Key: value` lines shared by `status` and `meminfo`.
/// Returns the raw value text for `key`, rejecting duplicates.
fn proc_kv_value<'a>(text: &'a str, key: &'static str) -> Result<Option<&'a str>, ObserverError> {
    let mut found: Option<&str> = None;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim() == key {
            if found.is_some() {
                return Err(ObserverError::ProcFieldMalformed { field: key });
            }
            found = Some(value.trim());
        }
    }
    Ok(found)
}

/// Parse a `12345 kB` memory value into KiB (the kernel labels
/// kibibytes as `kB`). The unit is required and must be exact.
fn parse_kib_value(raw: &str, field: &'static str) -> Result<u64, ObserverError> {
    let fields = fields_of(raw, field)?;
    if fields.len() != 2 || fields.get(1) != Some(&"kB") {
        return Err(ObserverError::ProcFieldMalformed { field });
    }
    let raw = fields
        .first()
        .ok_or(ObserverError::ProcFieldMalformed { field })?;
    let value = parse_u64_strict(raw, field)?;
    if value > MAX_MEMORY_KIB {
        return Err(ObserverError::ProcFieldMalformed { field });
    }
    Ok(value)
}

fn optional_kib(text: &str, key: &'static str) -> Result<Option<u64>, ObserverError> {
    match proc_kv_value(text, key)? {
        Some(raw) => Ok(Some(parse_kib_value(raw, key)?)),
        None => Ok(None),
    }
}

/// Parse `/proc/self/status` text into a [`MemorySample`]. Missing
/// fields stay `None`; present-but-malformed fields are errors.
pub fn parse_proc_status(text: &str) -> Result<MemorySample, ObserverError> {
    check_proc_text(text)?;
    let threads = match proc_kv_value(text, "Threads")? {
        Some(raw) => {
            let value = parse_u64_strict(raw, "Threads")?;
            if value > 1_000_000 {
                return Err(ObserverError::ProcFieldMalformed { field: "Threads" });
            }
            Some(value)
        }
        None => None,
    };
    Ok(MemorySample {
        vm_rss_kib: optional_kib(text, "VmRSS")?,
        vm_size_kib: optional_kib(text, "VmSize")?,
        vm_hwm_kib: optional_kib(text, "VmHWM")?,
        threads,
    })
}

/// Parse `/proc/meminfo` text into a [`MemInfo`].
pub fn parse_proc_meminfo(text: &str) -> Result<MemInfo, ObserverError> {
    check_proc_text(text)?;
    Ok(MemInfo {
        mem_total_kib: optional_kib(text, "MemTotal")?,
        mem_available_kib: optional_kib(text, "MemAvailable")?,
        mem_free_kib: optional_kib(text, "MemFree")?,
    })
}

/// Parse one interface's counters from `/proc/net/dev` text.
/// Interface names must be 1..=15 chars of `[A-Za-z0-9_.-]`
/// (kernel `IFNAMSIZ` minus the NUL), which also keeps the lookup
/// free of whitespace/colon ambiguity.
pub fn parse_proc_net_dev(text: &str, interface: &str) -> Result<NetCounters, ObserverError> {
    check_proc_text(text)?;
    if interface.is_empty()
        || interface.len() > 15
        || !interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ObserverError::InvalidInterfaceName);
    }
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != interface {
            continue;
        }
        let fields = fields_of(rest, "net_dev")?;
        // Receive: bytes packets errs drop fifo frame compressed
        // multicast (8), then transmit: bytes is field index 8.
        if fields.len() < 16 {
            return Err(ObserverError::ProcFieldMalformed { field: "net_dev" });
        }
        return Ok(NetCounters {
            rx_bytes: parse_u64_strict(fields.first().copied().unwrap_or(""), "net_dev")?,
            tx_bytes: parse_u64_strict(fields.get(8).copied().unwrap_or(""), "net_dev")?,
        });
    }
    Err(ObserverError::ProcFieldMissing { field: "net_dev" })
}

// Continuous slot following: slot-after-slot observer
// state machine over caller-supplied block observations.
//
// In simple words: feed blocks one by one. Each block either extends
// the head we already have, arrives too early (a gap: the blocks
// before it are missing, so it waits in a bounded buffer), repeats
// something already seen (duplicate/stale, ignored), or disagrees
// with what we have (a fork). Skipped slots are normal on Solana:
// if a block's parent is our head but its slot is more than head+1,
// the slots in between produced no block on this chain and are
// counted as skipped, not as a gap.
//
// Honesty rules:
// - This follower does NO fork choice. It never rolls back, never
// picks a winning branch, and never votes. A fork freezes head
// advancement until the caller explicitly resyncs from a new
// anchor; a conflict at or below the finalized slot is a
// resync-required error state, because finalized history must
// never be rewritten by an observer.
// - Unknown blockhashes are unverified, never "matching". Advances
// and duplicates that could not be hash-checked are counted as
// unverified in the report.
// - Lag is measured against the caller-supplied finalized slot:
// `lag_behind_finalized = finalized - head` (saturating). Head
// ahead of finalized is normal (unfinalized blocks) and reported
// separately. With no finalized slot supplied, lag is `None`
// (unknown), never zero.
// - Skip/gap jumps are bounded by `max_gap_slots` in every
// direction (missing parents, skipped slots after the head, and
// skipped slots after a buffered block's parent): an implausible
// leap freezes the head as resync-required instead of jumping
// past real blocks. A buffered block whose parent falls behind
// the advancing head is a competing branch (fork), not a gap.
// - Resync anchors must be at/after the known finalized slot and
// must not conflict with retained finalized history; rejected
// resyncs change nothing. Lag samples (bounded, evictions
// counted) feed the report's lag distribution; unknown lag is
// never sampled.
// - Every observation is labelled by source: saved bundle,
// recorded RPC, simulated, or live read-only RPC. This module
// performs no I/O;
// a `LiveRpcReadOnly` label is the caller's claim about where the
// data came from, and the report repeats the label so simulated
// runs can never be presented as live following.
// - Restart state is an explicit snapshot (struct + strict text
// form). A snapshot is trusted local state, not authenticated:
// the text parser rejects malformed/inconsistent snapshots, but
// it cannot detect a deliberately rewritten yet self-consistent
// one. Callers needing authenticity must store it accordingly.
// Crash safety: the text form ends in a checksum trailer over
// every preceding byte and the parser requires every key, so a
// torn/truncated write (crash mid-save) is rejected instead of
// silently restoring a follower with lost fork-freeze mode,
// counters, or history — which could unfreeze a frozen head or
// double-apply blocks after restart. The checksum detects
// corruption, not tampering (anyone can recompute it). Callers
// persisting snapshots should still write-temp-then-rename (and
// fsync) so a crash leaves either the old or the new snapshot,
// never a torn one; on a rejected snapshot the safe recovery is
// a fresh follower resynced from a finalized anchor, never a
// guessed repair. Snapshots written before the checksum trailer
// existed are rejected by the text parser for the same reason.

use crate::block_bundle::BlockBundle;
use std::collections::{BTreeMap, VecDeque};

/// Most out-of-order blocks buffered while waiting for a gap to fill.
pub const MAX_PENDING_SLOTS: usize = 1_024;
/// Most `(slot, hash)` history entries retained for duplicate/fork
/// checks. Older slots fall out; a late conflicting block for an
/// evicted slot can then only be counted stale-unverified, which the
/// counters say out loud.
pub const MAX_FOLLOW_HISTORY: usize = 8_192;
/// Largest gap (missing parent-chain slots) buffered before the
/// follower demands a resync instead of waiting.
pub const MAX_GAP_SLOTS: u64 = 100_000;
/// Largest transaction count accepted for one block observation.
/// Real Solana blocks carry far fewer; larger values are corrupt
/// input, rejected rather than accounted.
pub const MAX_TX_PER_BLOCK: u64 = 1_000_000;
/// Largest snapshot text accepted by [`FollowSnapshot::from_text`].
pub const MAX_SNAPSHOT_TEXT_BYTES: usize = 1_048_576;
/// Most lag-behind-finalized samples retained for the lag
/// distribution. Older samples are evicted (and counted in
/// `lag_samples_evicted`), so the distribution is over the most
/// recent window, never an unbounded history.
pub const MAX_LAG_SAMPLES: usize = 8_192;

/// Where an observation came from. Labels travel into every report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowSource {
    /// Parsed from a saved block bundle on disk (historical data).
    SavedBundle,
    /// Recorded earlier from read-only RPC and replayed offline
    /// (historical data, exactly like a saved bundle; the distinct
    /// label keeps its provenance honest).
    RecordedRpc,
    /// Hand-built / generated test data. Never live evidence.
    Simulated,
    /// Caller fetched it just now via read-only RPC (e.g.
    /// `getBlock`/`getSlot`). This module did no fetching itself.
    LiveRpcReadOnly,
}

impl FollowSource {
    /// Stable label for reports.
    pub fn label(&self) -> &'static str {
        match self {
            Self::SavedBundle => "saved-bundle (historical, not live)",
            Self::RecordedRpc => "recorded read-only RPC (historical, not live)",
            Self::Simulated => "simulated (not live)",
            Self::LiveRpcReadOnly => "live read-only RPC (caller-fetched)",
        }
    }

    /// True only for caller-fetched live data.
    pub fn is_live(&self) -> bool {
        matches!(self, Self::LiveRpcReadOnly)
    }

    fn as_token(&self) -> &'static str {
        match self {
            Self::SavedBundle => "saved-bundle",
            Self::RecordedRpc => "recorded-rpc",
            Self::Simulated => "simulated",
            Self::LiveRpcReadOnly => "live-rpc-read-only",
        }
    }
}

/// One block as the follower sees it. Hashes are optional because
/// saved bundles may omit them; `None` means unverifiable, not zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotObservation {
    /// Block slot.
    pub slot: u64,
    /// Parent block slot, if known. On Solana this is the previous
    /// block's slot, so `slot - parent_slot - 1` slots were skipped.
    pub parent_slot: Option<u64>,
    /// This block's hash, if known.
    pub blockhash: Option<[u8; 32]>,
    /// Parent block's hash, if known (bundles do not carry it).
    pub parent_blockhash: Option<[u8; 32]>,
    /// Network finalized slot at observation time, if known.
    pub finalized_slot: Option<u64>,
    /// Provenance label; see [`FollowSource`].
    pub source: FollowSource,
    /// Transactions in this block, for drop accounting: every
    /// observed transaction is categorized exactly once (anchored,
    /// advanced, pending, duplicate/stale-ignored,
    /// ignored-until-resync, discarded, or not-adopted), so a
    /// follower can prove it dropped none silently. `0` for
    /// simulated observations that do not model transactions.
    pub tx_count: u64,
}

impl SlotObservation {
    /// A simulated observation with no hashes/finalized data; set
    /// fields as needed. Defaults to simulated so test data can
    /// never be mislabelled live by omission.
    pub fn simulated(slot: u64, parent_slot: Option<u64>) -> Self {
        Self {
            slot,
            parent_slot,
            blockhash: None,
            parent_blockhash: None,
            finalized_slot: None,
            source: FollowSource::Simulated,
            tx_count: 0,
        }
    }

    /// Observation from a saved bundle. The bundle's own
    /// cluster/provenance labels are the exporter's claim; the
    /// source here is honestly `SavedBundle` regardless.
    pub fn from_bundle(bundle: &BlockBundle, finalized_slot: Option<u64>) -> Self {
        Self {
            slot: bundle.slot,
            parent_slot: bundle.parent_slot,
            blockhash: bundle.blockhash,
            parent_blockhash: None,
            finalized_slot,
            source: FollowSource::SavedBundle,
            tx_count: bundle.txs.len() as u64,
        }
    }
}

/// Why the follower refuses to continue without a caller resync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncReason {
    /// A conflicting hash at or below the finalized slot.
    FinalizedConflict,
    /// Missing-parent gap larger than the configured bound.
    GapTooLarge,
    /// Out-of-order buffer filled before the gap closed.
    PendingOverflow,
    /// Caller asked for a resync (restart, operator action, ...).
    Manual,
}

impl ResyncReason {
    fn as_token(&self) -> &'static str {
        match self {
            Self::FinalizedConflict => "finalized-conflict",
            Self::GapTooLarge => "gap-too-large",
            Self::PendingOverflow => "pending-overflow",
            Self::Manual => "manual",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        match token {
            "finalized-conflict" => Some(Self::FinalizedConflict),
            "gap-too-large" => Some(Self::GapTooLarge),
            "pending-overflow" => Some(Self::PendingOverflow),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }

    /// Stable label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::FinalizedConflict => "finalized-slot conflict",
            Self::GapTooLarge => "gap too large to buffer",
            Self::PendingOverflow => "pending buffer overflow",
            Self::Manual => "manual resync",
        }
    }
}

/// Follower state as reported. `Gap` outranks `CatchingUp` (a gap is
/// the more specific diagnosis); fork/resync states freeze the head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowState {
    /// No anchor block accepted yet.
    AwaitingAnchor,
    /// Head advancing, lag within the healthy ceiling (or lag
    /// unknown because no finalized slot was supplied — the report
    /// keeps `lag_behind_finalized: None` in that case).
    Following,
    /// Lag behind finalized exceeds the healthy ceiling.
    CatchingUp {
        /// Slots the head is behind the finalized slot.
        lag_behind_finalized: u64,
    },
    /// Future blocks are buffered; intermediate blocks are missing.
    Gap {
        /// Current head slot.
        head_slot: u64,
        /// Lowest buffered slot waiting on the gap.
        lowest_pending_slot: u64,
    },
    /// A fork was detected; head frozen until explicit resync.
    /// `fork_slot` is the slot whose hash conflicted, or the parent
    /// slot a competing branch diverged from.
    Forked {
        /// Slot at which the conflict was detected.
        fork_slot: u64,
    },
    /// Head frozen; only [`SlotFollower::resync_from`] continues.
    ResyncRequired {
        /// Why.
        reason: ResyncReason,
    },
}

impl FollowState {
    /// Human-readable label, always carrying [`OBSERVER_ONLY_LABEL`].
    pub fn label(&self) -> String {
        let head = match self {
            Self::AwaitingAnchor => "awaiting anchor block".to_string(),
            Self::Following => "following slot-after-slot".to_string(),
            Self::CatchingUp {
                lag_behind_finalized,
            } => format!("catching up: {lag_behind_finalized} slots behind finalized"),
            Self::Gap {
                head_slot,
                lowest_pending_slot,
            } => format!("gap after head {head_slot}, waiting before {lowest_pending_slot}"),
            Self::Forked { fork_slot } => {
                format!("fork detected at slot {fork_slot}; head frozen, no fork choice made")
            }
            Self::ResyncRequired { reason } => {
                format!("resync required ({})", reason.label())
            }
        };
        format!("{head} — {OBSERVER_ONLY_LABEL}")
    }
}

/// What one `observe`/`observe_finalized`/`resync_from` call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowEvent {
    /// First (or resync) anchor accepted; its parentage is trusted
    /// by definition of anchoring, not verified.
    Anchored {
        /// Anchor slot.
        slot: u64,
    },
    /// Head advanced to `slot`.
    Advanced {
        /// New head slot.
        slot: u64,
        /// Slots skipped between the old head and this block
        /// (parent was the old head; no block existed for them on
        /// this chain).
        skipped_slots: u64,
        /// Buffered gap blocks drained by this advance.
        drained_pending: usize,
    },
    /// Same slot as head (or already buffered), ignored.
    /// `hash_verified` is true only when both hashes were known
    /// and equal.
    DuplicateIgnored {
        /// Duplicated slot.
        slot: u64,
        /// Whether equality was actually hash-checked.
        hash_verified: bool,
    },
    /// Older than head, ignored. `hash_verified` as above; false
    /// includes slots evicted from history or skipped originally.
    StaleIgnored {
        /// Stale slot.
        slot: u64,
        /// Whether it matched retained history by hash.
        hash_verified: bool,
    },
    /// Future block buffered; slots `missing_from..=missing_to`
    /// must arrive (or be proven skipped by a block whose parent
    /// is the head) before it can apply.
    BufferedGap {
        /// Buffered slot.
        slot: u64,
        /// First missing slot.
        missing_from: u64,
        /// Last missing slot.
        missing_to: u64,
    },
    /// Conflicting branch/hash; head frozen, no fork choice made.
    ForkDetected {
        /// Slot at which the conflict was detected.
        fork_slot: u64,
        /// Incoming slot that revealed the fork.
        incoming_slot: u64,
    },
    /// Follower entered resync-required; head frozen.
    ResyncRequired {
        /// Why.
        reason: ResyncReason,
        /// Incoming slot that triggered it, if any.
        incoming_slot: Option<u64>,
    },
    /// Observation received while forked/resync-required: counted
    /// and ignored (finalized-slot info still updates lag).
    IgnoredUntilResync {
        /// Ignored slot.
        slot: u64,
    },
    /// Finalized slot advanced (or was first learned).
    FinalizedAdvanced {
        /// New finalized slot.
        finalized_slot: u64,
        /// Lag behind finalized after the update, if measurable.
        lag_behind_finalized: Option<u64>,
    },
    /// Finalized slot re-reported unchanged.
    FinalizedUnchanged {
        /// Finalized slot.
        finalized_slot: u64,
    },
    /// Explicit resync completed from a new anchor.
    ResyncCompleted {
        /// New anchor slot.
        slot: u64,
        /// Buffered blocks discarded by the resync.
        discarded_pending: usize,
        /// Reason recorded for the resync.
        reason: ResyncReason,
    },
}

/// Everything that can reject an observation/snapshot. A rejected
/// call changes no follower state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowError {
    /// Slot/parent/finalized exceeds [`MAX_SLOT`].
    SlotTooLarge {
        /// Offending value.
        slot: u64,
    },
    /// Parent slot is not before the block slot.
    ParentNotBeforeSlot {
        /// Block slot.
        slot: u64,
        /// Rejected parent slot.
        parent_slot: u64,
    },
    /// Finalized slot went backwards; finalized history is final.
    FinalizedRegression {
        /// Previously known finalized slot.
        previous: u64,
        /// Rejected finalized slot.
        received: u64,
    },
    /// Transaction count exceeds [`MAX_TX_PER_BLOCK`].
    TxCountTooLarge {
        /// Offending count.
        tx_count: u64,
    },
    /// Configuration value out of range.
    InvalidConfig {
        /// Which setting.
        setting: &'static str,
    },
    /// Snapshot text too large.
    SnapshotTooLarge,
    /// Resync anchor is below the known finalized slot. Resync is
    /// from finalized (or later), never a rollback into finalized
    /// history; replaying older history needs a fresh follower.
    ResyncAnchorBelowFinalized {
        /// Rejected anchor slot.
        anchor_slot: u64,
        /// Known finalized slot it is below.
        finalized_slot: u64,
    },
    /// Resync anchor hash conflicts with retained history at or
    /// below the finalized slot: adopting it would rewrite
    /// finalized history, so it is rejected, state unchanged.
    ResyncAnchorConflictsFinalized {
        /// Conflicting anchor slot.
        slot: u64,
    },
    /// Snapshot text/struct malformed or internally inconsistent.
    SnapshotMalformed {
        /// What was wrong (static description, no input echoed).
        what: &'static str,
    },
}

impl fmt::Display for FollowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SlotTooLarge { slot } => {
                write!(f, "slot {slot} exceeds maximum plausible slot {MAX_SLOT}")
            }
            Self::ParentNotBeforeSlot { slot, parent_slot } => {
                write!(f, "parent slot {parent_slot} is not before slot {slot}")
            }
            Self::FinalizedRegression { previous, received } => {
                write!(f, "finalized slot regressed: {previous} -> {received}")
            }
            Self::TxCountTooLarge { tx_count } => write!(
                f,
                "tx count {tx_count} exceeds maximum per block {MAX_TX_PER_BLOCK}"
            ),
            Self::InvalidConfig { setting } => {
                write!(f, "follower config setting {setting} is out of range")
            }
            Self::ResyncAnchorBelowFinalized {
                anchor_slot,
                finalized_slot,
            } => write!(
                f,
                "resync anchor {anchor_slot} is below finalized slot {finalized_slot}"
            ),
            Self::ResyncAnchorConflictsFinalized { slot } => write!(
                f,
                "resync anchor at {slot} conflicts with finalized history"
            ),
            Self::SnapshotTooLarge => {
                write!(f, "snapshot text exceeds {MAX_SNAPSHOT_TEXT_BYTES} bytes")
            }
            Self::SnapshotMalformed { what } => write!(f, "snapshot malformed: {what}"),
        }
    }
}

impl std::error::Error for FollowError {}

/// Bounds and thresholds for [`SlotFollower`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FollowConfig {
    /// Lag behind finalized above this is `CatchingUp`.
    pub max_healthy_lag_slots: u64,
    /// Max buffered out-of-order blocks (1..=[`MAX_PENDING_SLOTS`]).
    pub max_pending: usize,
    /// Retained history entries (1..=[`MAX_FOLLOW_HISTORY`]).
    pub max_history: usize,
    /// Max missing-parent gap buffered (1..=[`MAX_GAP_SLOTS`]).
    pub max_gap_slots: u64,
}

impl Default for FollowConfig {
    fn default() -> Self {
        Self {
            max_healthy_lag_slots: DEFAULT_MAX_HEALTHY_LAG_SLOTS,
            max_pending: 256,
            max_history: 2_048,
            max_gap_slots: 512,
        }
    }
}

impl FollowConfig {
    /// Validate ranges; called by [`SlotFollower::new`].
    pub fn validate(&self) -> Result<(), FollowError> {
        if self.max_healthy_lag_slots > MAX_SLOT {
            return Err(FollowError::InvalidConfig {
                setting: "max_healthy_lag_slots",
            });
        }
        if self.max_pending == 0 || self.max_pending > MAX_PENDING_SLOTS {
            return Err(FollowError::InvalidConfig {
                setting: "max_pending",
            });
        }
        if self.max_history == 0 || self.max_history > MAX_FOLLOW_HISTORY {
            return Err(FollowError::InvalidConfig {
                setting: "max_history",
            });
        }
        if self.max_gap_slots == 0 || self.max_gap_slots > MAX_GAP_SLOTS {
            return Err(FollowError::InvalidConfig {
                setting: "max_gap_slots",
            });
        }
        Ok(())
    }
}

/// Cumulative follower counters. Every non-advance outcome is
/// counted; nothing is silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FollowCounters {
    /// Accepted `observe` calls (rejected calls excluded).
    pub observed: u64,
    /// Anchors accepted (initial + resync anchors).
    pub anchored: u64,
    /// Head advances (including drained buffered blocks).
    pub advanced: u64,
    /// Duplicate observations ignored.
    pub duplicates: u64,
    /// Stale (older-than-head) observations ignored.
    pub stale: u64,
    /// Blocks buffered behind a gap.
    pub buffered: u64,
    /// Buffered blocks later drained into the head chain.
    pub gap_filled: u64,
    /// Total skipped slots proven by parent pointers.
    pub skipped_slots: u64,
    /// Forks detected (each freezes the head).
    pub forks: u64,
    /// Conflicts at/below finalized (subset of `forks`).
    pub finalized_conflicts: u64,
    /// Explicit resyncs completed.
    pub resyncs: u64,
    /// Observations ignored while forked/resync-required.
    pub ignored_until_resync: u64,
    /// Advances/duplicates that could not be hash-checked because
    /// a hash was unknown. Never counted as verified.
    pub unverified_hash: u64,
    /// Advances accepted with unknown parent slot (slot == head+1
    /// assumed to extend; parentage itself unverified).
    pub unverified_parent: u64,
    /// Buffered blocks discarded by resyncs.
    pub discarded_pending: u64,
    /// Total transactions in all accepted observations (including
    /// resync anchors). Partition invariant, checked in tests:
    /// `tx_observed == tx_anchored + tx_advanced + pending_tx +
    /// tx_duplicate_ignored + tx_stale_ignored +
    /// tx_ignored_until_resync + tx_discarded_pending +
    /// tx_not_adopted`, where `pending_tx` is in the report.
    pub tx_observed: u64,
    /// Transactions in anchor blocks.
    pub tx_anchored: u64,
    /// Transactions in blocks that advanced the head (incl. drained).
    pub tx_advanced: u64,
    /// Transactions in duplicate observations (not double-counted
    /// as advanced).
    pub tx_duplicate_ignored: u64,
    /// Transactions in stale observations.
    pub tx_stale_ignored: u64,
    /// Transactions ignored while forked/resync-required. These
    /// are NOT followed; the count says exactly how many a resync
    /// must re-fetch.
    pub tx_ignored_until_resync: u64,
    /// Transactions in buffered blocks discarded by a resync.
    pub tx_discarded_pending: u64,
    /// Transactions in fork/gap-overflow blocks that were not
    /// adopted (competing branch or unbufferable gap).
    pub tx_not_adopted: u64,
    /// Lag samples evicted because [`MAX_LAG_SAMPLES`] was reached;
    /// the reported lag distribution covers only retained samples.
    pub lag_samples_evicted: u64,
}

/// Point-in-time follower report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FollowReport {
    /// Current state.
    pub state: FollowState,
    /// Head slot, if anchored.
    pub head_slot: Option<u64>,
    /// Whether the head hash is known.
    pub head_hash_known: bool,
    /// Finalized slot, if ever supplied.
    pub finalized_slot: Option<u64>,
    /// `finalized - head` saturating; `None` if either is unknown.
    pub lag_behind_finalized: Option<u64>,
    /// `head - finalized` saturating (unfinalized head depth);
    /// `None` if either is unknown.
    pub head_ahead_of_finalized: Option<u64>,
    /// Buffered out-of-order blocks.
    pub pending_slots: usize,
    /// Transactions currently buffered behind a gap (not yet
    /// advanced, not dropped).
    pub pending_tx: u64,
    /// Retained history entries.
    pub history_slots: usize,
    /// Cumulative counters.
    pub counters: FollowCounters,
    /// Source of the most recent accepted observation, if any.
    pub last_source: Option<FollowSource>,
    /// Distribution of lag-behind-finalized over retained samples
    /// (one per anchor/advance/buffered-gap/finalized update/resync
    /// that left both head and finalized known). `None` until the
    /// first such sample; unknown lag is never sampled as zero.
    pub lag_distribution: Option<Distribution>,
    /// Retained lag samples behind `lag_distribution`.
    pub lag_samples: usize,
}

impl FollowReport {
    /// State label with source and observer-only disclaimers, e.g.
    /// for logs. Simulated/saved data is labelled as such here.
    pub fn label(&self) -> String {
        let source = self
            .last_source
            .map(|s| s.label())
            .unwrap_or("no observations yet");
        format!("{} [source: {source}]", self.state.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FollowMode {
    AwaitingAnchor,
    Active,
    Forked { fork_slot: u64 },
    ResyncRequired { reason: ResyncReason },
}

/// Slot-after-slot follower. Pure state machine: no I/O, no keys,
/// no fork choice, no rollback. See module section docs above.
#[derive(Debug, Clone)]
pub struct SlotFollower {
    config: FollowConfig,
    mode: FollowMode,
    head_slot: Option<u64>,
    head_hash: Option<[u8; 32]>,
    finalized_slot: Option<u64>,
    history: BTreeMap<u64, Option<[u8; 32]>>,
    pending: BTreeMap<u64, SlotObservation>,
    counters: FollowCounters,
    last_source: Option<FollowSource>,
    lag_samples: VecDeque<u64>,
}

impl SlotFollower {
    /// New follower awaiting an anchor.
    pub fn new(config: FollowConfig) -> Result<Self, FollowError> {
        config.validate()?;
        Ok(Self {
            config,
            mode: FollowMode::AwaitingAnchor,
            head_slot: None,
            head_hash: None,
            finalized_slot: None,
            history: BTreeMap::new(),
            pending: BTreeMap::new(),
            counters: FollowCounters::default(),
            last_source: None,
            lag_samples: VecDeque::new(),
        })
    }

    /// Current report (state, lag, counters, source label data).
    pub fn report(&self) -> FollowReport {
        let lag = match (self.finalized_slot, self.head_slot) {
            (Some(fin), Some(head)) => Some(fin.saturating_sub(head)),
            _ => None,
        };
        let ahead = match (self.finalized_slot, self.head_slot) {
            (Some(fin), Some(head)) => Some(head.saturating_sub(fin)),
            _ => None,
        };
        let state = match self.mode {
            FollowMode::AwaitingAnchor => FollowState::AwaitingAnchor,
            FollowMode::Forked { fork_slot } => FollowState::Forked { fork_slot },
            FollowMode::ResyncRequired { reason } => FollowState::ResyncRequired { reason },
            FollowMode::Active => {
                if let (Some(head), Some((&lowest, _))) =
                    (self.head_slot, self.pending.iter().next())
                {
                    FollowState::Gap {
                        head_slot: head,
                        lowest_pending_slot: lowest,
                    }
                } else if lag.is_some_and(|l| l > self.config.max_healthy_lag_slots) {
                    FollowState::CatchingUp {
                        lag_behind_finalized: lag.unwrap_or(0),
                    }
                } else {
                    FollowState::Following
                }
            }
        };
        FollowReport {
            state,
            head_slot: self.head_slot,
            head_hash_known: self.head_hash.is_some(),
            finalized_slot: self.finalized_slot,
            lag_behind_finalized: lag,
            head_ahead_of_finalized: ahead,
            pending_slots: self.pending.len(),
            pending_tx: self
                .pending
                .values()
                .fold(0u64, |acc, o| acc.saturating_add(o.tx_count)),
            history_slots: self.history.len(),
            counters: self.counters,
            last_source: self.last_source,
            lag_distribution: summarize_distribution(
                &self.lag_samples.iter().copied().collect::<Vec<_>>(),
            ),
            lag_samples: self.lag_samples.len(),
        }
    }

    /// Record one post-state lag sample if lag is measurable.
    /// Bounded: oldest samples evict and are counted.
    fn record_lag_sample(&mut self) {
        if let (Some(fin), Some(head)) = (self.finalized_slot, self.head_slot) {
            if self.lag_samples.len() >= MAX_LAG_SAMPLES {
                self.lag_samples.pop_front();
                self.counters.lag_samples_evicted =
                    self.counters.lag_samples_evicted.saturating_add(1);
            }
            self.lag_samples.push_back(fin.saturating_sub(head));
        }
    }

    /// Freeze on a gap/skip larger than the configured bound.
    fn freeze_gap_too_large(&mut self, incoming_slot: u64, incoming_tx: u64) -> FollowEvent {
        self.counters.tx_not_adopted = self.counters.tx_not_adopted.saturating_add(incoming_tx);
        self.mode = FollowMode::ResyncRequired {
            reason: ResyncReason::GapTooLarge,
        };
        FollowEvent::ResyncRequired {
            reason: ResyncReason::GapTooLarge,
            incoming_slot: Some(incoming_slot),
        }
    }

    fn validate_observation(&self, obs: &SlotObservation) -> Result<(), FollowError> {
        for slot in [Some(obs.slot), obs.parent_slot, obs.finalized_slot]
            .into_iter()
            .flatten()
        {
            if slot > MAX_SLOT {
                return Err(FollowError::SlotTooLarge { slot });
            }
        }
        if obs.tx_count > MAX_TX_PER_BLOCK {
            return Err(FollowError::TxCountTooLarge {
                tx_count: obs.tx_count,
            });
        }
        if let Some(parent) = obs.parent_slot
            && parent >= obs.slot
        {
            return Err(FollowError::ParentNotBeforeSlot {
                slot: obs.slot,
                parent_slot: parent,
            });
        }
        if let (Some(prev), Some(received)) = (self.finalized_slot, obs.finalized_slot)
            && received < prev
        {
            return Err(FollowError::FinalizedRegression {
                previous: prev,
                received,
            });
        }
        Ok(())
    }

    fn note_finalized(&mut self, finalized: Option<u64>) {
        if let Some(fin) = finalized {
            self.finalized_slot = Some(match self.finalized_slot {
                Some(prev) => prev.max(fin),
                None => fin,
            });
        }
    }

    fn insert_history(&mut self, slot: u64, hash: Option<[u8; 32]>) {
        self.history.insert(slot, hash);
        while self.history.len() > self.config.max_history {
            // Evict oldest; head (largest slot) is never evicted
            // first because history is slot-ordered.
            let Some((&oldest, _)) = self.history.iter().next() else {
                break;
            };
            if Some(oldest) == self.head_slot {
                break;
            }
            self.history.remove(&oldest);
        }
    }

    fn set_head(&mut self, obs: &SlotObservation) {
        self.head_slot = Some(obs.slot);
        self.head_hash = obs.blockhash;
        self.insert_history(obs.slot, obs.blockhash);
    }

    /// Freeze on a fork. Conflicts at/below finalized escalate to
    /// resync-required; the head never moves either way.
    fn freeze_on_fork(
        &mut self,
        fork_slot: u64,
        incoming_slot: u64,
        incoming_tx: u64,
    ) -> FollowEvent {
        self.counters.tx_not_adopted = self.counters.tx_not_adopted.saturating_add(incoming_tx);
        self.counters.forks = self.counters.forks.saturating_add(1);
        if self.finalized_slot.is_some_and(|fin| fork_slot <= fin) {
            self.counters.finalized_conflicts = self.counters.finalized_conflicts.saturating_add(1);
            self.mode = FollowMode::ResyncRequired {
                reason: ResyncReason::FinalizedConflict,
            };
            FollowEvent::ResyncRequired {
                reason: ResyncReason::FinalizedConflict,
                incoming_slot: Some(incoming_slot),
            }
        } else {
            self.mode = FollowMode::Forked { fork_slot };
            FollowEvent::ForkDetected {
                fork_slot,
                incoming_slot,
            }
        }
    }

    fn extends_head(&self, obs: &SlotObservation, head: u64) -> bool {
        match obs.parent_slot {
            Some(parent) => parent == head,
            // Unknown parent: only the immediate next slot is
            // assumed to extend, and counted unverified on advance.
            None => obs.slot == head.saturating_add(1),
        }
    }

    /// Advance head to `obs` (caller proved it extends), then drain
    /// buffered blocks that now extend, checking buffered
    /// duplicates/conflicts against the new head chain. Returns
    /// `(drained, fork_event_if_frozen)`.
    fn advance_and_drain(&mut self, obs: SlotObservation) -> (usize, Option<FollowEvent>) {
        self.apply_advance(&obs);
        let mut drained = 0usize;
        while let Some(head) = self.head_slot {
            // Buffered entries at/below head: duplicate or conflict.
            if let Some((&slot, _)) = self.pending.iter().next()
                && slot <= head
            {
                let Some(buffered) = self.pending.remove(&slot) else {
                    break;
                };
                match (
                    self.history.get(&slot).copied().flatten(),
                    buffered.blockhash,
                ) {
                    (Some(kept), Some(incoming)) if kept != incoming => {
                        let event = self.freeze_on_fork(slot, slot, buffered.tx_count);
                        return (drained, Some(event));
                    }
                    (Some(_), Some(_)) => {
                        self.counters.duplicates = self.counters.duplicates.saturating_add(1);
                        self.counters.tx_duplicate_ignored = self
                            .counters
                            .tx_duplicate_ignored
                            .saturating_add(buffered.tx_count);
                    }
                    _ => {
                        self.counters.duplicates = self.counters.duplicates.saturating_add(1);
                        self.counters.tx_duplicate_ignored = self
                            .counters
                            .tx_duplicate_ignored
                            .saturating_add(buffered.tx_count);
                        self.counters.unverified_hash =
                            self.counters.unverified_hash.saturating_add(1);
                    }
                }
                continue;
            }
            // A buffered block whose parent is the new head drains,
            // even if its slot is not head+1 (skipped slots).
            let next = self
                .pending
                .values()
                .find(|p| self.extends_head(p, head))
                .copied();
            let Some(next) = next else {
                // A buffered block whose parent is now behind the
                // head can never extend this chain: it is a
                // competing branch, not a gap that will fill.
                // Freeze as a fork instead of reporting Gap forever.
                let sibling = self
                    .pending
                    .values()
                    .find(|p| p.parent_slot.is_some_and(|parent| parent < head))
                    .copied();
                if let Some(sibling) = sibling {
                    self.pending.remove(&sibling.slot);
                    let parent = sibling.parent_slot.unwrap_or(head);
                    let event = self.freeze_on_fork(parent, sibling.slot, sibling.tx_count);
                    return (drained, Some(event));
                }
                break;
            };
            self.pending.remove(&next.slot);
            if next.slot.saturating_sub(head).saturating_sub(1) > self.config.max_gap_slots {
                let event = self.freeze_gap_too_large(next.slot, next.tx_count);
                return (drained, Some(event));
            }
            if let (Some(parent_hash), Some(head_hash)) = (next.parent_blockhash, self.head_hash)
                && parent_hash != head_hash
            {
                let event = self.freeze_on_fork(head, next.slot, next.tx_count);
                return (drained, Some(event));
            }
            self.apply_advance(&next);
            self.counters.gap_filled = self.counters.gap_filled.saturating_add(1);
            drained += 1;
        }
        (drained, None)
    }

    fn apply_advance(&mut self, obs: &SlotObservation) {
        if let Some(head) = self.head_slot {
            let skipped = obs.slot.saturating_sub(head).saturating_sub(1);
            self.counters.skipped_slots = self.counters.skipped_slots.saturating_add(skipped);
        }
        if obs.parent_slot.is_none() {
            self.counters.unverified_parent = self.counters.unverified_parent.saturating_add(1);
        }
        if obs.parent_blockhash.is_none() || self.head_hash.is_none() {
            // Parent-slot linkage checked, but the parent-hash link
            // to the previous head could not be verified (bundles
            // carry no parent hash). Counted, never claimed.
            self.counters.unverified_hash = self.counters.unverified_hash.saturating_add(1);
        }
        self.counters.advanced = self.counters.advanced.saturating_add(1);
        self.counters.tx_advanced = self.counters.tx_advanced.saturating_add(obs.tx_count);
        self.set_head(obs);
    }

    /// Feed one block observation. See [`FollowEvent`] for outcomes;
    /// validation failures are typed errors and change nothing.
    pub fn observe(&mut self, obs: SlotObservation) -> Result<FollowEvent, FollowError> {
        let event = self.observe_inner(obs)?;
        if matches!(
            event,
            FollowEvent::Anchored { .. }
                | FollowEvent::Advanced { .. }
                | FollowEvent::BufferedGap { .. }
        ) {
            self.record_lag_sample();
        }
        Ok(event)
    }

    fn observe_inner(&mut self, obs: SlotObservation) -> Result<FollowEvent, FollowError> {
        self.validate_observation(&obs)?;
        self.counters.observed = self.counters.observed.saturating_add(1);
        self.counters.tx_observed = self.counters.tx_observed.saturating_add(obs.tx_count);
        self.last_source = Some(obs.source);
        self.note_finalized(obs.finalized_slot);

        match self.mode {
            FollowMode::Forked { .. } | FollowMode::ResyncRequired { .. } => {
                self.counters.ignored_until_resync =
                    self.counters.ignored_until_resync.saturating_add(1);
                self.counters.tx_ignored_until_resync = self
                    .counters
                    .tx_ignored_until_resync
                    .saturating_add(obs.tx_count);
                return Ok(FollowEvent::IgnoredUntilResync { slot: obs.slot });
            }
            FollowMode::AwaitingAnchor => {
                self.mode = FollowMode::Active;
                self.counters.anchored = self.counters.anchored.saturating_add(1);
                self.counters.tx_anchored = self.counters.tx_anchored.saturating_add(obs.tx_count);
                self.set_head(&obs);
                return Ok(FollowEvent::Anchored { slot: obs.slot });
            }
            FollowMode::Active => {}
        }

        let head = self.head_slot.unwrap_or(0);
        if obs.slot <= head {
            return Ok(self.observe_at_or_below_head(&obs, head));
        }
        if self.extends_head(&obs, head) {
            if let (Some(parent_hash), Some(head_hash)) = (obs.parent_blockhash, self.head_hash)
                && parent_hash != head_hash
            {
                return Ok(self.freeze_on_fork(head, obs.slot, obs.tx_count));
            }
            let skipped = obs.slot.saturating_sub(head).saturating_sub(1);
            if skipped > self.config.max_gap_slots {
                // Parent claims to be the head but the slot jump is
                // implausibly large: fail closed instead of leaping
                // the head past every real block that follows.
                return Ok(self.freeze_gap_too_large(obs.slot, obs.tx_count));
            }
            let (drained, fork) = self.advance_and_drain(obs);
            if let Some(event) = fork {
                return Ok(event);
            }
            return Ok(FollowEvent::Advanced {
                slot: self.head_slot.unwrap_or(obs.slot),
                skipped_slots: skipped,
                drained_pending: drained,
            });
        }
        match obs.parent_slot {
            // Branch off an earlier slot while claiming a later
            // slot: a competing fork, never silently adopted.
            Some(parent) if parent < head => {
                Ok(self.freeze_on_fork(parent, obs.slot, obs.tx_count))
            }
            // Parent is in the future (or unknown with a slot jump):
            // intermediate blocks are missing -> gap handling.
            _ => Ok(self.buffer_gap(obs, head)),
        }
    }

    fn observe_at_or_below_head(&mut self, obs: &SlotObservation, head: u64) -> FollowEvent {
        let kept = self.history.get(&obs.slot).copied().flatten();
        match (kept, obs.blockhash) {
            (Some(kept_hash), Some(incoming)) if kept_hash != incoming => {
                self.freeze_on_fork(obs.slot, obs.slot, obs.tx_count)
            }
            (Some(_), Some(_)) => {
                if obs.slot == head {
                    self.counters.duplicates = self.counters.duplicates.saturating_add(1);
                    self.counters.tx_duplicate_ignored = self
                        .counters
                        .tx_duplicate_ignored
                        .saturating_add(obs.tx_count);
                    FollowEvent::DuplicateIgnored {
                        slot: obs.slot,
                        hash_verified: true,
                    }
                } else {
                    self.counters.stale = self.counters.stale.saturating_add(1);
                    self.counters.tx_stale_ignored =
                        self.counters.tx_stale_ignored.saturating_add(obs.tx_count);
                    FollowEvent::StaleIgnored {
                        slot: obs.slot,
                        hash_verified: true,
                    }
                }
            }
            _ => {
                // Unknown/evicted hash: cannot verify, never claim
                // it matched. Also covers late blocks for slots
                // originally counted as skipped.
                self.counters.unverified_hash = self.counters.unverified_hash.saturating_add(1);
                if obs.slot == head {
                    self.counters.duplicates = self.counters.duplicates.saturating_add(1);
                    self.counters.tx_duplicate_ignored = self
                        .counters
                        .tx_duplicate_ignored
                        .saturating_add(obs.tx_count);
                    FollowEvent::DuplicateIgnored {
                        slot: obs.slot,
                        hash_verified: false,
                    }
                } else {
                    self.counters.stale = self.counters.stale.saturating_add(1);
                    self.counters.tx_stale_ignored =
                        self.counters.tx_stale_ignored.saturating_add(obs.tx_count);
                    FollowEvent::StaleIgnored {
                        slot: obs.slot,
                        hash_verified: false,
                    }
                }
            }
        }
    }

    fn buffer_gap(&mut self, obs: SlotObservation, head: u64) -> FollowEvent {
        // Already buffered? Duplicate or future fork.
        if let Some(existing) = self.pending.get(&obs.slot).copied() {
            if let (Some(a), Some(b)) = (existing.parent_slot, obs.parent_slot)
                && a != b
            {
                // Same slot, two different parents: inconsistent
                // observations of (allegedly) one block. Fail closed.
                return self.freeze_on_fork(obs.slot, obs.slot, obs.tx_count);
            }
            if let (Some(a), Some(b)) = (existing.parent_blockhash, obs.parent_blockhash)
                && a != b
            {
                // Same slot, two different parent hashes: the two
                // observations claim different parent blocks even
                // if the parent slot agrees. Fail closed now, not
                // only when the gap drains.
                return self.freeze_on_fork(obs.slot, obs.slot, obs.tx_count);
            }
            return match (existing.blockhash, obs.blockhash) {
                (Some(a), Some(b)) if a != b => {
                    self.freeze_on_fork(obs.slot, obs.slot, obs.tx_count)
                }
                (Some(_), Some(_)) => {
                    self.counters.duplicates = self.counters.duplicates.saturating_add(1);
                    self.counters.tx_duplicate_ignored = self
                        .counters
                        .tx_duplicate_ignored
                        .saturating_add(obs.tx_count);
                    FollowEvent::DuplicateIgnored {
                        slot: obs.slot,
                        hash_verified: true,
                    }
                }
                _ => {
                    self.counters.duplicates = self.counters.duplicates.saturating_add(1);
                    self.counters.tx_duplicate_ignored = self
                        .counters
                        .tx_duplicate_ignored
                        .saturating_add(obs.tx_count);
                    self.counters.unverified_hash = self.counters.unverified_hash.saturating_add(1);
                    FollowEvent::DuplicateIgnored {
                        slot: obs.slot,
                        hash_verified: false,
                    }
                }
            };
        }
        // A buffered block whose claimed parent is itself buffered
        // must hash-link to that buffered parent. A mismatch is a
        // fork detectable immediately; waiting for the drain would
        // first advance the head onto the parent chain and only
        // then discover the buffered child belongs to another one.
        if let (Some(parent_slot), Some(parent_hash)) = (obs.parent_slot, obs.parent_blockhash)
            && let Some(parent) = self.pending.get(&parent_slot)
            && let Some(buffered_hash) = parent.blockhash
            && buffered_hash != parent_hash
        {
            return self.freeze_on_fork(parent_slot, obs.slot, obs.tx_count);
        }
        let missing_to = obs
            .parent_slot
            .unwrap_or_else(|| obs.slot.saturating_sub(1));
        let gap = missing_to.saturating_sub(head);
        // Also bound the skip between the claimed parent and this
        // block: a near parent with a far-future slot would
        // otherwise drain into an unbounded head leap later.
        let skip_after_parent = obs.slot.saturating_sub(missing_to).saturating_sub(1);
        if gap > self.config.max_gap_slots || skip_after_parent > self.config.max_gap_slots {
            return self.freeze_gap_too_large(obs.slot, obs.tx_count);
        }
        if self.pending.len() >= self.config.max_pending {
            self.counters.tx_not_adopted =
                self.counters.tx_not_adopted.saturating_add(obs.tx_count);
            self.mode = FollowMode::ResyncRequired {
                reason: ResyncReason::PendingOverflow,
            };
            return FollowEvent::ResyncRequired {
                reason: ResyncReason::PendingOverflow,
                incoming_slot: Some(obs.slot),
            };
        }
        self.pending.insert(obs.slot, obs);
        self.counters.buffered = self.counters.buffered.saturating_add(1);
        FollowEvent::BufferedGap {
            slot: obs.slot,
            missing_from: head.saturating_add(1),
            missing_to,
        }
    }

    /// Record a finalized-slot update without a block (e.g. a
    /// read-only `getSlot` finalized poll by the caller). This is
    /// how lag grows while no blocks arrive, and how catch-up is
    /// measured when blocks then land.
    pub fn observe_finalized(
        &mut self,
        finalized_slot: u64,
        source: FollowSource,
    ) -> Result<FollowEvent, FollowError> {
        if finalized_slot > MAX_SLOT {
            return Err(FollowError::SlotTooLarge {
                slot: finalized_slot,
            });
        }
        if let Some(prev) = self.finalized_slot {
            if finalized_slot < prev {
                return Err(FollowError::FinalizedRegression {
                    previous: prev,
                    received: finalized_slot,
                });
            }
            if finalized_slot == prev {
                self.last_source = Some(source);
                self.record_lag_sample();
                return Ok(FollowEvent::FinalizedUnchanged { finalized_slot });
            }
        }
        self.finalized_slot = Some(finalized_slot);
        self.last_source = Some(source);
        self.record_lag_sample();
        Ok(FollowEvent::FinalizedAdvanced {
            finalized_slot,
            lag_behind_finalized: self.report().lag_behind_finalized,
        })
    }

    /// Explicitly resync from a new anchor, discarding buffered
    /// blocks and prior history. The only way out of forked /
    /// resync-required states; also usable after a restart when the
    /// restored head no longer matches the network. Counters are
    /// cumulative and survive (resyncs/discards are counted, prior
    /// fork evidence is not erased).
    pub fn resync_from(
        &mut self,
        anchor: SlotObservation,
        reason: ResyncReason,
    ) -> Result<FollowEvent, FollowError> {
        self.validate_observation(&anchor)?;
        // Fail closed around finalized history: the anchor must be
        // at/after the effective finalized slot and must not
        // conflict with a retained finalized hash. Rejected resyncs
        // change nothing (pending/history/counters preserved).
        let effective_finalized = match (self.finalized_slot, anchor.finalized_slot) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if let Some(fin) = effective_finalized {
            if anchor.slot < fin {
                return Err(FollowError::ResyncAnchorBelowFinalized {
                    anchor_slot: anchor.slot,
                    finalized_slot: fin,
                });
            }
            if anchor.slot <= fin
                && let (Some(kept), Some(incoming)) = (
                    self.history.get(&anchor.slot).copied().flatten(),
                    anchor.blockhash,
                )
                && kept != incoming
            {
                return Err(FollowError::ResyncAnchorConflictsFinalized { slot: anchor.slot });
            }
            if anchor.slot <= fin && anchor.blockhash.is_none() {
                // Anchoring on finalized without a hash is the
                // caller's claim; counted unverified, never verified.
                self.counters.unverified_hash = self.counters.unverified_hash.saturating_add(1);
            }
        }
        let discarded = self.pending.len();
        let discarded_tx: u64 = self
            .pending
            .values()
            .fold(0u64, |acc, o| acc.saturating_add(o.tx_count));
        self.counters.tx_discarded_pending = self
            .counters
            .tx_discarded_pending
            .saturating_add(discarded_tx);
        self.counters.tx_observed = self.counters.tx_observed.saturating_add(anchor.tx_count);
        self.counters.tx_anchored = self.counters.tx_anchored.saturating_add(anchor.tx_count);
        self.counters.discarded_pending = self
            .counters
            .discarded_pending
            .saturating_add(discarded as u64);
        self.counters.resyncs = self.counters.resyncs.saturating_add(1);
        self.counters.anchored = self.counters.anchored.saturating_add(1);
        self.pending.clear();
        self.history.clear();
        self.note_finalized(anchor.finalized_slot);
        self.last_source = Some(anchor.source);
        self.mode = FollowMode::Active;
        self.set_head(&anchor);
        self.record_lag_sample();
        Ok(FollowEvent::ResyncCompleted {
            slot: anchor.slot,
            discarded_pending: discarded,
            reason,
        })
    }

    /// Snapshot for restart. Pending buffered blocks are NOT saved:
    /// after a restart they must be re-fetched, and the report's
    /// gap state will say so if they arrive out of order again.
    /// The snapshot's counters therefore count pending blocks/tx as
    /// discarded, so the tx partition invariant survives restart
    /// exactly (the live follower's own counters are unchanged).
    /// Forked/resync-required mode IS saved: a restart must not
    /// silently unfreeze a frozen head.
    pub fn snapshot(&self) -> FollowSnapshot {
        let mut counters = self.counters;
        counters.discarded_pending = counters
            .discarded_pending
            .saturating_add(self.pending.len() as u64);
        counters.tx_discarded_pending = counters.tx_discarded_pending.saturating_add(
            self.pending
                .values()
                .fold(0u64, |acc, o| acc.saturating_add(o.tx_count)),
        );
        FollowSnapshot {
            head_slot: self.head_slot,
            head_hash: self.head_hash,
            finalized_slot: self.finalized_slot,
            counters,
            history: self
                .history
                .iter()
                .map(|(&slot, &hash)| (slot, hash))
                .collect(),
            last_source: self.last_source,
            fork_slot: match self.mode {
                FollowMode::Forked { fork_slot } => Some(fork_slot),
                _ => None,
            },
            resync_reason: match self.mode {
                FollowMode::ResyncRequired { reason } => Some(reason),
                _ => None,
            },
            lag_samples: self.lag_samples.iter().copied().collect(),
        }
    }

    /// Restore a follower from a snapshot (restart/resync entry
    /// point). Forked/resync-required mode is restored as-is, so a
    /// restart cannot unfreeze a frozen head; only an explicit
    /// [`resync_from`](Self::resync_from) continues. Counter
    /// invariants (including the exact tx partition) are validated
    /// here too, so a hand-built or corrupted snapshot struct
    /// cannot restore a follower whose accounting is already
    /// broken.
    pub fn restore(config: FollowConfig, snapshot: FollowSnapshot) -> Result<Self, FollowError> {
        config.validate()?;
        snapshot.validate()?;
        if snapshot.history.len() > config.max_history {
            return Err(FollowError::SnapshotMalformed {
                what: "history exceeds configured max_history",
            });
        }
        let mode = match (snapshot.fork_slot, snapshot.resync_reason) {
            (Some(fork_slot), None) => FollowMode::Forked { fork_slot },
            (None, Some(reason)) => FollowMode::ResyncRequired { reason },
            _ if snapshot.head_slot.is_some() => FollowMode::Active,
            _ => FollowMode::AwaitingAnchor,
        };
        let mut follower = Self {
            config,
            mode,
            head_slot: snapshot.head_slot,
            head_hash: snapshot.head_hash,
            finalized_slot: snapshot.finalized_slot,
            history: snapshot.history.into_iter().collect(),
            pending: BTreeMap::new(),
            counters: snapshot.counters,
            last_source: snapshot.last_source,
            lag_samples: snapshot.lag_samples.into_iter().collect(),
        };
        // Keep the head entry present even if a hand-built snapshot
        // omitted it (validate() rejects hash disagreement).
        if let Some(head) = follower.head_slot {
            let hash = follower.head_hash;
            follower.history.entry(head).or_insert(hash);
        }
        Ok(follower)
    }
}

/// Restart snapshot: head, finalized slot, counters, retained
/// history, last source, fork/resync mode, lag samples. See
/// [`SlotFollower::snapshot`] for what is deliberately not saved
/// (the pending buffer, counted as discarded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowSnapshot {
    /// Head slot, if anchored.
    pub head_slot: Option<u64>,
    /// Head hash, if known.
    pub head_hash: Option<[u8; 32]>,
    /// Finalized slot, if known.
    pub finalized_slot: Option<u64>,
    /// Cumulative counters at snapshot time.
    pub counters: FollowCounters,
    /// Retained `(slot, hash)` history, slot-ascending.
    pub history: Vec<(u64, Option<[u8; 32]>)>,
    /// Last observation source (label survives restart).
    pub last_source: Option<FollowSource>,
    /// Fork slot if the follower was frozen on a fork.
    pub fork_slot: Option<u64>,
    /// Reason if the follower was resync-required.
    pub resync_reason: Option<ResyncReason>,
    /// Retained lag-behind-finalized samples, oldest first.
    pub lag_samples: Vec<u64>,
}

impl FollowSnapshot {
    fn validate(&self) -> Result<(), FollowError> {
        let bad = |what: &'static str| FollowError::SnapshotMalformed { what };
        for slot in [self.head_slot, self.finalized_slot].into_iter().flatten() {
            if slot > MAX_SLOT {
                return Err(FollowError::SlotTooLarge { slot });
            }
        }
        if self.head_slot.is_none() && self.head_hash.is_some() {
            return Err(bad("head hash without head slot"));
        }
        if self.fork_slot.is_some() && self.resync_reason.is_some() {
            return Err(bad("both fork and resync mode set"));
        }
        if (self.fork_slot.is_some() || self.resync_reason.is_some()) && self.head_slot.is_none() {
            return Err(bad("frozen mode without head"));
        }
        if self.fork_slot.is_some_and(|slot| slot > MAX_SLOT) {
            return Err(FollowError::SlotTooLarge {
                slot: self.fork_slot.unwrap_or(0),
            });
        }
        if self.lag_samples.len() > MAX_LAG_SAMPLES
            || self.lag_samples.iter().any(|&lag| lag > MAX_SLOT)
        {
            return Err(bad("lag samples out of bounds"));
        }
        if self.history.len() > MAX_FOLLOW_HISTORY {
            return Err(bad("history too large"));
        }
        let mut previous: Option<u64> = None;
        for &(slot, hash) in &self.history {
            if slot > MAX_SLOT {
                return Err(FollowError::SlotTooLarge { slot });
            }
            if previous.is_some_and(|p| slot <= p) {
                return Err(bad("history not strictly ascending"));
            }
            if let Some(head) = self.head_slot {
                if slot > head {
                    return Err(bad("history slot above head"));
                }
                if slot == head && hash != self.head_hash {
                    return Err(bad("history head hash disagrees with head hash"));
                }
            } else if !self.history.is_empty() {
                return Err(bad("history without head"));
            }
            previous = Some(slot);
        }
        // Counter invariants every snapshot produced by
        // `SlotFollower::snapshot` satisfies. A snapshot violating
        // them is corrupt or hand-forged; restoring it would break
        // the no-silent-drop accounting the counters exist for.
        let c = &self.counters;
        // Exact tx partition (pending tx is counted as discarded
        // in a snapshot, so no pending term appears here).
        let partitioned = [
            c.tx_anchored,
            c.tx_advanced,
            c.tx_duplicate_ignored,
            c.tx_stale_ignored,
            c.tx_ignored_until_resync,
            c.tx_discarded_pending,
            c.tx_not_adopted,
        ]
        .into_iter()
        .try_fold(0u64, u64::checked_add);
        if partitioned != Some(c.tx_observed) {
            return Err(bad("tx counters do not partition tx_observed"));
        }
        if c.finalized_conflicts > c.forks {
            return Err(bad("finalized conflicts exceed forks"));
        }
        // Each buffered block is drained, discarded, or consumed
        // as a duplicate/not-adopted fork on drain; the first two
        // together can never exceed how many were buffered.
        if c.gap_filled
            .checked_add(c.discarded_pending)
            .is_none_or(|consumed| consumed > c.buffered)
        {
            return Err(bad("gap-filled plus discarded exceeds buffered"));
        }
        match self.head_slot {
            Some(_) if c.anchored == 0 => {
                return Err(bad("head without any anchor"));
            }
            None if c.anchored != 0 || c.advanced != 0 => {
                return Err(bad("anchor/advance counters without head"));
            }
            _ => {}
        }
        // Lag samples exist only once both head and finalized are
        // known, and neither is ever forgotten afterwards.
        if !self.lag_samples.is_empty()
            && (self.head_slot.is_none() || self.finalized_slot.is_none())
        {
            return Err(bad("lag samples without head and finalized slot"));
        }
        Ok(())
    }

    /// Strict text form, one `key=value` per line:
    /// `shc-follow-snapshot 1` header, head/finalized/source/mode,
    /// every counter, `history=<slot>:<hex|none>` lines,
    /// `lag_sample=` lines, and a final
    /// `checksum=<16 hex>` trailer (FNV-1a 64 over every preceding
    /// byte). The trailer makes torn/truncated writes detectable;
    /// it is corruption detection, not authentication: see section
    /// docs.
    pub fn to_text(&self) -> String {
        let mut out = String::from("shc-follow-snapshot 1\n");
        out.push_str(&format!(
            "head_slot={}\n",
            self.head_slot.map_or("none".into(), |v| v.to_string())
        ));
        out.push_str(&format!(
            "head_hash={}\n",
            self.head_hash.map_or("none".into(), |h| hex32(&h))
        ));
        out.push_str(&format!(
            "finalized_slot={}\n",
            self.finalized_slot.map_or("none".into(), |v| v.to_string())
        ));
        out.push_str(&format!(
            "last_source={}\n",
            self.last_source.map_or("none", |s| s.as_token())
        ));
        out.push_str(&format!(
            "fork_slot={}\n",
            self.fork_slot.map_or("none".into(), |v| v.to_string())
        ));
        out.push_str(&format!(
            "resync_reason={}\n",
            self.resync_reason.map_or("none", |r| r.as_token())
        ));
        let c = &self.counters;
        for (key, value) in [
            ("observed", c.observed),
            ("anchored", c.anchored),
            ("advanced", c.advanced),
            ("duplicates", c.duplicates),
            ("stale", c.stale),
            ("buffered", c.buffered),
            ("gap_filled", c.gap_filled),
            ("skipped_slots", c.skipped_slots),
            ("forks", c.forks),
            ("finalized_conflicts", c.finalized_conflicts),
            ("resyncs", c.resyncs),
            ("ignored_until_resync", c.ignored_until_resync),
            ("unverified_hash", c.unverified_hash),
            ("unverified_parent", c.unverified_parent),
            ("discarded_pending", c.discarded_pending),
            ("tx_observed", c.tx_observed),
            ("tx_anchored", c.tx_anchored),
            ("tx_advanced", c.tx_advanced),
            ("tx_duplicate_ignored", c.tx_duplicate_ignored),
            ("tx_stale_ignored", c.tx_stale_ignored),
            ("tx_ignored_until_resync", c.tx_ignored_until_resync),
            ("tx_discarded_pending", c.tx_discarded_pending),
            ("tx_not_adopted", c.tx_not_adopted),
            ("lag_samples_evicted", c.lag_samples_evicted),
        ] {
            out.push_str(&format!("counter.{key}={value}\n"));
        }
        for &(slot, hash) in &self.history {
            out.push_str(&format!(
                "history={slot}:{}\n",
                hash.map_or("none".into(), |h| hex32(&h))
            ));
        }
        for lag in &self.lag_samples {
            out.push_str(&format!("lag_sample={lag}\n"));
        }
        let checksum = snapshot_checksum(out.as_bytes());
        out.push_str(&format!("checksum={checksum:016x}\n"));
        out
    }

    /// Parse [`to_text`](Self::to_text) output. Bounded, strict:
    /// unknown/duplicate/missing keys, bad numbers/hashes,
    /// inconsistent head/history/counters, a missing or mismatched
    /// checksum trailer, and any truncation are all rejected;
    /// nothing is guessed and no partial state is restored. This
    /// is the crash-safe load path: a snapshot torn by a crash
    /// mid-write fails here instead of unfreezing a forked head or
    /// resetting counters (which would double-apply on re-feed).
    pub fn from_text(text: &str) -> Result<Self, FollowError> {
        if text.len() > MAX_SNAPSHOT_TEXT_BYTES {
            return Err(FollowError::SnapshotTooLarge);
        }
        let bad = |what: &'static str| FollowError::SnapshotMalformed { what };
        // Checksum trailer must be the final line, newline
        // terminated, covering every preceding byte. Anything
        // appended after it, or a write torn before it, rejects.
        let trimmed = text
            .strip_suffix('\n')
            .ok_or(bad("missing final newline (truncated?)"))?;
        let (_, trailer) = trimmed
            .rsplit_once('\n')
            .ok_or(bad("missing checksum trailer"))?;
        let claimed = trailer
            .strip_prefix("checksum=")
            .ok_or(bad("missing checksum trailer"))?;
        if claimed.len() != 16 || !claimed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad("bad checksum trailer"));
        }
        let claimed = u64::from_str_radix(claimed, 16).map_err(|_| bad("bad checksum trailer"))?;
        let body = &text[..trimmed.len() - trailer.len()];
        if snapshot_checksum(body.as_bytes()) != claimed {
            return Err(bad("checksum mismatch (torn or corrupted snapshot)"));
        }
        let mut lines = body.lines();
        if lines.next() != Some("shc-follow-snapshot 1") {
            return Err(bad("missing snapshot header"));
        }
        let mut snap = FollowSnapshot {
            head_slot: None,
            head_hash: None,
            finalized_slot: None,
            counters: FollowCounters::default(),
            history: Vec::new(),
            last_source: None,
            fork_slot: None,
            resync_reason: None,
            lag_samples: Vec::new(),
        };
        let mut seen: Vec<&str> = Vec::new();
        for line in lines {
            if line.is_empty() {
                return Err(bad("blank line"));
            }
            let (key, value) = line.split_once('=').ok_or(bad("line without ="))?;
            if key != "history" && key != "lag_sample" {
                if seen.contains(&key) {
                    return Err(bad("duplicate key"));
                }
                seen.push(key);
            }
            match key {
                "head_slot" => snap.head_slot = parse_opt_u64(value)?,
                "head_hash" => snap.head_hash = parse_opt_hash(value)?,
                "finalized_slot" => snap.finalized_slot = parse_opt_u64(value)?,
                "last_source" => {
                    snap.last_source = match value {
                        "none" => None,
                        "saved-bundle" => Some(FollowSource::SavedBundle),
                        "recorded-rpc" => Some(FollowSource::RecordedRpc),
                        "simulated" => Some(FollowSource::Simulated),
                        "live-rpc-read-only" => Some(FollowSource::LiveRpcReadOnly),
                        _ => return Err(bad("unknown last_source")),
                    }
                }
                "fork_slot" => snap.fork_slot = parse_opt_u64(value)?,
                "resync_reason" => {
                    snap.resync_reason = if value == "none" {
                        None
                    } else {
                        Some(ResyncReason::from_token(value).ok_or(bad("unknown resync_reason"))?)
                    }
                }
                "lag_sample" => {
                    if snap.lag_samples.len() >= MAX_LAG_SAMPLES {
                        return Err(bad("lag samples too many"));
                    }
                    snap.lag_samples.push(parse_u64_snapshot(value)?);
                }
                "history" => {
                    if snap.history.len() >= MAX_FOLLOW_HISTORY {
                        return Err(bad("history too large"));
                    }
                    let (slot, hash) = value.split_once(':').ok_or(bad("bad history line"))?;
                    snap.history
                        .push((parse_u64_snapshot(slot)?, parse_opt_hash(hash)?));
                }
                _ => {
                    let Some(counter) = key.strip_prefix("counter.") else {
                        return Err(bad("unknown key"));
                    };
                    let value = parse_u64_snapshot(value)?;
                    let c = &mut snap.counters;
                    match counter {
                        "observed" => c.observed = value,
                        "anchored" => c.anchored = value,
                        "advanced" => c.advanced = value,
                        "duplicates" => c.duplicates = value,
                        "stale" => c.stale = value,
                        "buffered" => c.buffered = value,
                        "gap_filled" => c.gap_filled = value,
                        "skipped_slots" => c.skipped_slots = value,
                        "forks" => c.forks = value,
                        "finalized_conflicts" => c.finalized_conflicts = value,
                        "resyncs" => c.resyncs = value,
                        "ignored_until_resync" => c.ignored_until_resync = value,
                        "unverified_hash" => c.unverified_hash = value,
                        "unverified_parent" => c.unverified_parent = value,
                        "discarded_pending" => c.discarded_pending = value,
                        "tx_observed" => c.tx_observed = value,
                        "tx_anchored" => c.tx_anchored = value,
                        "tx_advanced" => c.tx_advanced = value,
                        "tx_duplicate_ignored" => c.tx_duplicate_ignored = value,
                        "tx_stale_ignored" => c.tx_stale_ignored = value,
                        "tx_ignored_until_resync" => c.tx_ignored_until_resync = value,
                        "tx_discarded_pending" => c.tx_discarded_pending = value,
                        "tx_not_adopted" => c.tx_not_adopted = value,
                        "lag_samples_evicted" => c.lag_samples_evicted = value,
                        _ => return Err(bad("unknown counter")),
                    }
                }
            }
        }
        // Every key `to_text` emits is required. Defaulting a
        // missing mode/counter key to none/zero is exactly how a
        // torn write would unfreeze a head or reset accounting.
        for required in [
            "head_slot",
            "head_hash",
            "finalized_slot",
            "last_source",
            "fork_slot",
            "resync_reason",
            "counter.observed",
            "counter.anchored",
            "counter.advanced",
            "counter.duplicates",
            "counter.stale",
            "counter.buffered",
            "counter.gap_filled",
            "counter.skipped_slots",
            "counter.forks",
            "counter.finalized_conflicts",
            "counter.resyncs",
            "counter.ignored_until_resync",
            "counter.unverified_hash",
            "counter.unverified_parent",
            "counter.discarded_pending",
            "counter.tx_observed",
            "counter.tx_anchored",
            "counter.tx_advanced",
            "counter.tx_duplicate_ignored",
            "counter.tx_stale_ignored",
            "counter.tx_ignored_until_resync",
            "counter.tx_discarded_pending",
            "counter.tx_not_adopted",
            "counter.lag_samples_evicted",
        ] {
            if !seen.contains(&required) {
                return Err(bad("missing required key"));
            }
        }
        if let Some(head) = snap.head_slot
            && !snap.history.iter().any(|&(slot, _)| slot == head)
        {
            return Err(bad("history missing head entry"));
        }
        snap.validate()?;
        Ok(snap)
    }
}

/// FNV-1a 64-bit checksum for snapshot corruption/torn-write
/// detection. Deliberately not cryptographic: it proves the bytes
/// are the bytes `to_text` emitted (up to checksum collision), not
/// who wrote them. No custom cryptography is introduced.
fn snapshot_checksum(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn hex32(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in hash {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn parse_u64_snapshot(raw: &str) -> Result<u64, FollowError> {
    if raw.is_empty() || raw.len() > 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FollowError::SnapshotMalformed {
            what: "bad unsigned integer",
        });
    }
    raw.parse::<u64>()
        .map_err(|_| FollowError::SnapshotMalformed {
            what: "unsigned integer out of range",
        })
}

fn parse_opt_u64(raw: &str) -> Result<Option<u64>, FollowError> {
    if raw == "none" {
        Ok(None)
    } else {
        Ok(Some(parse_u64_snapshot(raw)?))
    }
}

fn parse_opt_hash(raw: &str) -> Result<Option<[u8; 32]>, FollowError> {
    if raw == "none" {
        return Ok(None);
    }
    if raw.len() != 64 {
        return Err(FollowError::SnapshotMalformed {
            what: "hash must be 64 hex chars or none",
        });
    }
    let mut hash = [0u8; 32];
    for (i, pair) in raw.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).map_err(|_| FollowError::SnapshotMalformed {
            what: "hash not hex",
        })?;
        hash[i] = u8::from_str_radix(text, 16).map_err(|_| FollowError::SnapshotMalformed {
            what: "hash not hex",
        })?;
    }
    Ok(Some(hash))
}
