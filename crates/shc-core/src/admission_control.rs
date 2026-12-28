//! Deterministic DoS admission control: who may enter the queue, at what
//! cost, and in what order they leave it.
//!
//! Self-contained and std-only; this module imports no crate types,
//! so it can be verified standalone with
//! `rustc --edition=2024 --test admission_control.rs`. Wiring
//! `pipeline::Pipeline::process_batch_admitted`
//! charges each transaction here before sanitize, on actual wire
//! bytes + declared signature count + a CU estimate floored at any
//! explicitly declared compute-unit limit, `Unknown` class, and
//! dequeues immediately for synchronous processing. Plain
//! `process_batch` does not consult a controller (only its
//! ingress bound applies).
//!
//! # Model
//!
//! Admission is charged, never free, and every bound is a hard cap:
//!
//! 1. **Cost-based charging.** Each request pays
//!    `base + bytes*per_byte + signatures*per_signature + cu*per_cu`
//!    (all weights in milli-tokens, integer arithmetic only), and a
//!    `FeePaying` request pays [`PRIORITY_COST_MULTIPLIER`] times
//!    that. A large, many-signature, compute-heavy request therefore
//!    consumes strictly more budget than a small transfer; there is
//!    no flat per-request price an attacker can exploit by
//!    maximising size or CU per slot, and claiming the priority
//!    class is never free: a forged fee-paying pass buys queue
//!    position with at least double the rate budget, halving the
//!    forger's sustained priority-lane throughput.
//! 2. **Token buckets, per-source and global.** The request's cost is
//!    deducted from both its source bucket and the global bucket, or
//!    from neither (rejection never charges). Buckets start full, so a
//!    burst up to capacity is admitted and everything past it is
//!    rejected until refill. The global bucket is the Sybil backstop:
//!    minting fresh source ids cannot exceed the global rate.
//! 3. **Bounded queue.** Admitted entries wait in a queue capped by
//!    both entry count and total declared bytes, whichever binds first.
//!    Only metadata is stored; the caller owns the payload and must
//!    declare its true byte length (this module cannot verify it).
//! 4. **Priority classes with a starvation guard.** `FeePaying`
//!    requests are served before `Unknown` ones, but after
//!    `max_consecutive_priority` consecutive fee-paying dequeues the
//!    next dequeue is an unknown entry if one is waiting. With the
//!    default of 4, unknown traffic is guaranteed at least 1 in 5
//!    dequeues whenever both classes are backlogged. Admission has the
//!    matching guard: fee-paying entries may not consume the last
//!    `unknown_reserve_count` slots or `unknown_reserve_bytes` bytes,
//!    so a fee-paying flood cannot fill the queue so completely that
//!    unknown traffic can never enter.
//! 5. **Per-source queue share.** No single source may hold more
//!    than `max_queue_count - unknown_reserve_count` queued entries
//!    or `max_queue_bytes - unknown_reserve_bytes` queued bytes
//!    (the byte share is floored at `max_request_bytes`, so a
//!    maximum-size request always fits an empty queue). The reserve
//!    is therefore guaranteed against one monopolising source of
//!    either class, not only against the fee-paying class in
//!    aggregate: a single unknown-class flood cannot fill the last
//!    slots and lock every other source out. The share is tracked
//!    per queued entry, independently of the token bucket, so
//!    pruning and later re-inserting a source's bucket does not
//!    reset the share its still-queued entries occupy.
//! 6. **Bounded source table.** At most `max_tracked_sources` source
//!    buckets exist. A new source arriving at a full table first
//!    triggers pruning of buckets that have refilled to full (a full
//!    bucket is indistinguishable from a brand-new source, so pruning
//!    it grants no extra budget); if the table is still full the new
//!    source is rejected rather than evicting an active bucket, which
//!    would hand the evicted source a fresh burst allowance.
//! 7. **Uncharged paths do no linear work.** Rejections and cancels
//!    are never charged, so a forged source id or sequence number
//!    must not be able to buy linear controller work for free:
//!    queues are keyed by sequence number (`cancel`/`pop_next` are
//!    `O(log queue)`, including for a forged/missing sequence), and
//!    once a full rotation of prune scans has proved no bucket in
//!    the source table can be full before a known time, further
//!    new-source attempts are rejected in `O(1)` until that time
//!    instead of rescanning the table per forged source id. The
//!    negative prune cache changes no decision: it only skips a
//!    scan whose outcome (nothing prunable) is already proved, and
//!    any source-table membership change invalidates it.
//!
//! # Determinism
//!
//! Time is an explicit caller-supplied `now_ms` on every call; there is
//! no wall clock, randomness, floating point, or hash-map iteration in
//! the logic (sources live in a `BTreeMap`). The same call sequence
//! always produces the same decisions, sequence numbers, and metrics.
//! A `now_ms` earlier than a previously seen one is a clock regression:
//! elapsed time is clamped to zero (no refill, no negative wait), the
//! stored timestamps never move backwards, and the regression is
//! counted in metrics.
//!
//! Refill is exact integer arithmetic in milli-tokens: a bucket
//! refilling at `R` tokens/second gains exactly `R` milli-tokens per
//! elapsed millisecond, capped at capacity. No fractional token is
//! ever rounded away or invented.
//!
//! # Honest limits
//!
//! - This is admission control, not authentication or fee collection.
//!   The caller decides which class a request belongs to; putting a
//!   request in `FeePaying` here does not prove any fee was paid.
//!   The priority surcharge prices a forged pass in rate budget; it
//!   does not turn the claim into evidence. Callers with real fee
//!   evidence should still gate the class on it.
//! - `SourceId` is an opaque caller-assigned `u64` (e.g. a truncated
//!   hash of a pubkey or peer id). Collisions merge two senders into
//!   one bucket; the global bucket bounds the damage either way.
//! - Declared `bytes`, `signatures`, and `cu_estimate` are trusted
//!   inputs. Under-declaring is a caller bug this module cannot detect;
//!   charge on verified values where possible.
//! - Token buckets bound sustained rate and burst, not total work over
//!   unbounded time, and say nothing about execution cost beyond the
//!   CU estimate charged.
//! - Defaults are starting hypotheses for measurement, not tuned
//!   production values.
//! - Queue entries do not expire by themselves unless the caller
//!   sets a TTL ([`AdmissionController::set_queue_ttl_ms`])
//!   or calls `expire_older_than`; with a TTL set,
//!   expired entries are dropped inside `admit`/`pop_next` and
//!   never served, so a caller that forgets to expire cannot pin
//!   the queue forever. Declared class/cost/source remain caller
//!   assertions (priced, not verified) — derive them from parsed,
//!   signature-verified transactions at the call site.
//! - `now_ms` must be the caller's own monotonic clock, never a
//!   peer-supplied value. Defence in depth against a buggy caller:
//!   invalid/oversized/never-admissible requests do not move the
//!   clock at all, a rejection never commits a bucket refill (so a
//!   future-dated rejected request cannot poison refill timestamps
//!   or prune state), and one call may advance effective time by at
//!   most [`MAX_CLOCK_ADVANCE_MS`] past the last observed time.
//!   Repeated future-dated valid calls still advance effective time
//!   one step per call, so this bounds, but does not eliminate,
//!   damage from a caller that feeds attacker-controlled time.

use std::collections::BTreeMap;

/// Former prune cooldown (no longer gates pruning;
/// retained for API compatibility). Pruning is bounded by
/// [`PRUNE_SCAN_LIMIT`] work per attempt instead.
pub const PRUNE_COOLDOWN_MS: u64 = 1_000;

/// Hard configuration ceilings (memory/DoS bounds). A configuration
/// above any ceiling is rejected, however the operator asks: queue
/// entries and source buckets are heap state an attacker can force
/// the controller to allocate up to the configured caps.
pub const MAX_QUEUE_COUNT: usize = 1_000_000;
/// See [`MAX_QUEUE_COUNT`]. Declared bytes bound caller payload
/// memory queued behind admission.
pub const MAX_QUEUE_BYTES: u64 = 1 << 30;
/// See [`MAX_QUEUE_COUNT`].
pub const MAX_TRACKED_SOURCES: usize = 1_000_000;
/// Largest starvation-guard threshold; larger values would let
/// fee-paying traffic starve unknown traffic for practical purposes.
pub const MAX_CONSECUTIVE_PRIORITY: u32 = 10_000;
/// Largest single request, in declared bytes, a configuration may
/// allow. Without a ceiling of its own, `max_request_bytes` was
/// bounded only by the queue byte cap, so one configuration could
/// declare a 1 GiB single request admissible — caller payload
/// memory no transaction-shaped admission should ever queue. The
/// v1 transaction maximum is 4,096 bytes; 1 MiB is generous
/// headroom, not a tuning value.
pub const MAX_REQUEST_BYTES: u32 = 1 << 20;
/// Largest `now_ms` accepted as the *first* clock baseline
/// (9999-12-31 in epoch milliseconds; monotonic clocks are far
/// below it). The first valid call establishes the baseline
/// unclamped so epoch-millisecond callers work, which made a
/// first call dated `u64::MAX` a permanent clock poison: every
/// real timestamp after it clamps to the baseline and no bucket
/// ever refills in effective time. Later absurd timestamps are
/// already bounded by [`MAX_CLOCK_ADVANCE_MS`] per call.
pub const MAX_INITIAL_NOW_MS: u64 = 253_402_300_799_999;
/// Largest signature count charged per request. The pipeline clamps
/// declared counts to 32 and v1 allows at most 12; 64 is generous
/// headroom, and anything above it is malformed, not merely costly.
pub const MAX_SIGNATURES_PER_REQUEST: u32 = 64;
/// Largest CU estimate charged per request (the Solana per-transaction
/// compute cap). Larger estimates are malformed, not merely costly.
pub const MAX_CU_ESTIMATE: u64 = 1_400_000;
/// Most one call may advance effective time past the last observed
/// time. Bounds a single future-dated call's refill/prune effect.
pub const MAX_CLOCK_ADVANCE_MS: u64 = 86_400_000;
/// Most source buckets one prune scan examines. The scan cursor
/// rotates through the table, so a full table cannot force an
/// O(`max_tracked_sources`) scan per attempt, at the price of
/// possibly rejecting a new source while a prunable bucket sits
/// beyond this scan's window (a later scan reaches it). Once a
/// full rotation proves nothing can be full yet, the negative
/// prune cache rejects further attempts without scanning at all
/// until the earliest bucket can be full.
pub const PRUNE_SCAN_LIMIT: usize = 8_192;
/// A `FeePaying` request is charged this multiple of its
/// size/signature/CU cost. Priority is priced, never free, so a
/// forged fee-paying claim at least halves the claimant's sustained
/// throughput in the priority lane compared with honest unknown
/// traffic of the same shape.
pub const PRIORITY_COST_MULTIPLIER: u64 = 2;
/// Most expired queue entries one `admit` call will plan to drop
/// under a queue TTL (see
/// [`AdmissionController::set_queue_ttl_ms`]). Bounds the scan a
/// rejected request can buy; further expired entries are dropped
/// by later calls, and `pop_next` drops every expired front entry
/// (each entry expires once, so that work is amortized).
pub const QUEUE_TTL_SCAN_LIMIT: usize = 8_192;

/// Opaque caller-assigned source identity (peer, pubkey hash, ...).
pub type SourceId = u64;

/// Milli-tokens per token. All internal balances and costs are
/// milli-tokens so refill over milliseconds is exact.
pub const MILLI_PER_TOKEN: u64 = 1_000;

/// Which priority class a request belongs to, as classified by the
/// caller. This module does not verify that a fee was actually
/// paid, so `FeePaying` is priced instead of trusted: it is charged
/// [`PRIORITY_COST_MULTIPLIER`] times the unknown-class cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PriorityClass {
    /// Caller asserts this request pays a (priority) fee. Served
    /// first (starvation guard aside) and charged the priority
    /// surcharge whether or not the assertion is true.
    FeePaying,
    /// No fee evidence: new, anonymous, or unclassified traffic.
    Unknown,
}

/// Token-bucket parameters: burst capacity and sustained refill rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketConfig {
    /// Maximum burst, in tokens. A fresh bucket starts full.
    pub capacity_tokens: u64,
    /// Sustained refill, in tokens per second. Zero means the bucket
    /// never refills once drained.
    pub refill_tokens_per_sec: u64,
}

/// Cost weights, in milli-tokens per unit. Cost of an unknown-class
/// request is `base_milli + bytes*per_byte_milli +
/// signatures*per_signature_milli + cu_estimate*per_cu_milli`; a
/// fee-paying request pays [`PRIORITY_COST_MULTIPLIER`] times that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CostWeights {
    /// Flat charge per request; must be non-zero so nothing is free.
    pub base_milli: u64,
    /// Charge per declared payload byte.
    pub per_byte_milli: u64,
    /// Charge per signature (signature verification is real work).
    pub per_signature_milli: u64,
    /// Charge per estimated compute unit.
    pub per_cu_milli: u64,
}

impl Default for CostWeights {
    /// Hypothesis weights: a 1,232-byte, 1-signature, 200,000-CU
    /// transaction costs 1 + 12.32 + 5 + 200 = 218.32 tokens, so CU
    /// dominates, bytes and signatures are visible, and nothing is
    /// free. Tune from measurement, not from this comment.
    fn default() -> Self {
        Self {
            base_milli: 1_000,
            per_byte_milli: 10,
            per_signature_milli: 5_000,
            per_cu_milli: 1,
        }
    }
}

/// Full admission-control configuration. Validated by
/// [`AdmissionController::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionConfig {
    /// Per-source bucket (burst + sustained rate for one sender).
    pub per_source: BucketConfig,
    /// Global bucket across all sources (the Sybil backstop).
    pub global: BucketConfig,
    /// Cost weights applied to every request.
    pub weights: CostWeights,
    /// Hard cap on queued entries (both classes combined).
    pub max_queue_count: usize,
    /// Hard cap on total declared queued bytes.
    pub max_queue_bytes: u64,
    /// Largest single request, in declared bytes (at most
    /// [`MAX_REQUEST_BYTES`]). Requests above this are rejected as
    /// oversized, never queued.
    pub max_request_bytes: u32,
    /// Hard cap on simultaneously tracked source buckets.
    pub max_tracked_sources: usize,
    /// Queue slots fee-paying entries may not use, reserved so
    /// unknown traffic can enter. Must be `< max_queue_count`.
    pub unknown_reserve_count: usize,
    /// Queue bytes fee-paying entries may not use, reserved for
    /// unknown traffic. Must be `< max_queue_bytes`. Honest bound:
    /// the reserve guarantees room for unknown requests up to this
    /// many bytes in aggregate; an unknown request larger than the
    /// reserve can still be byte-rejected when fee-paying entries
    /// fill everything outside it. Size the reserve at or above
    /// `max_request_bytes` if a maximum-size unknown request must
    /// always fit.
    pub unknown_reserve_bytes: u64,
    /// Starvation guard: after this many consecutive fee-paying
    /// dequeues, an unknown entry is served next if one is waiting.
    /// `0` means unknown entries always go first when both classes
    /// are backlogged.
    pub max_consecutive_priority: u32,
}

impl Default for AdmissionConfig {
    /// Starting hypothesis, sized so the numbers are easy to reason
    /// about: per-source 10,000-token burst refilling 5,000/s admits
    /// roughly 23 sustained 218-token transactions per second per
    /// source; the global 1,000,000 / 500,000-per-second bucket caps
    /// the whole system near 2,300 such transactions per second
    /// regardless of source count. Queue holds 10,000 entries or
    /// 16 MiB of declared bytes. Not production-tuned.
    fn default() -> Self {
        Self {
            per_source: BucketConfig {
                capacity_tokens: 10_000,
                refill_tokens_per_sec: 5_000,
            },
            global: BucketConfig {
                capacity_tokens: 1_000_000,
                refill_tokens_per_sec: 500_000,
            },
            weights: CostWeights::default(),
            max_queue_count: 10_000,
            max_queue_bytes: 16 * 1024 * 1024,
            // v1 maximum (wire_v1::MAX_V1_TRANSACTION_BYTES); the
            // legacy 1,232 default would reject every large v1 tx
            max_request_bytes: 4_096,
            max_tracked_sources: 100_000,
            unknown_reserve_count: 1_000,
            unknown_reserve_bytes: 1024 * 1024,
            max_consecutive_priority: 4,
        }
    }
}

/// Why a configuration was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// A bucket capacity was zero.
    ZeroBucketCapacity,
    /// A bucket capacity overflows milli-token representation.
    BucketCapacityOverflow,
    /// `base_milli` was zero: admission must never be free.
    ZeroBaseCost,
    /// Queue count or byte cap was zero.
    ZeroQueueCap,
    /// `max_request_bytes` was zero or exceeds the queue byte cap
    /// (such a request could never be admitted).
    InvalidMaxRequestBytes,
    /// `max_tracked_sources` was zero.
    ZeroSourceTable,
    /// Unknown reserve meets or exceeds the whole queue, which would
    /// silently disable the fee-paying class.
    ReserveTooLarge,
    /// A cost weight was zero: that dimension (bytes, signatures, or
    /// CU) would be free for an attacker to maximise.
    ZeroCostWeight,
    /// Unknown reserve was zero in count or bytes: the anti-starvation
    /// reserve must exist, not merely be configured away.
    InvalidReserve,
    /// A cap exceeds its hard ceiling ([`MAX_QUEUE_COUNT`],
    /// [`MAX_QUEUE_BYTES`], [`MAX_TRACKED_SOURCES`],
    /// [`MAX_CONSECUTIVE_PRIORITY`], or [`MAX_REQUEST_BYTES`]).
    ConfigTooLarge,
}

/// One admission request. Declared sizes are trusted caller inputs;
/// see the module-level limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionRequest {
    /// Sender identity for the per-source bucket.
    pub source: SourceId,
    /// Caller-assigned priority class.
    pub class: PriorityClass,
    /// Declared payload size in bytes; must be non-zero and
    /// `<= max_request_bytes`.
    pub bytes: u32,
    /// Number of signatures to verify; must be non-zero.
    pub signatures: u32,
    /// Estimated compute units. May be zero; the base, byte, and
    /// signature charges still apply.
    pub cu_estimate: u64,
    /// Caller payload handle echoed back on dequeue. This module
    /// stores metadata only, never the payload itself.
    pub payload_id: u64,
}

/// Why a request was rejected. Rejection never charges any bucket and
/// never enqueues anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionReason {
    /// Zero bytes or zero signatures.
    InvalidRequest,
    /// Declared bytes exceed `max_request_bytes`.
    OversizedRequest,
    /// Cost computation overflowed `u64` milli-tokens.
    CostOverflow,
    /// Cost exceeds a bucket's total capacity: this request can never
    /// be admitted under this configuration, no matter how long the
    /// sender waits. Distinct from rate limiting on purpose.
    CostExceedsCapacity,
    /// Per-source bucket lacks the tokens right now.
    SourceRateLimited {
        /// Exact milliseconds until the source bucket refills enough,
        /// or `None` if it never refills.
        retry_after_ms: Option<u64>,
    },
    /// Global bucket lacks the tokens right now.
    GlobalRateLimited {
        /// Exact milliseconds until the global bucket refills enough,
        /// or `None` if it never refills.
        retry_after_ms: Option<u64>,
    },
    /// Queue entry-count cap reached: the class cap (for fee-paying
    /// requests, the unknown reserve counts as reached) or this
    /// source's own queued-entry share.
    QueueFullCount,
    /// Queue declared-byte cap reached, likewise class- or
    /// per-source-share-aware.
    QueueFullBytes,
    /// New source, source table full, and no full bucket to prune.
    SourceTableFull,
    /// Sequence-number space exhausted. Practically unreachable;
    /// present so admission fails closed instead of wrapping.
    SequenceExhausted,
}

/// Outcome of [`AdmissionController::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// Charged and queued.
    Admitted {
        /// Monotonic sequence number, unique per controller.
        seq: u64,
        /// Exact milli-tokens charged to each bucket.
        cost_milli: u64,
        /// Queue entry count after this admission.
        queue_count: usize,
        /// Queue declared bytes after this admission.
        queue_bytes: u64,
    },
    /// Not charged, not queued.
    Rejected(RejectionReason),
}

/// Metadata for one queued entry, returned on dequeue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedEntry {
    /// Sequence number assigned at admission.
    pub seq: u64,
    /// Caller payload handle from the request.
    pub payload_id: u64,
    /// Source that sent it.
    pub source: SourceId,
    /// Priority class it was admitted under.
    pub class: PriorityClass,
    /// Declared bytes charged against the queue byte cap.
    pub bytes: u32,
    /// Milli-tokens charged at admission (not refunded on dequeue,
    /// cancel, or expiry).
    pub cost_milli: u64,
    /// Caller time at admission.
    pub enqueued_ms: u64,
}

/// Counters. All saturate rather than wrap; a saturated counter is a
/// measurement ceiling, never a control input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmissionMetrics {
    /// Total admitted.
    pub admitted_total: u64,
    /// Admitted fee-paying.
    pub admitted_fee_paying: u64,
    /// Admitted unknown.
    pub admitted_unknown: u64,
    /// Total rejected.
    pub rejected_total: u64,
    /// Rejected: invalid request.
    pub rejected_invalid: u64,
    /// Rejected: oversized request.
    pub rejected_oversized: u64,
    /// Rejected: cost overflow.
    pub rejected_cost_overflow: u64,
    /// Rejected: cost exceeds bucket capacity.
    pub rejected_cost_exceeds_capacity: u64,
    /// Rejected: per-source rate limit.
    pub rejected_source_rate_limited: u64,
    /// Rejected: global rate limit.
    pub rejected_global_rate_limited: u64,
    /// Rejected: queue count cap.
    pub rejected_queue_full_count: u64,
    /// Rejected: queue byte cap.
    pub rejected_queue_full_bytes: u64,
    /// Rejected: source table full.
    pub rejected_source_table_full: u64,
    /// Rejected: sequence space exhausted.
    pub rejected_sequence_exhausted: u64,
    /// Total dequeued via `pop_next`.
    pub dequeued_total: u64,
    /// Dequeued fee-paying.
    pub dequeued_fee_paying: u64,
    /// Dequeued unknown.
    pub dequeued_unknown: u64,
    /// Removed via `cancel`.
    pub cancelled_total: u64,
    /// Removed via `expire_older_than`.
    pub expired_total: u64,
    /// Full source buckets pruned to make room for new sources.
    pub source_buckets_pruned: u64,
    /// Prune scans actually run (a new-source attempt served by
    /// the negative prune cache runs none).
    pub prune_scans_total: u64,
    /// Source buckets examined by prune scans. Bounded per scan by
    /// [`PRUNE_SCAN_LIMIT`]; repeated forged new-source attempts
    /// against a table with nothing prunable add nothing here once
    /// one full rotation has proved it.
    pub prune_entries_scanned_total: u64,
    /// Calls whose `now_ms` went backwards versus a previous call.
    pub clock_regressions: u64,
    /// Sum of milli-tokens charged (per bucket; each admission
    /// charges this amount to both buckets).
    pub charged_milli_total: u64,
    /// Largest queue entry count ever reached.
    pub peak_queue_count: usize,
    /// Largest queue declared bytes ever reached.
    pub peak_queue_bytes: u64,
    /// Sum of dequeue waits (`now_ms - enqueued_ms`, clamped at 0).
    pub total_wait_ms: u64,
    /// Largest single dequeue wait.
    pub max_wait_ms: u64,
}

/// One token bucket, in milli-tokens.
#[derive(Clone, Copy, Debug)]
struct TokenBucket {
    capacity_milli: u64,
    refill_tokens_per_sec: u64,
    available_milli: u64,
    last_refill_ms: u64,
}

impl TokenBucket {
    fn new_full(config: BucketConfig, now_ms: u64) -> Self {
        // Capacity overflow is rejected at config validation.
        let capacity_milli = config.capacity_tokens * MILLI_PER_TOKEN;
        Self {
            capacity_milli,
            refill_tokens_per_sec: config.refill_tokens_per_sec,
            available_milli: capacity_milli,
            last_refill_ms: now_ms,
        }
    }

    /// Balance at `now_ms` without mutating. Exact: refill adds
    /// `refill_tokens_per_sec` milli-tokens per elapsed millisecond.
    fn available_at(&self, now_ms: u64) -> u64 {
        if now_ms <= self.last_refill_ms
            || self.refill_tokens_per_sec == 0
            || self.available_milli >= self.capacity_milli
        {
            return self.available_milli;
        }
        let elapsed_ms = now_ms - self.last_refill_ms;
        let needed_milli = self.capacity_milli - self.available_milli;
        // Milliseconds to refill completely. If elapsed reaches it,
        // the bucket is exactly full; below it, elapsed*rate is
        // strictly less than needed, so no overflow past capacity.
        let ms_to_full = needed_milli.div_ceil(self.refill_tokens_per_sec);
        if elapsed_ms >= ms_to_full {
            self.capacity_milli
        } else {
            let gained = (elapsed_ms as u128) * (self.refill_tokens_per_sec as u128);
            // gained < needed_milli <= u64::MAX by the branch above.
            self.available_milli + gained as u64
        }
    }

    /// Exact wait until `cost_milli` is affordable from a peeked
    /// `available_milli` balance (see `available_at`).
    fn retry_after_ms(&self, available_milli: u64, cost_milli: u64) -> Option<u64> {
        if available_milli >= cost_milli {
            return Some(0);
        }
        if self.refill_tokens_per_sec == 0 {
            return None;
        }
        let deficit_milli = cost_milli - available_milli;
        // Milli-tokens of deficit / milli-tokens gained per ms.
        Some(deficit_milli.div_ceil(self.refill_tokens_per_sec))
    }

    /// Earliest time this bucket is full, assuming no further
    /// charges. Draining the bucket later can only push this time
    /// later, never earlier, which is what makes it a sound lower
    /// bound for the negative prune cache. `None` if it never
    /// refills to full within representable time.
    fn full_at_ms(&self) -> Option<u64> {
        if self.available_milli >= self.capacity_milli {
            return Some(self.last_refill_ms);
        }
        if self.refill_tokens_per_sec == 0 {
            return None;
        }
        let needed_milli = self.capacity_milli - self.available_milli;
        let ms_to_full = needed_milli.div_ceil(self.refill_tokens_per_sec);
        self.last_refill_ms.checked_add(ms_to_full)
    }
}

/// Per-source state.
#[derive(Clone, Copy, Debug)]
struct SourceState {
    bucket: TokenBucket,
    admitted: u64,
}

/// Deterministic admission controller. See module docs for the model.
///
/// Rejection precedence in [`Self::admit`] is fixed and documented so
/// decisions are reproducible: invalid, oversized, cost overflow,
/// cost exceeds capacity, sequence exhausted, existing-source rate
/// limit, global rate limit, queue count, queue bytes, source table
/// full. A brand-new source is inserted only after every other check
/// passes, so rejected junk cannot fill the source table.
#[derive(Debug)]
pub struct AdmissionController {
    config: AdmissionConfig,
    global_bucket: TokenBucket,
    sources: BTreeMap<SourceId, SourceState>,
    /// Queues keyed by sequence number: sequence order is FIFO
    /// order, and keying by it makes `cancel` (including a forged
    /// or missing sequence) `O(log queue)` instead of a linear
    /// scan an uncharged caller could repeat for free.
    fee_queue: BTreeMap<u64, QueuedEntry>,
    unknown_queue: BTreeMap<u64, QueuedEntry>,
    queue_bytes: u64,
    /// Queued (count, bytes) per source, for the per-source queue
    /// share. Kept apart from `sources`: a bucket may be pruned
    /// while its entries are still queued, and re-inserting the
    /// source must not reset the share those entries occupy.
    /// Bounded by the queue caps (one entry per distinct queued
    /// source, removed when its last queued entry leaves).
    queued_by_source: BTreeMap<SourceId, (usize, u64)>,
    next_seq: u64,
    consecutive_fee_served: u32,
    last_seen_ms: u64,
    /// False until the first valid call establishes the clock
    /// baseline (so epoch-millisecond callers are not clamped
    /// against zero).
    clock_initialized: bool,
    /// Rotating start key for bounded prune scans.
    prune_cursor: Option<SourceId>,
    /// Negative prune cache: once a full rotation of scans has
    /// proved no tracked bucket can be full before a known time
    /// (or ever), new-source attempts are rejected without
    /// rescanning until then. Invalidated by any source-table
    /// membership change.
    prune_blocked: Option<PruneBlock>,
    /// Entries scanned so far in the current zero-prunable prune
    /// rotation, and the earliest time any bucket scanned in it
    /// can be full (`None`: no finite bound seen yet).
    /// Membership changes reset both.
    prune_rotation_scanned: usize,
    prune_rotation_earliest_full_ms: Option<u64>,
    /// Optional queue TTL: entries older than this are expired
    /// inside admit/pop instead of waiting for a caller sweep.
    queue_ttl_ms: Option<u64>,
    metrics: AdmissionMetrics,
}

/// A planned prune: buckets found full in the scan window and
/// where the scan cursor goes next. Computed without mutation;
/// applied only on admission success.
struct PrunePlan {
    prunable: Vec<SourceId>,
    next_cursor: Option<SourceId>,
    /// Buckets examined by this scan.
    scanned: usize,
    /// Earliest time any scanned non-full bucket can be full
    /// (`None` if none of them ever refills to full).
    earliest_full_ms: Option<u64>,
}

/// A planned queue-TTL expiry: expired front entries computed
/// without mutation, applied only on admission success.
#[derive(Default)]
struct TtlExpiryPlan {
    seqs: Vec<u64>,
    bytes: u64,
    source_count: usize,
    source_bytes: u64,
}

/// Negative prune cache state: no tracked bucket can be full
/// before this time, or ever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PruneBlock {
    Until(u64),
    Forever,
}

/// Minimum of two earliest-full bounds, where `None` is infinity
/// (never full / no finite bound seen yet).
fn earliest_full(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (None, x) => x,
        (x, None) => x,
        (Some(x), Some(y)) => Some(x.min(y)),
    }
}

impl AdmissionController {
    /// Validate `config` and build a controller with a full global
    /// bucket and an empty queue and source table.
    pub fn new(config: AdmissionConfig) -> Result<Self, ConfigError> {
        for bucket in [config.per_source, config.global] {
            if bucket.capacity_tokens == 0 {
                return Err(ConfigError::ZeroBucketCapacity);
            }
            if bucket.capacity_tokens > u64::MAX / MILLI_PER_TOKEN {
                return Err(ConfigError::BucketCapacityOverflow);
            }
        }
        if config.weights.base_milli == 0 {
            return Err(ConfigError::ZeroBaseCost);
        }
        if config.weights.per_byte_milli == 0
            || config.weights.per_signature_milli == 0
            || config.weights.per_cu_milli == 0
        {
            return Err(ConfigError::ZeroCostWeight);
        }
        if config.max_queue_count > MAX_QUEUE_COUNT
            || config.max_queue_bytes > MAX_QUEUE_BYTES
            || config.max_tracked_sources > MAX_TRACKED_SOURCES
            || config.max_consecutive_priority > MAX_CONSECUTIVE_PRIORITY
            || config.max_request_bytes > MAX_REQUEST_BYTES
        {
            return Err(ConfigError::ConfigTooLarge);
        }
        // Zero queue caps are diagnosed before the reserve that is
        // measured against them, so `max_queue_count = 0` reports
        // `ZeroQueueCap` whether or not the reserve is also zero.
        if config.max_queue_count == 0 || config.max_queue_bytes == 0 {
            return Err(ConfigError::ZeroQueueCap);
        }
        if config.unknown_reserve_count == 0 || config.unknown_reserve_bytes == 0 {
            return Err(ConfigError::InvalidReserve);
        }
        if config.max_request_bytes == 0
            || u64::from(config.max_request_bytes) > config.max_queue_bytes
        {
            return Err(ConfigError::InvalidMaxRequestBytes);
        }
        if config.max_tracked_sources == 0 {
            return Err(ConfigError::ZeroSourceTable);
        }
        if config.unknown_reserve_count >= config.max_queue_count
            || config.unknown_reserve_bytes >= config.max_queue_bytes
        {
            return Err(ConfigError::ReserveTooLarge);
        }
        Ok(Self {
            global_bucket: TokenBucket::new_full(config.global, 0),
            config,
            sources: BTreeMap::new(),
            fee_queue: BTreeMap::new(),
            unknown_queue: BTreeMap::new(),
            queue_bytes: 0,
            queued_by_source: BTreeMap::new(),
            next_seq: 0,
            consecutive_fee_served: 0,
            last_seen_ms: 0,
            clock_initialized: false,
            prune_cursor: None,
            prune_blocked: None,
            prune_rotation_scanned: 0,
            prune_rotation_earliest_full_ms: None,
            queue_ttl_ms: None,
            metrics: AdmissionMetrics::default(),
        })
    }

    /// The validated configuration.
    pub fn config(&self) -> &AdmissionConfig {
        &self.config
    }

    /// Set (or clear) the queue TTL in milliseconds.
    /// With a TTL set, an entry whose age at
    /// effective time exceeds it is expired — never served —
    /// inside [`Self::admit`] (planned without mutation, applied
    /// only when admission succeeds, scan bounded by
    /// [`QUEUE_TTL_SCAN_LIMIT`]) and [`Self::pop_next`] (every
    /// expired front entry dropped before serving). Charges are
    /// not refunded, exactly as with [`Self::expire_older_than`].
    /// `None` (the default) preserves caller-sweep behaviour.
    /// Setting a TTL does not retroactively charge or refund
    /// anything; it only bounds how long queued metadata waits.
    pub fn set_queue_ttl_ms(&mut self, ttl_ms: Option<u64>) {
        self.queue_ttl_ms = ttl_ms;
    }

    /// The queue TTL currently in force, if any.
    pub fn queue_ttl_ms(&self) -> Option<u64> {
        self.queue_ttl_ms
    }

    /// Plan TTL expiry at `now_ms` without mutating: sequence
    /// numbers of expired front entries (at most
    /// [`QUEUE_TTL_SCAN_LIMIT`]), their total bytes, and how many
    /// of them (count, bytes) belong to `source`. Enqueue times
    /// are monotonic within each queue, so expired entries are
    /// always a front prefix of each.
    fn plan_ttl_expiry(&self, now_ms: u64, source: SourceId) -> TtlExpiryPlan {
        let mut plan = TtlExpiryPlan::default();
        let Some(ttl_ms) = self.queue_ttl_ms else {
            return plan;
        };
        for queue in [&self.fee_queue, &self.unknown_queue] {
            for entry in queue.values() {
                if plan.seqs.len() >= QUEUE_TTL_SCAN_LIMIT
                    || now_ms.saturating_sub(entry.enqueued_ms) <= ttl_ms
                {
                    break;
                }
                plan.seqs.push(entry.seq);
                plan.bytes += u64::from(entry.bytes);
                if entry.source == source {
                    plan.source_count += 1;
                    plan.source_bytes += u64::from(entry.bytes);
                }
            }
        }
        plan
    }

    /// Apply a TTL expiry plan whose admission is known to
    /// succeed. Never called on a rejection path, so a rejected
    /// (e.g. future-dated) request cannot drop queued entries.
    fn apply_ttl_expiry(&mut self, plan: &TtlExpiryPlan) {
        let mut expired = 0u64;
        for seq in &plan.seqs {
            if let Some(entry) = self
                .fee_queue
                .remove(seq)
                .or_else(|| self.unknown_queue.remove(seq))
            {
                self.queue_bytes -= u64::from(entry.bytes);
                self.release_queued_share(&entry);
                expired += 1;
            }
        }
        self.metrics.expired_total = self.metrics.expired_total.saturating_add(expired);
    }

    /// Exact cost of a request in milli-tokens, or `None` on overflow
    /// or for a request shape [`Self::admit`] would reject as invalid
    /// or oversized (zero/oversized bytes, zero or over-cap
    /// signatures, over-cap CU estimate): a quote must never price a
    /// forged shape admit would refuse, or a caller budgeting from
    /// the quote could be misled about what admission will charge.
    /// Pure: charges nothing. A `FeePaying` request pays
    /// [`PRIORITY_COST_MULTIPLIER`] times the unknown-class cost, so
    /// the priority claim is priced even though it is not verified.
    pub fn cost_milli(&self, request: &AdmissionRequest) -> Option<u64> {
        if request.bytes == 0
            || request.bytes > self.config.max_request_bytes
            || request.signatures == 0
            || request.signatures > MAX_SIGNATURES_PER_REQUEST
            || request.cu_estimate > MAX_CU_ESTIMATE
        {
            return None;
        }
        let w = &self.config.weights;
        let total = (w.base_milli as u128)
            .checked_add((request.bytes as u128) * (w.per_byte_milli as u128))?
            .checked_add((request.signatures as u128) * (w.per_signature_milli as u128))?
            .checked_add((request.cu_estimate as u128) * (w.per_cu_milli as u128))?;
        let total = match request.class {
            PriorityClass::Unknown => total,
            PriorityClass::FeePaying => total.checked_mul(PRIORITY_COST_MULTIPLIER as u128)?,
        };
        u64::try_from(total).ok()
    }

    /// Decide admission for one request at caller time `now_ms`.
    /// On admission the cost is deducted from both buckets and the
    /// entry is queued; on rejection nothing is charged or queued.
    pub fn admit(&mut self, request: AdmissionRequest, now_ms: u64) -> AdmissionDecision {
        // Malformed / never-admissible requests are rejected before
        // the clock is observed, so junk cannot move effective time.
        if request.bytes == 0
            || request.signatures == 0
            || request.signatures > MAX_SIGNATURES_PER_REQUEST
            || request.cu_estimate > MAX_CU_ESTIMATE
        {
            return self.reject(RejectionReason::InvalidRequest);
        }
        if request.bytes > self.config.max_request_bytes {
            return self.reject(RejectionReason::OversizedRequest);
        }
        let Some(cost_milli) = self.cost_milli(&request) else {
            return self.reject(RejectionReason::CostOverflow);
        };
        if cost_milli > self.config.per_source.capacity_tokens * MILLI_PER_TOKEN
            || cost_milli > self.global_bucket.capacity_milli
        {
            return self.reject(RejectionReason::CostExceedsCapacity);
        }
        if self.next_seq == u64::MAX {
            return self.reject(RejectionReason::SequenceExhausted);
        }
        // The first valid call sets the clock baseline unclamped
        // (epoch-millisecond callers), so an absurd first timestamp
        // is refused outright instead of becoming a baseline no
        // real timestamp can ever reach. Nothing is charged,
        // queued, inserted, or initialized.
        if !self.clock_initialized && now_ms > MAX_INITIAL_NOW_MS {
            return self.reject(RejectionReason::InvalidRequest);
        }
        let now_ms = self.peek_effective_now(now_ms);

        // Existing source: peek at the refilled balance and check
        // before touching global state, so a drained source is
        // blamed on itself. Balances are peeked, never committed,
        // until admission succeeds: a rejected (e.g. future-dated)
        // request must not move any bucket's refill timestamp. A
        // new source starts full and cost <= capacity, so it cannot
        // be source-rate-limited; it is inserted only at the end.
        let source_available = self
            .sources
            .get(&request.source)
            .map(|state| state.bucket.available_at(now_ms));
        if let (Some(state), Some(available)) =
            (self.sources.get(&request.source), source_available)
            && available < cost_milli
        {
            let retry_after_ms = state.bucket.retry_after_ms(available, cost_milli);
            return self.reject(RejectionReason::SourceRateLimited { retry_after_ms });
        }

        let global_available = self.global_bucket.available_at(now_ms);
        if global_available < cost_milli {
            let retry_after_ms = self
                .global_bucket
                .retry_after_ms(global_available, cost_milli);
            return self.reject(RejectionReason::GlobalRateLimited { retry_after_ms });
        }

        // Queue TTL: expired front entries are
        // planned for expiry and do not count against the caps
        // below, but nothing is dropped unless admission succeeds
        // (applied just before the clock commits), so a rejected
        // future-dated request cannot evict queued entries.
        let ttl_plan = self.plan_ttl_expiry(now_ms, request.source);
        let live_queue_count = self.queue_count() - ttl_plan.seqs.len();
        let live_queue_bytes = self.queue_bytes - ttl_plan.bytes;

        // Queue caps, reserve-aware for the fee-paying class.
        let (count_cap, byte_cap) = match request.class {
            PriorityClass::FeePaying => (
                self.config.max_queue_count - self.config.unknown_reserve_count,
                self.config.max_queue_bytes - self.config.unknown_reserve_bytes,
            ),
            PriorityClass::Unknown => (self.config.max_queue_count, self.config.max_queue_bytes),
        };
        if live_queue_count >= count_cap {
            return self.reject(RejectionReason::QueueFullCount);
        }
        // Overflow-safe form: queue_bytes may already exceed the
        // fee-paying byte cap (unknown entries may fill past it).
        if u64::from(request.bytes) > byte_cap.saturating_sub(live_queue_bytes) {
            return self.reject(RejectionReason::QueueFullBytes);
        }

        // Per-source queue share: one source of either class may
        // not take the reserve slots/bytes, so a single flood
        // cannot lock every other source out of the queue. The
        // byte share is floored at `max_request_bytes` so a
        // maximum-size request always fits an empty queue (a
        // reserve nearly as large as the queue must not make every
        // real request inadmissible). A new source holds no share,
        // so this never rejects one.
        let (source_queued_count, source_queued_bytes) = self.queued_for_source(request.source);
        let source_queued_count = source_queued_count - ttl_plan.source_count;
        let source_queued_bytes = source_queued_bytes - ttl_plan.source_bytes;
        if source_queued_count >= self.config.max_queue_count - self.config.unknown_reserve_count {
            return self.reject(RejectionReason::QueueFullCount);
        }
        let source_byte_share = (self.config.max_queue_bytes - self.config.unknown_reserve_bytes)
            .max(u64::from(self.config.max_request_bytes));
        if u64::from(request.bytes) > source_byte_share.saturating_sub(source_queued_bytes) {
            return self.reject(RejectionReason::QueueFullBytes);
        }

        // Insert a new source only now that admission will succeed,
        // pruning full buckets first if the table is full.
        if !self.sources.contains_key(&request.source) {
            if self.sources.len() >= self.config.max_tracked_sources {
                // Negative prune cache: a completed rotation has
                // already proved nothing in the table can be full
                // yet, so this forged-source attempt is rejected
                // in O(1) instead of buying another table scan for
                // free. The decision is identical to scanning.
                match self.prune_blocked {
                    Some(PruneBlock::Forever) => {
                        return self.reject(RejectionReason::SourceTableFull);
                    }
                    Some(PruneBlock::Until(until_ms)) if now_ms < until_ms => {
                        return self.reject(RejectionReason::SourceTableFull);
                    }
                    Some(PruneBlock::Until(_)) => self.reset_prune_cache(),
                    None => {}
                }
                // No time cooldown lockout; each attempt
                // scans a bounded work budget (rotating cursor), so
                // repeated attempts progress through the table.
                // Plan the prune without mutating
                // bucket state; apply it only when admission will
                // actually succeed, so a rejected (e.g.
                // future-dated) request cannot prune buckets. The
                // scan cursor and negative-cache rotation still
                // advance on rejection — they are scan progress,
                // not budget state, and freezing them would make a
                // prunable bucket beyond the scan window
                // unreachable and let forged source ids force a
                // rescan per attempt forever.
                let plan = self.plan_prune_full_sources(now_ms);
                self.metrics.prune_scans_total = self.metrics.prune_scans_total.saturating_add(1);
                self.metrics.prune_entries_scanned_total = self
                    .metrics
                    .prune_entries_scanned_total
                    .saturating_add(plan.scanned as u64);
                if self.sources.len() - plan.prunable.len() >= self.config.max_tracked_sources {
                    self.prune_cursor = plan.next_cursor;
                    if plan.prunable.is_empty() {
                        // Accumulate this window into the current
                        // rotation. The windows are contiguous
                        // cyclic segments of an unchanged table
                        // (membership changes reset the rotation),
                        // so once they cover the whole table,
                        // nothing in it can be full before the
                        // earliest scanned full time: draining a
                        // bucket in the meantime only pushes its
                        // full time later. Cache that proof.
                        self.prune_rotation_scanned =
                            self.prune_rotation_scanned.saturating_add(plan.scanned);
                        self.prune_rotation_earliest_full_ms = earliest_full(
                            self.prune_rotation_earliest_full_ms,
                            plan.earliest_full_ms,
                        );
                        if self.prune_rotation_scanned >= self.sources.len() {
                            self.prune_blocked = Some(match self.prune_rotation_earliest_full_ms {
                                Some(until_ms) => PruneBlock::Until(until_ms),
                                None => PruneBlock::Forever,
                            });
                            self.prune_rotation_scanned = 0;
                            self.prune_rotation_earliest_full_ms = None;
                        }
                    } else {
                        self.reset_prune_cache();
                    }
                    return self.reject(RejectionReason::SourceTableFull);
                }
                self.apply_prune_plan(plan);
            }
            if self.sources.len() >= self.config.max_tracked_sources {
                return self.reject(RejectionReason::SourceTableFull);
            }
            self.sources.insert(
                request.source,
                SourceState {
                    bucket: TokenBucket::new_full(self.config.per_source, now_ms),
                    admitted: 0,
                },
            );
            // Membership changed: any negative prune proof about
            // the old table no longer applies.
            self.reset_prune_cache();
        }

        // Admission will succeed: drop the planned expired
        // entries now (never on a rejection path above).
        self.apply_ttl_expiry(&ttl_plan);
        self.commit_effective_now(now_ms);
        // Charge both buckets and enqueue, committing the peeked
        // refill only now. Every check above passed, so both
        // deductions are exact and cannot underflow. A brand-new
        // source's peeked balance is its full capacity.
        let state = self
            .sources
            .get_mut(&request.source)
            .expect("source inserted or already present");
        let source_available = source_available.unwrap_or(state.bucket.capacity_milli);
        state.bucket.available_milli = source_available - cost_milli;
        state.bucket.last_refill_ms = state.bucket.last_refill_ms.max(now_ms);
        state.admitted = state.admitted.saturating_add(1);
        self.global_bucket.available_milli = global_available - cost_milli;
        self.global_bucket.last_refill_ms = self.global_bucket.last_refill_ms.max(now_ms);

        let seq = self.next_seq;
        self.next_seq += 1;
        let entry = QueuedEntry {
            seq,
            payload_id: request.payload_id,
            source: request.source,
            class: request.class,
            bytes: request.bytes,
            cost_milli,
            enqueued_ms: now_ms,
        };
        let queue = match request.class {
            PriorityClass::FeePaying => &mut self.fee_queue,
            PriorityClass::Unknown => &mut self.unknown_queue,
        };
        let replaced = queue.insert(seq, entry);
        debug_assert!(replaced.is_none(), "sequence numbers are unique");
        self.queue_bytes += u64::from(request.bytes);
        let share = self.queued_by_source.entry(request.source).or_default();
        share.0 += 1;
        share.1 += u64::from(request.bytes);
        let queue_count = self.queue_count();
        let queue_bytes = self.queue_bytes;

        let m = &mut self.metrics;
        m.admitted_total = m.admitted_total.saturating_add(1);
        match request.class {
            PriorityClass::FeePaying => {
                m.admitted_fee_paying = m.admitted_fee_paying.saturating_add(1)
            }
            PriorityClass::Unknown => m.admitted_unknown = m.admitted_unknown.saturating_add(1),
        }
        m.charged_milli_total = m.charged_milli_total.saturating_add(cost_milli);
        m.peak_queue_count = m.peak_queue_count.max(queue_count);
        m.peak_queue_bytes = m.peak_queue_bytes.max(queue_bytes);

        AdmissionDecision::Admitted {
            seq,
            cost_milli,
            queue_count,
            queue_bytes,
        }
    }

    /// Dequeue the next entry at caller time `now_ms`, applying the
    /// starvation guard: fee-paying first, except that after
    /// `max_consecutive_priority` consecutive fee-paying dequeues an
    /// unknown entry goes next if one is waiting. FIFO within each
    /// class. Returns `None` when both queues are empty.
    pub fn pop_next(&mut self, now_ms: u64) -> Option<QueuedEntry> {
        let now_ms = self.peek_effective_now(now_ms);
        // Queue TTL: expired entries are dropped, never served.
        // Each entry expires once, so dropping every expired front
        // entry here is amortized work, not a per-call scan.
        if self.queue_ttl_ms.is_some() {
            let ttl_ms = self.queue_ttl_ms.expect("checked is_some");
            let expired = self.expire_front_older_than(now_ms, ttl_ms);
            if expired > 0 {
                self.commit_effective_now(now_ms);
            }
        }
        let serve_unknown = match (self.fee_queue.is_empty(), self.unknown_queue.is_empty()) {
            (true, true) => return None,
            (true, false) => true,
            (false, true) => false,
            (false, false) => self.consecutive_fee_served >= self.config.max_consecutive_priority,
        };
        let entry = if serve_unknown {
            self.consecutive_fee_served = 0;
            self.unknown_queue.pop_first().map(|(_, entry)| entry)
        } else {
            // Cap at the threshold so an unknown entry arriving after
            // a fee-only stretch is served before more fee entries.
            self.consecutive_fee_served = self
                .consecutive_fee_served
                .saturating_add(1)
                .min(self.config.max_consecutive_priority);
            self.fee_queue.pop_first().map(|(_, entry)| entry)
        }
        .expect("chosen queue checked non-empty");
        self.commit_effective_now(now_ms);
        self.queue_bytes -= u64::from(entry.bytes);
        self.release_queued_share(&entry);

        let wait_ms = now_ms.saturating_sub(entry.enqueued_ms);
        let m = &mut self.metrics;
        m.dequeued_total = m.dequeued_total.saturating_add(1);
        match entry.class {
            PriorityClass::FeePaying => {
                m.dequeued_fee_paying = m.dequeued_fee_paying.saturating_add(1)
            }
            PriorityClass::Unknown => m.dequeued_unknown = m.dequeued_unknown.saturating_add(1),
        }
        m.total_wait_ms = m.total_wait_ms.saturating_add(wait_ms);
        m.max_wait_ms = m.max_wait_ms.max(wait_ms);
        Some(entry)
    }

    /// Remove a queued entry by sequence number, freeing its queue
    /// count and bytes. The admission charge is not refunded, so
    /// admit/cancel churn cannot mint budget. `O(log queue)`,
    /// including for a forged or already-removed sequence number:
    /// cancel is uncharged, so it must not offer linear work for
    /// free. Returns the removed entry, or `None` if not queued.
    pub fn cancel(&mut self, seq: u64) -> Option<QueuedEntry> {
        let removed = self
            .fee_queue
            .remove(&seq)
            .or_else(|| self.unknown_queue.remove(&seq));
        if let Some(entry) = removed {
            self.queue_bytes -= u64::from(entry.bytes);
            self.release_queued_share(&entry);
            self.metrics.cancelled_total = self.metrics.cancelled_total.saturating_add(1);
        }
        removed
    }

    /// Source-bound [`Self::cancel`]: remove `seq` only if it is
    /// queued for `source`. Sequence numbers are predictable, so a
    /// caller multiplexing mutually distrusting sources through
    /// one controller must use this form — plain `cancel` would
    /// let one source evict another's queued entries by guessing
    /// sequence numbers. A mismatched or missing sequence removes
    /// nothing and counts nothing. Charge is not refunded.
    pub fn cancel_for_source(&mut self, seq: u64, source: SourceId) -> Option<QueuedEntry> {
        let owner = self
            .fee_queue
            .get(&seq)
            .or_else(|| self.unknown_queue.get(&seq))
            .map(|entry| entry.source)?;
        if owner != source {
            return None;
        }
        self.cancel(seq)
    }

    /// Remove every entry older than `max_age_ms` at caller time
    /// `now_ms` (age strictly greater than `max_age_ms` expires),
    /// freeing queue count and bytes. Charges are not refunded.
    /// Returns how many entries expired.
    pub fn expire_older_than(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let now_ms = self.peek_effective_now(now_ms);
        let expired = self.expire_front_older_than(now_ms, max_age_ms);
        if expired > 0 {
            self.commit_effective_now(now_ms);
        }
        expired
    }

    /// Drop every front entry older than `max_age_ms` at effective
    /// time `now_ms` (already peeked/clamped by the caller),
    /// freeing queue count/bytes/shares and counting expiries.
    /// Does not commit the clock; the caller decides.
    fn expire_front_older_than(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let mut expired = 0usize;
        let mut freed_bytes = 0u64;
        // Enqueue times are monotonic within each queue (effective
        // time never moves backwards), so expired entries are always
        // a front prefix: this is O(expired log queue), not
        // O(queue), and repeated expiry calls on a full queue
        // cannot be turned into quadratic work. Shares are released
        // inline (split field borrows) instead of collecting
        // expired entries into a Vec, so expiring a full queue
        // allocates nothing.
        let Self {
            fee_queue,
            unknown_queue,
            queued_by_source,
            ..
        } = self;
        for queue in [fee_queue, unknown_queue] {
            while let Some((_, entry)) = queue.first_key_value() {
                if now_ms.saturating_sub(entry.enqueued_ms) > max_age_ms {
                    let (_, entry) = queue.pop_first().expect("front checked");
                    expired += 1;
                    freed_bytes += u64::from(entry.bytes);
                    if let Some(share) = queued_by_source.get_mut(&entry.source) {
                        share.0 = share.0.saturating_sub(1);
                        share.1 = share.1.saturating_sub(u64::from(entry.bytes));
                        if share.0 == 0 {
                            queued_by_source.remove(&entry.source);
                        }
                    }
                } else {
                    break;
                }
            }
        }
        self.queue_bytes -= freed_bytes;
        self.metrics.expired_total = self.metrics.expired_total.saturating_add(expired as u64);
        expired
    }

    /// Total queued entries across both classes.
    pub fn queue_count(&self) -> usize {
        self.fee_queue.len() + self.unknown_queue.len()
    }

    /// Queued entries in one class.
    pub fn queue_count_class(&self, class: PriorityClass) -> usize {
        match class {
            PriorityClass::FeePaying => self.fee_queue.len(),
            PriorityClass::Unknown => self.unknown_queue.len(),
        }
    }

    /// Total declared bytes currently queued.
    pub fn queue_bytes(&self) -> u64 {
        self.queue_bytes
    }

    /// Queued `(entry count, declared bytes)` currently held by one
    /// source, across both classes. `(0, 0)` if it holds none. This
    /// is the occupancy the per-source queue share caps.
    pub fn queued_for_source(&self, source: SourceId) -> (usize, u64) {
        self.queued_by_source
            .get(&source)
            .copied()
            .unwrap_or((0, 0))
    }

    /// Source buckets currently tracked.
    pub fn tracked_sources(&self) -> usize {
        self.sources.len()
    }

    /// Source bucket balance in milli-tokens at `now_ms`, without
    /// mutating state. `None` if the source is not tracked (a new
    /// source would start at full capacity).
    pub fn source_available_milli(&self, source: SourceId, now_ms: u64) -> Option<u64> {
        let now_ms = self.peek_effective_now_ref(now_ms);
        self.sources
            .get(&source)
            .map(|state| state.bucket.available_at(now_ms))
    }

    /// Global bucket balance in milli-tokens at `now_ms`, without
    /// mutating state.
    pub fn global_available_milli(&self, now_ms: u64) -> u64 {
        self.global_bucket
            .available_at(self.peek_effective_now_ref(now_ms))
    }

    /// Snapshot of all counters.
    pub fn metrics(&self) -> AdmissionMetrics {
        self.metrics
    }

    /// Peek effective time without committing it.
    /// Only a successful admit / non-empty pop / expiring expire
    /// commits, so rejected or empty future-dated calls cannot
    /// poison refill timestamps. Regression is counted in metrics
    /// (observation only; it does not move the clock).
    fn peek_effective_now(&mut self, now_ms: u64) -> u64 {
        if !self.clock_initialized {
            return now_ms;
        }
        if now_ms < self.last_seen_ms {
            self.metrics.clock_regressions = self.metrics.clock_regressions.saturating_add(1);
            self.last_seen_ms
        } else {
            now_ms.min(self.last_seen_ms.saturating_add(MAX_CLOCK_ADVANCE_MS))
        }
    }

    fn peek_effective_now_ref(&self, now_ms: u64) -> u64 {
        if !self.clock_initialized {
            now_ms
        } else if now_ms < self.last_seen_ms {
            self.last_seen_ms
        } else {
            now_ms.min(self.last_seen_ms.saturating_add(MAX_CLOCK_ADVANCE_MS))
        }
    }

    fn commit_effective_now(&mut self, effective: u64) {
        self.clock_initialized = true;
        if effective > self.last_seen_ms {
            self.last_seen_ms = effective;
        }
    }

    /// Plan pruning full buckets, examining at most
    /// [`PRUNE_SCAN_LIMIT`] entries starting at the rotating cursor
    /// (wrapping once), without mutating bucket state or metrics
    /// Only full buckets are planned for removal,
    /// so pruning still grants no extra budget; the bound trades
    /// immediate admission of a new source for bounded scan work
    /// (see [`PRUNE_SCAN_LIMIT`]).
    fn plan_prune_full_sources(&self, now_ms: u64) -> PrunePlan {
        // Single pass over the scan window, collecting only the
        // prunable keys. The previous form materialised every
        // scanned key (up to `PRUNE_SCAN_LIMIT` ids, 64 KiB) and
        // then re-looked each one up; a new-source flood against a
        // full table could force that allocation per rejected
        // request. Window, cursor, and prunable set are unchanged.
        fn scan_one(
            prunable: &mut Vec<SourceId>,
            scanned: &mut usize,
            last_scanned: &mut Option<SourceId>,
            earliest_full_ms: &mut Option<u64>,
            key: &SourceId,
            state: &SourceState,
            now_ms: u64,
        ) {
            *scanned += 1;
            *last_scanned = Some(*key);
            if state.bucket.available_at(now_ms) >= state.bucket.capacity_milli {
                prunable.push(*key);
            } else {
                *earliest_full_ms = earliest_full(*earliest_full_ms, state.bucket.full_at_ms());
            }
        }
        let mut prunable: Vec<SourceId> = Vec::new();
        let mut scanned = 0usize;
        let mut last_scanned: Option<SourceId> = None;
        let mut earliest_full_ms: Option<u64> = None;
        match self.prune_cursor {
            Some(start) => {
                for (key, state) in self.sources.range(start..).take(PRUNE_SCAN_LIMIT) {
                    scan_one(
                        &mut prunable,
                        &mut scanned,
                        &mut last_scanned,
                        &mut earliest_full_ms,
                        key,
                        state,
                        now_ms,
                    );
                }
                if scanned < PRUNE_SCAN_LIMIT {
                    let remaining = PRUNE_SCAN_LIMIT - scanned;
                    for (key, state) in self.sources.range(..start).take(remaining) {
                        scan_one(
                            &mut prunable,
                            &mut scanned,
                            &mut last_scanned,
                            &mut earliest_full_ms,
                            key,
                            state,
                            now_ms,
                        );
                    }
                }
            }
            None => {
                for (key, state) in self.sources.iter().take(PRUNE_SCAN_LIMIT) {
                    scan_one(
                        &mut prunable,
                        &mut scanned,
                        &mut last_scanned,
                        &mut earliest_full_ms,
                        key,
                        state,
                        now_ms,
                    );
                }
            }
        }
        // Advance the cursor past the last scanned key unless the
        // whole table was scanned, in which case restart at the
        // beginning next time.
        let next_cursor = if scanned >= self.sources.len() {
            None
        } else {
            last_scanned.map(|key| key.wrapping_add(1))
        };
        PrunePlan {
            prunable,
            next_cursor,
            scanned,
            earliest_full_ms,
        }
    }

    /// Invalidate the negative prune cache and any partial
    /// rotation proof. Called on every source-table membership
    /// change (insert or prune) and when a cached block expires.
    fn reset_prune_cache(&mut self) {
        self.prune_blocked = None;
        self.prune_rotation_scanned = 0;
        self.prune_rotation_earliest_full_ms = None;
    }

    /// Apply a prune plan whose admission is known to succeed:
    /// remove the planned buckets, advance the cursor, and count
    /// the prunes. Never called on a rejection path.
    fn apply_prune_plan(&mut self, plan: PrunePlan) {
        let mut pruned = 0u64;
        for key in &plan.prunable {
            if self.sources.remove(key).is_some() {
                pruned += 1;
            }
        }
        self.prune_cursor = plan.next_cursor;
        self.reset_prune_cache();
        self.metrics.source_buckets_pruned =
            self.metrics.source_buckets_pruned.saturating_add(pruned);
    }

    /// Drop one departed entry from its source's queued share,
    /// removing the share record when it reaches zero so the map
    /// stays bounded by distinct currently-queued sources.
    fn release_queued_share(&mut self, entry: &QueuedEntry) {
        if let Some(share) = self.queued_by_source.get_mut(&entry.source) {
            share.0 = share.0.saturating_sub(1);
            share.1 = share.1.saturating_sub(u64::from(entry.bytes));
            if share.0 == 0 {
                self.queued_by_source.remove(&entry.source);
            }
        }
    }

    fn reject(&mut self, reason: RejectionReason) -> AdmissionDecision {
        let m = &mut self.metrics;
        m.rejected_total = m.rejected_total.saturating_add(1);
        let counter = match reason {
            RejectionReason::InvalidRequest => &mut m.rejected_invalid,
            RejectionReason::OversizedRequest => &mut m.rejected_oversized,
            RejectionReason::CostOverflow => &mut m.rejected_cost_overflow,
            RejectionReason::CostExceedsCapacity => &mut m.rejected_cost_exceeds_capacity,
            RejectionReason::SourceRateLimited { .. } => &mut m.rejected_source_rate_limited,
            RejectionReason::GlobalRateLimited { .. } => &mut m.rejected_global_rate_limited,
            RejectionReason::QueueFullCount => &mut m.rejected_queue_full_count,
            RejectionReason::QueueFullBytes => &mut m.rejected_queue_full_bytes,
            RejectionReason::SourceTableFull => &mut m.rejected_source_table_full,
            RejectionReason::SequenceExhausted => &mut m.rejected_sequence_exhausted,
        };
        *counter = counter.saturating_add(1);
        AdmissionDecision::Rejected(reason)
    }

    #[cfg(test)]
    fn set_next_seq_for_test(&mut self, seq: u64) {
        self.next_seq = seq;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small exact config: cost of the standard test request
    /// (100 bytes, 1 sig, 0 CU) is 1000 + 100*10 + 5000 = 7,000
    /// milli-tokens = 7 tokens.
    fn test_config() -> AdmissionConfig {
        AdmissionConfig {
            per_source: BucketConfig {
                capacity_tokens: 70,
                refill_tokens_per_sec: 7,
            },
            global: BucketConfig {
                capacity_tokens: 700,
                refill_tokens_per_sec: 70,
            },
            weights: CostWeights::default(),
            max_queue_count: 100,
            max_queue_bytes: 10_000,
            max_request_bytes: 1_232,
            max_tracked_sources: 16,
            unknown_reserve_count: 10,
            unknown_reserve_bytes: 1_000,
            max_consecutive_priority: 4,
        }
    }

    fn request(source: SourceId, class: PriorityClass, payload_id: u64) -> AdmissionRequest {
        AdmissionRequest {
            source,
            class,
            bytes: 100,
            signatures: 1,
            cu_estimate: 0,
            payload_id,
        }
    }

    fn admitted(decision: AdmissionDecision) -> (u64, u64) {
        match decision {
            AdmissionDecision::Admitted {
                seq, cost_milli, ..
            } => (seq, cost_milli),
            other => panic!("expected admission, got {other:?}"),
        }
    }

    #[test]
    fn burst_is_capped_at_bucket_capacity() {
        // 70-token bucket, 7 tokens per request: exactly 10 in a
        // burst at the same instant, the 11th is rate-limited.
        let mut c = AdmissionController::new(test_config()).unwrap();
        for i in 0..10 {
            let (seq, cost) = admitted(c.admit(request(1, PriorityClass::Unknown, i), 1_000));
            assert_eq!(seq, i);
            assert_eq!(cost, 7_000);
        }
        assert_eq!(c.source_available_milli(1, 1_000), Some(0));
        // Deficit 7,000 milli at 7 milli/ms = exactly 1,000 ms.
        assert_eq!(
            c.admit(request(1, PriorityClass::Unknown, 99), 1_000),
            AdmissionDecision::Rejected(RejectionReason::SourceRateLimited {
                retry_after_ms: Some(1_000)
            })
        );
        // Rejection charged nothing and queued nothing.
        assert_eq!(c.queue_count(), 10);
        assert_eq!(c.metrics().admitted_total, 10);
        assert_eq!(c.metrics().rejected_source_rate_limited, 1);
        assert_eq!(c.metrics().charged_milli_total, 70_000);
    }

    #[test]
    fn refill_is_exact_to_the_milli_token() {
        let mut c = AdmissionController::new(test_config()).unwrap();
        for i in 0..10 {
            admitted(c.admit(request(1, PriorityClass::Unknown, i), 0));
        }
        // 7 tokens/sec = 7 milli/ms. After 500 ms: exactly 3,500.
        assert_eq!(c.source_available_milli(1, 500), Some(3_500));
        // Not enough for a 7,000 request; retry in exactly 500 ms.
        assert_eq!(
            c.admit(request(1, PriorityClass::Unknown, 50), 500),
            AdmissionDecision::Rejected(RejectionReason::SourceRateLimited {
                retry_after_ms: Some(500)
            })
        );
        // At 999 ms: 6,993 milli, still short by 7 -> 1 ms to go.
        assert_eq!(
            c.admit(request(1, PriorityClass::Unknown, 51), 999),
            AdmissionDecision::Rejected(RejectionReason::SourceRateLimited {
                retry_after_ms: Some(1)
            })
        );
        // At 1,000 ms exactly one more request fits, draining to 0.
        admitted(c.admit(request(1, PriorityClass::Unknown, 52), 1_000));
        assert_eq!(c.source_available_milli(1, 1_000), Some(0));
        // Long idle refills to capacity and not one milli past it.
        assert_eq!(c.source_available_milli(1, 1_000_000), Some(70_000));
    }

    #[test]
    fn per_source_isolation_and_global_backstop() {
        let mut config = test_config();
        // Global fits exactly 15 requests; each source fits 10.
        config.global.capacity_tokens = 105;
        config.global.refill_tokens_per_sec = 0;
        let mut c = AdmissionController::new(config).unwrap();
        // Source 1 drains itself completely.
        for i in 0..10 {
            admitted(c.admit(request(1, PriorityClass::Unknown, i), 0));
        }
        assert!(matches!(
            c.admit(request(1, PriorityClass::Unknown, 90), 0),
            AdmissionDecision::Rejected(RejectionReason::SourceRateLimited { .. })
        ));
        // Source 2 is unaffected by source 1's exhaustion...
        for i in 0..5 {
            admitted(c.admit(request(2, PriorityClass::Unknown, 100 + i), 0));
        }
        // ...but the global bucket is now empty, so even a brand-new
        // source 3 with a full bucket is stopped. Sybil-proof bound.
        assert_eq!(
            c.admit(request(3, PriorityClass::Unknown, 200), 0),
            AdmissionDecision::Rejected(RejectionReason::GlobalRateLimited {
                retry_after_ms: None
            })
        );
        // The rejected new source was not inserted into the table.
        assert_eq!(c.tracked_sources(), 2);
        assert_eq!(c.source_available_milli(3, 0), None);
    }

    #[test]
    fn queue_byte_cap_binds_before_count_cap() {
        let mut config = test_config();
        config.max_queue_count = 100;
        config.max_queue_bytes = 1_000;
        config.max_request_bytes = 1_000;
        config.unknown_reserve_count = 10;
        config.unknown_reserve_bytes = 100;
        config.per_source.capacity_tokens = 100_000;
        config.global.capacity_tokens = 100_000;
        let mut c = AdmissionController::new(config).unwrap();
        // Unknown class may use all 1,000 bytes: ten 100-byte entries.
        for i in 0..10 {
            admitted(c.admit(request(1, PriorityClass::Unknown, i), 0));
        }
        assert_eq!(c.queue_bytes(), 1_000);
        assert_eq!(c.queue_count(), 10);
        assert_eq!(
            c.admit(request(1, PriorityClass::Unknown, 99), 0),
            AdmissionDecision::Rejected(RejectionReason::QueueFullBytes)
        );
        // Dequeue frees bytes; admission succeeds again.
        assert!(c.pop_next(0).is_some());
        assert_eq!(c.queue_bytes(), 900);
        admitted(c.admit(request(1, PriorityClass::Unknown, 100), 0));
        assert_eq!(c.metrics().peak_queue_bytes, 1_000);
    }

    #[test]
    fn queue_count_cap_and_fee_reserve() {
        let mut config = test_config();
        config.max_queue_count = 5;
        config.unknown_reserve_count = 2;
        config.max_queue_bytes = 1_000_000;
        config.unknown_reserve_bytes = 1_000;
        config.per_source.capacity_tokens = 100_000;
        config.global.capacity_tokens = 100_000;
        let mut c = AdmissionController::new(config).unwrap();
        // Fee-paying may use only 5 - 2 = 3 slots.
        for i in 0..3 {
            admitted(c.admit(request(1, PriorityClass::FeePaying, i), 0));
        }
        assert_eq!(
            c.admit(request(1, PriorityClass::FeePaying, 90), 0),
            AdmissionDecision::Rejected(RejectionReason::QueueFullCount)
        );
        // Unknown traffic can still enter the reserved slots.
        for i in 0..2 {
            admitted(c.admit(request(2, PriorityClass::Unknown, 100 + i), 0));
        }
        assert_eq!(c.queue_count(), 5);
        assert_eq!(
            c.admit(request(2, PriorityClass::Unknown, 200), 0),
            AdmissionDecision::Rejected(RejectionReason::QueueFullCount)
        );
    }

    #[test]
    fn starvation_guard_serves_unknown_one_in_five() {
        let mut config = test_config();
        config.per_source.capacity_tokens = 100_000;
        config.global.capacity_tokens = 100_000;
        let mut c = AdmissionController::new(config).unwrap();
        for i in 0..8 {
            admitted(c.admit(request(1, PriorityClass::FeePaying, i), 0));
        }
        for i in 0..2 {
            admitted(c.admit(request(2, PriorityClass::Unknown, 100 + i), 0));
        }
        // Exactly: 4 fee, 1 unknown, 4 fee, 1 unknown. FIFO in class.
        let order: Vec<u64> = (0..10)
            .map(|_| c.pop_next(10).unwrap().payload_id)
            .collect();
        assert_eq!(order, vec![0, 1, 2, 3, 100, 4, 5, 6, 7, 101]);
        assert_eq!(c.metrics().dequeued_fee_paying, 8);
        assert_eq!(c.metrics().dequeued_unknown, 2);
        assert!(c.pop_next(10).is_none());
    }

    #[test]
    fn unknown_arriving_after_fee_stretch_is_served_next() {
        let mut config = test_config();
        config.per_source.capacity_tokens = 100_000;
        config.global.capacity_tokens = 100_000;
        let mut c = AdmissionController::new(config).unwrap();
        for i in 0..6 {
            admitted(c.admit(request(1, PriorityClass::FeePaying, i), 0));
        }
        // Serve 4 fee with no unknown waiting; counter caps at 4.
        for _ in 0..4 {
            assert_eq!(c.pop_next(0).unwrap().class, PriorityClass::FeePaying);
        }
        admitted(c.admit(request(2, PriorityClass::Unknown, 100), 0));
        // The late unknown jumps ahead of the remaining fee entries.
        assert_eq!(c.pop_next(0).unwrap().payload_id, 100);
        assert_eq!(c.pop_next(0).unwrap().payload_id, 4);
    }

    #[test]
    fn cost_charging_scales_with_bytes_sigs_and_cu() {
        let c = AdmissionController::new(AdmissionConfig::default()).unwrap();
        let base = AdmissionRequest {
            source: 1,
            class: PriorityClass::Unknown,
            bytes: 1_232,
            signatures: 1,
            cu_estimate: 200_000,
            payload_id: 0,
        };
        // 1,000 + 12,320 + 5,000 + 200,000 = 218,320 milli-tokens.
        assert_eq!(c.cost_milli(&base), Some(218_320));
        let mut bigger = base;
        bigger.bytes = 1_232;
        bigger.signatures = 4;
        bigger.cu_estimate = 1_400_000;
        assert_eq!(
            c.cost_milli(&bigger),
            Some(1_000 + 12_320 + 20_000 + 1_400_000)
        );
        // Strictly monotonic in each dimension.
        let mut more_bytes = base;
        more_bytes.bytes += 1;
        assert!(c.cost_milli(&more_bytes) > c.cost_milli(&base));
        // Priority is priced: the same request claiming FeePaying
        // pays exactly the multiplier, never the unknown price.
        let mut fee = base;
        fee.class = PriorityClass::FeePaying;
        assert_eq!(c.cost_milli(&fee), Some(218_320 * PRIORITY_COST_MULTIPLIER));
    }

    #[test]
    fn invalid_oversized_and_never_admissible_requests() {
        let mut c = AdmissionController::new(test_config()).unwrap();
        let mut bad = request(1, PriorityClass::Unknown, 0);
        bad.bytes = 0;
        assert_eq!(
            c.admit(bad, 0),
            AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
        );
        bad = request(1, PriorityClass::Unknown, 0);
        bad.signatures = 0;
        assert_eq!(
            c.admit(bad, 0),
            AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
        );
        bad = request(1, PriorityClass::Unknown, 0);
        bad.bytes = 1_233;
        assert_eq!(
            c.admit(bad, 0),
            AdmissionDecision::Rejected(RejectionReason::OversizedRequest)
        );
        // CU estimate so large the cost exceeds the 70-token source
        // capacity: never admissible, not merely rate-limited.
        bad = request(1, PriorityClass::Unknown, 0);
        bad.cu_estimate = 1_000_000;
        assert_eq!(
            c.admit(bad, 0),
            AdmissionDecision::Rejected(RejectionReason::CostExceedsCapacity)
        );
        // None of these created a source or queued anything.
        assert_eq!(c.tracked_sources(), 0);
        assert_eq!(c.queue_count(), 0);
        assert_eq!(c.metrics().rejected_total, 4);
    }

    #[test]
    fn overflow_fails_closed() {
        // Cost overflow: extreme weights and CU estimate.
        let mut config = test_config();
        config.weights.per_cu_milli = u64::MAX;
        let mut c = AdmissionController::new(config).unwrap();
        let mut req = request(1, PriorityClass::Unknown, 0);
        req.cu_estimate = u64::MAX;
        assert_eq!(c.cost_milli(&req), None);
        // The CU bound rejects it as malformed before cost charging.
        assert_eq!(
            c.admit(req, 0),
            AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
        );
        // Cost overflow is still reachable within request bounds via
        // extreme weights.
        req.cu_estimate = MAX_CU_ESTIMATE;
        assert_eq!(
            c.admit(req, 0),
            AdmissionDecision::Rejected(RejectionReason::CostOverflow)
        );

        // Capacity that cannot be represented in milli-tokens.
        let mut config = test_config();
        config.per_source.capacity_tokens = u64::MAX;
        assert_eq!(
            AdmissionController::new(config).unwrap_err(),
            ConfigError::BucketCapacityOverflow
        );

        // Refill over an enormous elapsed time saturates at capacity,
        // never wraps: drain, then jump to u64::MAX milliseconds.
        let mut c = AdmissionController::new(test_config()).unwrap();
        for i in 0..10 {
            admitted(c.admit(request(1, PriorityClass::Unknown, i), 0));
        }
        assert_eq!(
            c.source_available_milli(1, u64::MAX),
            Some(70_000),
            "refill must cap at capacity"
        );
        admitted(c.admit(request(1, PriorityClass::Unknown, 50), u64::MAX));
        // Effective time advanced only MAX_CLOCK_ADVANCE_MS, so the
        // bucket refilled to full, paid 7,000, and a peek at
        // u64::MAX refills the remainder back to capacity.
        assert_eq!(c.source_available_milli(1, u64::MAX), Some(70_000));
        assert_eq!(
            c.source_available_milli(1, MAX_CLOCK_ADVANCE_MS),
            Some(63_000)
        );

        // Sequence exhaustion rejects instead of wrapping.
        let mut c = AdmissionController::new(test_config()).unwrap();
        c.set_next_seq_for_test(u64::MAX);
        assert_eq!(
            c.admit(request(1, PriorityClass::Unknown, 0), 0),
            AdmissionDecision::Rejected(RejectionReason::SequenceExhausted)
        );
        assert_eq!(c.queue_count(), 0);
    }

    #[test]
    fn clock_regression_clamps_and_counts() {
        let mut c = AdmissionController::new(test_config()).unwrap();
        for i in 0..10 {
            admitted(c.admit(request(1, PriorityClass::Unknown, i), 5_000));
        }
        // Going backwards grants no refill.
        assert_eq!(
            c.admit(request(1, PriorityClass::Unknown, 90), 1_000),
            AdmissionDecision::Rejected(RejectionReason::SourceRateLimited {
                retry_after_ms: Some(1_000)
            })
        );
        assert_eq!(c.metrics().clock_regressions, 1);
        assert_eq!(c.source_available_milli(1, 1_000), Some(0));
        // Forward again from the true last timestamp: 1s of refill.
        admitted(c.admit(request(1, PriorityClass::Unknown, 91), 6_000));
        // Wait is measured in effective time: the regressed pop
        // timestamp clamps to the last seen time (6,000).
        let entry = c.pop_next(0).unwrap();
        assert_eq!(entry.enqueued_ms, 5_000);
        assert_eq!(c.metrics().max_wait_ms, 1_000);
    }

    #[test]
    fn source_table_full_prunes_only_full_buckets() {
        let mut config = test_config();
        config.max_tracked_sources = 2;
        config.global.capacity_tokens = 100_000;
        let mut c = AdmissionController::new(config).unwrap();
        admitted(c.admit(request(1, PriorityClass::Unknown, 0), 0));
        admitted(c.admit(request(2, PriorityClass::Unknown, 1), 0));
        // Both buckets partly drained, table full: new source refused
        // rather than evicting an active bucket.
        assert_eq!(
            c.admit(request(3, PriorityClass::Unknown, 2), 0),
            AdmissionDecision::Rejected(RejectionReason::SourceTableFull)
        );
        // After 1s both buckets refill to full (7,000 milli at
        // 7 milli/ms), so they prune and the new source enters.
        admitted(c.admit(request(3, PriorityClass::Unknown, 3), 1_000));
        assert_eq!(c.metrics().source_buckets_pruned, 2);
        assert_eq!(c.tracked_sources(), 1);
        // A pruned source returning later starts full, exactly like
        // a new source: no budget was created by pruning.
        assert_eq!(c.source_available_milli(1, 1_000), None);
        admitted(c.admit(request(1, PriorityClass::Unknown, 4), 1_000));
        assert_eq!(c.source_available_milli(1, 1_000), Some(63_000));
    }

    #[test]
    fn cancel_and_expire_free_queue_but_not_budget() {
        let mut config = test_config();
        config.per_source.capacity_tokens = 100_000;
        config.global.capacity_tokens = 100_000;
        let mut c = AdmissionController::new(config).unwrap();
        let (seq_a, _) = admitted(c.admit(request(1, PriorityClass::Unknown, 10), 0));
        admitted(c.admit(request(1, PriorityClass::Unknown, 11), 0));
        admitted(c.admit(request(1, PriorityClass::FeePaying, 12), 100));
        assert_eq!(c.queue_bytes(), 300);
        let balance_before = c.source_available_milli(1, 100).unwrap();

        let cancelled = c.cancel(seq_a).unwrap();
        assert_eq!(cancelled.payload_id, 10);
        assert!(c.cancel(seq_a).is_none());
        assert_eq!(c.queue_bytes(), 200);
        // No refund: churn cannot mint budget.
        assert_eq!(c.source_available_milli(1, 100), Some(balance_before));

        // At t=150 with max age 100: the t=0 entry (age 150) expires,
        // the t=100 entry (age 50) stays. Age == max_age would stay.
        assert_eq!(c.expire_older_than(150, 100), 1);
        assert_eq!(c.queue_count(), 1);
        assert_eq!(c.queue_bytes(), 100);
        assert_eq!(c.metrics().cancelled_total, 1);
        assert_eq!(c.metrics().expired_total, 1);
        assert_eq!(c.pop_next(200).unwrap().payload_id, 12);
        assert_eq!(c.metrics().max_wait_ms, 100);
    }

    #[test]
    fn config_validation() {
        let base = test_config();
        let mut bad = base;
        bad.per_source.capacity_tokens = 0;
        assert_eq!(
            AdmissionController::new(bad).unwrap_err(),
            ConfigError::ZeroBucketCapacity
        );
        let mut bad = base;
        bad.weights.base_milli = 0;
        assert_eq!(
            AdmissionController::new(bad).unwrap_err(),
            ConfigError::ZeroBaseCost
        );
        let mut bad = base;
        bad.max_queue_count = 0;
        assert_eq!(
            AdmissionController::new(bad).unwrap_err(),
            ConfigError::ZeroQueueCap
        );
        let mut bad = base;
        bad.max_request_bytes = 20_000;
        assert_eq!(
            AdmissionController::new(bad).unwrap_err(),
            ConfigError::InvalidMaxRequestBytes
        );
        let mut bad = base;
        bad.max_tracked_sources = 0;
        assert_eq!(
            AdmissionController::new(bad).unwrap_err(),
            ConfigError::ZeroSourceTable
        );
        let mut bad = base;
        bad.unknown_reserve_count = bad.max_queue_count;
        assert_eq!(
            AdmissionController::new(bad).unwrap_err(),
            ConfigError::ReserveTooLarge
        );
        // Default config is valid.
        assert!(AdmissionController::new(AdmissionConfig::default()).is_ok());
    }

    #[test]
    fn same_call_sequence_is_deterministic() {
        let run = || {
            let mut c = AdmissionController::new(test_config()).unwrap();
            let mut log = Vec::new();
            for i in 0..30u64 {
                let class = if i % 3 == 0 {
                    PriorityClass::FeePaying
                } else {
                    PriorityClass::Unknown
                };
                log.push(format!("{:?}", c.admit(request(i % 4, class, i), i * 37)));
                if i % 5 == 4 {
                    log.push(format!("{:?}", c.pop_next(i * 37)));
                }
            }
            log.push(format!("{:?}", c.metrics()));
            log
        };
        assert_eq!(run(), run());
    }

    #[test]
    fn a4_11_rejected_prune_mutates_no_bucket_state() {
        // Table full of drained (not full) buckets: a future-dated
        // new-source request that is rejected must not prune
        // buckets, count prunes, or grant anyone a fresh bucket.
        let mut config = test_config();
        config.max_tracked_sources = 2;
        config.global.capacity_tokens = 100_000;
        config.global.refill_tokens_per_sec = 100_000;
        let mut c = AdmissionController::new(config).unwrap();
        // Drain both sources at t=0 (10 requests each = 70 tokens).
        for source in [1u64, 2] {
            for i in 0..10 {
                admitted(c.admit(request(source, PriorityClass::Unknown, i), 0));
                c.pop_next(0);
            }
        }
        assert_eq!(c.tracked_sources(), 2);
        assert_eq!(c.source_available_milli(1, 0), Some(0));
        // New source at t=0: nothing prunable (buckets drained),
        // rejected; no bucket state or prune metric changes.
        assert_eq!(
            c.admit(request(3, PriorityClass::Unknown, 99), 0),
            AdmissionDecision::Rejected(RejectionReason::SourceTableFull)
        );
        assert_eq!(c.tracked_sources(), 2);
        assert_eq!(c.metrics().source_buckets_pruned, 0);
        assert_eq!(c.source_available_milli(1, 0), Some(0));
        assert_eq!(c.source_available_milli(2, 0), Some(0));
        // After real time refills both buckets to full, a new
        // source is admitted and the prune is applied+counted.
        admitted(c.admit(request(3, PriorityClass::Unknown, 100), 10_000));
        assert_eq!(c.metrics().source_buckets_pruned, 2);
        assert_eq!(c.tracked_sources(), 1);
    }
}
