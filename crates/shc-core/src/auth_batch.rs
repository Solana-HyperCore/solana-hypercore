//! Optimized parallel signature verification on the existing API.
//!
//! # Investigation: is true batch verification available?
//!
//! No — not without a feature change. In `ed25519-dalek` 3.0.0,
//! `verify_batch` and its whole `batch` module are gated behind
//! `#[cfg(feature = "batch")]` (see that crate's `lib.rs`:
//! `#[cfg(feature = "batch")] mod batch;` and
//! `#[cfg(feature = "batch")] pub use crate::batch::*;`). This
//! workspace pins `ed25519-dalek = "=3.0.0"` with
//! `default-features = false, features = ["alloc", "fast"]`, so
//! `ed25519_dalek::verify_batch` does not exist in this build. No
//! other multiscalar/batch entry point is exposed by the enabled
//! features; `VerifyingKey::verify_strict` (used by
//! [`crate::auth`]) is the only verification primitive available.
//! Implementing the batch equation ourselves would be custom
//! cryptography and is explicitly out of bounds for this project.
//!
//! ## Exact change for the coordinator, if true batch is wanted
//!
//! In `crates/shc-core/Cargo.toml`, change only the features list:
//!
//! ```toml
//! ed25519-dalek = { version = "=3.0.0", default-features = false, features = ["alloc", "batch", "fast"] }
//! ```
//!
//! `batch = ["alloc", "dep:keccak", "rand_core", "strobe-rs"]` in
//! ed25519-dalek 3.0.0, so this also pulls `keccak`, `rand_core`
//! (and `curve25519-dalek/rand_core`), and `strobe-rs` into the
//! dependency tree and `Cargo.lock` must be regenerated. That is a
//! supply-chain decision for the coordinator, not made here.
//!
//! Expected benefit, from ed25519-dalek's own published benchmarks
//! (Intel 10700K, u64 backend; the crate README / crates.io page):
//! single strict verification 41.334 µs, while
//! `verify_batch` of 64 takes 1.2136 ms (≈19.0 µs/signature,
//! ≈2.2× the strict per-signature rate) and of 256 takes
//! 4.1868 ms (≈16.4 µs/signature, ≈2.5×). Those are upstream
//! numbers on different hardware, not measurements of this code.
//!
//! ## Why `verify_batch` is not a drop-in replacement anyway
//!
//! 1. **It is not strict.** Upstream documents that `verify_batch`
//!    does not perform the weak (small-order) public-key check of
//!    `verify_strict`, and that a weak-key forgery can pass in one
//!    batch and fail in another (≈21% inconsistent across distinct
//!    batches) because each equation is multiplied by a random
//!    coefficient. It also does not reject small-order signature
//!    `R` components, which `verify_strict` rejects. (It does
//!    reject non-canonical `s`, via the same internal signature
//!    parsing, so `s + L` malleation is rejected there too.)
//!    Preserving this module's strict semantics on a batch fast
//!    path would require pre-screening every key with
//!    `VerifyingKey::is_weak`, every `R` for small order, every
//!    `R` encoding for canonicity (`y < p`; `verify_strict`
//!    compares the recomputed compressed `R` byte-for-byte, the
//!    batch equation only sees the decompressed point), plus the
//!    all-zero-signature rule from [`crate::auth`]. That screen
//!    is implemented as [`prescreen_strict`] below — and it is
//!    still **not sufficient**, see "mixed torsion" below.
//! 2. **It is all-or-nothing.** One bad signature fails the whole
//!    batch with no indication of which transaction or signer is
//!    at fault, so per-transaction verdicts would still need a
//!    strict re-verification pass over the failing batch (cheap
//!    only when failures are rare and batches are small enough
//!    that re-checking one batch is acceptable; an attacker who
//!    puts one bad signature in every batch forces the slow path
//!    every time).
//!
//! 3. **Mixed torsion defeats a small-order-only screen.**
//!    `verify_strict` accepts only if the cofactorless equation
//!    holds exactly (`[s]B = R + [k]A` as compressed points).
//!    The batch equation checks `sum z_i * e_i = identity` for
//!    per-signature error points `e_i` and random 128-bit `z_i`.
//!    If an attacker crafts `R` (or `A`) with a torsion
//!    component so that `e_i` is a non-identity small-order
//!    point, strict verification rejects, but the batch accepts
//!    whenever `z_i` is a multiple of the torsion order (up to
//!    1-in-8 for order 8, grindable by varying the message).
//!    Rejecting purely small-order `A`/`R` does not exclude
//!    mixed prime-plus-torsion points. Exact strict equivalence
//!    therefore needs `A` and `R` proven torsion-free
//!    (prime-order subgroup), which `ed25519-dalek` does not
//!    expose; it needs a direct `curve25519-dalek` dependency
//!    (`EdwardsPoint::is_torsion_free`, a full scalar
//!    multiplication per point — plausibly erasing the batch
//!    gain for `R`, which cannot be cached across signatures).
//!    This must be measured before enabling `batch`, not
//!    assumed. (Note the converse divergence: batch semantics
//!    are what several production clients accept, so
//!    `verify_strict` admission already differs from them in
//!    this corner; changing admission semantics is a
//!    coordinator decision, not made here.)
//!
//! Until that trade-off is deliberately accepted, the strategy
//! below keeps `verify_strict` verdicts exactly and only removes
//! scheduling and duplicate waste around them. The gated
//! batch-or-fallback shape is implemented as
//! [`verify_signatures_gated_batch`]: full strict pre-screen,
//! then — today, with no batch equation compiled in —
//! individual strict fallback that identifies every invalid
//! index. If the `batch` feature and a torsion-free check are
//! ever approved, the batch equation slots into that function
//! between screen and fallback, and any batch failure falls
//! back to the same individual pass before verdicts are
//! reported.
//!
//! # Strategy implemented here
//!
//! [`authorize_batch_strict`] (which [`crate::auth::authorize_batch`]
//! and [`authorize_batch_balanced`] now delegate to) flattens the
//! signer checks of a whole batch and removes waste around
//! `verify_strict`, instead of one static contiguous chunk per
//! worker split by transaction count — which load-balances badly
//! when expensive transactions cluster (e.g. multi-signer
//! transactions at the front of a block, or a run of cheap
//! structural rejections): one worker becomes the straggler
//! while the rest idle. This module instead:
//!
//! * **Cost-weighted grains.** Work is split into up to
//!   [`GRAINS_PER_WORKER`] grains per worker, partitioned by
//!   estimated verification cost (signature count), so a grain of
//!   eight-signer transactions holds fewer transactions than a
//!   grain of one-signer transactions. See [`plan_grains`].
//! * **Dynamic grain pulling.** Workers pull the next grain from
//!   an atomic counter instead of owning a fixed chunk, so a
//!   worker that hits cheap early-exit rejections takes more
//!   grains. Grain count is bounded, so atomic contention is
//!   negligible next to a ~tens-of-microseconds verification.
//! * **Exact-duplicate elimination.** Identical
//!   `(key, signature, message)` checks — duplicate transactions
//!   in a block, replayed signatures — are verified once per
//!   window and the verdict reused; strict verification is a
//!   deterministic pure function of those inputs, so reuse is
//!   exact. Any altered copy (malleated, re-signed, different
//!   message) is a different check and is verified itself.
//! * **Deterministic result order.** Grains are contiguous input
//!   ranges and results are merged in grain order, so output
//!   index `i` always corresponds to input index `i`, regardless
//!   of completion order, and per-transaction errors are
//!   assembled in signer order with `authorize`'s precedence.
//! * **No batch-level early exit for verdicts.**
//!   [`authorize_batch_balanced`] and
//!   [`verify_signatures_parallel`] always produce a verdict for
//!   every input; the early exit that does exist is the one
//!   inside `authorize` (structural checks before cryptography,
//!   first failing signer wins), preserved unchanged. The one
//!   early-exit API, [`first_invalid_signature`], is for callers
//!   that only need the lowest invalid index; it skips work that
//!   provably cannot change that answer and is documented as
//!   such.
//! * **Small batches stay sequential.** Below
//!   [`SEQUENTIAL_THRESHOLD_SIGNATURES`] estimated verifications,
//!   thread spawn cost rivals the work itself, so no threads are
//!   spawned.
//! * **Per-worker verifying-key cache** on both paths:
//!   `VerifyingKey::from_bytes` decompresses the curve point on
//!   every call in [`crate::auth::verify_signature`]; when the
//!   same fee payer signs many transactions, each worker caches
//!   parsed keys (bounded by [`KEY_CACHE_CAPACITY`], including
//!   negative entries for unparseable keys) and reuses them.
//!   Caches persist across grains and dedup windows for one
//!   batch call only, then are dropped — never shared across
//!   calls, pipelines, or cluster nodes, and `verify_strict`
//!   still runs on every unique check.
//!   Verdicts are identical to `verify_signature` /
//!   `authorize`: all-zero signature rejected first,
//!   unparseable key rejected as such, non-canonical `s`
//!   rejected by the cheap screen, otherwise `verify_strict`
//!   decides (including weak/small-order rejection; computing
//!   `is_weak` in the hot path was measured to tax every
//!   distinct signer for a check `verify_strict` repeats, so
//!   it lives only in the full [`prescreen_strict`] gate).
//!
//! Nothing here weakens authorization: unknown or unverifiable
//! signatures are rejected, never treated as safe, and no
//! post-quantum proof substitutes for Ed25519 authorization.
//!
//! # Measured gain (honest, this VM)
//!
//! Release timing harness: `measure_optimization` test below
//! (`--ignored --nocapture`). Before/after A/B in one process
//! on identical pre-cloned workloads (clone excluded), rounds
//! interleaved ABBA, median tx/s; "before" is the previous
//! static-chunk `authorize_batch` algorithm simulated, "after"
//! is [`authorize_batch_strict`]. This 1.5-shared-CPU VM ran 14
//! other specialists concurrently, so absolute numbers move
//! run to run (single-thread `verify_signature` measured
//! 76-115 us/check across runs); ratios within a run are the
//! quotable part, and even they carry contention noise:
//!
//! * Distinct signer per transaction (the signed-bench shape),
//!   4096 txs, workers=4: ratio 0.85-1.11x across three runs
//!   (final run 17,906 -> 19,877 tx/s); workers=1: 0.94-0.98x.
//!   **No reliable win on this shape** -- without the batch
//!   equation there is no waste to remove when every signer
//!   and signature is distinct, and dedup/cache bookkeeping
//!   costs a few percent single-threaded. Signed CLI bench
//!   interleaved old/new binary (20,000 txs, accounts=20,000,
//!   workers=4, seed=1, 3 rounds each): authorize median
//!   17,513 -> 17,827 tx/s (+1.8%, within noise; new binary
//!   also contains concurrent specialists' changes, so the
//!   in-process A/B is the clean isolation), end-to-end
//!   committed median 11,542 -> 12,045 TPS, same state root,
//!   20,000/20,000 committed both sides. Authorize remains
//!   the signed bottleneck; this change does not move the
//!   100K question on distinct-signer traffic.
//! * Repeated fee payer, distinct messages, 4096 txs,
//!   workers=4: 1.05-1.32x (key-parse cache).
//! * Exact duplicate transactions, 4096 txs, workers=4:
//!   ~88-163x (verified once; the rest is bookkeeping).
//! * Clustered repeated multi-signer sets (256x6-signer +
//!   1024x1-signer): 2.9-4.9x (dedup plus grain balancing;
//!   sets repeat, so dedup dominates -- not a pure grain
//!   measurement).
//! * Full [`prescreen_strict`] gate alone: 17-30 us/check
//!   single-threaded vs 76-115 us for `verify_signature`.
//!   A future batch equation would pay this screen per check
//!   on top of its own ~19 us/signature (upstream figure),
//!   before any torsion-free proof -- budget accordingly.
//!
//! Re-measure on uncontended validator-class hardware before
//! quoting gains externally.
//!
//! # (v1 stage + key-cache memo), measured
//!
//! The pipeline's v1 stage previously authorized per transaction
//! in static contiguous chunks via `verify_signature` (key
//! re-parsed per check, no dedup/cache, `BTreeSet` duplicate
//! scan). It now runs structural checks first, then
//! [`verify_signer_groups_strict`] (signer rounds, dedup, dynamic
//! grains, per-worker key caches with a one-entry last-key memo
//! for consecutive repeats). A/B in
//! `crates/shc-core/tests/nr17_auth_perf.rs` (`nr17_bench`,
//! ignored, release): 4096 one-signer checks, 106-byte messages,
//! workers=4, median of 7 ABBA rounds, old algorithm simulated
//! in-process vs the strict batch engine, on this 1.5-shared-CPU
//! VM (AMD EPYC 9D25, 4 vCPUs visible) with 19 other tracks
//! contending — absolutes moved ~2x between the two runs
//! (single-thread `verify_signature` 128 then 304 us/check), so
//! only the in-run ratios are quotable: distinct signers
//! 1.13-1.20x, repeated fee payer 1.26-1.42x. Legacy
//! distinct-signer `authorize_batch` measured 6,890-8,544 tx/s
//! at workers=4 in the same runs (sequential `authorize`
//! ~5,750 tx/s); no legacy-shape win is claimed beyond the memo,
//! and `verify_strict` remains the floor: this does not move
//! the 100K question without the `batch` feature decision above.
//!
//! # Strictness proof (why nothing strict rejects is accepted)
//!
//! There is no second verification equation in this module. Every
//! verdict is produced by the exact strict primitive:
//! `verify_strict` per unique signer check, behind reject-only
//! screen (all-zero, non-canonical `s`) that only
//! short-circuits cases `verify_strict` provably rejects, with
//! `authorize`'s error precedence preserved per signer. The key
//! cache stores only the result of `VerifyingKey::from_bytes`
//! (or parse failure) for exact key bytes; it is a pure
//! function of those bytes, so a cached entry decides
//! identically to re-parsing, and weak keys are rejected by
//! `verify_strict` on every use, cached or not. Duplicate elimination reuses a
//! verdict only for byte-identical `(key, signature, message)`.
//! Grain planning, dynamic pulling, worker count, and the
//! `first_invalid_signature` skip rule affect only *which
//! thread* runs a check or whether a check that cannot change
//! the answer runs at all — never a verdict. Therefore
//! malleated `s + L`, small-order `R`, weak/small-order keys,
//! all-zero and duplicate-signer inputs are rejected here iff
//! strict sequential authorization rejects them; the adversarial
//! tests below pin each of those cases against the sequential
//! verdict. If the `batch` feature is ever enabled, this proof
//! must be redone: a `verify_batch` fast path would need the
//! [`prescreen_strict`] gate on every check, a torsion-free
//! proof for every `A` and `R` (direct `curve25519-dalek`
//! dependency; small-order screening alone is insufficient,
//! see mixed torsion above), and strict re-verification of any
//! failing batch to isolate the invalid signature before any
//! verdict is reported.

use crate::auth::{AuthError, AuthorizedTransaction, has_duplicate_signer};
use crate::types::AccountId;
use crate::wire::SanitizedTransaction;
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::HashMap;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Estimated verifications below which parallel dispatch is not
/// worth thread-spawn cost and work runs on the calling thread.
pub const SEQUENTIAL_THRESHOLD_SIGNATURES: usize = 16;

/// Maximum grains created per worker. More grains balance better
/// under clustered costs; each grain pull is one atomic increment,
/// negligible against microsecond-scale verifications.
pub const GRAINS_PER_WORKER: usize = 16;

/// Maximum parsed verifying keys cached across **all** worker
/// slots for one batch call: the budget is divided
/// between slots, so total cache memory does not scale with
/// worker count. Once a slot is full, new keys are parsed per
/// use, not inserted.
pub const KEY_CACHE_CAPACITY: usize = 8192;

/// Per-slot share of the total key-cache budget.
fn key_cache_capacity_per_slot(slots: usize) -> usize {
    (KEY_CACHE_CAPACITY / slots.max(1)).max(1)
}

/// One raw signature to check, for [`verify_signatures_parallel`]
/// and [`first_invalid_signature`].
#[derive(Debug, Clone, Copy)]
pub struct SignatureCheck<'a> {
    /// Signer public key bytes.
    pub key: AccountId,
    /// 64-byte Ed25519 signature.
    pub signature: [u8; 64],
    /// Exact message bytes the signature must cover.
    pub message: &'a [u8],
}

/// Hard ceiling on worker threads, however large a `workers` value
/// the caller passes (matches `exec::MAX_WORKERS`).
pub const MAX_AUTH_WORKERS: usize = 64;

/// Resolve a requested worker count for `items` units of work.
///
/// `requested == 0` means "use available parallelism" (falling
/// back to 1 if the platform does not report it). The result is
/// at least 1 and never exceeds `items` (or 1 when `items == 0`),
/// [`MAX_AUTH_WORKERS`], or twice the hardware parallelism
/// (minimum 8). Unlike [`crate::auth::authorize_batch`], where
/// `0` means 1, callers here that want single-threaded execution
/// pass `1` explicitly. Worker count never affects verdicts or
/// ordering.
pub fn resolve_workers(requested: usize, items: usize) -> usize {
    let requested = if requested == 0 {
        std::thread::available_parallelism().map_or(1, |n| n.get())
    } else {
        requested
    };
    // Never spawn far beyond hardware parallelism.
    let hw_cap =
        std::thread::available_parallelism().map_or(8, |n| n.get().saturating_mul(2).max(8));
    requested
        .max(1)
        .min(MAX_AUTH_WORKERS)
        .min(hw_cap)
        .min(items.max(1))
}

/// Partition `costs.len()` items into contiguous grains of roughly
/// equal total cost.
///
/// `costs[i]` is the estimated verification cost of item `i`
/// (values below 1 are treated as 1). At most
/// `workers * GRAINS_PER_WORKER` grains are produced (fewer when
/// items are heavy or few); `workers` is expected already resolved
/// by [`resolve_workers`] and values below 1 are treated as 1.
/// Grains are non-empty, contiguous, in input order, and cover
/// every item exactly once. The plan is a pure function of its
/// inputs: same costs and workers, same grains. Estimates only
/// affect scheduling, never verdicts.
pub fn plan_grains(costs: &[u32], workers: usize) -> Vec<Range<usize>> {
    if costs.is_empty() {
        return Vec::new();
    }
    let workers = workers.clamp(1, MAX_AUTH_WORKERS);
    let max_grains = workers
        .saturating_mul(GRAINS_PER_WORKER)
        .min(costs.len())
        .max(1);
    let total_cost: u64 = costs.iter().map(|&c| u64::from(c.max(1))).sum();
    let target_cost = total_cost.div_ceil(max_grains as u64).max(1);

    let mut grains = Vec::with_capacity(max_grains);
    let mut start = 0usize;
    let mut accumulated: u64 = 0;
    for (index, &cost) in costs.iter().enumerate() {
        accumulated += u64::from(cost.max(1));
        let is_last = index + 1 == costs.len();
        // Cut when this grain reaches the target cost, unless it
        // is the final item. Never cut so late that remaining
        // items cannot fill the grains still allowed — that is
        // automatic here because grains are a cap, not a quota:
        // producing fewer, heavier grains is always acceptable.
        if !is_last && accumulated >= target_cost && grains.len() + 1 < max_grains {
            grains.push(start..index + 1);
            start = index + 1;
            accumulated = 0;
        }
    }
    grains.push(start..costs.len());
    grains
}

/// Number of grains [`uniform_grain_range`] splits `items` into.
fn uniform_grain_count(items: usize, workers: usize) -> usize {
    if items == 0 {
        return 0;
    }
    let max_grains = workers
        .clamp(1, MAX_AUTH_WORKERS)
        .saturating_mul(GRAINS_PER_WORKER)
        .min(items)
        .max(1);
    let grain_len = items.div_ceil(max_grains).max(1);
    items.div_ceil(grain_len)
}

/// Grain `index` of the uniform-cost split of `items`, or `None`
/// past the last grain. This is exactly the range list
/// `plan_grains(&vec![1; items], workers)` produces (pinned by a
/// unit test), computed arithmetically: the parallel verify paths
/// previously allocated a `vec![1u32; n]` cost array, ran the
/// cost-weighted planner over it, and wrapped every range in a
/// `Mutex<Option<..>>` slot just so workers could claim ranges by
/// index. Range-from-index needs none of that; the atomic counter
/// alone still hands each grain to exactly one worker.
fn uniform_grain_range(items: usize, workers: usize, index: usize) -> Option<Range<usize>> {
    if items == 0 {
        return None;
    }
    let max_grains = workers
        .clamp(1, MAX_AUTH_WORKERS)
        .saturating_mul(GRAINS_PER_WORKER)
        .min(items)
        .max(1);
    let grain_len = items.div_ceil(max_grains).max(1);
    let start = index.checked_mul(grain_len)?;
    if start >= items {
        return None;
    }
    Some(start..(start + grain_len).min(items))
}

/// Authorize a batch with cost-weighted dynamic scheduling.
///
/// Verdicts and ordering are identical to calling
/// [`crate::auth::authorize`] sequentially on each transaction:
/// output index `i` is the verdict for input index `i`, every
/// transaction gets a verdict (no batch-level early exit), and
/// the first-failure semantics inside each transaction are
/// `authorize`'s own. `workers == 0` means available parallelism
/// (see [`resolve_workers`]); pass `1` to force sequential.
pub fn authorize_batch_balanced(
    txs: Vec<SanitizedTransaction>,
    workers: usize,
) -> Vec<Result<AuthorizedTransaction, AuthError>> {
    authorize_batch_strict(txs, workers)
}

/// Bounded per-worker cache of parsed verifying keys.
/// `VerifyingKey::from_bytes` is a pure function of the key
/// bytes, so a cached entry decides identically to re-parsing;
/// weak keys are rejected by `verify_strict` on every use,
/// cached or not.
struct KeyCache {
    entries: HashMap<AccountId, Option<VerifyingKey>>,
    capacity: usize,
    /// One-entry memo of the most recently parsed key.
    /// Grains are contiguous input ranges, so a repeated fee payer
    /// presents the same key consecutively within a grain; the memo
    /// answers those without re-hashing the 32-byte key into the
    /// SipHash map on every check. It stores exactly the same
    /// `VerifyingKey::from_bytes` result (or parse failure) the map
    /// would, keyed by exact bytes, so verdicts cannot change; a
    /// distinct key pays one 32-byte comparison before the map.
    /// The memo is not counted against `capacity`: it holds one
    /// entry per worker slot, bounded by the slot count.
    last: Option<(AccountId, Option<VerifyingKey>)>,
}

impl KeyCache {
    fn new() -> Self {
        Self::with_capacity(KEY_CACHE_CAPACITY)
    }

    fn with_capacity(capacity: usize) -> Self {
        // Capacity 0 is meaningful: parse per use, insert
        // nothing. `parsed` already handles it (`len >= 0` is
        // always true, so only the no-insert path runs).
        KeyCache {
            entries: HashMap::new(),
            capacity,
            last: None,
        }
    }

    fn parsed(&mut self, key: &AccountId) -> Option<VerifyingKey> {
        if let Some((last_key, parsed)) = &self.last
            && last_key == key
        {
            return *parsed;
        }
        let parsed = self.parsed_uncached(key);
        self.last = Some((*key, parsed));
        parsed
    }

    fn parsed_uncached(&mut self, key: &AccountId) -> Option<VerifyingKey> {
        if self.entries.len() >= self.capacity {
            // Full: serve hits, parse misses without inserting.
            return match self.entries.get(key) {
                Some(cached) => *cached,
                None => VerifyingKey::from_bytes(key).ok(),
            };
        }
        // Entry API: one hash of the 32-byte key on the miss path
        // instead of get-then-insert hashing it twice. The default
        // SipHash is kept deliberately: keys are attacker-chosen
        // bytes, and a deterministic fast hash would let colliding
        // keys be precomputed against this cache.
        *self
            .entries
            .entry(*key)
            .or_insert_with(|| VerifyingKey::from_bytes(key).ok())
    }

    /// Identical verdict to [`crate::auth::verify_signature`]:
    /// all-zero signature rejected before key parsing, unparseable
    /// key rejected, otherwise `verify_strict` decides (which
    /// also rejects weak keys and malleable encodings).
    fn verify(&mut self, check: &SignatureCheck<'_>) -> bool {
        self.verify_outcome(check) == CheckOutcome::Valid
    }

    /// Strict verdict with [`crate::auth::authorize`]'s error
    /// precedence for a single signer: all-zero signature is
    /// `InvalidSignature` before the key is parsed; an
    /// unparseable key is `InvalidPublicKey`; weak key,
    /// non-canonical `s`, small-order or non-canonical `R`, and
    /// a failing equation are all `InvalidSignature`, decided
    /// by `verify_strict` itself. The cheap pre-screen rejects
    /// (zero, non-canonical `s`) only short-circuit cases
    /// `verify_strict` provably rejects too; they never accept.
    fn verify_outcome(&mut self, check: &SignatureCheck<'_>) -> CheckOutcome {
        if check.signature == [0u8; 64] {
            return CheckOutcome::InvalidSignature;
        }
        let Some(verifying_key) = self.parsed(&check.key) else {
            return CheckOutcome::InvalidPublicKey;
        };
        if !scalar_is_canonical(&check.signature) {
            return CheckOutcome::InvalidSignature;
        }
        if verifying_key
            .verify_strict(check.message, &Signature::from_bytes(&check.signature))
            .is_ok()
        {
            CheckOutcome::Valid
        } else {
            CheckOutcome::InvalidSignature
        }
    }
}

/// Outcome of one strict signature check, distinguishing an
/// unparseable signer key from a bad signature exactly as
/// [`crate::auth::authorize`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckOutcome {
    Valid,
    InvalidSignature,
    InvalidPublicKey,
}

/// Group order `L` of the Ed25519 base point, little-endian:
/// `2^252 + 27742317777372353535851937790883648493`. A signature
/// scalar `s` is canonical iff `s < L`; `verify_strict` (via
/// the library's internal signature parsing) rejects
/// non-canonical `s`, including the `s + L` malleation.
const GROUP_ORDER_LE: [u8; 32] = [
    0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Whether the signature's scalar half is canonical (`s < L`).
/// Pure byte comparison, most-significant byte first; this is
/// a reject-only screen, never an acceptance.
pub(crate) fn scalar_is_canonical(signature: &[u8; 64]) -> bool {
    // Fast path: L's top byte is 0x10, so a smaller top byte is
    // canonical and a larger one is not, whatever the low bytes say.
    // Only s with top byte exactly 0x10 needs the full comparison
    // below. Reject-only screen; verdicts unchanged.
    match signature[63].cmp(&GROUP_ORDER_LE[31]) {
        std::cmp::Ordering::Less => return true,
        std::cmp::Ordering::Greater => return false,
        std::cmp::Ordering::Equal => {}
    }
    for index in (0..31).rev() {
        match signature[32 + index].cmp(&GROUP_ORDER_LE[index]) {
            std::cmp::Ordering::Less => return true,
            std::cmp::Ordering::Greater => return false,
            std::cmp::Ordering::Equal => {}
        }
    }
    false // s == L is not canonical.
}

/// Whether a compressed Edwards-y encoding is canonical
/// (`y < p`, `p = 2^255 - 19`, ignoring the x sign bit).
/// Decompression accepts the non-canonical variants `y + p`
/// (only possible for `y < 19`); `verify_strict` rejects them
/// as `R` because the recomputed compressed `R` differs
/// byte-for-byte, while a batch equation over decompressed
/// points would not see the difference.
fn point_encoding_is_canonical(bytes: &[u8; 32]) -> bool {
    // p little-endian with the sign bit masked off the top byte.
    const P_LE: [u8; 32] = [
        0xED, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x7F,
    ];
    for index in (0..32).rev() {
        let byte = if index == 31 {
            bytes[index] & 0x7F
        } else {
            bytes[index]
        };
        match byte.cmp(&P_LE[index]) {
            std::cmp::Ordering::Less => return true,
            std::cmp::Ordering::Greater => return false,
            std::cmp::Ordering::Equal => {}
        }
    }
    false // y == p is not canonical.
}

/// Why [`prescreen_strict`] rejected a check before any
/// verification equation ran. Every variant is a case
/// `verify_strict` (plus this crate's all-zero rule) also
/// rejects; the screen never accepts a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreScreenReject {
    /// All-zero signature (this crate's admission rule).
    ZeroSignature,
    /// Scalar `s >= L`: malleated / non-canonical encoding.
    NonCanonicalScalar,
    /// Signer key does not decompress to a curve point.
    InvalidPublicKey,
    /// Signer key is small-order (weak): `verify_strict`
    /// rejects it, `verify_batch` would not.
    WeakPublicKey,
    /// Signature `R` encoding is non-canonical (`y >= p`):
    /// `verify_strict` rejects it byte-for-byte, a batch
    /// equation over decompressed points would not.
    NonCanonicalR,
    /// Signature `R` does not decompress to a curve point.
    InvalidR,
    /// Signature `R` is small-order: `verify_strict` rejects
    /// it, `verify_batch` would not.
    SmallOrderR,
}

/// Full strictness pre-screen for one check: the gate a future
/// `verify_batch` fast path must pass before its equation may
/// be trusted, and a reject-only filter today.
///
/// Checks, in order: all-zero signature, canonical `s`,
/// signer key decompresses and is not weak/small-order,
/// `R` encoding canonical, `R` decompresses and is not
/// small-order. Small-order tests use the library itself
/// (`VerifyingKey::is_weak` on the parsed point; `R` is parsed
/// through the same `VerifyingKey::from_bytes` decompression
/// `verify_strict` performs internally), so they decide
/// identically to `verify_strict`'s checks, including
/// non-canonical encodings of small-order points.
///
/// Returns the parsed verifying key on success. Success means
/// only "not rejected by the screen" — the signature must
/// still pass `verify_strict` (or, if ever approved, a batch
/// equation plus a torsion-free proof; mixed prime-plus-
/// torsion `A`/`R` pass this screen, see module docs).
/// Note the reject order here is the screen's own; per-
/// transaction error reporting keeps [`crate::auth::authorize`]
/// precedence and does not use this function.
pub fn prescreen_strict(
    key: &AccountId,
    signature: &[u8; 64],
) -> Result<VerifyingKey, PreScreenReject> {
    if signature == &[0u8; 64] {
        return Err(PreScreenReject::ZeroSignature);
    }
    if !scalar_is_canonical(signature) {
        return Err(PreScreenReject::NonCanonicalScalar);
    }
    let verifying_key =
        VerifyingKey::from_bytes(key).map_err(|_| PreScreenReject::InvalidPublicKey)?;
    if verifying_key.is_weak() {
        return Err(PreScreenReject::WeakPublicKey);
    }
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    if !point_encoding_is_canonical(&r_bytes) {
        return Err(PreScreenReject::NonCanonicalR);
    }
    let r_point = VerifyingKey::from_bytes(&r_bytes).map_err(|_| PreScreenReject::InvalidR)?;
    if r_point.is_weak() {
        return Err(PreScreenReject::SmallOrderR);
    }
    Ok(verifying_key)
}

/// Transactions processed per dedup/cache window in
/// [`authorize_batch_strict`]. Bounds dedup-map memory on huge
/// batches (an attacker-sized batch cannot force an unbounded
/// map) while staying large enough that thread spawn and
/// cache refill per window are negligible. Exact duplicates
/// split across windows are verified once per window, never
/// accepted without verification.
pub const STRICT_BATCH_WINDOW_TRANSACTIONS: usize = 8192;

/// Raw-check window and message cap (max v1 tx size).
/// Raw APIs process at most this many checks per dedup window and
/// reject longer messages without verification work.
pub const RAW_CHECK_WINDOW: usize = 8192;
pub const MAX_RAW_MESSAGE_BYTES: usize = 4096;

/// Evidence counters for one strict batch run. Counts describe
/// work actually done; they never affect verdicts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrictBatchStats {
    /// Signature checks presented (sum over transactions of
    /// required signers that reached cryptographic checking;
    /// structurally rejected transactions contribute none).
    pub presented_checks: usize,
    /// Distinct `(key, signature, message)` checks actually
    /// run through the strict verifier / pre-screen.
    pub unique_checks: usize,
    /// Presented checks answered by reusing a unique check's
    /// verdict (`presented - unique`).
    pub duplicate_checks_reused: usize,
}

/// Result of [`authorize_batch_strict_report`].
#[derive(Debug)]
pub struct AuthorizeBatchReport {
    /// Per-transaction verdicts, input order, identical to
    /// sequential [`crate::auth::authorize`].
    pub results: Vec<Result<AuthorizedTransaction, AuthError>>,
    /// Work counters for the run.
    pub stats: StrictBatchStats,
}

/// Fresh per-worker key caches for one batch call. Caches live
/// for the whole call (across grains and dedup windows) and are
/// dropped with it: a parsed key is a pure function of its
/// bytes, so reuse cannot change a verdict, and nothing is
/// shared across calls, pipelines, or cluster nodes — every
/// call still runs `verify_strict` on every unique check.
fn new_key_caches(workers: usize, _items: usize) -> Vec<KeyCache> {
    // Size slots by the worker ceiling for this call, not
    // by the item count. A multi-signer batch presents more unique
    // checks than transactions, so `verify_unique_strict` can
    // legitimately run more workers than `resolve_workers(workers,
    // txs.len())` slots; expanding then with a fresh per-slot
    // share pushed total cache capacity past KEY_CACHE_CAPACITY
    // (e.g. 2 txs x 12 signers, workers=64: one 8192 slot plus
    // seven 1024 slots). Empty caches are cheap, and
    // `resolve_workers` is monotone in items, so pre-sizing to
    // the ceiling means expansion never happens on this path.
    let slots = resolve_workers(workers, usize::MAX);
    let capacity = key_cache_capacity_per_slot(slots);
    (0..slots)
        .map(|_| KeyCache::with_capacity(capacity))
        .collect()
}

/// Verify the unique checks in parallel grains (or sequentially
/// below the threshold), one outcome per check, input order.
/// This is the seam where an approved batch equation would
/// slot in; today every outcome is `verify_strict` (behind the
/// cheap reject-only pre-screen in `KeyCache::verify_outcome`).
///
/// `caches` holds one parsed-key cache per worker slot and is
/// reused across grains and windows within a batch call
/// (previously each grain started with an empty cache, so a
/// signer repeating at a distance larger than a grain was
/// re-parsed every time). Which slot verifies a check depends
/// on dynamic grain pulling, so cache contents vary run to
/// run; verdicts do not, because a cache entry is exactly
/// `VerifyingKey::from_bytes` of the key bytes (or its parse
/// failure) and `verify_strict` still decides every check,
/// weak-key rejection included.
fn verify_unique_strict(
    unique: &[SignatureCheck<'_>],
    workers: usize,
    caches: &mut Vec<KeyCache>,
) -> Vec<CheckOutcome> {
    let workers = resolve_workers(workers, unique.len());
    if caches.is_empty() {
        caches.push(KeyCache::new());
    }
    if workers == 1 || unique.len() < SEQUENTIAL_THRESHOLD_SIGNATURES {
        let cache = &mut caches[0];
        return unique
            .iter()
            .map(|check| cache.verify_outcome(check))
            .collect();
    }
    if caches.len() < workers {
        // Expansion (only reachable with caller-supplied
        // caches now that `new_key_caches` pre-sizes) must respect
        // the total budget: new slots share only what existing
        // slots have not already claimed, possibly zero.
        let claimed: usize = caches.iter().map(|cache| cache.capacity).sum();
        let new_slots = workers - caches.len();
        let per_new_slot = KEY_CACHE_CAPACITY.saturating_sub(claimed) / new_slots;
        for _ in 0..new_slots {
            caches.push(KeyCache::with_capacity(per_new_slot));
        }
    }
    // Uniform grains computed arithmetically (identical ranges to
    // the previous cost-array + Mutex-slot plan; see
    // `uniform_grain_range`). The atomic counter alone hands each
    // grain index to exactly one worker.
    let items = unique.len();
    // Grain ranges are a function of the pre-reduction worker count;
    // keep it for `uniform_grain_range` even if fewer threads spawn.
    let grain_workers = workers;
    let workers = workers.min(uniform_grain_count(items, grain_workers));
    let next = AtomicUsize::new(0);
    // Hand each spawned worker one cache slot; surplus slots
    // stay in `caches` untouched for later windows.
    let mut worker_caches: Vec<KeyCache> = caches.drain(..workers).collect();
    // One worker's returned cache plus its (grain index, outcomes).
    type WorkerOutput = (KeyCache, Vec<(usize, Vec<CheckOutcome>)>);
    // Spawn failure degrades to calling-thread work;
    // a worker panic recomputes sequentially instead of panicking.
    let run_grains = |mut cache: KeyCache, next: &AtomicUsize| -> WorkerOutput {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(range) = uniform_grain_range(items, grain_workers, index) else {
                break;
            };
            let outcomes = range
                .map(|i| cache.verify_outcome(&unique[i]))
                .collect::<Vec<CheckOutcome>>();
            done.push((index, outcomes));
        }
        (cache, done)
    };
    let (mut per_worker, spawn_failed, panicked): (Vec<WorkerOutput>, bool, bool) =
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            let mut spawn_failed = false;
            for cache in worker_caches.drain(..) {
                let next_ref = &next;
                let run_ref = &run_grains;
                match std::thread::Builder::new()
                    .spawn_scoped(scope, move || run_ref(cache, next_ref))
                {
                    Ok(handle) => handles.push(handle),
                    Err(_) => spawn_failed = true,
                }
            }
            let mut out = Vec::new();
            let mut panicked = false;
            for handle in handles {
                match handle.join() {
                    Ok(done) => out.push(done),
                    Err(_) => panicked = true,
                }
            }
            (out, spawn_failed, panicked)
        });
    if panicked {
        // Inputs are borrowed; exact sequential recompute.
        if caches.is_empty() {
            caches.push(KeyCache::new());
        }
        let cache = &mut caches[0];
        return unique.iter().map(|c| cache.verify_outcome(c)).collect();
    }
    if spawn_failed {
        // Reuse a surplus slot if one remains so the total cache
        // budget is not exceeded by the fallback cache.
        let fallback = caches
            .pop()
            .unwrap_or_else(|| KeyCache::with_capacity(key_cache_capacity_per_slot(workers)));
        per_worker.push(run_grains(fallback, &next));
    }
    let mut returned: Vec<KeyCache> = Vec::with_capacity(workers);
    let mut chunks: Vec<(usize, Vec<CheckOutcome>)> = Vec::new();
    for (cache, done) in per_worker {
        returned.push(cache);
        chunks.extend(done);
    }
    // Restore the drained slots (order among slots is not
    // observable; each slot is one worker's cache).
    returned.append(caches);
    *caches = returned;
    // Merge in grain order into one pre-sized Vec (previously an
    // Option-per-grain Vec plus a flat_map collect).
    chunks.sort_unstable_by_key(|(index, _)| *index);
    debug_assert_eq!(chunks.len(), uniform_grain_count(items, grain_workers));
    let mut outcomes = Vec::with_capacity(items);
    for (_, chunk) in chunks {
        outcomes.extend(chunk);
    }
    debug_assert_eq!(outcomes.len(), items);
    outcomes
}

/// Deduplicate checks by exact `(key, signature, message)`.
/// Returns the unique checks (first-occurrence order) and, per
/// presented check, the index of its unique check. Reuse is
/// exact: strict verification is a deterministic pure function
/// of those three inputs, so identical inputs have identical
/// verdicts. A malleated or otherwise altered copy is a
/// different input and is verified on its own merits.
fn dedup_checks<'a>(presented: &[SignatureCheck<'a>]) -> (Vec<SignatureCheck<'a>>, Vec<usize>) {
    // Key on one SHA-256 of the message (computed
    // once per check) plus length, so crafted same-key+signature
    // long-common-prefix messages cannot force repeated full
    // comparisons. Exact byte comparison still decides reuse on a
    // hash hit, so a hash collision cannot merge distinct checks;
    // colliding distinct messages go to a capped overflow list.
    //
    // Messages up to `SHORT_MESSAGE_BYTES` skip the SHA-256.
    // The concern is unbounded comparison cost, and an exact
    // comparison of at most 256 bytes (length is in the key, so
    // only same-length messages ever compare) is bounded and
    // cheaper than hashing; typical signed messages (~106 bytes
    // for a one-signer legacy transfer) take this path. Longer
    // messages keep the SHA-256 key exactly as before. Either
    // way reuse is decided by exact byte equality, so verdicts
    // cannot change: the hash only ever grouped candidates.
    const OVERFLOW_SCAN_CAP: usize = 64;
    const SHORT_MESSAGE_BYTES: usize = 256;
    type DedupKey = (AccountId, [u8; 64], Option<[u8; 32]>, usize);
    let mut index_of: HashMap<DedupKey, usize> = HashMap::with_capacity(presented.len());
    let mut overflow: Vec<(DedupKey, &'a [u8], usize)> = Vec::new();
    let mut unique: Vec<SignatureCheck<'a>> = Vec::new();
    let mut mapping: Vec<usize> = Vec::with_capacity(presented.len());
    for check in presented {
        let key: DedupKey = (
            check.key,
            check.signature,
            (check.message.len() > SHORT_MESSAGE_BYTES).then(|| crate::hash::sha256(check.message)),
            check.message.len(),
        );
        use std::collections::hash_map::Entry;
        let id = match index_of.entry(key) {
            Entry::Occupied(entry) => {
                let id = *entry.get();
                if unique[id].message == check.message {
                    id
                } else {
                    match overflow
                        .iter()
                        .take(OVERFLOW_SCAN_CAP)
                        .find(|(k, message, _)| *k == key && *message == check.message)
                    {
                        Some(&(_, _, id)) => id,
                        None => {
                            unique.push(*check);
                            let id = unique.len() - 1;
                            if overflow.len() < OVERFLOW_SCAN_CAP {
                                overflow.push((key, check.message, id));
                            }
                            id
                        }
                    }
                }
            }
            Entry::Vacant(entry) => {
                unique.push(*check);
                let id = unique.len() - 1;
                entry.insert(id);
                id
            }
        };
        mapping.push(id);
    }
    (unique, mapping)
}

/// Authorize a batch with strictness-preserving batch
/// optimization, reporting work counters.
///
/// Verdicts, ordering, error variants, and error indices are
/// identical to calling [`crate::auth::authorize`]
/// sequentially on each transaction. The optimization is
/// purely waste removal around `verify_strict`:
///
/// * structural checks (signature count, fee payer, duplicate
///   signers) run first, allocation-free, in `authorize`'s
///   order; structurally rejected transactions do no
///   cryptographic work, exactly as in `authorize`;
/// * signer checks from structurally sound transactions are
///   flattened across the batch and exact duplicates
///   `(key, signature, message)` are verified once;
/// * unique checks run in cost-weighted grains pulled
///   dynamically by `workers` scoped threads, each worker with
///   a bounded parsed-key cache, behind a cheap reject-only
///   pre-screen (all-zero, non-canonical `s`) that only
///   short-circuits cases `verify_strict` provably rejects;
/// * per-transaction verdicts are assembled in signer order,
///   so the first failing signer decides the error, as in
///   `authorize`. Signer rounds verify signer k
///   only for transactions whose earlier signers passed, so
///   work matches sequential early exit per transaction.
///
/// `workers == 0` means available parallelism; pass `1` to
/// force sequential. Batches are processed in windows of
/// [`STRICT_BATCH_WINDOW_TRANSACTIONS`] to bound dedup memory.
pub fn authorize_batch_strict_report(
    txs: Vec<SanitizedTransaction>,
    workers: usize,
) -> AuthorizeBatchReport {
    let mut results: Vec<Result<AuthorizedTransaction, AuthError>> = Vec::with_capacity(txs.len());
    let mut stats = StrictBatchStats::default();
    // One parsed-key cache per worker slot for the whole call,
    // so signers repeating across grains/windows are parsed
    // once per slot instead of once per grain. Dropped with
    // the call; never shared across batches or nodes.
    let mut caches = new_key_caches(workers, txs.len());
    let mut iter = txs.into_iter();
    loop {
        let window: Vec<SanitizedTransaction> = iter
            .by_ref()
            .take(STRICT_BATCH_WINDOW_TRANSACTIONS)
            .collect();
        if window.is_empty() {
            break;
        }
        authorize_window(window, workers, &mut caches, &mut results, &mut stats);
    }
    AuthorizeBatchReport { results, stats }
}

/// Window size at or above which the per-transaction structural
/// and wire-binding phases of [`authorize_window`] run in
/// parallel grains. Below it, thread spawn costs more than the
/// phases themselves (each is a message re-parse plus byte
/// compares, ~microseconds per transaction) and they run on the
/// calling thread exactly as before.
const PARALLEL_STRUCTURAL_THRESHOLD: usize = 512;

/// Map a pure per-transaction predicate over `indices` of
/// `window`, in parallel grains when the window is large and
/// more than one worker is available, else sequentially.
///
/// The structural phase (incl. the signed-bytes
/// re-parse) and the wire-binding phase used to run sequentially
/// while only signature verification parallelised, so on
/// duplicate/invalid-heavy batches — where dedup and reject-only
/// screens make verification cheap — those phases were the
/// serial ceiling (~2.3 us/tx measured on the duplicates shape,
/// workers 1 and 4 alike). Both predicates are pure functions
/// of one transaction, so grain assignment cannot change a
/// verdict, an error variant, or ordering: results are merged
/// in index order. Spawn failure or a worker panic recomputes
/// the affected grain on the calling thread (same
/// pattern as `prescreen_window`).
fn parallel_tx_map<T, F>(
    window: &[SanitizedTransaction],
    indices: &[usize],
    workers: usize,
    f: F,
) -> Vec<T>
where
    T: Send,
    F: Fn(&SanitizedTransaction) -> T + Sync,
{
    let workers = resolve_workers(workers, indices.len());
    if workers <= 1 || window.len() < PARALLEL_STRUCTURAL_THRESHOLD {
        return indices.iter().map(|&i| f(&window[i])).collect();
    }
    // Static grains, several per worker: structural cost varies
    // with message size, so one chunk per worker would let a
    // grain of large messages become the straggler.
    let grain_count = (workers * GRAINS_PER_WORKER).min(indices.len());
    let grain_size = indices.len().div_ceil(grain_count);
    let grains: Vec<&[usize]> = indices.chunks(grain_size).collect();
    let mut slots: Vec<Option<Vec<T>>> = (0..grains.len()).map(|_| None).collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers.min(grains.len()) {
            let next_ref = &next;
            let grains_ref = &grains;
            let window_ref = window;
            let f_ref = &f;
            if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, move || {
                let mut done = Vec::new();
                loop {
                    let index = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(grain) = grains_ref.get(index) else {
                        break;
                    };
                    done.push((
                        index,
                        grain
                            .iter()
                            .map(|&i| f_ref(&window_ref[i]))
                            .collect::<Vec<T>>(),
                    ));
                }
                done
            }) {
                handles.push(handle);
            }
        }
        for handle in handles {
            if let Ok(done) = handle.join() {
                for (index, values) in done {
                    slots[index] = Some(values);
                }
            }
        }
    });
    let mut out = Vec::with_capacity(indices.len());
    for (index, slot) in slots.into_iter().enumerate() {
        match slot {
            Some(values) => out.extend(values),
            // Spawn failure / panic: exact sequential recompute.
            None => out.extend(grains[index].iter().map(|&i| f(&window[i]))),
        }
    }
    out
}

/// One dedup window of [`authorize_batch_strict_report`].
fn authorize_window(
    window: Vec<SanitizedTransaction>,
    workers: usize,
    caches: &mut Vec<KeyCache>,
    results: &mut Vec<Result<AuthorizedTransaction, AuthError>>,
    stats: &mut StrictBatchStats,
) {
    // Phase 1: structural verdicts (incl. Signed-bytes
    // binding), in `authorize`'s order per transaction.
    // parallel grains on large windows (see `parallel_tx_map`);
    // the predicate and its precedence are unchanged.
    let all_indices: Vec<usize> = (0..window.len()).collect();
    let mut failures: Vec<Option<AuthError>> =
        parallel_tx_map(&window, &all_indices, workers, |tx| {
            let signer_keys = tx.message.signer_keys();
            if tx.signatures.len() != signer_keys.len() {
                Some(AuthError::MissingSignature {
                    index: tx.signatures.len().min(signer_keys.len()),
                })
            } else if signer_keys.is_empty() || tx.message.fee_payer() != signer_keys[0] {
                Some(AuthError::FeePayerNotSigner)
            } else if has_duplicate_signer(signer_keys) {
                Some(AuthError::DuplicateSigner)
            } else if !tx.message_matches_signed_bytes() {
                Some(AuthError::InconsistentSignedBytes)
            } else {
                None
            }
        });
    let max_signers = window
        .iter()
        .zip(failures.iter())
        .filter(|(_, failure)| failure.is_none())
        .map(|(tx, _)| tx.message.signer_keys().len())
        .max()
        .unwrap_or(0);

    // Phase 2: signer rounds. Round k verifies signer
    // k only of transactions whose earlier signers all passed, so a
    // doomed multi-signer transaction costs exactly the checks
    // sequential authorize would run. Dedup applies per round to
    // checks actually reached.
    for signer_index in 0..max_signers {
        // Pre-size to the window; growing these by doubling
        // copied every presented check O(log n) times per round.
        let mut presented: Vec<SignatureCheck<'_>> = Vec::with_capacity(window.len());
        let mut owners: Vec<usize> = Vec::with_capacity(window.len());
        for (tx_index, tx) in window.iter().enumerate() {
            if failures[tx_index].is_some() {
                continue;
            }
            let signer_keys = tx.message.signer_keys();
            if signer_index >= signer_keys.len() {
                continue;
            }
            owners.push(tx_index);
            presented.push(SignatureCheck {
                key: signer_keys[signer_index],
                signature: tx.signatures[signer_index],
                message: &tx.message.message_bytes,
            });
        }
        if presented.is_empty() {
            break;
        }
        let (unique, mapping) = dedup_checks(&presented);
        stats.presented_checks += presented.len();
        stats.unique_checks += unique.len();
        stats.duplicate_checks_reused += presented.len() - unique.len();
        let outcomes = verify_unique_strict(&unique, workers, caches);
        drop(unique);
        drop(presented);
        for (position, tx_index) in owners.into_iter().enumerate() {
            match outcomes[mapping[position]] {
                CheckOutcome::Valid => {}
                CheckOutcome::InvalidSignature => {
                    failures[tx_index] = Some(AuthError::InvalidSignature {
                        index: signer_index,
                    });
                }
                CheckOutcome::InvalidPublicKey => {
                    failures[tx_index] = Some(AuthError::InvalidPublicKey {
                        index: signer_index,
                    });
                }
            }
        }
    }

    // Wire-bytes binding after signature rounds (parity with
    // sequential authorize error order). Parallel grains
    // on large windows, sound transactions only.
    let sound: Vec<usize> = failures
        .iter()
        .enumerate()
        .filter_map(|(index, failure)| failure.is_none().then_some(index))
        .collect();
    let wire_ok = parallel_tx_map(&window, &sound, workers, |tx| {
        tx.wire_bytes_match_signed_parts()
    });
    for (&tx_index, ok) in sound.iter().zip(wire_ok) {
        if !ok {
            failures[tx_index] = Some(AuthError::InconsistentSignedBytes);
        }
    }
    for (tx, failure) in window.into_iter().zip(failures) {
        match failure {
            Some(error) => results.push(Err(error)),
            None => {
                let signers = tx.message.signer_keys().to_vec();
                results.push(Ok(AuthorizedTransaction { tx, signers }));
            }
        }
    }
}

/// Authorize a batch with strictness-preserving batch
/// optimization. See [`authorize_batch_strict_report`] for the
/// exact semantics; this wrapper drops the work counters.
pub fn authorize_batch_strict(
    txs: Vec<SanitizedTransaction>,
    workers: usize,
) -> Vec<Result<AuthorizedTransaction, AuthError>> {
    authorize_batch_strict_report(txs, workers).results
}

/// Result of [`verify_signatures_strict_batch_report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyBatchReport {
    /// One verdict per presented check, input order; each
    /// equals [`crate::auth::verify_signature`], except that a
    /// message longer than [`MAX_RAW_MESSAGE_BYTES`] is always
    /// `false` here (inadmissible raw input) even
    /// if the signature would verify over it.
    pub verdicts: Vec<bool>,
    /// Indices of every invalid check, ascending — the
    /// fallback identification a batch equation alone cannot
    /// provide.
    pub invalid_indices: Vec<usize>,
    /// Work counters for the run.
    pub stats: StrictBatchStats,
}

/// Verify raw signatures as a strict batch, with report.
///
/// Exact duplicates are verified once; unique checks run in
/// parallel grains behind the cheap reject-only pre-screen;
/// every verdict is `verify_strict`'s, except messages longer
/// than [`MAX_RAW_MESSAGE_BYTES`], which are rejected as
/// inadmissible raw input without verification
/// and excluded from the presented/unique counters. There is no early
/// exit: one bad signature among many is identified in
/// `invalid_indices` and never poisons its neighbors.
/// `workers == 0` means available parallelism.
pub fn verify_signatures_strict_batch_report(
    checks: &[SignatureCheck<'_>],
    workers: usize,
) -> VerifyBatchReport {
    // Bounded windows; over-long messages are invalid
    // without dedup/verification work.
    let mut verdicts = vec![false; checks.len()];
    let mut stats = StrictBatchStats::default();
    let mut caches = new_key_caches(workers, checks.len().min(RAW_CHECK_WINDOW));
    for (window_start, window) in checks.chunks(RAW_CHECK_WINDOW).enumerate() {
        let base = window_start * RAW_CHECK_WINDOW;
        let admissible: Vec<SignatureCheck<'_>> = window
            .iter()
            .copied()
            .filter(|c| c.message.len() <= MAX_RAW_MESSAGE_BYTES)
            .collect();
        stats.presented_checks += admissible.len();
        let (unique, mapping) = dedup_checks(&admissible);
        stats.unique_checks += unique.len();
        stats.duplicate_checks_reused += admissible.len() - unique.len();
        let outcomes = verify_unique_strict(&unique, workers, &mut caches);
        let mut admissible_iter = mapping.iter();
        for (offset, check) in window.iter().enumerate() {
            if check.message.len() <= MAX_RAW_MESSAGE_BYTES {
                let id = *admissible_iter.next().expect("admissible aligned");
                verdicts[base + offset] = outcomes[id] == CheckOutcome::Valid;
            }
        }
    }
    let invalid_indices: Vec<usize> = verdicts
        .iter()
        .enumerate()
        .filter_map(|(index, &ok)| (!ok).then_some(index))
        .collect();
    VerifyBatchReport {
        stats,
        verdicts,
        invalid_indices,
    }
}

/// Verify raw signatures as a strict batch, one verdict per
/// check in input order. See
/// [`verify_signatures_strict_batch_report`].
pub fn verify_signatures_strict_batch(checks: &[SignatureCheck<'_>], workers: usize) -> Vec<bool> {
    verify_signatures_strict_batch_report(checks, workers).verdicts
}

/// One transaction's signer checks for
/// [`verify_signer_groups_strict`]: signature `i` must strict-verify
/// under signer key `i` over `message`. Structural authorization
/// (counts, fee payer, duplicate signers, signed-bytes binding) is
/// the caller's job and must already have passed; this type carries
/// only the cryptographic checks.
pub(crate) struct SignerGroup<'a> {
    pub signers: &'a [AccountId],
    pub signatures: &'a [[u8; 64]],
    pub message: &'a [u8],
}

/// Strict-verify many transactions' signer checks with
/// the same engine as [`authorize_batch_strict`] — signer rounds
/// (signer `k` verified only for groups whose earlier signers all
/// passed, matching sequential early exit), exact-duplicate
/// elimination, dynamic grains, per-worker parsed-key caches kept
/// across rounds and windows — instead of per-transaction
/// `verify_signature` calls that re-parse every key and cannot
/// dedup across transactions (the pipeline's old v1 stage).
///
/// Returns, per group in input order, `None` if every signature
/// strict-verified, or `Some(index)` with the first failing signer
/// index. Any strict failure counts the same here (all-zero,
/// unparseable or weak key, malleated encoding, failing equation):
/// callers that collapse these into one error variant keep their
/// exact old semantics, and no group is accepted unless every
/// signature passed `verify_strict` (behind the reject-only
/// pre-screen). Unlike the raw-check APIs there is no message
/// length cap: groups come from already-sanitized transactions,
/// and the verdict is exact for any message length.
///
/// Groups are processed in windows of
/// [`STRICT_BATCH_WINDOW_TRANSACTIONS`] to bound dedup memory.
/// `workers == 0` means available parallelism (see
/// [`resolve_workers`]); pass `1` to force sequential.
pub(crate) fn verify_signer_groups_strict(
    groups: &[SignerGroup<'_>],
    workers: usize,
) -> Vec<Option<usize>> {
    let mut first_failure: Vec<Option<usize>> = vec![None; groups.len()];
    // One key cache per worker slot for the whole call, as in
    // `authorize_batch_strict_report`.
    let mut caches = new_key_caches(workers, groups.len());
    for (window_start, window) in groups.chunks(STRICT_BATCH_WINDOW_TRANSACTIONS).enumerate() {
        let base = window_start * STRICT_BATCH_WINDOW_TRANSACTIONS;
        let max_signers = window
            .iter()
            .map(|group| group.signers.len().min(group.signatures.len()))
            .max()
            .unwrap_or(0);
        for signer_index in 0..max_signers {
            // Pre-sized, as in `authorize_window`.
            let mut presented: Vec<SignatureCheck<'_>> = Vec::with_capacity(window.len());
            let mut owners: Vec<usize> = Vec::with_capacity(window.len());
            for (offset, group) in window.iter().enumerate() {
                if first_failure[base + offset].is_some() || signer_index >= group.signers.len() {
                    continue;
                }
                // Structural checks guarantee one signature per
                // signer; a short signature list is a caller bug
                // that must fail closed, never skip verification.
                let Some(signature) = group.signatures.get(signer_index) else {
                    first_failure[base + offset] = Some(signer_index);
                    continue;
                };
                owners.push(offset);
                presented.push(SignatureCheck {
                    key: group.signers[signer_index],
                    signature: *signature,
                    message: group.message,
                });
            }
            if presented.is_empty() {
                break;
            }
            let (unique, mapping) = dedup_checks(&presented);
            let outcomes = verify_unique_strict(&unique, workers, &mut caches);
            for (position, offset) in owners.into_iter().enumerate() {
                if outcomes[mapping[position]] != CheckOutcome::Valid {
                    first_failure[base + offset] = Some(signer_index);
                }
            }
        }
    }
    first_failure
}

/// Which path [`verify_signatures_gated_batch`] took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatedBatchPath {
    /// A batch equation decided the batch. Not reachable in
    /// this build: the `batch` feature is not enabled and the
    /// torsion-free proof strict equivalence requires is not
    /// available (see module docs). The variant exists so the
    /// future path is explicit in the type, not silent.
    BatchEquation,
    /// Individual strict verification decided every verdict,
    /// either because the pre-screen rejected a check or
    /// because no batch equation is compiled in. Invalid
    /// indices are identified exactly.
    IndividualFallback,
}

/// Result of [`verify_signatures_gated_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedBatchReport {
    /// One verdict per presented check, input order.
    pub verdicts: Vec<bool>,
    /// Indices of every invalid check, ascending.
    pub invalid_indices: Vec<usize>,
    /// Per-check pre-screen outcome: `None` if the check
    /// passed [`prescreen_strict`] **or** was not screened
    /// because its message exceeds [`MAX_RAW_MESSAGE_BYTES`]
    /// (inadmissible; its verdict is `false` — `None` alone
    /// does not mean the check passed), otherwise why it was
    /// rejected before any equation ran.
    pub prescreen_rejects: Vec<Option<PreScreenReject>>,
    /// Path that decided the verdicts.
    pub path: GatedBatchPath,
}

fn prescreen_window(checks: &[SignatureCheck<'_>], workers: usize) -> Vec<Option<PreScreenReject>> {
    let prescreen_one = |c: &SignatureCheck<'_>| {
        if c.message.len() > MAX_RAW_MESSAGE_BYTES {
            None
        } else {
            prescreen_strict(&c.key, &c.signature).err()
        }
    };
    // Pre-screen in parallel chunks (spawn failure
    // falls back to the calling thread), not one sequential pass.
    let workers = resolve_workers(workers, checks.len());
    if workers <= 1 || checks.len() < SEQUENTIAL_THRESHOLD_SIGNATURES {
        return checks.iter().map(prescreen_one).collect();
    }
    {
        let chunk_size = checks.len().div_ceil(workers);
        let chunks: Vec<&[SignatureCheck<'_>]> = checks.chunks(chunk_size).collect();
        let mut slots: Vec<Option<Vec<Option<PreScreenReject>>>> =
            (0..chunks.len()).map(|_| None).collect();
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for (index, chunk) in chunks.iter().enumerate() {
                let chunk: &[SignatureCheck<'_>] = chunk;
                if let Ok(h) = std::thread::Builder::new().spawn_scoped(scope, move || {
                    (
                        index,
                        chunk
                            .iter()
                            .map(|c| {
                                if c.message.len() > MAX_RAW_MESSAGE_BYTES {
                                    None
                                } else {
                                    prescreen_strict(&c.key, &c.signature).err()
                                }
                            })
                            .collect::<Vec<_>>(),
                    )
                }) {
                    handles.push(h);
                }
            }
            for h in handles {
                if let Ok((index, done)) = h.join() {
                    slots[index] = Some(done);
                }
            }
        });
        let mut out = Vec::with_capacity(checks.len());
        for (index, slot) in slots.into_iter().enumerate() {
            match slot {
                Some(done) => out.extend(done),
                None => out.extend(chunks[index].iter().map(prescreen_one)),
            }
        }
        out
    }
}

/// Gated batch-or-fallback verification: the shape a true
/// batch fast path must take to preserve `verify_strict`
/// semantics.
///
/// Phase 1 runs the full [`prescreen_strict`] gate on every
/// check (small-order/cofactor, malleability, canonical
/// encoding). Phase 2 would run the batch equation over the
/// survivors — not compiled in here (feature `batch` off, and
/// mixed-torsion strict equivalence unproven; see module
/// docs), so phase 2 is always the individual strict fallback
/// today, which identifies every invalid index. If a batch
/// equation is ever approved, its failure must land in the
/// same fallback before any verdict is reported, because one
/// bad signature fails a whole batch without saying which.
///
/// Verdicts equal [`crate::auth::verify_signature`] per check
/// regardless of path, except messages longer than
/// [`MAX_RAW_MESSAGE_BYTES`], which are inadmissible raw input:
/// not pre-screened (`prescreen_rejects` entry `None`) and
/// always invalid. This gated path does strictly more
/// work than [`verify_signatures_strict_batch`] today (the
/// full pre-screen decompresses `R` a second time); it exists
/// to pin the gate/fallback semantics and measure the screen,
/// not as the hot path.
pub fn verify_signatures_gated_batch(
    checks: &[SignatureCheck<'_>],
    workers: usize,
) -> GatedBatchReport {
    // Over-long messages are inadmissible (the strict
    // pass rejects them without verification), so they are not
    // pre-screened; their prescreen entry is `None` and the
    // verdict is false. Processing is windowed like the strict
    // pass so temporary chunk allocations stay bounded (the
    // returned per-check vector is inherent to the API shape).
    let mut prescreen_rejects: Vec<Option<PreScreenReject>> = Vec::with_capacity(checks.len());
    for window in checks.chunks(RAW_CHECK_WINDOW) {
        prescreen_rejects.extend(prescreen_window(window, workers));
    }
    let report = verify_signatures_strict_batch_report(checks, workers);
    GatedBatchReport {
        verdicts: report.verdicts,
        invalid_indices: report.invalid_indices,
        prescreen_rejects,
        path: GatedBatchPath::IndividualFallback,
    }
}

/// Verify raw signatures in parallel, one verdict per check, in
/// input order.
///
/// Each verdict equals [`crate::auth::verify_signature`] on the
/// same inputs, except messages longer than
/// [`MAX_RAW_MESSAGE_BYTES`], which are always `false`
/// (inadmissible raw input). There is no early exit: every check is verified
/// even if earlier ones fail. `workers == 0` means available
/// parallelism; `workers == 1` runs sequentially on the calling
/// thread but still uses the verifying-key cache, which is the
/// main win when signers repeat. Exact duplicates are verified
/// once (see [`verify_signatures_strict_batch`]).
pub fn verify_signatures_parallel(checks: &[SignatureCheck<'_>], workers: usize) -> Vec<bool> {
    verify_signatures_strict_batch(checks, workers)
}

/// Find the lowest index whose signature does not verify, or
/// `None` if all verify.
///
/// This is the early-exit counterpart to
/// [`verify_signatures_parallel`] for all-or-nothing callers: it
/// does **not** produce per-check verdicts. The returned index is
/// deterministic — always the lowest invalid index, for any
/// worker count — because a worker only skips checks whose index
/// is greater than an already-found invalid index, and every
/// index below the final answer is therefore checked. Checks
/// above the answer may or may not have been verified; callers
/// must not infer anything about them. A message longer than
/// [`MAX_RAW_MESSAGE_BYTES`] counts as invalid at its index
/// (inadmissible raw input), even if its
/// signature would verify over it.
pub fn first_invalid_signature(checks: &[SignatureCheck<'_>], workers: usize) -> Option<usize> {
    // Same message-length cap as the strict batch
    // APIs — an over-long message is invalid without hashing work.
    fn check_valid(cache: &mut KeyCache, check: &SignatureCheck<'_>) -> bool {
        check.message.len() <= MAX_RAW_MESSAGE_BYTES && cache.verify(check)
    }
    let workers = resolve_workers(workers, checks.len());
    if workers == 1 || checks.len() < SEQUENTIAL_THRESHOLD_SIGNATURES {
        let mut cache = KeyCache::new();
        return checks
            .iter()
            .position(|check| !check_valid(&mut cache, check));
    }
    // Uniform grains arithmetically, as in `verify_unique_strict`.
    let items = checks.len();
    let grain_workers = workers;
    let best = AtomicUsize::new(usize::MAX);
    let next = AtomicUsize::new(0);
    let workers = workers.min(uniform_grain_count(items, grain_workers));

    let scan = || {
        let mut cache = KeyCache::with_capacity(key_cache_capacity_per_slot(workers));
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(range) = uniform_grain_range(items, grain_workers, index) else {
                break;
            };
            for check_index in range {
                if check_index > best.load(Ordering::Relaxed) {
                    break;
                }
                if !check_valid(&mut cache, &checks[check_index]) {
                    best.fetch_min(check_index, Ordering::Relaxed);
                    break;
                }
            }
        }
    };
    // Spawn failure / worker panic -> calling-thread scan
    // of remaining grains (panic: full sequential recompute).
    let (spawn_failed, panicked) = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut spawn_failed = false;
        for _ in 0..workers {
            match std::thread::Builder::new().spawn_scoped(scope, scan) {
                Ok(h) => handles.push(h),
                Err(_) => spawn_failed = true,
            }
        }
        let mut panicked = false;
        for handle in handles {
            if handle.join().is_err() {
                panicked = true;
            }
        }
        (spawn_failed, panicked)
    });
    if panicked {
        let mut cache = KeyCache::new();
        return checks
            .iter()
            .position(|check| !check_valid(&mut cache, check));
    }
    if spawn_failed {
        scan();
    }

    match best.load(Ordering::Relaxed) {
        usize::MAX => None,
        index => Some(index),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{authorize, sign_message, verify_signature};
    use crate::wire::{
        CompiledInstruction, MessageHeader, MessageVersion, SanitizedMessage,
        encode_legacy_message, encode_transaction,
    };

    fn seed(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn public_key(n: u8) -> AccountId {
        sign_message(&seed(n), b"").1
    }

    /// Legacy transaction whose required signers are `signer_seeds`
    /// in order, plus one readonly unsigned program account. Every
    /// signer signs the encoded message bytes.
    fn build_tx(signer_seeds: &[u8]) -> SanitizedTransaction {
        let account_keys: Vec<AccountId> = signer_seeds
            .iter()
            .map(|&n| public_key(n))
            .chain(std::iter::once([0xEE; 32]))
            .collect();
        let header = MessageHeader {
            num_required_signatures: signer_seeds.len() as u8,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        };
        let instructions = vec![CompiledInstruction {
            program_id_index: (account_keys.len() - 1) as u8,
            account_indices: vec![0],
            data: vec![1, 2, 3],
        }];
        let recent_blockhash = [7u8; 32];
        let message_bytes =
            encode_legacy_message(&header, &account_keys, &recent_blockhash, &instructions);
        let signatures: Vec<[u8; 64]> = signer_seeds
            .iter()
            .map(|&n| sign_message(&seed(n), &message_bytes).0)
            .collect();
        let wire_bytes = encode_transaction(&signatures, &message_bytes);
        SanitizedTransaction {
            signatures,
            message: SanitizedMessage {
                header,
                account_keys,
                recent_blockhash,
                instructions,
                address_lookups: Vec::new(),
                message_bytes,
                version: MessageVersion::Legacy,
            },
            wire_bytes,
        }
    }

    fn summarize(
        results: Vec<Result<AuthorizedTransaction, AuthError>>,
    ) -> Vec<Result<Vec<AccountId>, AuthError>> {
        results
            .into_iter()
            .map(|r| r.map(|a| a.signers().to_vec()))
            .collect()
    }

    /// `s + L` malleation of a valid signature (non-canonical `s`).
    fn malleate(signature: &[u8; 64]) -> [u8; 64] {
        const L_LE: [u8; 32] = [
            0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9,
            0xDE, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut malleated = *signature;
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = malleated[32 + i] as u16 + L_LE[i] as u16 + carry;
            malleated[32 + i] = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "s + L must fit in 32 bytes for a valid s");
        assert_ne!(malleated, *signature);
        malleated
    }

    fn make_checks(count: usize) -> (Vec<[u8; 64]>, Vec<AccountId>, Vec<Vec<u8>>) {
        let mut signatures = Vec::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        let mut messages = Vec::with_capacity(count);
        for i in 0..count {
            let message = format!("check-{i}").into_bytes();
            let (signature, key) = sign_message(&seed((i % 251) as u8), &message);
            signatures.push(signature);
            keys.push(key);
            messages.push(message);
        }
        (signatures, keys, messages)
    }

    fn as_checks<'a>(
        signatures: &[[u8; 64]],
        keys: &[AccountId],
        messages: &'a [Vec<u8>],
    ) -> Vec<SignatureCheck<'a>> {
        signatures
            .iter()
            .zip(keys)
            .zip(messages)
            .map(|((&signature, &key), message)| SignatureCheck {
                key,
                signature,
                message,
            })
            .collect()
    }

    #[test]
    fn plan_grains_covers_contiguously_and_is_deterministic() {
        assert!(plan_grains(&[], 4).is_empty());
        assert_eq!(plan_grains(&[1], 4), vec![0..1]);
        assert_eq!(plan_grains(&[5, 5], 1).len(), 2.min(GRAINS_PER_WORKER));

        // Heavy transactions clustered at the front: grains there
        // must hold fewer transactions than grains at the back.
        let mut costs = vec![8u32; 32];
        costs.extend(vec![1u32; 224]);
        let grains = plan_grains(&costs, 4);
        assert_eq!(grains, plan_grains(&costs, 4), "plan must be deterministic");
        assert!(grains.len() <= 4 * GRAINS_PER_WORKER);
        assert_eq!(grains.first().unwrap().start, 0);
        assert_eq!(grains.last().unwrap().end, costs.len());
        for pair in grains.windows(2) {
            assert_eq!(pair[0].end, pair[1].start, "grains must be contiguous");
            assert!(!pair[0].is_empty());
        }
        let grain_cost = |range: &Range<usize>| -> u64 {
            costs[range.clone()].iter().map(|&c| u64::from(c)).sum()
        };
        let max_cost = grains.iter().map(grain_cost).max().unwrap();
        let total: u64 = costs.iter().map(|&c| u64::from(c)).sum();
        // No grain may hold more than twice the fair share plus one
        // heavy item; a count-based static chunk would put
        // 32*8 + 32 = 288 of 480 cost on worker 0.
        let fair_share = total / 4;
        assert!(
            max_cost <= fair_share / 2 + 8,
            "max grain cost {max_cost} vs total {total}"
        );
        assert!(grains[0].len() < grains.last().unwrap().len());
    }

    #[test]
    fn uniform_grains_match_plan_grains_unit_costs() {
        // The arithmetic grain split must produce exactly the ranges
        // the cost-weighted planner produced for all-ones costs, so
        // the optimization cannot change scheduling shape.
        for items in [
            0usize, 1, 2, 15, 16, 17, 63, 64, 65, 100, 127, 128, 129, 1000, 8192,
        ] {
            for workers in [1usize, 2, 4, 8, 16, 64, 256, 1000] {
                let expected = plan_grains(&vec![1u32; items], workers);
                let actual: Vec<Range<usize>> = (0..uniform_grain_count(items, workers))
                    .map(|i| uniform_grain_range(items, workers, i).expect("grain in range"))
                    .collect();
                assert_eq!(actual, expected, "items={items} workers={workers}");
                assert_eq!(
                    uniform_grain_range(items, workers, expected.len()),
                    None,
                    "items={items} workers={workers}"
                );
            }
        }
    }

    #[test]
    fn scalar_canonical_boundaries() {
        // s = 0 and s = L - 1 canonical; s = L and s = L + 1 not.
        // Exercises both the top-byte fast path and the full compare
        // (top byte exactly 0x10).
        let mut sig = [0u8; 64];
        assert!(scalar_is_canonical(&sig));
        sig[32..].copy_from_slice(&GROUP_ORDER_LE);
        assert!(!scalar_is_canonical(&sig), "s == L");
        sig[32] -= 1;
        assert!(scalar_is_canonical(&sig), "s == L - 1");
        sig[32] += 2;
        assert!(!scalar_is_canonical(&sig), "s == L + 1");
        sig = [0u8; 64];
        sig[63] = 0x0F;
        sig[32..63].fill(0xFF);
        assert!(scalar_is_canonical(&sig), "top byte below 0x10");
        sig[63] = 0x11;
        assert!(!scalar_is_canonical(&sig), "top byte above 0x10");
    }

    #[test]
    fn resolve_workers_rules() {
        assert_eq!(resolve_workers(1, 100), 1);
        assert_eq!(resolve_workers(4, 100), 4);
        assert_eq!(resolve_workers(64, 3), 3);
        assert_eq!(resolve_workers(64, 0), 1);
        assert!(resolve_workers(0, 100) >= 1);
        assert!(resolve_workers(0, 2) <= 2);
    }

    #[test]
    fn balanced_batch_equals_sequential_mixed() {
        let make_batch = || {
            let mut invalid = build_tx(&[21]);
            invalid.signatures[0][10] ^= 0xFF;
            let mut missing = build_tx(&[22, 23]);
            missing.signatures.pop();
            let mut batch = vec![
                build_tx(&[11]),
                build_tx(&[12, 13]),
                invalid,
                build_tx(&[14]),
                missing,
                build_tx(&[15, 16, 17]),
            ];
            // Enough valid work to cross the parallel threshold.
            for n in 30..70u8 {
                batch.push(build_tx(&[n]));
            }
            batch
        };
        let sequential = summarize(make_batch().into_iter().map(authorize).collect());
        assert_eq!(sequential[2], Err(AuthError::InvalidSignature { index: 0 }));
        assert_eq!(sequential[4], Err(AuthError::MissingSignature { index: 1 }));
        for workers in [0usize, 1, 2, 4, 64] {
            assert_eq!(
                summarize(authorize_batch_balanced(make_batch(), workers)),
                sequential,
                "workers={workers}"
            );
        }
        assert!(authorize_batch_balanced(Vec::new(), 0).is_empty());
        assert!(authorize_batch_balanced(Vec::new(), 4).is_empty());
    }

    #[test]
    fn balanced_batch_clustered_multi_signer_preserves_order() {
        // Expensive 6-signer transactions clustered at the front —
        // the case static count-based chunking balances worst.
        let make_batch = || {
            let mut batch: Vec<SanitizedTransaction> = (0..16u8)
                .map(|i| {
                    let base = 100 + i * 6;
                    build_tx(&[base, base + 1, base + 2, base + 3, base + 4, base + 5])
                })
                .collect();
            for n in 0..64u8 {
                batch.push(build_tx(&[n]));
            }
            batch
        };
        let sequential = summarize(make_batch().into_iter().map(authorize).collect());
        assert!(sequential.iter().all(|r| r.is_ok()));
        for _ in 0..5 {
            assert_eq!(
                summarize(authorize_batch_balanced(make_batch(), 4)),
                sequential,
                "result order must not depend on completion order"
            );
        }
    }

    #[test]
    fn one_bad_signature_in_large_batch_is_identified() {
        let bad_index = 97usize;
        let make_batch = || {
            let mut batch: Vec<SanitizedTransaction> = (0..128u8).map(|n| build_tx(&[n])).collect();
            batch[bad_index].signatures[0][5] ^= 0x01;
            batch
        };
        for workers in [1usize, 2, 4, 8] {
            let results = authorize_batch_balanced(make_batch(), workers);
            assert_eq!(results.len(), 128);
            for (index, result) in results.into_iter().enumerate() {
                if index == bad_index {
                    assert_eq!(
                        result.unwrap_err(),
                        AuthError::InvalidSignature { index: 0 },
                        "workers={workers}"
                    );
                } else {
                    assert!(result.is_ok(), "index {index} workers={workers}");
                }
            }
        }
    }

    #[test]
    fn malleated_signature_in_batch_rejected_neighbors_ok() {
        let mut batch: Vec<SanitizedTransaction> = (0..64u8).map(|n| build_tx(&[n])).collect();
        batch[33].signatures[0] = malleate(&batch[33].signatures[0]);
        // High-bit tamper of s is likewise non-canonical.
        batch[34].signatures[0][63] |= 0x80;
        let results = authorize_batch_balanced(batch, 4);
        for (index, result) in results.into_iter().enumerate() {
            if index == 33 || index == 34 {
                assert_eq!(
                    result.unwrap_err(),
                    AuthError::InvalidSignature { index: 0 },
                    "index {index}"
                );
            } else {
                assert!(result.is_ok(), "index {index}");
            }
        }
    }

    #[test]
    fn verify_parallel_equals_verify_signature() {
        let (mut signatures, mut keys, messages) = make_checks(200);
        // Adversarial entries mixed in: corrupted, malleated,
        // all-zero, wrong key, unparseable key, weak key.
        signatures[3][0] ^= 1;
        signatures[57] = malleate(&signatures[57]);
        signatures[58] = [0u8; 64];
        keys[59] = public_key(200);
        let invalid_key = (0u32..10_000)
            .map(|i| {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&i.to_le_bytes());
                key[4] = 0xA5;
                key
            })
            .find(|key| VerifyingKey::from_bytes(key).is_err())
            .expect("some 32-byte strings are not valid public keys");
        keys[60] = invalid_key;
        // Identity point encoding: parses, but is small-order /
        // weak, so strict verification must reject any signature.
        let weak_key = {
            let mut key = [0u8; 32];
            key[0] = 1;
            key
        };
        let weak = VerifyingKey::from_bytes(&weak_key).expect("identity encoding parses");
        assert!(weak.is_weak(), "identity point must be weak");
        keys[61] = weak_key;

        let checks = as_checks(&signatures, &keys, &messages);
        let expected: Vec<bool> = checks
            .iter()
            .map(|c| verify_signature(&c.key, &c.signature, c.message))
            .collect();
        for index in [3usize, 57, 58, 59, 60, 61] {
            assert!(!expected[index], "index {index} must be invalid");
        }
        assert_eq!(expected.iter().filter(|&&ok| ok).count(), 200 - 6);
        for workers in [0usize, 1, 2, 4, 64] {
            assert_eq!(
                verify_signatures_parallel(&checks, workers),
                expected,
                "workers={workers}"
            );
        }
        assert!(verify_signatures_parallel(&[], 4).is_empty());
    }

    #[test]
    fn verify_parallel_repeated_and_many_distinct_keys() {
        // Same signer many times: exercises the key cache.
        let message = b"repeated fee payer";
        let (signature, key) = sign_message(&seed(9), message);
        let checks: Vec<SignatureCheck<'_>> = (0..128)
            .map(|_| SignatureCheck {
                key,
                signature,
                message,
            })
            .collect();
        assert!(verify_signatures_parallel(&checks, 4).iter().all(|&ok| ok));
        assert!(verify_signatures_parallel(&checks, 1).iter().all(|&ok| ok));

        // More distinct keys than the cache capacity: verdicts
        // must stay correct once insertion stops.
        let count = KEY_CACHE_CAPACITY + 64;
        let mut signatures = Vec::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed_bytes = [0u8; 32];
            seed_bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
            seed_bytes[8] = 0x5A;
            let (signature, key) = sign_message(&seed_bytes, b"distinct");
            signatures.push(signature);
            keys.push(key);
        }
        let messages = vec![b"distinct".to_vec(); count];
        let checks = as_checks(&signatures, &keys, &messages);
        assert!(verify_signatures_parallel(&checks, 1).iter().all(|&ok| ok));
        assert!(verify_signatures_parallel(&checks, 4).iter().all(|&ok| ok));
    }

    #[test]
    fn small_order_r_and_weak_key_in_batch_rejected_same_as_strict() {
        // Identity-point encoding: parses as a point, is small
        // order. As signature R component, verify_strict rejects
        // it even though plain/batch equations need not; as a
        // signer key it is weak and likewise rejected.
        let identity = {
            let mut bytes = [0u8; 32];
            bytes[0] = 1;
            bytes
        };
        let mut batch: Vec<SanitizedTransaction> = (0..64u8).map(|n| build_tx(&[n])).collect();
        batch[10].signatures[0][..32].copy_from_slice(&identity);
        batch[11].message.account_keys[0] = identity;
        // Weak key must be in the signed bytes themselves:
        // re-encode message/wire so consistency passes and strict
        // verification is what rejects the identity signer key.
        batch[11].message.message_bytes = encode_legacy_message(
            &batch[11].message.header,
            &batch[11].message.account_keys,
            &batch[11].message.recent_blockhash,
            &batch[11].message.instructions,
        );
        batch[11].wire_bytes =
            encode_transaction(&batch[11].signatures, &batch[11].message.message_bytes);
        // Sequential strict verdicts are the oracle.
        let sequential = summarize(batch.clone().into_iter().map(authorize).collect());
        assert_eq!(
            sequential[10],
            Err(AuthError::InvalidSignature { index: 0 })
        );
        assert_eq!(
            sequential[11],
            Err(AuthError::InvalidSignature { index: 0 })
        );
        for workers in [1usize, 4] {
            assert_eq!(
                summarize(authorize_batch_balanced(batch.clone(), workers)),
                sequential,
                "workers={workers}"
            );
        }

        // Raw path: small-order R and weak key both false, valid
        // neighbors true, identical to verify_signature.
        let (signature, key) = sign_message(&seed(3), b"small-order");
        let mut small_r = signature;
        small_r[..32].copy_from_slice(&identity);
        let checks = [
            SignatureCheck {
                key,
                signature,
                message: b"small-order",
            },
            SignatureCheck {
                key,
                signature: small_r,
                message: b"small-order",
            },
            SignatureCheck {
                key: identity,
                signature,
                message: b"small-order",
            },
            SignatureCheck {
                key,
                signature,
                message: b"small-order",
            },
        ];
        let expected: Vec<bool> = checks
            .iter()
            .map(|c| verify_signature(&c.key, &c.signature, c.message))
            .collect();
        assert_eq!(expected, vec![true, false, false, true]);
        assert_eq!(verify_signatures_parallel(&checks, 4), expected);
        assert_eq!(first_invalid_signature(&checks, 4), Some(1));
    }

    #[test]
    fn duplicate_signatures_and_duplicate_signer() {
        // Same valid signature repeated: each occurrence verified
        // on its own merits; a malleated copy among duplicates is
        // still isolated.
        let (signature, key) = sign_message(&seed(8), b"dup");
        let mut checks: Vec<SignatureCheck<'_>> = (0..64)
            .map(|_| SignatureCheck {
                key,
                signature,
                message: b"dup",
            })
            .collect();
        assert!(verify_signatures_parallel(&checks, 4).iter().all(|&ok| ok));
        checks[41].signature = malleate(&signature);
        let verdicts = verify_signatures_parallel(&checks, 4);
        assert_eq!(verdicts.iter().filter(|&&ok| !ok).count(), 1);
        assert!(!verdicts[41]);
        assert_eq!(first_invalid_signature(&checks, 4), Some(41));

        // Identical transactions repeated in a batch all pass;
        // a transaction listing the same signer twice is rejected
        // as DuplicateSigner even though both signatures verify.
        let mut batch: Vec<SanitizedTransaction> = (0..32).map(|_| build_tx(&[7])).collect();
        batch.push(build_tx(&[7, 7]));
        let results = authorize_batch_balanced(batch, 4);
        assert!(results[..32].iter().all(|r| r.is_ok()));
        assert_eq!(
            results[32].as_ref().unwrap_err(),
            &AuthError::DuplicateSigner
        );
    }

    /// Manual measurement harness (not a pass/fail test):
    /// `cargo test --release -p shc-core auth_batch::tests::measure -- --ignored --nocapture`
    ///
    /// Method: before/after A/B in one process on identical
    /// pre-cloned workloads (clone cost excluded), rounds
    /// interleaved ABBA so machine drift hits both sides, median
    /// reported as tx/s. "Before" is the previous algorithm
    /// simulated faithfully: static contiguous chunks by
    /// transaction count, sequential `authorize` per chunk
    /// (note `authorize` itself is now allocation-free, so this
    /// slightly flatters "before"; the true before/after is the
    /// signed CLI bench against the previous binary). "After" is
    /// `authorize_batch_strict`.
    #[test]
    #[ignore = "timing harness; run manually in release"]
    fn measure_optimization() {
        use std::hint::black_box;
        use std::time::{Duration, Instant};

        fn old_static_batch(
            txs: Vec<SanitizedTransaction>,
            workers: usize,
        ) -> Vec<Result<AuthorizedTransaction, AuthError>> {
            let workers = workers.max(1).min(txs.len().max(1));
            if workers == 1 {
                return txs.into_iter().map(authorize).collect();
            }
            let chunk_size = txs.len().div_ceil(workers);
            let mut chunks: Vec<Vec<SanitizedTransaction>> = Vec::with_capacity(workers);
            let mut iter = txs.into_iter();
            loop {
                let chunk: Vec<SanitizedTransaction> = iter.by_ref().take(chunk_size).collect();
                if chunk.is_empty() {
                    break;
                }
                chunks.push(chunk);
            }
            std::thread::scope(|scope| {
                let handles: Vec<_> = chunks
                    .into_iter()
                    .map(|chunk| {
                        scope.spawn(move || chunk.into_iter().map(authorize).collect::<Vec<_>>())
                    })
                    .collect();
                let mut results = Vec::new();
                for handle in handles {
                    results.extend(handle.join().expect("worker panicked"));
                }
                results
            })
        }

        fn median(mut values: Vec<Duration>) -> Duration {
            values.sort();
            values[values.len() / 2]
        }

        fn ab(label: &str, template: &[SanitizedTransaction], rounds: usize, workers: usize) {
            // Pre-clone one copy per side per round: clone cost is
            // excluded from both timers.
            let mut before_copies: Vec<Vec<SanitizedTransaction>> =
                (0..rounds).map(|_| template.to_vec()).collect();
            let mut after_copies: Vec<Vec<SanitizedTransaction>> =
                (0..rounds).map(|_| template.to_vec()).collect();
            // Warm up both paths once (untimed, small slice).
            black_box(old_static_batch(template[..64].to_vec(), workers));
            black_box(authorize_batch_strict(template[..64].to_vec(), workers));
            let mut before = Vec::new();
            let mut after = Vec::new();
            for round in 0..rounds {
                let run_before =
                    |before: &mut Vec<Duration>, copies: &mut Vec<Vec<SanitizedTransaction>>| {
                        let start = Instant::now();
                        black_box(old_static_batch(copies.remove(0), workers));
                        before.push(start.elapsed());
                    };
                let run_after =
                    |after: &mut Vec<Duration>, copies: &mut Vec<Vec<SanitizedTransaction>>| {
                        let start = Instant::now();
                        black_box(authorize_batch_strict(copies.remove(0), workers));
                        after.push(start.elapsed());
                    };
                if round % 2 == 0 {
                    run_before(&mut before, &mut before_copies);
                    run_after(&mut after, &mut after_copies);
                } else {
                    run_after(&mut after, &mut after_copies);
                    run_before(&mut before, &mut before_copies);
                }
            }
            let n = template.len() as f64;
            let before_tps = n / median(before).as_secs_f64();
            let after_tps = n / median(after).as_secs_f64();
            println!(
                "{label}: before {before_tps:.0} tx/s, after {after_tps:.0} tx/s, \
                 ratio {:.3}x (median of {rounds} interleaved rounds, workers={workers})",
                after_tps / before_tps
            );
        }

        fn tx_for_id(id: u64, signer_seed: Option<[u8; 32]>) -> SanitizedTransaction {
            let seed_bytes = signer_seed.unwrap_or_else(|| {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&id.to_le_bytes());
                bytes[8] = 0xA7;
                bytes
            });
            let (_, key) = sign_message(&seed_bytes, b"");
            let account_keys = vec![key, [0xEE; 32]];
            let header = MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            };
            let instructions = vec![CompiledInstruction {
                program_id_index: 1,
                account_indices: vec![0],
                data: vec![9],
            }];
            let mut recent_blockhash = [0u8; 32];
            recent_blockhash[..8].copy_from_slice(&id.to_le_bytes());
            let message_bytes =
                encode_legacy_message(&header, &account_keys, &recent_blockhash, &instructions);
            let (signature, _) = sign_message(&seed_bytes, &message_bytes);
            let signatures = vec![signature];
            let wire_bytes = encode_transaction(&signatures, &message_bytes);
            SanitizedTransaction {
                signatures,
                message: SanitizedMessage {
                    header,
                    account_keys,
                    recent_blockhash,
                    instructions,
                    address_lookups: Vec::new(),
                    message_bytes,
                    version: MessageVersion::Legacy,
                },
                wire_bytes,
            }
        }

        // Signed-bench shape: distinct sender per transaction.
        let distinct: Vec<SanitizedTransaction> =
            (0..4096u64).map(|id| tx_for_id(id, None)).collect();
        ab("distinct-signer 4096 txs", &distinct, 7, 4);
        ab("distinct-signer 4096 txs w=1", &distinct, 5, 1);

        // Same fee payer, distinct messages: key-cache shape.
        let repeated: Vec<SanitizedTransaction> = (0..4096u64)
            .map(|id| tx_for_id(id, Some(seed(9))))
            .collect();
        ab("repeated-signer 4096 txs", &repeated, 7, 4);

        // Exact duplicates: dedup shape.
        let duplicates: Vec<SanitizedTransaction> =
            (0..4096).map(|_| distinct[0].clone()).collect();
        ab("duplicate-tx 4096 txs", &duplicates, 7, 4);

        // Clustered multi-signer front: grain-balancing shape.
        let mut clustered: Vec<SanitizedTransaction> = (0..256u64)
            .map(|i| {
                let base = (i % 40) as u8 * 6;
                build_tx(&[base, base + 1, base + 2, base + 3, base + 4, base + 5])
            })
            .collect();
        for id in 0..1024u64 {
            clustered.push(tx_for_id(id, None));
        }
        ab(
            "clustered repeated-sets 256x6-signer + 1024x1-signer",
            &clustered,
            7,
            4,
        );

        // Pre-screen cost alone (the gate a batch equation would
        // pay per check), distinct checks, single thread.
        let (signatures, keys, messages) = make_checks(512);
        let checks = as_checks(&signatures, &keys, &messages);
        let rounds = 20;
        let start = Instant::now();
        for _ in 0..rounds {
            black_box(
                checks
                    .iter()
                    .filter(|c| prescreen_strict(&c.key, &c.signature).is_ok())
                    .count(),
            );
        }
        let prescreen_per = start.elapsed().as_secs_f64() / (rounds * checks.len()) as f64;
        let start = Instant::now();
        for _ in 0..rounds {
            black_box(
                checks
                    .iter()
                    .filter(|c| verify_signature(&c.key, &c.signature, c.message))
                    .count(),
            );
        }
        let strict_per = start.elapsed().as_secs_f64() / (rounds * checks.len()) as f64;
        println!(
            "prescreen_strict {:.2} us/check, verify_signature {:.2} us/check \
             (single thread, distinct checks)",
            prescreen_per * 1e6,
            strict_per * 1e6
        );
    }

    #[test]
    fn first_invalid_is_lowest_index_for_any_worker_count() {
        let (mut signatures, keys, messages) = make_checks(256);
        let checks = as_checks(&signatures, &keys, &messages);
        for workers in [1usize, 4] {
            assert_eq!(first_invalid_signature(&checks, workers), None);
        }
        assert_eq!(first_invalid_signature(&[], 4), None);

        // Two bad signatures: the lower index must win even though
        // a parallel worker may find the higher one first.
        signatures[200][1] ^= 0xFF;
        signatures[5] = malleate(&signatures[5]);
        let checks = as_checks(&signatures, &keys, &messages);
        for workers in [1usize, 2, 4, 8, 64] {
            for _ in 0..3 {
                assert_eq!(
                    first_invalid_signature(&checks, workers),
                    Some(5),
                    "workers={workers}"
                );
            }
        }

        // Bad signature only at the very end.
        let (mut signatures, keys, messages) = make_checks(256);
        signatures[255][63] |= 0x80;
        let checks = as_checks(&signatures, &keys, &messages);
        assert_eq!(first_invalid_signature(&checks, 4), Some(255));
    }

    #[test]
    fn nr17_signer_groups_first_failure_and_invalid_rejected() {
        // V1-stage engine: first failing signer index per
        // group, exact duplicates deduped without changing verdicts,
        // malleated/zero/flipped signatures rejected, any workers.
        let valid = build_tx(&[51, 52]);
        let mut bad_second = build_tx(&[53, 54, 55]);
        bad_second.signatures[1][0] ^= 1;
        bad_second.signatures[2] = [0u8; 64]; // later failure must not mask index 1
        let mut malleated = build_tx(&[56]);
        malleated.signatures[0] = malleate(&malleated.signatures[0]);
        let mut zero = build_tx(&[57]);
        zero.signatures[0] = [0u8; 64];
        let txs = [
            valid.clone(),
            bad_second,
            malleated,
            zero,
            valid, // exact duplicate group
        ];
        let groups: Vec<SignerGroup<'_>> = txs
            .iter()
            .map(|tx| SignerGroup {
                signers: tx.message.signer_keys(),
                signatures: &tx.signatures,
                message: &tx.message.message_bytes,
            })
            .collect();
        for workers in [1usize, 2, 4] {
            assert_eq!(
                verify_signer_groups_strict(&groups, workers),
                vec![None, Some(1), Some(0), Some(0), None],
                "workers={workers}"
            );
        }
        assert!(verify_signer_groups_strict(&[], 4).is_empty());
    }

    #[test]
    fn repeated_signer_across_windows_malleated_and_invalid_still_rejected() {
        // One signer, distinct message per transaction, spanning
        // more than one dedup window so per-worker key caches are
        // warm (and reused across windows) when the bad copies
        // arrive. Cache reuse must not change any verdict: the
        // malleated (`s + L`) and corrupted signatures in the
        // second window are rejected exactly as sequential
        // `authorize` rejects them, and every valid repeat passes.
        let count = STRICT_BATCH_WINDOW_TRANSACTIONS + 64;
        let base = build_tx(&[9]);
        let mut batch: Vec<SanitizedTransaction> = Vec::with_capacity(count);
        for i in 0..count {
            let mut tx = base.clone();
            let mut blockhash = [0u8; 32];
            blockhash[..8].copy_from_slice(&(i as u64).to_le_bytes());
            tx.message.recent_blockhash = blockhash;
            tx.message.message_bytes = encode_legacy_message(
                &tx.message.header,
                &tx.message.account_keys,
                &blockhash,
                &tx.message.instructions,
            );
            tx.signatures = vec![sign_message(&seed(9), &tx.message.message_bytes).0];
            tx.wire_bytes = encode_transaction(&tx.signatures, &tx.message.message_bytes);
            batch.push(tx);
        }
        batch[10].signatures[0][1] ^= 0xFF;
        let malleated_at = STRICT_BATCH_WINDOW_TRANSACTIONS + 1;
        batch[malleated_at].signatures[0] = malleate(&batch[malleated_at].signatures[0]);

        let expected = summarize(batch.iter().cloned().map(authorize).collect());
        for workers in [1usize, 4] {
            let got = summarize(authorize_batch_strict(batch.clone(), workers));
            assert_eq!(got, expected, "workers={workers}");
            assert_eq!(
                got[10],
                Err(AuthError::InvalidSignature { index: 0 }),
                "workers={workers}"
            );
            assert_eq!(
                got[malleated_at],
                Err(AuthError::InvalidSignature { index: 0 }),
                "workers={workers}"
            );
            assert_eq!(
                got.iter().filter(|r| r.is_ok()).count(),
                count - 2,
                "workers={workers}"
            );
        }
    }

    #[test]
    fn a4_13_key_cache_budget_divided_across_slots() {
        let caches = new_key_caches(256, 100_000);
        assert_eq!(caches.len(), resolve_workers(256, 100_000));
        let total: usize = caches.iter().map(|c| c.capacity).sum();
        assert!(total <= KEY_CACHE_CAPACITY, "total {total} over budget");
        let single = new_key_caches(1, 100_000);
        assert_eq!(single[0].capacity, KEY_CACHE_CAPACITY);
    }

    #[test]
    fn eng14_cache_budget_holds_when_unique_checks_exceed_tx_count() {
        // Regression: caches sized by transaction count (2) while
        // unique signer checks (24) legitimately run more workers
        // expanded past the total budget. Pre-sized slots plus
        // budget-aware expansion keep the sum capped either way.
        let caches = new_key_caches(64, 2);
        let total: usize = caches.iter().map(|c| c.capacity).sum();
        assert!(total <= KEY_CACHE_CAPACITY, "total {total} over budget");
        assert_eq!(caches.len(), resolve_workers(64, usize::MAX));

        // Caller-supplied undersized caches: expansion shares only
        // the unclaimed remainder (here zero), never a fresh share.
        let mut undersized = vec![KeyCache::new()];
        let (signatures, keys, messages) = make_checks(64);
        let checks = as_checks(&signatures, &keys, &messages);
        let outcomes = verify_unique_strict(&checks, 64, &mut undersized);
        assert_eq!(outcomes.len(), 64);
        let total: usize = undersized.iter().map(|c| c.capacity).sum();
        assert!(total <= KEY_CACHE_CAPACITY, "total {total} over budget");
        let entries: usize = undersized.iter().map(|c| c.entries.len()).sum();
        assert!(
            entries <= KEY_CACHE_CAPACITY,
            "entries {entries} over budget"
        );
    }

    #[test]
    fn a4_15_raw_apis_cap_message_length() {
        // A valid signature over an over-long message is invalid
        // for the raw APIs without verification work, in both the
        // sequential and parallel first-invalid paths and the
        // gated batch.
        let message = vec![7u8; MAX_RAW_MESSAGE_BYTES + 1];
        let (signature, key) = sign_message(&seed(3), &message);
        let checks = vec![
            SignatureCheck {
                key,
                signature,
                message: &message,
            },
            SignatureCheck {
                key,
                signature,
                message: &message,
            },
        ];
        assert_eq!(first_invalid_signature(&checks, 1), Some(0));
        let many: Vec<SignatureCheck<'_>> = (0..64).map(|_| checks[0]).collect();
        assert_eq!(first_invalid_signature(&many, 4), Some(0));
        let gated = verify_signatures_gated_batch(&checks, 4);
        assert_eq!(gated.verdicts, vec![false, false]);
        assert_eq!(gated.invalid_indices, vec![0, 1]);
        assert_eq!(gated.prescreen_rejects, vec![None, None]);
    }
}
