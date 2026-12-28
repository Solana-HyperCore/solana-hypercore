//! Executable invariant checks over execution evidence.
//!
//! Each helper takes the concrete artifacts of a run — states,
//! outcomes, committed transaction ids, seen sets, diffs — and returns
//! an [`InvariantResult`] with a pass/fail verdict plus evidence
//! counts, instead of merely asserting. Callers (tests, replay
//! harnesses, differential runs against an external oracle) collect
//! results into an [`InvariantReport`], whose ordering and summary
//! are deterministic: results are sorted by invariant, evidence
//! strings contain only counts, totals, and state roots, and no
//! hash-map iteration order can leak into the output.
//!
//! Scope, honestly stated: these checks verify the invariants of
//! this crate's simple execution semantics (see the exec module).
//! Lamport conservation is "conserved except fees actually charged,
//! which leave the state"; a caller whose run also credits rewards
//! or rent must account for those outside
//! [`check_lamport_conservation`]. The unauthorized check brackets
//! only the unauthorized attempts: if authorized transactions ran
//! between the two states, the state legitimately changed and the
//! check would (correctly, for its inputs) report a violation.
//! Nothing here is a proof; each check is only as strong as the
//! evidence handed to it.
//!
//! Hardening note (evidence gate): the original list/bracket checks
//! can only judge artifacts a caller hands them, so a caller could
//! hand over a compensated theft (net lamports unchanged), a
//! committed-id list with the repeat simply omitted, or fees that
//! were never tied to the transactions that supposedly paid them,
//! and still see a pass. The executable checks added alongside them
//! — [`check_deterministic_root`], [`check_deterministic_execution`],
//! [`check_fee_conservation`], [`check_replay_never_double_commits`],
//! [`check_unauthorized_wire_never_executes`], and
//! [`check_stale_version_rejection_hardened`] — therefore re-run the
//! real engine/pipeline/commit path on clones and compare against
//! the claimed artifacts. Where a run would be vacuous (empty batch,
//! no successful commit to replay, a diff with no read versions, a
//! wire batch that was not actually rejected at authorization) the
//! check fails its precondition instead of passing: no evidence is
//! not a pass. The same rule applies to the original list/bracket
//! checks: empty outcomes, empty fee lists, empty committed-id
//! lists, two empty outcome vectors, and an empty state are failed
//! preconditions (`precondition_met=false` in the evidence), never
//! vacuous passes a forged artifact bundle could hide behind.
//! Caller state is never mutated by any check here.

use std::collections::BTreeSet;

use crate::exec::Engine;
use crate::hash::to_hex;
use crate::pipeline::{Pipeline, PipelineStatus};
use crate::state::{State, StateDiff};
use crate::types::{Transaction, TxError, TxId, TxOutcome};

/// One invariant this module can check. Declaration order is the
/// canonical report order ([`Invariant::ALL`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Invariant {
    /// Total lamports decrease by exactly the fees charged.
    LamportConservation,
    /// Parallel execution reproduces sequential outcomes and root.
    ParallelEqualsSequential,
    /// Unauthorized transactions charge no fee and change no state.
    UnauthorizedNoFeeNoState,
    /// No transaction id is committed more than once, and every
    /// committed id is in the seen set.
    NoDoubleCommit,
    /// A diff whose read versions are stale is rejected atomically.
    StaleVersionRejection,
    /// The state root (and a whole execution's root/outcomes) is a
    /// deterministic function of the state/transactions: insertion
    /// order, repetition, worker count, and — for distinct `seq`s —
    /// input order cannot change it.
    DeterministicRoot,
    /// Fees are conserved exactly and lawfully: totals move by the
    /// fees charged, every charged fee equals the declared fee of
    /// its transaction, pre-check/duplicate/unauthorized failures
    /// charge nothing, and a fresh replay reproduces the claimed
    /// outcomes and final state account-for-account.
    FeeConservation,
}

impl Invariant {
    /// Every invariant, in canonical report order.
    pub const ALL: [Invariant; 7] = [
        Invariant::LamportConservation,
        Invariant::ParallelEqualsSequential,
        Invariant::UnauthorizedNoFeeNoState,
        Invariant::NoDoubleCommit,
        Invariant::StaleVersionRejection,
        Invariant::DeterministicRoot,
        Invariant::FeeConservation,
    ];

    /// Stable machine-readable name, used in report summaries.
    pub fn name(self) -> &'static str {
        match self {
            Invariant::LamportConservation => "lamport_conservation",
            Invariant::ParallelEqualsSequential => "parallel_equals_sequential",
            Invariant::UnauthorizedNoFeeNoState => "unauthorized_no_fee_no_state",
            Invariant::NoDoubleCommit => "no_double_commit",
            Invariant::StaleVersionRejection => "stale_version_rejection",
            Invariant::DeterministicRoot => "deterministic_root",
            Invariant::FeeConservation => "fee_conservation",
        }
    }
}

/// The verdict of one invariant check, with its evidence.
///
/// `checked` counts the items examined (outcomes, ids, read
/// versions, …); `violations` counts the items that broke the
/// invariant, so `passed` is exactly `violations == 0` for every
/// helper in this module. `evidence` is a deterministic
/// `key=value` string carrying the counts and totals behind the
/// verdict. Fields are public for inspection, which also means a
/// result can be forged; [`InvariantReport`] therefore never
/// trusts the `passed` flag without `violations == 0`, and its
/// totals saturate. A forged result is still not evidence — gates
/// must only consume results produced by these helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvariantResult {
    pub invariant: Invariant,
    pub passed: bool,
    pub checked: u64,
    pub violations: u64,
    pub evidence: String,
}

impl InvariantResult {
    fn new(invariant: Invariant, checked: u64, violations: u64, evidence: String) -> Self {
        Self {
            invariant,
            passed: violations == 0,
            checked,
            violations,
            evidence,
        }
    }
}

/// Most evidence characters [`InvariantReport::summary`] renders
/// per result. Helper evidence is far shorter; the cap only binds
/// forged results.
pub const MAX_SUMMARY_EVIDENCE_CHARS: usize = 512;

/// Most result lines [`InvariantReport::summary`] renders. There
/// are seven invariants; 256 lines is generous headroom for
/// duplicate/sharded results while bounding summary size against
/// a forged report carrying millions of results (each line is an
/// amplification of the caller's already-allocated vector into
/// logs). Beyond the cap the summary ends with an explicit
/// `invariant_report: FAIL ... summary_truncated=true` line, so a
/// log gate reading only the summary fails closed instead of
/// missing a failure that sorted past the cap. [`InvariantReport::passed`]
/// itself always scans every result and is unaffected.
pub const MAX_SUMMARY_RESULTS: usize = 256;

/// A deterministic collection of invariant results.
///
/// Construction sorts results into canonical invariant order, so the
/// same set of results always produces the same report and summary
/// regardless of the order checks ran in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InvariantReport {
    pub results: Vec<InvariantResult>,
}

impl InvariantReport {
    /// Build a report from results in any order. Sorting is a total
    /// order — invariant, then evidence, checked, violations, and
    /// verdict — so the same *set* of results always produces the
    /// identical report and summary, including when several results
    /// share one invariant. (A stable sort by invariant alone would
    /// leak construction order into the summary for duplicates.)
    pub fn from_results(mut results: Vec<InvariantResult>) -> Self {
        results.sort_by(|a, b| {
            a.invariant
                .cmp(&b.invariant)
                .then_with(|| a.evidence.cmp(&b.evidence))
                .then_with(|| a.checked.cmp(&b.checked))
                .then_with(|| a.violations.cmp(&b.violations))
                .then_with(|| a.passed.cmp(&b.passed))
        });
        Self { results }
    }

    /// One result counts as passing only when it examined
    /// something, its flag says pass, and it recorded no
    /// violations. A vacuous (`checked == 0`) result is no
    /// evidence for its invariant, whatever its flag claims
    /// (remainder: one genuine result must not carry a
    /// vacuous sibling through the gate).
    fn result_passes(result: &InvariantResult) -> bool {
        result.checked > 0 && result.passed && result.violations == 0
    }

    /// True only when the report is non-empty and *every* result
    /// examined something and passed. An empty report, and a
    /// report carrying any vacuous (`checked == 0`) result, are
    /// no evidence, and no evidence is not a pass — even if every
    /// vacuous result claims `passed`.
    ///
    /// `InvariantResult` fields are public, so a result can be
    /// forged with `passed = true` and `violations > 0`; the flag
    /// alone is never trusted here: a result counts as
    /// passing only when the flag and the violation count agree.
    /// A fully forged consistent result still cannot be told from
    /// a genuine one through this type — sealing the fields is
    /// the remaining F8 step and needs a workspace API change —
    /// so gates must only consume results these helpers produced.
    /// Prefer [`Self::passed_complete`] for a release gate: it
    /// also requires every invariant to be present.
    pub fn passed(&self) -> bool {
        !self.results.is_empty() && self.results.iter().all(Self::result_passes)
    }

    /// Invariants with no result in this report, in canonical
    /// order. A gate that requires the full suite checks this is
    /// empty (see [`Self::passed_complete`]) instead of assuming
    /// a passing report covered everything.
    pub fn missing(&self) -> Vec<Invariant> {
        Invariant::ALL
            .into_iter()
            .filter(|invariant| {
                !self
                    .results
                    .iter()
                    .any(|result| result.invariant == *invariant)
            })
            .collect()
    }

    /// Release-gate verdict: every invariant in
    /// [`Invariant::ALL`] is present, and every result examined
    /// something and passed ([`Self::passed`]). A report covering
    /// only a subset — however green — is not complete evidence.
    pub fn passed_complete(&self) -> bool {
        self.passed() && self.missing().is_empty()
    }

    /// The invariants that failed, in canonical order. A forged
    /// `passed = true` result carrying violations, and a vacuous
    /// result, are listed as failed, matching [`Self::passed`].
    pub fn failed(&self) -> Vec<Invariant> {
        self.results
            .iter()
            .filter(|result| !Self::result_passes(result))
            .map(|result| result.invariant)
            .collect()
    }

    /// A result recorded for `invariant`, if any. When several
    /// results share the invariant, a failing one is returned in
    /// preference to a passing one: duplicates are sorted by
    /// evidence string, so returning the first would let a forged
    /// passing duplicate whose evidence sorts early mask a genuine
    /// failure recorded for the same invariant. Gates should still
    /// prefer [`Self::passed`] / [`Self::failed`] over any single
    /// result.
    pub fn get(&self, invariant: Invariant) -> Option<&InvariantResult> {
        let mut first_passing = None;
        for result in self
            .results
            .iter()
            .filter(|result| result.invariant == invariant)
        {
            if !Self::result_passes(result) {
                return Some(result);
            }
            if first_passing.is_none() {
                first_passing = Some(result);
            }
        }
        first_passing
    }

    /// Total items examined across all checks. Saturates instead of
    /// overflowing: forged results can carry near-`u64::MAX` counts
    /// (real checkers are bounded by input lengths), and a panic or
    /// wrap here would turn an evidence summary into a DoS / a
    /// silently small total.
    pub fn total_checked(&self) -> u64 {
        self.results
            .iter()
            .fold(0u64, |total, result| total.saturating_add(result.checked))
    }

    /// Total violations across all checks. Saturating, like
    /// [`Self::total_checked`]: a forged pair of `u64::MAX` counts
    /// must saturate at `u64::MAX`, never wrap to a passing-looking
    /// small number.
    pub fn total_violations(&self) -> u64 {
        self.results.iter().fold(0u64, |total, result| {
            total.saturating_add(result.violations)
        })
    }

    /// One deterministic line per result:
    /// `name: PASS|FAIL checked=N violations=M evidence`.
    ///
    /// The verdict word follows the same rule as [`Self::passed`]
    /// (examined something, flag set, *and* zero violations — a
    /// vacuous result renders FAIL, never PASS), an empty report
    /// renders one explicit FAIL line rather than an empty string
    /// a log gate could read as "no failures", and control
    /// characters and
    /// Unicode line/paragraph separators in the evidence are
    /// replaced so a forged evidence string cannot inject extra
    /// summary lines (e.g. a fake `...: PASS` line) into a log that
    /// gates on this output — including log pipelines that split on
    /// U+2028/U+2029 rather than `\n`. Evidence is also truncated
    /// to [`MAX_SUMMARY_EVIDENCE_CHARS`] characters (marked
    /// `...[truncated]`), so a forged multi-megabyte evidence
    /// string cannot turn a summary into an allocation/log DoS.
    /// Helper-produced evidence is short plain `key=value` text and
    /// is unchanged. At most [`MAX_SUMMARY_RESULTS`] result lines
    /// are rendered; beyond that a final FAIL truncation line
    /// (with saturating totals over *all* results) closes the
    /// summary, so truncation can never hide a failure from a
    /// log gate.
    pub fn summary(&self) -> String {
        if self.results.is_empty() {
            return "invariant_report: FAIL checked=0 violations=0 \
                    results=0 precondition_met=false"
                .to_string();
        }
        let mut lines: Vec<String> = self
            .results
            .iter()
            .take(MAX_SUMMARY_RESULTS)
            .map(|result| {
                let mut chars = result.evidence.chars();
                let mut evidence: String = chars
                    .by_ref()
                    .take(MAX_SUMMARY_EVIDENCE_CHARS)
                    .map(|ch| {
                        if ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}' {
                            '?'
                        } else {
                            ch
                        }
                    })
                    .collect();
                if chars.next().is_some() {
                    evidence.push_str("...[truncated]");
                }
                format!(
                    "{}: {} checked={} violations={} {}",
                    result.invariant.name(),
                    if Self::result_passes(result) {
                        "PASS"
                    } else {
                        "FAIL"
                    },
                    result.checked,
                    result.violations,
                    evidence,
                )
            })
            .collect();
        if self.results.len() > MAX_SUMMARY_RESULTS {
            lines.push(format!(
                "invariant_report: FAIL checked={} violations={} \
                 results={} summary_truncated=true",
                self.total_checked(),
                self.total_violations(),
                self.results.len(),
            ));
        }
        lines.join("\n")
    }
}

/// Lamports are conserved except for fees actually charged: the
/// total after the run must equal the total before it minus the sum
/// of `fee_charged` over `outcomes`. Any minting, burning, or
/// unreported fee breaks the equality and is reported with the
/// signed difference. Empty `outcomes` fails the precondition:
/// equal totals with no transactions examined is not evidence.
pub fn check_lamport_conservation(
    before: &State,
    after: &State,
    outcomes: &[TxOutcome],
) -> InvariantResult {
    let fees: u128 = outcomes
        .iter()
        .map(|outcome| outcome.fee_charged as u128)
        .sum();
    let before_total = before.total_lamports();
    let after_total = after.total_lamports();
    // Exact verdict in u128 (no signed cast can wrap it): the only
    // permitted after-total satisfies after + fees == before.
    let conserved = after_total.checked_add(fees) == Some(before_total);
    // Signed difference for the evidence string. Totals are u128 sums
    // of u64 balances over a memory-bounded account set and fees are
    // a u128 sum over a memory-bounded outcome slice, so both fit in
    // i128 for any representable input; saturate rather than wrap if
    // a forged artifact ever claimed otherwise.
    let difference = i128::try_from(after_total)
        .unwrap_or(i128::MAX)
        .saturating_sub(
            i128::try_from(before_total)
                .unwrap_or(i128::MAX)
                .saturating_sub(i128::try_from(fees).unwrap_or(i128::MAX)),
        );
    let precondition_met = !outcomes.is_empty();
    let violations = u64::from(!conserved) + u64::from(!precondition_met);
    InvariantResult::new(
        Invariant::LamportConservation,
        outcomes.len() as u64,
        violations,
        format!(
            "before_total={before_total} after_total={after_total} \
             fees_charged={fees} difference={difference} \
             precondition_met={precondition_met}"
        ),
    )
}

/// Compare a parallel run against the sequential reference: outcome
/// vectors must be element-for-element equal (same ids, seqs,
/// success, errors, fees) and the final state roots must match.
pub fn compare_parallel_sequential(
    sequential_root: [u8; 32],
    sequential_outcomes: &[TxOutcome],
    parallel_root: [u8; 32],
    parallel_outcomes: &[TxOutcome],
) -> InvariantResult {
    let paired = sequential_outcomes.len().min(parallel_outcomes.len());
    let outcome_mismatches = (0..paired)
        .filter(|&index| sequential_outcomes[index] != parallel_outcomes[index])
        .count() as u64;
    let length_mismatch = sequential_outcomes.len().abs_diff(parallel_outcomes.len()) as u64;
    let root_mismatch = u64::from(sequential_root != parallel_root);
    // Two empty outcome vectors with equal roots examined nothing.
    let precondition_met = !(sequential_outcomes.is_empty() && parallel_outcomes.is_empty());
    InvariantResult::new(
        Invariant::ParallelEqualsSequential,
        sequential_outcomes.len().max(parallel_outcomes.len()) as u64,
        outcome_mismatches + length_mismatch + root_mismatch + u64::from(!precondition_met),
        format!(
            "sequential_outcomes={} parallel_outcomes={} outcome_mismatches={} \
             root_match={} sequential_root={} parallel_root={} \
             precondition_met={precondition_met}",
            sequential_outcomes.len(),
            parallel_outcomes.len(),
            outcome_mismatches,
            root_mismatch == 0,
            to_hex(&sequential_root),
            to_hex(&parallel_root),
        ),
    )
}

/// Executable form of [`compare_parallel_sequential`]: run `txs`
/// sequentially and in parallel (with `workers` threads) from clones
/// of `initial`, then compare outcomes, final roots, and seen-set
/// sizes. The caller's state is not mutated. An empty batch fails
/// the precondition instead of passing vacuously.
pub fn check_parallel_equals_sequential(
    initial: &State,
    txs: &[Transaction],
    workers: usize,
) -> InvariantResult {
    if txs.is_empty() {
        return InvariantResult::new(
            Invariant::ParallelEqualsSequential,
            0,
            1,
            "transactions=0 precondition_met=false".to_string(),
        );
    }
    let mut sequential = Engine::new(initial.clone());
    let sequential_outcomes = sequential.execute_batch(txs);
    let mut parallel = Engine::new(initial.clone());
    let parallel_outcomes = parallel.execute_parallel(txs, workers);

    let mut result = compare_parallel_sequential(
        sequential.state.state_root(),
        &sequential_outcomes,
        parallel.state.state_root(),
        &parallel_outcomes,
    );
    let seen_mismatch = u64::from(sequential.seen_count() != parallel.seen_count());
    result.violations += seen_mismatch;
    result.passed = result.violations == 0;
    result.evidence = format!(
        "{} sequential_seen={} parallel_seen={}",
        result.evidence,
        sequential.seen_count(),
        parallel.seen_count(),
    );
    result
}

/// Unauthorized transactions must charge no fee and change no state.
///
/// `fees_charged` holds the fee recorded for each unauthorized
/// attempt (for example `PipelineOutcome::fee_charged` of every
/// rejected unauthorized transaction); `before` and `after` bracket
/// exactly those attempts. Every nonzero fee is one violation, and
/// any state change (compared by full state equality, with roots in
/// the evidence) is one more. An empty fee list fails the
/// precondition: no attempt was examined.
pub fn check_unauthorized_no_fee_no_state(
    before: &State,
    after: &State,
    fees_charged: &[u64],
) -> InvariantResult {
    let nonzero_fees = fees_charged.iter().filter(|&&fee| fee != 0).count() as u64;
    let total_fees: u128 = fees_charged.iter().map(|&fee| fee as u128).sum();
    let state_changed = before != after;
    let precondition_met = !fees_charged.is_empty();
    InvariantResult::new(
        Invariant::UnauthorizedNoFeeNoState,
        fees_charged.len() as u64,
        nonzero_fees + u64::from(state_changed) + u64::from(!precondition_met),
        format!(
            "attempts={} nonzero_fees={} total_fees={} state_changed={} \
             before_root={} after_root={} precondition_met={precondition_met}",
            fees_charged.len(),
            nonzero_fees,
            total_fees,
            state_changed,
            to_hex(&before.state_root()),
            to_hex(&after.state_root()),
        ),
    )
}

/// No transaction id is committed more than once, and the seen set
/// covers every commit.
///
/// `committed_tx_ids` lists the id of every committed diff, in
/// commit order; each repeat occurrence is one violation.
/// `seen_tx_ids` is the engine's seen set (for example
/// `Engine::seen_ids`): a committed id missing from it means a
/// replay could commit again, and a duplicate inside the seen list
/// itself means the snapshot is malformed. Both count as violations.
/// An empty committed list fails the precondition: a caller that
/// simply omits every commit must not obtain a pass.
pub fn check_no_double_commit(seen_tx_ids: &[TxId], committed_tx_ids: &[TxId]) -> InvariantResult {
    let seen: BTreeSet<TxId> = seen_tx_ids.iter().copied().collect();
    let seen_duplicates = (seen_tx_ids.len() - seen.len()) as u64;

    let mut committed_once: BTreeSet<TxId> = BTreeSet::new();
    let mut repeat_commits = 0u64;
    let mut commits_not_seen = 0u64;
    for id in committed_tx_ids {
        if !committed_once.insert(*id) {
            repeat_commits += 1;
        }
        if !seen.contains(id) {
            commits_not_seen += 1;
        }
    }

    let precondition_met = !committed_tx_ids.is_empty();
    InvariantResult::new(
        Invariant::NoDoubleCommit,
        committed_tx_ids.len() as u64,
        repeat_commits + commits_not_seen + seen_duplicates + u64::from(!precondition_met),
        format!(
            "commits={} distinct_commits={} repeat_commits={} \
             commits_not_seen={} seen={} seen_duplicates={} \
             precondition_met={precondition_met}",
            committed_tx_ids.len(),
            committed_once.len(),
            repeat_commits,
            commits_not_seen,
            seen_tx_ids.len(),
            seen_duplicates,
        ),
    )
}

/// A diff whose read versions no longer match `state` must be
/// rejected, leaving the state byte-for-byte unchanged.
///
/// This is an executable check, not a re-derivation: it clones
/// `state`, attempts the real [`State::commit_diff`], and compares
/// the clone against the original. Staleness is determined
/// independently first (a read account missing, or at a different
/// version than the diff recorded). If the diff turns out not to be
/// stale, the precondition of the check was not met and the result
/// fails with that stated in the evidence — a fresh diff committing
/// cleanly must never be reported as proof that stale diffs are
/// rejected. The caller's `state` is never mutated.
pub fn check_stale_diff_is_rejected(state: &State, diff: &StateDiff) -> InvariantResult {
    let stale_reads = diff
        .read_versions
        .iter()
        .filter(|(id, read_version)| state.version_of(id) != Some(*read_version))
        .count() as u64;

    let root_before = state.state_root();
    let mut attempt = state.clone();
    let commit_result = attempt.commit_diff(diff.clone());
    let rejected = commit_result.is_err();
    let state_unchanged = attempt == *state && attempt.state_root() == root_before;

    let violations = if stale_reads == 0 {
        // Precondition not met: nothing stale was presented, so this
        // run is not evidence for the invariant.
        1
    } else {
        u64::from(!rejected) + u64::from(!state_unchanged)
    };

    InvariantResult::new(
        Invariant::StaleVersionRejection,
        diff.read_versions.len() as u64,
        violations,
        format!(
            "read_versions={} stale_reads={} rejected={} state_unchanged={} \
             precondition_met={}",
            diff.read_versions.len(),
            stale_reads,
            rejected,
            state_unchanged,
            stale_reads > 0,
        ),
    )
}

/// Indices of `txs` in canonical execution order: ascending `seq`,
/// stable so equal-`seq` transactions keep input order. This mirrors
/// the exec module's ordering rule, which is what makes outcome
/// vectors pairable with transactions at all.
fn canonical_order(txs: &[Transaction]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..txs.len()).collect();
    order.sort_by_key(|&index| txs[index].seq);
    order
}

/// The state root is a deterministic function of the state alone.
///
/// Executable legs, all on clones/rebuilds (the caller's state is
/// never mutated): the root is recomputed repeatedly, recomputed on
/// a clone, and recomputed on a state rebuilt by inserting the same
/// accounts in reverse sorted order. Any insertion-order leak (for
/// example a hash-map iteration order reaching the commitment) or
/// nondeterminism in the hash path breaks at least one leg. Field
/// sensitivity — that changing lamports/owner/data/nonce/version
/// changes the root — is a property of the commitment construction
/// and is covered by adversarial tests against this checker rather
/// than re-derived here, because a checker that mutates accounts
/// would need to know which mutations are representable. An empty
/// state fails the precondition (no account commitment examined).
pub fn check_deterministic_root(state: &State) -> InvariantResult {
    // An empty state commits only to a zero account count; that is
    // not evidence about the account commitment, so it fails the
    // precondition instead of passing vacuously.
    if state.is_empty() {
        return InvariantResult::new(
            Invariant::DeterministicRoot,
            0,
            1,
            format!(
                "accounts=0 root={} precondition_met=false",
                to_hex(&state.state_root())
            ),
        );
    }
    let root = state.state_root();
    let repeated_match = (0..3).all(|_| state.state_root() == root);
    let clone_match = state.clone().state_root() == root;

    let mut rebuilt = State::new();
    for (id, account) in state.accounts().iter().rev() {
        rebuilt.insert(*id, account.clone());
    }
    // Compare accounts, not whole states: tombstones are local
    // concurrency state excluded from the root, and rebuilding from
    // accounts cannot (and need not) reproduce them. Comparing
    // whole states made every state with a purged account fail
    // this check despite a perfectly deterministic root.
    let rebuilt_state_match = rebuilt.accounts() == state.accounts();
    let reverse_insertion_match = rebuilt.state_root() == root;

    let violations = u64::from(!repeated_match)
        + u64::from(!clone_match)
        + u64::from(!rebuilt_state_match)
        + u64::from(!reverse_insertion_match);
    InvariantResult::new(
        Invariant::DeterministicRoot,
        state.len() as u64,
        violations,
        format!(
            "accounts={} root={} repeated_match={} clone_match={} \
             rebuilt_state_match={} reverse_insertion_match={} \
             precondition_met=true",
            state.len(),
            to_hex(&root),
            repeated_match,
            clone_match,
            rebuilt_state_match,
            reverse_insertion_match,
        ),
    )
}

/// A whole execution is deterministic: same initial state and
/// transactions always produce the same outcomes, seen set, and
/// final root.
///
/// Executable legs, each from a fresh clone of `initial`: sequential
/// twice, parallel with `workers`, and — only when every `seq` is
/// distinct, so canonical order does not depend on input order —
/// sequential over the reversed input. Equal-`seq` ties are defined
/// to keep input order (see the exec module), so with ties present
/// the reversed leg is skipped and says so in the evidence instead
/// of manufacturing a false violation. An empty batch is no
/// evidence and fails the precondition.
pub fn check_deterministic_execution(
    initial: &State,
    txs: &[Transaction],
    workers: usize,
) -> InvariantResult {
    if txs.is_empty() {
        return InvariantResult::new(
            Invariant::DeterministicRoot,
            0,
            1,
            "transactions=0 precondition_met=false".to_string(),
        );
    }
    let run = |input: &[Transaction], parallel: bool| {
        let mut engine = Engine::new(initial.clone());
        let outcomes = if parallel {
            engine.execute_parallel(input, workers)
        } else {
            engine.execute_batch(input)
        };
        (outcomes, engine.state.state_root(), engine.seen_ids())
    };
    let reference = run(txs, false);
    let repeat = run(txs, false);
    let parallel = run(txs, true);

    let distinct_seqs = {
        let mut seqs: Vec<u64> = txs.iter().map(|tx| tx.seq).collect();
        seqs.sort_unstable();
        seqs.windows(2).all(|pair| pair[0] != pair[1])
    };
    let reversed = if distinct_seqs {
        let reversed_input: Vec<Transaction> = txs.iter().rev().cloned().collect();
        Some(run(&reversed_input, false))
    } else {
        None
    };

    let repeat_match = repeat == reference;
    let parallel_match = parallel == reference;
    let reversed_match = reversed.as_ref().map(|leg| *leg == reference);
    let violations = u64::from(!repeat_match)
        + u64::from(!parallel_match)
        + u64::from(reversed_match == Some(false));
    InvariantResult::new(
        Invariant::DeterministicRoot,
        txs.len() as u64,
        violations,
        format!(
            "transactions={} workers={} root={} repeat_match={} \
             parallel_match={} distinct_seqs={} reversed_input_match={} \
             precondition_met=true",
            txs.len(),
            workers,
            to_hex(&reference.1),
            repeat_match,
            parallel_match,
            distinct_seqs,
            match reversed_match {
                Some(value) => value.to_string(),
                None => "skipped_equal_seq_ties".to_string(),
            },
        ),
    )
}

/// Fees are conserved exactly, charged lawfully, and reproducible.
///
/// Stronger than [`check_lamport_conservation`] in three ways, each
/// aimed at a forgery the totals-only check cannot see:
///
/// 1. **Per-transaction fee law.** Outcomes are paired with
///    transactions in canonical `seq` order (the order the engine
///    returns them). Every outcome must name its transaction, have
///    `success` exactly when `error` is `None`, and charge either
///    nothing or exactly the declared fee — never a partial or
///    inflated fee. Success charges the declared fee; duplicate,
///    unknown-payer, invalid-nonce, and insufficient-for-fee
///    failures charge nothing; transfer failures charge the declared
///    fee. (`Overflow` is deliberately unclassified: it is both a
///    no-fee pre-check and a fee-charged transfer failure.)
///    A repeated transaction id after its first canonical occurrence
///    must be a no-fee duplicate, and the first occurrence must not
///    be one — this check's precondition is a fresh engine over
///    `before` with no previously seen ids.
/// 2. **Exact totals.** `after_total + fees == before_total` in
///    checked `u128` arithmetic; minting, burning, and unreported
///    fees break it.
/// 3. **Replay.** The batch is re-executed from a clone of `before`
///    (`authorized_mode` selects the engine's authorized entry
///    point, matching how the claimed run was produced) and must
///    reproduce the claimed outcomes and the claimed final state
///    account-for-account. A compensated theft — lamports moved
///    between accounts with the total unchanged — passes leg 2 and
///    fails here.
///
/// An empty batch is no evidence and fails the precondition. The
/// caller's states are never mutated.
pub fn check_fee_conservation(
    before: &State,
    after: &State,
    txs: &[Transaction],
    outcomes: &[TxOutcome],
    authorized_mode: bool,
) -> InvariantResult {
    if txs.is_empty() && outcomes.is_empty() {
        return InvariantResult::new(
            Invariant::FeeConservation,
            0,
            1,
            "transactions=0 outcomes=0 precondition_met=false".to_string(),
        );
    }

    let order = canonical_order(txs);
    let paired = order.len().min(outcomes.len());
    let mut pairing_violations = 0u64;
    let mut fee_law_violations = 0u64;
    let mut seen_ids: BTreeSet<TxId> = BTreeSet::new();
    for position in 0..paired {
        let tx = &txs[order[position]];
        let outcome = &outcomes[position];
        if outcome.id != tx.id || outcome.seq != tx.seq {
            pairing_violations += 1;
        }
        if outcome.success != outcome.error.is_none() {
            fee_law_violations += 1;
        }
        if outcome.fee_charged != 0 && outcome.fee_charged != tx.fee {
            fee_law_violations += 1;
        }
        match outcome.error {
            None => {
                if outcome.fee_charged != tx.fee {
                    fee_law_violations += 1;
                }
            }
            Some(
                TxError::Duplicate
                | TxError::UnknownFeePayer
                | TxError::InvalidNonce { .. }
                | TxError::InsufficientForFee,
            ) => {
                if outcome.fee_charged != 0 {
                    fee_law_violations += 1;
                }
            }
            Some(
                TxError::InsufficientFunds
                | TxError::UnknownAccount
                | TxError::ZeroAmount
                | TxError::SelfTransfer,
            ) => {
                if outcome.fee_charged != tx.fee {
                    fee_law_violations += 1;
                }
            }
            // Overflow / InvalidOwner: no-fee pre-check or
            // fee-charged transfer failure; either lawful fee (0 or
            // declared, checked above) is accepted here and the
            // replay leg decides.
            Some(TxError::Overflow | TxError::InvalidOwner) => {}
        }
        if seen_ids.insert(tx.id) {
            if outcome.error == Some(TxError::Duplicate) {
                // Fresh-engine precondition: nothing was seen before
                // this batch, so a first occurrence cannot duplicate.
                fee_law_violations += 1;
            }
        } else if outcome.error != Some(TxError::Duplicate) || outcome.fee_charged != 0 {
            fee_law_violations += 1;
        }
    }
    let length_mismatch = txs.len().abs_diff(outcomes.len()) as u64;

    let fees: u128 = outcomes
        .iter()
        .map(|outcome| outcome.fee_charged as u128)
        .sum();
    let totals_conserved =
        after.total_lamports().checked_add(fees) == Some(before.total_lamports());

    let mut replay = Engine::new(before.clone());
    let replay_outcomes = if authorized_mode {
        replay.execute_batch_authorized(txs)
    } else {
        replay.execute_batch(txs)
    };
    let replay_outcome_mismatches = replay_outcomes
        .iter()
        .zip(outcomes.iter())
        .filter(|(replayed, claimed)| replayed != claimed)
        .count() as u64
        + replay_outcomes.len().abs_diff(outcomes.len()) as u64;
    let replay_state_match = replay.state == *after;
    let replay_root_match = replay.state.state_root() == after.state_root();

    let violations = pairing_violations
        + fee_law_violations
        + length_mismatch
        + u64::from(!totals_conserved)
        + replay_outcome_mismatches
        + u64::from(!replay_state_match)
        + u64::from(!replay_root_match);
    InvariantResult::new(
        Invariant::FeeConservation,
        txs.len().max(outcomes.len()) as u64,
        violations,
        format!(
            "transactions={} outcomes={} authorized_mode={} fees_charged={} \
             before_total={} after_total={} totals_conserved={} \
             pairing_violations={} fee_law_violations={} length_mismatch={} \
             replay_outcome_mismatches={} replay_state_match={} \
             replay_root_match={} precondition_met=true",
            txs.len(),
            outcomes.len(),
            authorized_mode,
            fees,
            before.total_lamports(),
            after.total_lamports(),
            totals_conserved,
            pairing_violations,
            fee_law_violations,
            length_mismatch,
            replay_outcome_mismatches,
            replay_state_match,
            replay_root_match,
        ),
    )
}

/// No transaction commits twice — proven by replaying, not by
/// trusting a committed-id list a caller could have trimmed.
///
/// Executable legs from a fresh engine over a clone of `initial`
/// (`authorized_mode` matches how the batch is meant to run):
///
/// 1. The batch runs once. Within it, every repeated id after its
///    first canonical occurrence must already be a no-fee duplicate.
/// 2. The identical batch is re-presented to the same engine until
///    a pass lands nothing new. Every transaction that has landed
///    (in leg 1 or in an earlier replay pass) must replay as a
///    no-fee duplicate — no double credit, no second fee — and the
///    final, fixed-point pass must leave the state byte-for-byte
///    unchanged. Re-presentation is iterated because a transient
///    pre-check failure does not burn its id: a nonce-gap
///    or unknown-payer transaction can legitimately land *once* on
///    a later pass, after another transaction in the batch made
///    it valid (a nonce staircase lands one more transaction per
///    pass). That first landing is not a double commit and must
///    not be reported as one. Each non-final pass lands at least
///    one new distinct id, so the iteration is bounded by the
///    number of distinct ids plus the final pass.
/// 3. Restart leg: a fresh engine over the post-run state with the
///    seen set restored from [`Engine::seen_ids`] must satisfy
///    the same fixed-point replay — the duplicate guard survives
///    the snapshot/restore boundary.
///
/// Landed ids are read from the engine's seen set
/// ([`Engine::contains_seen`]), not inferred from outcomes: a
/// zero-fee transfer failure lands (its fee/nonce diff commits)
/// while neither succeeding nor charging a fee, and
/// `InvalidOwner`/`Overflow` outcomes are ambiguous between
/// no-diff pre-checks and landed transfer failures.
///
/// Precondition: the batch is non-empty and at least one
/// transaction lands in leg 1 (success or a committed failure
/// diff). A batch where nothing ever committed cannot evidence
/// no-double-commit, so it fails the precondition instead of
/// passing vacuously. The caller's state is never mutated.
pub fn check_replay_never_double_commits(
    initial: &State,
    txs: &[Transaction],
    authorized_mode: bool,
) -> InvariantResult {
    if txs.is_empty() {
        return InvariantResult::new(
            Invariant::NoDoubleCommit,
            0,
            1,
            "transactions=0 precondition_met=false".to_string(),
        );
    }
    let run = |engine: &mut Engine| {
        if authorized_mode {
            engine.execute_batch_authorized(txs)
        } else {
            engine.execute_batch(txs)
        }
    };

    let mut engine = Engine::new(initial.clone());
    let first = run(&mut engine);
    let successes = first.iter().filter(|outcome| outcome.success).count() as u64;

    // Within-batch repeats, in canonical order.
    let order = canonical_order(txs);
    let mut seen_ids: BTreeSet<TxId> = BTreeSet::new();
    let mut within_batch_violations = 0u64;
    for (position, &index) in order.iter().enumerate() {
        if !seen_ids.insert(txs[index].id) {
            let outcome = &first[position];
            if outcome.error != Some(TxError::Duplicate) || outcome.fee_charged != 0 {
                within_batch_violations += 1;
            }
        }
    }

    let state_after_first = engine.state.clone();
    let root_after_first = engine.state.state_root();
    let seen_snapshot = engine.seen_ids();
    // Landed = recorded in the seen window. This is exact where
    // outcome inference is not: a zero-fee transfer failure lands
    // without succeeding or charging, and InvalidOwner/Overflow
    // can be either a no-diff pre-check or a landed failure.
    let first_landed: BTreeSet<TxId> = txs
        .iter()
        .map(|tx| tx.id)
        .filter(|id| engine.contains_seen(id))
        .collect();

    // Re-present the batch until a pass lands nothing new
    // (bounded: each non-final pass lands at least one new
    // distinct id). A transaction that has already landed must
    // replay as a no-fee duplicate in every pass; a transient
    // pre-check failure may land exactly once in a later pass
    // and must be a duplicate from then on. The final
    // pass, landing nothing, must leave the state unchanged.
    let distinct_ids = txs.iter().map(|tx| tx.id).collect::<BTreeSet<_>>().len();
    let replay_to_fixed_point = |engine: &mut Engine, mut landed: BTreeSet<TxId>| {
        let mut violations = 0u64;
        let mut passes = 0u64;
        loop {
            passes += 1;
            let state_before_pass = engine.state.clone();
            let root_before_pass = engine.state.state_root();
            for outcome in run(engine) {
                if landed.contains(&outcome.id) {
                    if outcome.error != Some(TxError::Duplicate)
                        || outcome.fee_charged != 0
                        || outcome.success
                    {
                        violations += 1;
                    }
                } else if outcome.error == Some(TxError::Duplicate)
                    && (outcome.fee_charged != 0 || outcome.success)
                {
                    // A duplicate verdict that still charges or
                    // succeeds is a double apply in disguise.
                    violations += 1;
                }
            }
            let mut newly_landed = 0usize;
            for tx in txs {
                if !landed.contains(&tx.id) && engine.contains_seen(&tx.id) {
                    landed.insert(tx.id);
                    newly_landed += 1;
                }
            }
            if newly_landed == 0 {
                violations += u64::from(engine.state != state_before_pass);
                violations += u64::from(engine.state.state_root() != root_before_pass);
                break;
            }
            if passes > distinct_ids as u64 {
                // Unreachable if every non-final pass lands a new
                // distinct id; fail closed rather than loop.
                violations += 1;
                break;
            }
        }
        (violations, passes)
    };
    let (replay_violations, replay_passes) =
        replay_to_fixed_point(&mut engine, first_landed.clone());

    let mut restarted = Engine::new(state_after_first.clone());
    restarted.restore_seen(seen_snapshot.iter().copied());
    let (restart_violations, restart_passes) =
        replay_to_fixed_point(&mut restarted, first_landed.clone());

    let precondition_met = !first_landed.is_empty();
    let violations = within_batch_violations
        + replay_violations
        + restart_violations
        + u64::from(!precondition_met);
    InvariantResult::new(
        Invariant::NoDoubleCommit,
        txs.len() as u64,
        violations,
        format!(
            "transactions={} authorized_mode={} first_successes={} \
             first_landed={} within_batch_violations={} \
             replay_violations={} replay_passes={} \
             restart_violations={} restart_passes={} seen={} \
             root={} precondition_met={}",
            txs.len(),
            authorized_mode,
            successes,
            first_landed.len(),
            within_batch_violations,
            replay_violations,
            replay_passes,
            restart_violations,
            restart_passes,
            seen_snapshot.len(),
            to_hex(&root_after_first),
            precondition_met,
        ),
    )
}

/// Unauthorized wire transactions never execute — proven by running
/// the real admission pipeline, not by bracketing states a caller
/// selected.
///
/// `wire_txs` must be transactions that sanitize but fail signature
/// authorization (tampered bytes, wrong signer, missing/zero
/// signature, fee payer not a signer, …). They are offered to a
/// fresh [`Pipeline`] over a clone of `initial`, and every trace of
/// execution is checked: each outcome is `Rejected` with an error,
/// zero total and priority fee; the metrics show nothing accepted,
/// executed, committed, or finalized and every rejection counted as
/// an authorization rejection; the state and root are unchanged;
/// the engine's seen set is still empty (no id consumed); and no
/// `seq` was consumed, so a later authorized transaction cannot be
/// reordered behind a ghost.
///
/// If any offered transaction is rejected for a different reason
/// (sanitize/convert/lifetime) or — worse — executes, the batch was
/// not purely unauthorized evidence: execution is counted as
/// violations, and a non-authorization rejection fails the
/// precondition. An empty batch likewise fails the precondition.
/// The caller's state is never mutated. Note the pipeline here has
/// no lookup tables and no blockhash queue, matching
/// [`Pipeline::new`]; authorization precedes both concerns, so the
/// verdict does not depend on them.
pub fn check_unauthorized_wire_never_executes(
    initial: &State,
    wire_txs: &[Vec<u8>],
    workers: usize,
) -> InvariantResult {
    if wire_txs.is_empty() {
        return InvariantResult::new(
            Invariant::UnauthorizedNoFeeNoState,
            0,
            1,
            "attempts=0 precondition_met=false".to_string(),
        );
    }
    let root_before = initial.state_root();
    let mut pipeline = Pipeline::new(initial.clone());
    let report = pipeline.process_batch(wire_txs, workers);
    let metrics = report.metrics;

    let not_rejected = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.status != PipelineStatus::Rejected)
        .count() as u64;
    let nonzero_fees = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.fee_charged != 0 || outcome.priority_fee_charged != 0)
        .count() as u64;
    let missing_errors = report
        .outcomes
        .iter()
        .filter(|outcome| outcome.error.is_none())
        .count() as u64;
    let state_unchanged = pipeline.engine().state == *initial;
    let root_unchanged =
        report.state_root == root_before && pipeline.engine().state.state_root() == root_before;
    let seen_empty = pipeline.engine().seen_count() == 0;
    let seq_unconsumed = pipeline.next_seq() == 0;
    let funnel_clean = metrics.accepted == 0
        && metrics.executed == 0
        && metrics.committed == 0
        && metrics.finalized == 0
        && metrics.failed_execution == 0
        && metrics.total_priority_fees_charged == 0;
    // Pure unauthorized evidence: every rejection is an auth one.
    let precondition_met = metrics.rejected_auth == wire_txs.len();

    let violations = not_rejected
        + nonzero_fees
        + missing_errors
        + u64::from(!state_unchanged)
        + u64::from(!root_unchanged)
        + u64::from(!seen_empty)
        + u64::from(!seq_unconsumed)
        + u64::from(!funnel_clean)
        + u64::from(!precondition_met);
    InvariantResult::new(
        Invariant::UnauthorizedNoFeeNoState,
        wire_txs.len() as u64,
        violations,
        format!(
            "attempts={} workers={} rejected_auth={} not_rejected={} \
             nonzero_fees={} missing_errors={} accepted={} executed={} \
             committed={} state_unchanged={} root_unchanged={} \
             seen_empty={} seq_unconsumed={} funnel_clean={} \
             precondition_met={}",
            wire_txs.len(),
            workers,
            metrics.rejected_auth,
            not_rejected,
            nonzero_fees,
            missing_errors,
            metrics.accepted,
            metrics.executed,
            metrics.committed,
            state_unchanged,
            root_unchanged,
            seen_empty,
            seq_unconsumed,
            funnel_clean,
            precondition_met,
        ),
    )
}

/// Most recorded read versions
/// [`check_stale_version_rejection_hardened`] forges individually.
/// Bounds checker work against adversarially huge diffs; larger
/// diffs are stride-sampled deterministically and the truncation
/// is stated in the evidence, never silent.
pub const MAX_FORGED_READ_SAMPLES: usize = 64;

/// Budget of diff entries (read versions + writes) examined across
/// all forged-read legs of
/// [`check_stale_version_rejection_hardened`]. The sample cap
/// scales down for huge diffs so total forged-leg work stays
/// bounded instead of growing as samples × diff size; at least
/// the first and last reads are always forged.
pub const MAX_FORGED_LEG_WORK_ENTRIES: usize = 1 << 20;

/// Stale-version rejection under adversarial forgery, starting from
/// a diff that is fresh against `state`.
///
/// [`check_stale_diff_is_rejected`] judges one already-stale diff.
/// This check instead takes a diff that *would* commit and attacks
/// it, requiring rejection each time. Forged-read legs run through
/// [`State::validate_diff`] on one cloned diff mutated and restored
/// per leg — `commit_diff` is exactly validate-then-apply, so a
/// validation rejection is a commit rejection with the state
/// untouched, without cloning the state and diff per leg (which
/// made checker work quadratic in an adversarially huge diff).
/// The fresh, replay, and intervening legs use the real
/// [`State::commit_diff`] on clones:
///
/// - each recorded read version forged to a neighbouring version
///   (past and future where representable) — for a diff recording
///   more reads than the sample budget ([`MAX_FORGED_READ_SAMPLES`],
///   scaled down by [`MAX_FORGED_LEG_WORK_ENTRIES`] for huge
///   diffs), a deterministic stride sample across the whole list
///   (first and last always included) is forged instead, and the
///   evidence says so (`forged_truncated=true`). The fresh commit
///   leg still validates every recorded read version;
/// - an extra read of an account that does not exist;
/// - a duplicate read entry carrying a forged version alongside the
///   true one (one true entry must not launder a stale twin);
/// - replay: commit the diff, then commit it again — the second
///   commit must not apply twice (no double credit);
/// - intervening commit: bump one read account's version first, as
///   a competing transaction would, then present the original diff.
///
/// It also flags *uncovered writes*: a write to an account that
/// already exists in `state` but whose version the diff never
/// recorded. Such a diff carries no staleness evidence for that
/// account, so replaying it after an intervening change could
/// silently overwrite newer state; execution-produced diffs always
/// record every accessed existing account. (Writes creating new
/// accounts are exempt: there is no prior version to record.)
///
/// Precondition: the diff records at least one read version and
/// commits cleanly against a clone of `state`. A diff with no read
/// versions, or one that is already stale/malformed, is not
/// evidence and fails the precondition. The caller's state and diff
/// are never mutated.
pub fn check_stale_version_rejection_hardened(state: &State, diff: &StateDiff) -> InvariantResult {
    let read_ids: BTreeSet<_> = diff.read_versions.iter().map(|(id, _)| *id).collect();
    let uncovered_writes = diff
        .writes
        .iter()
        .filter(|(id, _)| state.contains(id) && !read_ids.contains(id))
        .count() as u64;

    let mut fresh_attempt = state.clone();
    let fresh_commits = fresh_attempt.commit_diff(diff.clone()).is_ok();
    let precondition_met = !diff.read_versions.is_empty() && fresh_commits;
    if !precondition_met {
        return InvariantResult::new(
            Invariant::StaleVersionRejection,
            diff.read_versions.len() as u64,
            1 + uncovered_writes,
            format!(
                "read_versions={} writes={} uncovered_writes={} \
                 fresh_commits={} precondition_met=false",
                diff.read_versions.len(),
                diff.writes.len(),
                uncovered_writes,
                fresh_commits,
            ),
        );
    }

    // Forged-diff legs mutate one cloned diff and restore it after
    // each leg, validating against the borrowed state: no per-leg
    // state/diff clone, so checker work cannot be made quadratic
    // by an adversarially huge diff or state. A leg fails (counts
    // a violation) iff the forged diff would validate — and
    // therefore would commit.
    let mut forged = diff.clone();
    let mut forged_attempts = 0u64;
    let mut forged_violations = 0u64;
    // Deterministic stride sample when the diff records more reads
    // than the forged-leg budget: first and last entries are always
    // forged, so neither end of the list is a blind spot. The
    // sample cap also scales down with diff size so total
    // forged-leg entry examinations stay within
    // MAX_FORGED_LEG_WORK_ENTRIES (plus the first/last guarantee).
    let read_count = diff.read_versions.len();
    let entries_per_leg = read_count.saturating_add(diff.writes.len()).max(1);
    let sample_cap =
        MAX_FORGED_READ_SAMPLES.min((MAX_FORGED_LEG_WORK_ENTRIES / entries_per_leg).max(1));
    let forged_truncated = read_count > sample_cap;
    let sampled_indices: Vec<usize> = if forged_truncated {
        let stride = read_count.div_ceil(sample_cap);
        let mut indices: Vec<usize> = (0..read_count).step_by(stride).collect();
        if indices.last() != Some(&(read_count - 1)) {
            indices.push(read_count - 1);
        }
        indices
    } else {
        (0..read_count).collect()
    };
    let forged_reads_sampled = sampled_indices.len() as u64;
    for index in sampled_indices {
        let version = diff.read_versions[index].1;
        let mut neighbours = Vec::new();
        if let Some(past) = version.checked_sub(1) {
            neighbours.push(past);
        }
        if let Some(future) = version.checked_add(1) {
            neighbours.push(future);
        }
        for forged_version in neighbours {
            forged.read_versions[index].1 = forged_version;
            forged_attempts += 1;
            forged_violations += u64::from(state.validate_diff(&forged).is_ok());
            forged.read_versions[index].1 = version;
        }
    }

    // Extra read of a nonexistent account. Candidates are counter
    // ids, not only the 256 uniform ids: a state crafted to contain
    // every uniform id must not silently skip this leg while the
    // evidence claims it was rejected. If every candidate is taken
    // (a state/read set crafted against the whole candidate space),
    // the leg is reported skipped and counted as a violation —
    // incomplete evidence fails closed, never passes as rejected.
    let unknown_read = (0u64..1_024)
        .map(|counter| {
            let mut candidate = [0xA5u8; 32];
            candidate[..8].copy_from_slice(&counter.to_be_bytes());
            candidate
        })
        .find(|candidate| !state.contains(candidate) && !read_ids.contains(candidate));
    let mut unknown_read_rejected = false;
    let mut unknown_read_skipped = false;
    match unknown_read {
        Some(unknown) => {
            forged.read_versions.push((unknown, 0));
            forged_attempts += 1;
            unknown_read_rejected = state.validate_diff(&forged).is_err();
            forged_violations += u64::from(!unknown_read_rejected);
            forged.read_versions.pop();
        }
        None => {
            unknown_read_skipped = true;
            forged_violations += 1;
        }
    }

    // Duplicate read entry with a forged twin version.
    let (first_id, first_version) = diff.read_versions[0];
    let twin_version = first_version
        .checked_add(1)
        .or_else(|| first_version.checked_sub(1))
        .expect("a u64 always has a neighbour");
    forged.read_versions.push((first_id, twin_version));
    forged_attempts += 1;
    let duplicate_twin_rejected = state.validate_diff(&forged).is_err();
    forged_violations += u64::from(!duplicate_twin_rejected);
    forged.read_versions.pop();

    // Replay: second commit of the same diff must not apply twice.
    // A no-write diff replaying as a no-op is the only acceptable
    // second success; any state movement is a double apply.
    let mut replay_state = state.clone();
    replay_state
        .commit_diff(diff.clone())
        .expect("precondition: fresh diff commits");
    let after_first = replay_state.clone();
    let second_committed = replay_state.commit_diff(diff.clone()).is_ok();
    let replay_double_applied = second_committed && replay_state != after_first;

    // Intervening commit bumps a read account, then the original
    // diff is stale. Skipped only if that account's version cannot
    // be bumped (u64::MAX), which the forged legs still cover.
    let mut intervening_rejected = true;
    let mut intervening_skipped = false;
    match state.get(&first_id) {
        Some(account) if account.version != u64::MAX => {
            let bump = StateDiff {
                tx_id: diff.tx_id,
                seq: diff.seq,
                read_versions: vec![(first_id, account.version)],
                writes: vec![(first_id, account.clone())],
                fee_charged: 0,
                success: true,
            };
            let mut intervened = state.clone();
            if intervened.commit_diff(bump).is_ok() {
                let snapshot = intervened.clone();
                let rejected = intervened.commit_diff(diff.clone()).is_err();
                intervening_rejected = rejected && intervened == snapshot;
            } else {
                intervening_skipped = true;
            }
        }
        _ => intervening_skipped = true,
    }

    let violations = uncovered_writes
        + forged_violations
        + u64::from(replay_double_applied)
        + u64::from(!intervening_rejected);
    InvariantResult::new(
        Invariant::StaleVersionRejection,
        diff.read_versions.len() as u64,
        violations,
        format!(
            "read_versions={} writes={} uncovered_writes={} \
             forged_attempts={} forged_violations={} \
             forged_reads_sampled={} forged_truncated={} \
             unknown_read_rejected={} unknown_read_skipped={} \
             duplicate_twin_rejected={} \
             replay_double_applied={} intervening_rejected={} \
             intervening_skipped={} precondition_met=true",
            diff.read_versions.len(),
            diff.writes.len(),
            uncovered_writes,
            forged_attempts,
            forged_violations,
            forged_reads_sampled,
            forged_truncated,
            unknown_read_rejected,
            unknown_read_skipped,
            duplicate_twin_rejected,
            replay_double_applied,
            intervening_rejected,
            intervening_skipped,
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::execute_one;
    use crate::state::AccountState;
    use crate::types::{Transfer, TxError, account_id, tx_id};

    fn account(lamports: u64) -> AccountState {
        AccountState {
            lamports,
            owner: [0; 32],
            data: Vec::new(),
            nonce: 0,
            version: 0,
        }
    }

    /// Accounts 1..=4 funded with 1,000 lamports each.
    fn funded() -> State {
        let mut state = State::new();
        for seed in 1..=4u64 {
            state.insert(account_id(seed), account(1_000));
        }
        state
    }

    fn tx(id_seed: u64, seq: u64, payer: u64, nonce: u64, to: u64, lamports: u64) -> Transaction {
        Transaction {
            id: tx_id(id_seed),
            seq,
            fee_payer: account_id(payer),
            fee: 5,
            nonce,
            recent_blockhash: [0; 32],
            transfers: vec![Transfer {
                from: account_id(payer),
                to: account_id(to),
                lamports,
            }],
            read_accounts: Vec::new(),
            write_accounts: Vec::new(),
            compute_units: 100,
        }
    }

    /// Same-payer chain plus an independent payer and a duplicate:
    /// exercises fee charging, serialization, and duplicate rejection.
    fn workload() -> Vec<Transaction> {
        vec![
            tx(1, 0, 1, 0, 2, 100),
            tx(2, 1, 1, 1, 3, 50),
            tx(3, 2, 4, 0, 2, 25),
            tx(1, 3, 1, 2, 2, 100), // duplicate id, no fee
        ]
    }

    #[test]
    fn lamport_conservation_passes_on_real_run() {
        let before = funded();
        let mut engine = Engine::new(before.clone());
        let outcomes = engine.execute_batch(&workload());
        let result = check_lamport_conservation(&before, &engine.state, &outcomes);
        assert!(result.passed, "{}", result.evidence);
        assert_eq!(result.checked, 4);
        assert_eq!(result.violations, 0);
        // Three fees of 5; the duplicate charged nothing.
        assert!(result.evidence.contains("fees_charged=15"));
        assert!(result.evidence.contains("difference=0"));
    }

    #[test]
    fn lamport_conservation_detects_minting_and_unreported_fees() {
        let before = funded();
        let mut engine = Engine::new(before.clone());
        let outcomes = engine.execute_batch(&workload());

        // Deliberate violation: mint 1 lamport into account 2.
        let mut minted = engine.state.clone();
        let mut rich = minted.get(&account_id(2)).expect("exists").clone();
        rich.lamports += 1;
        minted.insert(account_id(2), rich);
        let result = check_lamport_conservation(&before, &minted, &outcomes);
        assert!(!result.passed);
        assert_eq!(result.violations, 1);
        assert!(result.evidence.contains("difference=1"));

        // Deliberate violation: under-report the fees charged.
        let mut lying_outcomes = outcomes.clone();
        lying_outcomes[0].fee_charged = 0;
        let result = check_lamport_conservation(&before, &engine.state, &lying_outcomes);
        assert!(!result.passed);
        assert!(result.evidence.contains("difference=-5"));
    }

    #[test]
    fn parallel_equals_sequential_passes_on_real_run() {
        let result = check_parallel_equals_sequential(&funded(), &workload(), 4);
        assert!(result.passed, "{}", result.evidence);
        assert_eq!(result.checked, 4);
        assert!(result.evidence.contains("outcome_mismatches=0"));
        assert!(result.evidence.contains("root_match=true"));
        assert!(result.evidence.contains("sequential_seen=3"));
        assert!(result.evidence.contains("parallel_seen=3"));
    }

    #[test]
    fn parallel_comparison_detects_tampered_outcome_and_root() {
        let mut engine = Engine::new(funded());
        let outcomes = engine.execute_batch(&workload());
        let root = engine.state.state_root();

        let mut tampered = outcomes.clone();
        tampered[1].fee_charged = 0;
        let result = compare_parallel_sequential(root, &outcomes, root, &tampered);
        assert!(!result.passed);
        assert_eq!(result.violations, 1);
        assert!(result.evidence.contains("outcome_mismatches=1"));

        let result = compare_parallel_sequential(root, &outcomes, [9; 32], &outcomes);
        assert!(!result.passed);
        assert_eq!(result.violations, 1);
        assert!(result.evidence.contains("root_match=false"));

        // A truncated parallel outcome vector is a violation too.
        let result = compare_parallel_sequential(root, &outcomes, root, &outcomes[..3]);
        assert!(!result.passed);
        assert_eq!(result.violations, 1);
    }

    #[test]
    fn unauthorized_no_fee_no_state_passes_and_detects_violations() {
        let state = funded();
        let result = check_unauthorized_no_fee_no_state(&state, &state.clone(), &[0, 0, 0]);
        assert!(result.passed, "{}", result.evidence);
        assert_eq!(result.checked, 3);

        // Deliberate violation: one attempt charged a fee.
        let result = check_unauthorized_no_fee_no_state(&state, &state.clone(), &[0, 5]);
        assert!(!result.passed);
        assert_eq!(result.violations, 1);
        assert!(result.evidence.contains("nonzero_fees=1"));

        // Deliberate violation: state moved despite zero fees.
        let mut moved = state.clone();
        let mut changed = moved.get(&account_id(1)).expect("exists").clone();
        changed.lamports -= 1;
        moved.insert(account_id(1), changed);
        let result = check_unauthorized_no_fee_no_state(&state, &moved, &[0]);
        assert!(!result.passed);
        assert_eq!(result.violations, 1);
        assert!(result.evidence.contains("state_changed=true"));
    }

    #[test]
    fn no_double_commit_passes_and_detects_repeats() {
        let seen = vec![tx_id(1), tx_id(2), tx_id(3)];
        let committed = vec![tx_id(1), tx_id(2)];
        let result = check_no_double_commit(&seen, &committed);
        assert!(result.passed, "{}", result.evidence);
        assert_eq!(result.checked, 2);

        // Deliberate violation: tx 1 committed twice.
        let committed = vec![tx_id(1), tx_id(2), tx_id(1)];
        let result = check_no_double_commit(&seen, &committed);
        assert!(!result.passed);
        assert_eq!(result.violations, 1);
        assert!(result.evidence.contains("repeat_commits=1"));

        // A commit missing from the seen set could replay.
        let result = check_no_double_commit(&seen, &[tx_id(99)]);
        assert!(!result.passed);
        assert!(result.evidence.contains("commits_not_seen=1"));

        // A malformed seen snapshot with a duplicate entry.
        let result = check_no_double_commit(&[tx_id(1), tx_id(1)], &[tx_id(1)]);
        assert!(!result.passed);
        assert!(result.evidence.contains("seen_duplicates=1"));
    }

    #[test]
    fn stale_diff_is_rejected_atomically() {
        let state = funded();
        let transaction = tx(1, 0, 1, 0, 2, 100);
        let (diff, outcome) = execute_one(&transaction, &state, false);
        assert!(outcome.success);
        let diff = diff.expect("success carries a diff");

        // Advance account 1's version, as a competing commit would:
        // the diff's recorded read version is now stale.
        let mut advanced = state.clone();
        let mut bumped = advanced.get(&account_id(1)).expect("exists").clone();
        bumped.version += 1;
        advanced.insert(account_id(1), bumped);

        let result = check_stale_diff_is_rejected(&advanced, &diff);
        assert!(result.passed, "{}", result.evidence);
        assert!(result.evidence.contains("rejected=true"));
        assert!(result.evidence.contains("state_unchanged=true"));
        // The check itself must not mutate the caller's state.
        assert_eq!(advanced.version_of(&account_id(1)), Some(1));
        assert_eq!(
            advanced.get(&account_id(2)).expect("exists").lamports,
            1_000
        );
    }

    #[test]
    fn stale_check_fails_when_diff_is_not_actually_stale() {
        // Deliberate non-evidence: a fresh diff commits cleanly, and
        // the check must refuse to call that a pass.
        let state = funded();
        let transaction = tx(1, 0, 1, 0, 2, 100);
        let (diff, _) = execute_one(&transaction, &state, false);
        let diff = diff.expect("success carries a diff");
        let result = check_stale_diff_is_rejected(&state, &diff);
        assert!(!result.passed);
        assert_eq!(result.violations, 1);
        assert!(result.evidence.contains("precondition_met=false"));
        assert!(result.evidence.contains("rejected=false"));
    }

    #[test]
    fn stale_check_covers_missing_read_account() {
        let state = funded();
        let mut diff = StateDiff {
            tx_id: tx_id(7),
            seq: 0,
            read_versions: vec![(account_id(404), 3)],
            writes: vec![(account_id(1), account(0))],
            fee_charged: 0,
            success: true,
        };
        let result = check_stale_diff_is_rejected(&state, &diff);
        assert!(result.passed, "{}", result.evidence);
        assert!(result.evidence.contains("stale_reads=1"));

        // Sanity: the same diff shape with a current read version is
        // not stale, so the check fails its precondition instead.
        diff.read_versions = vec![(account_id(1), 0)];
        let result = check_stale_diff_is_rejected(&state, &diff);
        assert!(!result.passed);
        assert!(result.evidence.contains("precondition_met=false"));
    }

    #[test]
    fn full_report_all_pass_and_deterministic() {
        let before = funded();
        let txs = workload();
        let mut engine = Engine::new(before.clone());
        let outcomes = engine.execute_batch(&txs);
        assert_eq!(outcomes[3].error, Some(TxError::Duplicate));

        // Committed ids: every outcome except the duplicate (which
        // produced no diff) committed exactly once.
        let committed: Vec<TxId> = outcomes[..3].iter().map(|outcome| outcome.id).collect();

        // A stale diff against the post-run state: build one from the
        // pre-run state, whose read versions the run has advanced.
        let (stale_diff, _) = execute_one(&tx(50, 9, 1, 0, 2, 10), &before, false);
        let stale_diff = stale_diff.expect("diff");

        // Deliberately shuffled input order; the report must sort it.
        let report = InvariantReport::from_results(vec![
            check_fee_conservation(&before, &engine.state, &txs, &outcomes, false),
            check_deterministic_root(&engine.state),
            check_stale_diff_is_rejected(&engine.state, &stale_diff),
            check_no_double_commit(&engine.seen_ids(), &committed),
            check_unauthorized_no_fee_no_state(&before, &before.clone(), &[0, 0]),
            check_parallel_equals_sequential(&before, &txs, 4),
            check_lamport_conservation(&before, &engine.state, &outcomes),
        ]);

        assert!(report.passed(), "{}", report.summary());
        assert!(report.failed().is_empty());
        assert_eq!(report.total_violations(), 0);
        let order: Vec<Invariant> = report
            .results
            .iter()
            .map(|result| result.invariant)
            .collect();
        assert_eq!(order, Invariant::ALL.to_vec());
        for invariant in Invariant::ALL {
            assert!(report.get(invariant).expect("present").passed);
        }
        // Deterministic: rebuilding from the same results in reverse
        // order yields the identical report and summary.
        let mut reversed = report.results.clone();
        reversed.reverse();
        let rebuilt = InvariantReport::from_results(reversed);
        assert_eq!(rebuilt, report);
        assert_eq!(rebuilt.summary(), report.summary());
        assert!(report.summary().starts_with("lamport_conservation: PASS"));
    }

    #[test]
    fn deterministic_root_and_execution_checks() {
        let state = funded();
        let result = check_deterministic_root(&state);
        assert!(result.passed, "{}", result.evidence);
        assert_eq!(result.invariant, Invariant::DeterministicRoot);
        assert_eq!(result.checked, 4);
        assert!(result.evidence.contains("reverse_insertion_match=true"));

        // Empty state: stable root, but no account commitment was
        // examined, so the precondition fails instead of passing.
        let empty = check_deterministic_root(&State::new());
        assert!(!empty.passed);
        assert!(empty.evidence.contains("precondition_met=false"));

        let result = check_deterministic_execution(&state, &workload(), 4);
        assert!(result.passed, "{}", result.evidence);
        assert!(result.evidence.contains("reversed_input_match=true"));

        // Equal-seq ties keep input order by definition: the
        // reversed leg is skipped, not failed.
        let mut tied = workload();
        tied[1].seq = tied[0].seq;
        let result = check_deterministic_execution(&state, &tied, 2);
        assert!(result.passed, "{}", result.evidence);
        assert!(
            result
                .evidence
                .contains("reversed_input_match=skipped_equal_seq_ties")
        );

        // No transactions is no evidence.
        let result = check_deterministic_execution(&state, &[], 2);
        assert!(!result.passed);
        assert!(result.evidence.contains("precondition_met=false"));
    }

    #[test]
    fn fee_conservation_passes_and_catches_compensated_theft() {
        let before = funded();
        let txs = workload();
        let mut engine = Engine::new(before.clone());
        let outcomes = engine.execute_batch(&txs);
        let result = check_fee_conservation(&before, &engine.state, &txs, &outcomes, false);
        assert!(result.passed, "{}", result.evidence);
        assert_eq!(result.invariant, Invariant::FeeConservation);
        assert!(result.evidence.contains("replay_state_match=true"));

        // Compensated theft: move 100 from account 3 to account 2.
        // The total is unchanged, so the totals-only check passes;
        // fee conservation must catch it in the replay leg.
        let mut stolen = engine.state.clone();
        let mut victim = stolen.get(&account_id(3)).expect("exists").clone();
        victim.lamports -= 100;
        stolen.insert(account_id(3), victim);
        let mut thief = stolen.get(&account_id(2)).expect("exists").clone();
        thief.lamports += 100;
        stolen.insert(account_id(2), thief);
        assert!(
            check_lamport_conservation(&before, &stolen, &outcomes).passed,
            "totals-only check is blind to compensated theft"
        );
        let result = check_fee_conservation(&before, &stolen, &txs, &outcomes, false);
        assert!(!result.passed);
        assert!(result.evidence.contains("totals_conserved=true"));
        assert!(result.evidence.contains("replay_state_match=false"));
    }

    #[test]
    fn fee_conservation_catches_fee_law_violations() {
        let before = funded();
        let txs = workload();
        let mut engine = Engine::new(before.clone());
        let outcomes = engine.execute_batch(&txs);

        // Fee charged on the duplicate (canonical position 3).
        let mut lying = outcomes.clone();
        lying[3].fee_charged = 5;
        let result = check_fee_conservation(&before, &engine.state, &txs, &lying, false);
        assert!(!result.passed);
        assert!(!result.evidence.contains("fee_law_violations=0"));

        // Partial fee on a success.
        let mut lying = outcomes.clone();
        lying[0].fee_charged = 2;
        let result = check_fee_conservation(&before, &engine.state, &txs, &lying, false);
        assert!(!result.passed);

        // Inflated fee beyond the declared fee.
        let mut lying = outcomes.clone();
        lying[0].fee_charged = 500;
        let result = check_fee_conservation(&before, &engine.state, &txs, &lying, false);
        assert!(!result.passed);

        // Outcomes presented out of canonical order do not pair.
        let mut shuffled = outcomes.clone();
        shuffled.swap(0, 1);
        let result = check_fee_conservation(&before, &engine.state, &txs, &shuffled, false);
        assert!(!result.passed);
        assert!(!result.evidence.contains("pairing_violations=0"));

        // Truncated outcome vector.
        let result = check_fee_conservation(&before, &engine.state, &txs, &outcomes[..3], false);
        assert!(!result.passed);
        assert!(result.evidence.contains("length_mismatch=1"));

        // Empty batch is no evidence.
        let result = check_fee_conservation(&before, &before.clone(), &[], &[], false);
        assert!(!result.passed);
        assert!(result.evidence.contains("precondition_met=false"));
    }

    #[test]
    fn replay_never_double_commits_executable() {
        let state = funded();
        let result = check_replay_never_double_commits(&state, &workload(), false);
        assert!(result.passed, "{}", result.evidence);
        assert!(result.evidence.contains("replay_violations=0"));
        assert!(result.evidence.contains("restart_violations=0"));
        // Caller's state untouched.
        assert_eq!(state, funded());

        // A batch where nothing succeeds cannot evidence the
        // invariant: precondition failure, not a vacuous pass.
        let failing = vec![tx(9, 0, 1, 99, 2, 100)]; // invalid nonce
        let result = check_replay_never_double_commits(&state, &failing, false);
        assert!(!result.passed);
        assert!(result.evidence.contains("precondition_met=false"));

        let result = check_replay_never_double_commits(&state, &[], false);
        assert!(!result.passed);
    }

    #[test]
    fn unauthorized_wire_check_rejects_non_evidence() {
        let state = funded();
        // Empty batch: no evidence.
        let result = check_unauthorized_wire_never_executes(&state, &[], 2);
        assert!(!result.passed);
        assert!(result.evidence.contains("precondition_met=false"));

        // Garbage bytes fail sanitize, not authorization: that is
        // not unauthorized evidence and must not pass as such, even
        // though nothing executed.
        let result = check_unauthorized_wire_never_executes(&state, &[vec![0xff; 8]], 2);
        assert!(!result.passed);
        assert!(result.evidence.contains("rejected_auth=0"));
        assert!(result.evidence.contains("state_unchanged=true"));
        assert_eq!(state, funded());
    }

    #[test]
    fn stale_hardened_catches_forgery_replay_and_uncovered_writes() {
        let state = funded();
        let transaction = tx(1, 0, 1, 0, 2, 100);
        let (diff, outcome) = execute_one(&transaction, &state, false);
        assert!(outcome.success);
        let diff = diff.expect("success carries a diff");

        let result = check_stale_version_rejection_hardened(&state, &diff);
        assert!(result.passed, "{}", result.evidence);
        assert!(result.evidence.contains("forged_violations=0"));
        assert!(result.evidence.contains("replay_double_applied=false"));
        assert!(result.evidence.contains("intervening_rejected=true"));
        // Caller's state untouched by every leg.
        assert_eq!(state, funded());

        // Uncovered write: drop account 2 from the read versions
        // while still writing it. It carries no staleness evidence
        // for account 2, so the checker must not pass it (the
        // commit path itself also rejects uncovered writes).
        let mut uncovered = diff.clone();
        uncovered
            .read_versions
            .retain(|(id, _)| *id != account_id(2));
        let result = check_stale_version_rejection_hardened(&state, &uncovered);
        assert!(!result.passed);
        assert!(result.evidence.contains("uncovered_writes=1"));

        // No read versions at all: no evidence, precondition fails.
        let mut blind = diff.clone();
        blind.read_versions.clear();
        let result = check_stale_version_rejection_hardened(&state, &blind);
        assert!(!result.passed);
        assert!(result.evidence.contains("precondition_met=false"));

        // Already-stale diff is the other checker's job; here it is
        // a precondition failure, never a pass.
        let mut stale = diff.clone();
        stale.read_versions[0].1 += 1;
        let result = check_stale_version_rejection_hardened(&state, &stale);
        assert!(!result.passed);
        assert!(result.evidence.contains("fresh_commits=false"));
    }

    #[test]
    fn report_with_a_failure_and_empty_report_do_not_pass() {
        let state = funded();
        let report = InvariantReport::from_results(vec![
            check_unauthorized_no_fee_no_state(&state, &state.clone(), &[5]),
            check_no_double_commit(&[tx_id(1)], &[tx_id(1)]),
        ]);
        assert!(!report.passed());
        assert_eq!(report.failed(), vec![Invariant::UnauthorizedNoFeeNoState]);
        assert_eq!(report.total_checked(), 2);
        assert_eq!(report.total_violations(), 1);
        assert!(
            report
                .summary()
                .contains("unauthorized_no_fee_no_state: FAIL")
        );

        // No evidence is not a pass, and the summary says so
        // explicitly instead of rendering an empty string a log
        // gate could read as "no failures".
        let empty = InvariantReport::default();
        assert!(!empty.passed());
        assert!(!empty.passed_complete());
        assert!(empty.summary().starts_with("invariant_report: FAIL"));
    }
}
