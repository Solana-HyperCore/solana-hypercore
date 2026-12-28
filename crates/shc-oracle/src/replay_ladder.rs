//! Touched-account closure -> real pre-state -> full-coverage replay
//! -> final-state compare -> bank-hash comparison, as one ladder.
//!
//! # In simple words
//!
//! Example: a block touches 6 accounts. Before anyone may say "the
//! replay matched the block", five things must each be true, in
//! order: (1) the touched set is complete and closed under the
//! accounts the runtime loads implicitly that wire bytes plus the
//! pre-state can name (an upgradeable program's programdata
//! account); (2) a real pre-state at exactly the parent slot
//! accounts for every closure account, present or known-absent,
//! with none unknown; (3) every transaction was covered, executed,
//! compared, and matched; (4) every closure account's final
//! balance matches a supplied expectation; (5) a pinned bank hash
//! matches. This module evaluates all five rungs with exact counts
//! and named blockers, and reports the highest *contiguous* rung
//! reached as the only claim the evidence supports. A higher rung
//! whose own numbers look perfect is still `not-comparable` when a
//! lower rung failed: an equality computed over partial or invented
//! state proves nothing, however exact the equality is.
//!
//! This closes a real overclaim hole in the pieces below it:
//! `block_replay`'s root comparison can report `matched` while
//! touched accounts were never fetched (unknown accounts replay as
//! absent), and its balance comparison does not check pre-state
//! coverage. Neither piece is wrong on its own terms; neither, on
//! its own, is a block-match claim. The ladder is the gate that
//! combines them.
//!
//! # Closure (rung 1)
//!
//! The seed is `block_replay::touched_accounts` (every static key,
//! lookup-loaded account, program, fee payer, and lookup table
//! account). Expansion is a deterministic fixpoint over the
//! supplied pre-state: a present account owned by the upgradeable
//! loader whose data decodes as `Program` adds its programdata
//! account (origin and depth recorded), which is then expanded in
//! turn. A touched program account that was never fetched makes
//! the closure unknown, not empty; a known-absent program has no
//! programdata to add; malformed loader-owned data is a blocker,
//! never guessed past. Hand-built touched sets are not trusted:
//! duplicate or unsorted keys and inconsistent transaction counts
//! are blockers.
//!
//! Honest limit: accounts only a program touches implicitly at
//! runtime through CPI, and sysvars a program reads without
//! listing them, are not derivable from wire bytes or the
//! pre-state and are **not** in the closure. The report carries
//! that warning on every evaluation. A covered-subset replay
//! (rung 3) executes no CPI, so this limit bounds the claim to
//! the covered subset under this execution model — it is never
//! client equivalence.
//!
//! Two-pass fetch workflow: fetch the seed touched set, expand
//! the closure from what came back, then fetch any added
//! programdata accounts and build the accounting
//! (`devnet_accounts::account_touched_pre_state`) over a
//! requirement covering seed plus additions. Rung 2 cross-checks
//! that the `present` / `known_absent` inputs are exactly the
//! accounting's coverage, so a second, unverified state cannot be
//! substituted after the accounting was produced.
//!
//! # Bank hash (rung 5), stated exactly
//!
//! [`BankHashDefinition::HypercoreTouchedClosureV1`] is a
//! Hypercore-definition evidence commitment: a domain-separated
//! SHA-256 (`shc_core::hash::hash_domain`) over the slot, parent
//! slot, state-source label, every closure account (key, origin,
//! roles, pre-state status with lamports/owner/data-hash or
//! known-absent/unknown/contradictory, final balance), extra
//! present/known-absent accounts, the fetch-accounting verdict
//! and context slots, the replay counters, and the report's
//! Hypercore-definition state root. Pinning it from a trusted
//! earlier run and matching it here proves the same evidence
//! bundle was reproduced — nothing more.
//!
//! It is **not** a Solana/Agave canonical bank hash, and this
//! module refuses to compare against one
//! ([`BankHashDefinition::SolanaCanonical`] is always
//! `not-comparable`): a canonical bank hash commits the full
//! AccountsDB including untouched accounts, executable flags,
//! and rent epochs, none of which a touched-closure replay
//! carries (the RPC conversion drops executable/rent-epoch; see
//! `devnet_accounts::pre_state_from_fetches`). Comparing bytes
//! across definitions would be a category error even if they
//! happened to be equal, so equality there is never reported as
//! a match.
//!
//! # Post-state (rung 4, extended)
//!
//! Rung 4 in [`evaluate_replay_ladder`] compares final *balances*
//! only, because `BlockReplayReport` carries no final owner/data
//! map. That path is now labelled exactly that:
//! `post_state.verdict == not-supplied-incomplete-post-state` with
//! exact denominators, in the report, JSON, and `Display` — a
//! balances-only result is never presented as a full post-state
//! match. [`evaluate_replay_ladder_with_post_state`] is the gate
//! for the full claim: caller-supplied expected and actual
//! post-state snapshots (presence, balance, ownership, data
//! length+hash) over the whole closure denominator, per-transaction
//! fees over the transaction denominator, and one Hypercore replay
//! root over a denominator of 1, via
//! `block_reconstruct::compare_post_state`. Actual snapshots are
//! cross-checked against the replay report's final balances and
//! expected snapshots against `expected_final_balances`, so a
//! substituted post-state cannot pass against a replay that
//! diverged. Any divergence, missing entry, unexpected key, or
//! incomplete lower rung fails rung 4 and makes rung 5
//! not-comparable; equality under incomplete state is
//! not-comparable, never matched. Executable flags, rent epochs,
//! and nonce/version fields are not carried by the snapshots and
//! are not compared (see `POST_STATE_LABEL`).
//!
//! Pure and offline: no fetching, no network. Rendering is
//! deterministic (`to_json`, `Display`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use shc_core::hash::{hash_domain, sha256};
use shc_core::system_program::{Account, AccountMap};

use crate::block_bundle::encode_hex;
use crate::block_reconstruct::{
    POST_STATE_LABEL, PostStateAccounting, PostStateCompareInputs, compare_post_state,
};
pub use crate::block_reconstruct::{
    PostStateAccountSnapshot, PostStateField, PostStateFieldPartition, PostStateRootDefinition,
    PostStateVerdict,
};
use crate::block_replay::{
    BlockReplayReport, BlockReplayVerdict, PreStateCoverage, ReplayNotCompared, ReplayTxVerdict,
    RootComparison, TouchedAccounts, pre_state_coverage,
};
use crate::devnet_accounts::{
    BPF_LOADER_UPGRADEABLE_ID, TouchedPreStateAccounting, UpgradeableLoaderState,
    decode_upgradeable_loader_state, fetched_state_sha256,
};

/// Domain separator for the Hypercore touched-closure bank hash.
pub const TOUCHED_CLOSURE_BANK_HASH_DOMAIN: &[u8] = b"hypercore-touched-closure-bank-hash-v1";

/// Domain separator for the post-state evidence commitment
/// reported by [`evaluate_replay_ladder_with_post_state`]. It binds
/// the supplied expected/actual snapshots, fees, and root so a
/// later run can prove it judged the same post-state evidence; it
/// is not a bank hash and not a state root.
pub const POST_STATE_COMMITMENT_DOMAIN: &[u8] = b"hypercore-replay-ladder-post-state-v1";

/// Snapshot one replay-model account for post-state comparison.
/// Nonce/version are deliberately not carried: they are replay
/// bookkeeping, not Solana account fields (see module docs).
pub fn post_state_snapshot(account: &Account) -> PostStateAccountSnapshot {
    PostStateAccountSnapshot::new(account.lamports, account.owner, &account.data)
}

/// Full post-state evidence for
/// [`evaluate_replay_ladder_with_post_state`], scoped to the
/// closure denominator. A key mapped to `None` is known-absent
/// after the block; a missing key is unknown and blocks the rung.
pub struct PostStateInputs<'a> {
    pub expected: &'a BTreeMap<[u8; 32], Option<PostStateAccountSnapshot>>,
    pub actual: &'a BTreeMap<[u8; 32], Option<PostStateAccountSnapshot>>,
    /// Per-transaction expected fees in block order. `None` derives
    /// them from the replay report's recorded expectations (a
    /// transaction with no recorded fee is missing-expected, never
    /// assumed zero). Actual fees always come from the report.
    pub expected_fees: Option<&'a [Option<u64>]>,
    /// Expected Hypercore replay root. `None` derives it from the
    /// report's root comparison (`Matched`/`Mismatched` carry it;
    /// `NotPinned`/not-comparable derive nothing and count
    /// missing-expected).
    pub expected_root: Option<[u8; 32]>,
    /// Definition of a supplied `expected_root`; ignored for a
    /// derived root, which is Hypercore by construction. Only
    /// `HypercoreReplayV1` is comparable.
    pub root_definition: PostStateRootDefinition,
}

const IMPLICIT_ACCOUNTS_WARNING: &str = "accounts touched only implicitly at runtime (CPI \
    accounts, unlisted sysvars) are not derivable from wire bytes or the pre-state and are \
    not in the closure; the claim is bounded to the covered subset under this execution \
    model, never client equivalence";

// Closure

/// How a closure account entered the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosureOrigin {
    /// In the wire-visible touched set (seed).
    WireTouched,
    /// Added because `via` is a present upgradeable-loader
    /// `Program` account pointing at this programdata account.
    /// `depth` is the BFS distance from the seed (seed = 0).
    ProgramData { via: [u8; 32], depth: usize },
}

impl ClosureOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            ClosureOrigin::WireTouched => "wire-touched",
            ClosureOrigin::ProgramData { .. } => "programdata",
        }
    }
}

/// One closure account: seed roles are copied from the touched
/// set; added programdata accounts are readonly, non-signer,
/// touched by no transaction directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureAccount {
    pub pubkey: [u8; 32],
    pub origin: ClosureOrigin,
    pub writable: bool,
    pub signer: bool,
    pub fee_payer: bool,
    pub program: bool,
    pub lookup_table: bool,
    pub loaded: bool,
    pub static_key: bool,
    pub tx_count: usize,
    pub writable_tx_count: usize,
}

/// The touched set closed under derivable implicit accounts.
/// `complete` is true only with zero blockers: seed complete,
/// every program account fetched (present or known-absent), every
/// added programdata account fetched, no malformed loader data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedClosure {
    pub slot: u64,
    /// Sorted by pubkey.
    pub accounts: Vec<ClosureAccount>,
    pub seed_total: usize,
    /// Programdata accounts added beyond the seed, sorted.
    pub added_programdata_keys: Vec<[u8; 32]>,
    /// Distinct programdata accounts referenced by present
    /// `Program` accounts, including ones already in the seed.
    pub programdata_refs: usize,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    pub complete: bool,
}

impl TouchedClosure {
    pub fn keys(&self) -> Vec<[u8; 32]> {
        self.accounts.iter().map(|a| a.pubkey).collect()
    }

    pub fn writable_count(&self) -> usize {
        self.accounts.iter().filter(|a| a.writable).count()
    }

    pub fn get(&self, pubkey: &[u8; 32]) -> Option<&ClosureAccount> {
        self.accounts.iter().find(|a| &a.pubkey == pubkey)
    }
}

/// Expand `touched` to its closure over the supplied pre-state
/// (`present` accounts plus `known_absent` keys). Deterministic:
/// BFS in sorted key order, output sorted by pubkey. Pure/offline.
pub fn touched_closure(
    touched: &TouchedAccounts,
    present: &AccountMap,
    known_absent: &BTreeSet<[u8; 32]>,
) -> TouchedClosure {
    let mut blockers: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = vec![IMPLICIT_ACCOUNTS_WARNING.to_string()];

    if touched.accounts.is_empty() {
        blockers.push(
            "touched set is empty: 0/0 accounts is no evidence, not a complete closure".to_string(),
        );
    }
    if !touched.is_complete() {
        blockers.push(format!(
            "touched set incomplete ({} incomplete tx(s) {:?}, {} unresolved lookup \
             reference(s)): {}",
            touched.incomplete_txs.len(),
            touched.incomplete_txs,
            touched.unresolved_lookups.len(),
            touched.blockers.join("; ")
        ));
    }
    if touched.complete_txs + touched.incomplete_txs.len() != touched.total_txs {
        blockers.push(format!(
            "touched transaction counts inconsistent: complete {} + incomplete {} != total {}",
            touched.complete_txs,
            touched.incomplete_txs.len(),
            touched.total_txs
        ));
    }
    for pair in touched.accounts.windows(2) {
        if pair[0].pubkey == pair[1].pubkey {
            blockers.push(format!(
                "touched set contains duplicate key {}",
                encode_hex(&pair[0].pubkey)
            ));
        } else if pair[0].pubkey > pair[1].pubkey {
            blockers.push(
                "touched set is not sorted by pubkey; refusing to trust its accounting".to_string(),
            );
            break;
        }
    }

    let mut by_key: BTreeMap<[u8; 32], ClosureAccount> = BTreeMap::new();
    let mut queue: VecDeque<([u8; 32], usize)> = VecDeque::new();
    for account in &touched.accounts {
        if by_key.contains_key(&account.pubkey) {
            continue; // duplicate already blocker-named above
        }
        by_key.insert(
            account.pubkey,
            ClosureAccount {
                pubkey: account.pubkey,
                origin: ClosureOrigin::WireTouched,
                writable: account.writable,
                signer: account.signer,
                fee_payer: account.fee_payer,
                program: account.program,
                lookup_table: account.lookup_table,
                loaded: account.loaded,
                static_key: account.static_key,
                tx_count: account.tx_count,
                writable_tx_count: account.writable_tx_count,
            },
        );
        queue.push_back((account.pubkey, 0));
    }

    let mut added: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut programdata_refs: BTreeSet<[u8; 32]> = BTreeSet::new();
    while let Some((key, depth)) = queue.pop_front() {
        let row = by_key.get(&key).expect("queued key is in closure").clone();
        match present.get(&key) {
            None => {
                if known_absent.contains(&key) {
                    // Known-absent: no programdata exists to add.
                    if row.program {
                        warnings.push(format!(
                            "program account {} known-absent at the pre-state slot; \
                             no programdata closure to add",
                            encode_hex(&key)
                        ));
                    }
                } else if row.program {
                    blockers.push(format!(
                        "program account {} was not fetched (neither present nor \
                         known-absent); its programdata closure is unknown, not empty",
                        encode_hex(&key)
                    ));
                } else if matches!(row.origin, ClosureOrigin::ProgramData { .. }) {
                    blockers.push(format!(
                        "added programdata account {} was not fetched (neither present \
                         nor known-absent); fetch it and rebuild the accounting over \
                         the closure",
                        encode_hex(&key)
                    ));
                }
            }
            Some(account) => {
                if account.owner != BPF_LOADER_UPGRADEABLE_ID {
                    continue;
                }
                match decode_upgradeable_loader_state(&account.data) {
                    Ok(UpgradeableLoaderState::Program {
                        programdata_address,
                    }) => {
                        programdata_refs.insert(programdata_address);
                        if let std::collections::btree_map::Entry::Vacant(entry) =
                            by_key.entry(programdata_address)
                        {
                            entry.insert(ClosureAccount {
                                pubkey: programdata_address,
                                origin: ClosureOrigin::ProgramData {
                                    via: key,
                                    depth: depth + 1,
                                },
                                writable: false,
                                signer: false,
                                fee_payer: false,
                                program: false,
                                lookup_table: false,
                                loaded: false,
                                static_key: false,
                                tx_count: 0,
                                writable_tx_count: 0,
                            });
                            added.insert(programdata_address);
                            queue.push_back((programdata_address, depth + 1));
                        }
                    }
                    Ok(_) => {}
                    Err(error) => blockers.push(format!(
                        "upgradeable-loader-owned closure account {} has malformed \
                         loader data ({error}); its implicit accounts are unknown",
                        encode_hex(&key)
                    )),
                }
            }
        }
    }

    let complete = blockers.is_empty();
    TouchedClosure {
        slot: touched.slot,
        accounts: by_key.into_values().collect(),
        seed_total: touched.accounts.len(),
        added_programdata_keys: added.into_iter().collect(),
        programdata_refs: programdata_refs.len(),
        blockers,
        warnings,
        complete,
    }
}

/// Pre-state partition over the whole closure (seed + additions),
/// in the same exact shape as `block_replay::pre_state_coverage`
/// over the seed: every closure account is exactly one of
/// present / known-absent / unknown / contradictory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosurePreStateCoverage {
    pub closure_total: usize,
    pub closure_writable: usize,
    pub present: usize,
    pub present_writable: usize,
    pub known_absent: usize,
    pub known_absent_writable: usize,
    pub unknown: usize,
    pub unknown_writable: usize,
    pub unknown_keys: Vec<[u8; 32]>,
    pub contradictory_keys: Vec<[u8; 32]>,
    pub extra_present_keys: Vec<[u8; 32]>,
    pub extra_known_absent_keys: Vec<[u8; 32]>,
    /// True only when the closure is complete and every closure
    /// account is present or known-absent, none contradictory.
    pub complete: bool,
}

pub fn closure_pre_state_coverage(
    closure: &TouchedClosure,
    present: &AccountMap,
    known_absent: &BTreeSet<[u8; 32]>,
) -> ClosurePreStateCoverage {
    let mut coverage = ClosurePreStateCoverage {
        closure_total: closure.accounts.len(),
        closure_writable: closure.writable_count(),
        present: 0,
        present_writable: 0,
        known_absent: 0,
        known_absent_writable: 0,
        unknown: 0,
        unknown_writable: 0,
        unknown_keys: Vec::new(),
        contradictory_keys: Vec::new(),
        extra_present_keys: Vec::new(),
        extra_known_absent_keys: Vec::new(),
        complete: false,
    };
    let closure_keys: BTreeSet<[u8; 32]> = closure.keys().into_iter().collect();
    for account in &closure.accounts {
        match (
            present.contains_key(&account.pubkey),
            known_absent.contains(&account.pubkey),
        ) {
            (true, true) => coverage.contradictory_keys.push(account.pubkey),
            (true, false) => {
                coverage.present += 1;
                if account.writable {
                    coverage.present_writable += 1;
                }
            }
            (false, true) => {
                coverage.known_absent += 1;
                if account.writable {
                    coverage.known_absent_writable += 1;
                }
            }
            (false, false) => {
                coverage.unknown += 1;
                coverage.unknown_keys.push(account.pubkey);
                if account.writable {
                    coverage.unknown_writable += 1;
                }
            }
        }
    }
    coverage.extra_present_keys = present
        .keys()
        .copied()
        .filter(|key| !closure_keys.contains(key))
        .collect();
    coverage.extra_known_absent_keys = known_absent
        .iter()
        .copied()
        .filter(|key| !closure_keys.contains(key))
        .collect();
    coverage.complete =
        closure.complete && coverage.unknown == 0 && coverage.contradictory_keys.is_empty();
    coverage
}

// Ladder

/// The five rungs, in claim order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LadderRung {
    TouchedClosure,
    RealPreState,
    FullCoverageReplay,
    FinalStateCompare,
    BankHash,
}

impl LadderRung {
    pub const ALL: [LadderRung; 5] = [
        LadderRung::TouchedClosure,
        LadderRung::RealPreState,
        LadderRung::FullCoverageReplay,
        LadderRung::FinalStateCompare,
        LadderRung::BankHash,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            LadderRung::TouchedClosure => "touched-closure",
            LadderRung::RealPreState => "real-pre-state",
            LadderRung::FullCoverageReplay => "full-coverage-replay",
            LadderRung::FinalStateCompare => "final-state-compare",
            LadderRung::BankHash => "bank-hash",
        }
    }
}

/// One rung's verdict. `NotComparable` means the rung's own
/// numbers may be perfect but a lower rung failed (or the
/// comparison is a category error), so no match may be claimed
/// here. `NotPinned` is bank-hash only: no expected hash supplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RungStatus {
    Passed,
    Failed,
    NotComparable,
    NotPinned,
}

impl RungStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RungStatus::Passed => "passed",
            RungStatus::Failed => "failed",
            RungStatus::NotComparable => "not-comparable",
            RungStatus::NotPinned => "not-pinned",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RungReport {
    pub rung: LadderRung,
    pub status: RungStatus,
    /// Exact reasons this rung did not pass (empty iff passed,
    /// except `NotPinned`, which names the missing pin).
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
}

/// The strongest claim the evidence supports: the highest
/// contiguous passed rung. There is deliberately no
/// "block matched" / "client equivalent" variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LadderClaim {
    None,
    TouchedClosureComplete,
    RealPreStateComplete,
    FullCoverageReplayMatched,
    FinalStateMatched,
    BankHashMatched,
}

impl LadderClaim {
    pub fn as_str(self) -> &'static str {
        match self {
            LadderClaim::None => "none",
            LadderClaim::TouchedClosureComplete => "touched-closure-complete",
            LadderClaim::RealPreStateComplete => "real-pre-state-complete",
            LadderClaim::FullCoverageReplayMatched => "full-coverage-replay-matched",
            LadderClaim::FinalStateMatched => "final-state-matched",
            LadderClaim::BankHashMatched => "bank-hash-matched",
        }
    }
}

/// Which bank-hash definition an expected hash claims to be.
/// Only the Hypercore touched-closure definition is comparable
/// here; see module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BankHashDefinition {
    HypercoreTouchedClosureV1,
    SolanaCanonical,
}

impl BankHashDefinition {
    pub fn as_str(self) -> &'static str {
        match self {
            BankHashDefinition::HypercoreTouchedClosureV1 => "hypercore-touched-closure-v1",
            BankHashDefinition::SolanaCanonical => "solana-canonical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedBankHash {
    pub hash: [u8; 32],
    pub definition: BankHashDefinition,
}

/// Final-balance partition over the closure. Invariant:
/// `matched + diverged + missing_expected + not_comparable ==
/// closure_total`. Supplied expectations are `not_comparable`
/// (never matched, never diverged) unless rungs 1-3 all passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureBalanceComparison {
    pub closure_total: usize,
    pub matched: usize,
    pub diverged: usize,
    pub missing_expected: usize,
    pub not_comparable: usize,
    pub diverged_keys: Vec<[u8; 32]>,
    pub missing_expected_keys: Vec<[u8; 32]>,
    /// Expectations for accounts outside the closure: compared
    /// against nothing, listed, and a rung-4 blocker.
    pub unexpected_expected_keys: Vec<[u8; 32]>,
    pub comparable: bool,
}

/// Exact transaction partition, recounted from the replay
/// report's per-transaction entries on the same sample
/// (`total`), never copied from its summary counters. Covered,
/// matched, diverged, and covered-not-matched are distinct:
/// `covered_not_matched == diverged + covered_not_compared`, so a
/// covered transaction that was not compared is never folded into
/// matched, and `matched <= covered <= total` always. A verdict of
/// matched on an uncovered transaction, or one executed after an
/// uncovered transaction against incomplete state, is not counted
/// as matched here and is a rung-3 blocker. Invariants when
/// `missing_entries == excess_entries == 0`:
/// `covered + uncovered == total`,
/// `matched + diverged + covered_not_compared == covered`,
/// `compared == matched + diverged`,
/// `not_compared == uncovered + covered_not_compared`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayTxPartition {
    pub total: usize,
    pub entries_total: usize,
    pub missing_entries: usize,
    pub excess_entries: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub covered_not_compared: usize,
    pub covered_not_matched: usize,
    pub not_compared: usize,
    pub not_compared_uncovered: usize,
    pub not_compared_missing_expected: usize,
    pub not_compared_incomplete_state: usize,
}

impl ReplayTxPartition {
    pub fn is_exact(&self) -> bool {
        self.missing_entries == 0
            && self.excess_entries == 0
            && self.covered + self.uncovered == self.total
            && self.matched + self.diverged + self.covered_not_compared == self.covered
            && self.covered_not_matched == self.diverged + self.covered_not_compared
            && self.compared == self.matched + self.diverged
            && self.not_compared == self.uncovered + self.covered_not_compared
            && self.matched <= self.covered
            && self.covered <= self.total
    }
}

/// Recount the transaction partition from entries. Also returns
/// named inconsistencies (matched verdicts that must not count,
/// classification/actual disagreement) for rung-3 blockers.
fn recount_tx_partition(report: &BlockReplayReport) -> (ReplayTxPartition, Vec<String>) {
    let mut partition = ReplayTxPartition {
        total: report.total,
        entries_total: report.entries.len(),
        missing_entries: report.total.saturating_sub(report.entries.len()),
        excess_entries: report.entries.len().saturating_sub(report.total),
        ..ReplayTxPartition::default()
    };
    let mut inconsistencies: Vec<String> = Vec::new();
    for entry in &report.entries {
        let covered = entry.classification.covered();
        if covered != entry.actual.is_some() {
            inconsistencies.push(format!(
                "tx {} classification covered={} but actual outcome present={}",
                entry.index,
                covered,
                entry.actual.is_some()
            ));
        }
        if covered {
            partition.covered += 1;
        } else {
            partition.uncovered += 1;
        }
        match &entry.verdict {
            ReplayTxVerdict::Matched => {
                if covered && !entry.executed_after_uncovered {
                    partition.matched += 1;
                } else {
                    inconsistencies.push(format!(
                        "tx {} verdict is matched but covered={} executed_after_uncovered={}; \
                         not counted as matched",
                        entry.index, covered, entry.executed_after_uncovered
                    ));
                    partition.not_compared += 1;
                    if covered {
                        partition.covered_not_compared += 1;
                    }
                }
            }
            ReplayTxVerdict::Diverged(_) => {
                if covered && !entry.executed_after_uncovered {
                    partition.diverged += 1;
                } else {
                    inconsistencies.push(format!(
                        "tx {} verdict is diverged but covered={} \
                         executed_after_uncovered={}; counted covered-not-compared, not diverged",
                        entry.index, covered, entry.executed_after_uncovered
                    ));
                    partition.not_compared += 1;
                    if covered {
                        partition.covered_not_compared += 1;
                    }
                }
            }
            ReplayTxVerdict::NotCompared(reason) => {
                partition.not_compared += 1;
                match reason {
                    ReplayNotCompared::Uncovered => partition.not_compared_uncovered += 1,
                    ReplayNotCompared::MissingExpected => {
                        partition.not_compared_missing_expected += 1
                    }
                    ReplayNotCompared::IncompleteState | ReplayNotCompared::PreStateOverCap => {
                        partition.not_compared_incomplete_state += 1
                    }
                }
                if covered {
                    partition.covered_not_compared += 1;
                }
            }
        }
    }
    partition.compared = partition.matched + partition.diverged;
    partition.covered_not_matched = partition.diverged + partition.covered_not_compared;
    (partition, inconsistencies)
}

/// Everything the ladder judges. All pieces must describe the
/// same block; cross-piece mismatches are blockers, not panics.
pub struct ReplayLadderInputs<'a> {
    pub touched: &'a TouchedAccounts,
    /// Present pre-state accounts the replay ran on.
    pub present: &'a AccountMap,
    /// Keys fetched and reported absent at the parent slot.
    pub known_absent: &'a BTreeSet<[u8; 32]>,
    /// Fetch accounting proving exact-parent-slot provenance.
    /// `None` caps the claim below rung 2: an unprovenanced
    /// pre-state is never assumed real.
    pub accounting: Option<&'a TouchedPreStateAccounting>,
    pub report: &'a BlockReplayReport,
    /// Expected final balance per closure account
    /// (`Some(None)` = expected absent after the block).
    pub expected_final_balances: &'a BTreeMap<[u8; 32], Option<u64>>,
    pub expected_bank_hash: Option<ExpectedBankHash>,
    /// Exact parent slot of the block. Required for rung 2 and
    /// bound into the bank hash.
    pub parent_slot: Option<u64>,
}

/// Exact ladder evaluation: closure, coverage partitions, every
/// rung's verdict with blockers, the claim, and both bank hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayLadderReport {
    pub slot: u64,
    pub parent_slot: Option<u64>,
    pub closure: TouchedClosure,
    pub seed_coverage: PreStateCoverage,
    pub closure_coverage: ClosurePreStateCoverage,
    pub balances: ClosureBalanceComparison,
    /// Full post-state accounting (presence/balance/ownership/
    /// data/fees/root, exact denominators). On the balances-only
    /// [`evaluate_replay_ladder`] path this is
    /// `NotSupplied` incomplete-post-state labelling, never a
    /// match; see module docs.
    pub post_state: PostStateAccounting,
    /// Commitment to the supplied post-state evidence; `Some`
    /// exactly when post-state evidence was supplied.
    pub post_state_commitment: Option<[u8; 32]>,
    /// Exact transaction partition recounted from entries on the
    /// same sample; see [`ReplayTxPartition`]. The `tx_*` counters
    /// below are the report's own, cross-checked against this
    /// recount at rung 3 so matched cannot be inflated.
    pub tx_partition: ReplayTxPartition,
    /// Replay counters copied from the report for exact rendering.
    pub tx_total: usize,
    pub tx_covered: usize,
    pub tx_uncovered: usize,
    pub tx_compared: usize,
    pub tx_matched: usize,
    pub tx_diverged: usize,
    pub tx_not_compared: usize,
    pub rungs: Vec<RungReport>,
    pub claim: LadderClaim,
    /// Hypercore touched-closure bank hash of this evidence
    /// bundle. Always computed (deterministic), comparable only
    /// when rungs 1-4 passed and the pin uses this definition.
    pub actual_bank_hash: [u8; 32],
    pub expected_bank_hash: Option<ExpectedBankHash>,
    pub warnings: Vec<String>,
}

impl ReplayLadderReport {
    pub fn rung(&self, rung: LadderRung) -> &RungReport {
        self.rungs
            .iter()
            .find(|r| r.rung == rung)
            .expect("ladder always reports all five rungs")
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"format\": \"hypercore-replay-ladder 1\",\n");
        out.push_str(&format!(
            "  \"slot\": {}, \"parent_slot\": {}, \"claim\": \"{}\",\n",
            self.slot,
            self.parent_slot
                .map(|p| p.to_string())
                .unwrap_or_else(|| "null".to_string()),
            self.claim.as_str()
        ));
        out.push_str(&format!(
            "  \"closure\": {{\"seed\": {}, \"total\": {}, \"writable\": {}, \
             \"added_programdata\": {}, \"programdata_refs\": {}, \"complete\": {}}},\n",
            self.closure.seed_total,
            self.closure.accounts.len(),
            self.closure.writable_count(),
            self.closure.added_programdata_keys.len(),
            self.closure.programdata_refs,
            self.closure.complete
        ));
        let cov = &self.closure_coverage;
        out.push_str(&format!(
            "  \"pre_state_coverage\": {{\"closure_total\": {}, \"present\": {}, \
             \"known_absent\": {}, \"unknown\": {}, \"unknown_writable\": {}, \
             \"contradictory\": {}, \"extra_present\": {}, \"extra_known_absent\": {}, \
             \"complete\": {}}},\n",
            cov.closure_total,
            cov.present,
            cov.known_absent,
            cov.unknown,
            cov.unknown_writable,
            cov.contradictory_keys.len(),
            cov.extra_present_keys.len(),
            cov.extra_known_absent_keys.len(),
            cov.complete
        ));
        out.push_str(&format!(
            "  \"transactions\": {{\"total\": {}, \"covered\": {}, \"uncovered\": {}, \
             \"compared\": {}, \"matched\": {}, \"diverged\": {}, \"not_compared\": {}, \
             \"covered_not_compared\": {}, \"covered_not_matched\": {}, \
             \"recount_matched\": {}, \"recount_covered\": {}, \"entries\": {}, \
             \"missing_entries\": {}, \"excess_entries\": {}}},\n",
            self.tx_total,
            self.tx_covered,
            self.tx_uncovered,
            self.tx_compared,
            self.tx_matched,
            self.tx_diverged,
            self.tx_not_compared,
            self.tx_partition.covered_not_compared,
            self.tx_partition.covered_not_matched,
            self.tx_partition.matched,
            self.tx_partition.covered,
            self.tx_partition.entries_total,
            self.tx_partition.missing_entries,
            self.tx_partition.excess_entries
        ));
        out.push_str(&format!(
            "  \"final_balances\": {{\"closure_total\": {}, \"matched\": {}, \"diverged\": {}, \
             \"missing_expected\": {}, \"not_comparable\": {}, \"unexpected_expected\": {}, \
             \"comparable\": {}}},\n",
            self.balances.closure_total,
            self.balances.matched,
            self.balances.diverged,
            self.balances.missing_expected,
            self.balances.not_comparable,
            self.balances.unexpected_expected_keys.len(),
            self.balances.comparable
        ));
        let ps = &self.post_state;
        out.push_str(&format!(
            "  \"post_state\": {{\"verdict\": \"{}\", \"state_complete\": {}, \
             \"closure_total\": {}, \"tx_total\": {}, \"presence\": {}, \"balances\": {}, \
             \"ownership\": {}, \"data\": {}, \"fees\": {}, \"root\": {}, \
             \"root_definition\": \"{}\", \"divergence_total\": {}, \
             \"unexpected_expected\": {}, \"unexpected_actual\": {}, \
             \"inconsistencies\": {}, \"commitment_hex\": {}}},\n",
            ps.verdict.as_str(),
            ps.state_complete,
            ps.closure_total,
            ps.tx_total,
            partition_json(&ps.presence),
            partition_json(&ps.balances),
            partition_json(&ps.ownership),
            partition_json(&ps.data),
            partition_json(&ps.fees),
            partition_json(&ps.root),
            ps.root_definition.as_str(),
            ps.divergence_total,
            ps.unexpected_expected_keys.len(),
            ps.unexpected_actual_keys.len(),
            ps.inconsistencies.len(),
            self.post_state_commitment
                .map(|hash| format!("\"{}\"", encode_hex(&hash)))
                .unwrap_or_else(|| "null".to_string())
        ));
        out.push_str("  \"rungs\": [");
        for (index, rung) in self.rungs.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "\n    {{\"rung\": \"{}\", \"status\": \"{}\", \"blockers\": [{}]}}",
                rung.rung.as_str(),
                rung.status.as_str(),
                rung.blockers
                    .iter()
                    .map(|b| format!("\"{}\"", escape_json(b)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        out.push_str("\n  ],\n");
        out.push_str(&format!(
            "  \"actual_bank_hash_hex\": \"{}\",\n",
            encode_hex(&self.actual_bank_hash)
        ));
        match &self.expected_bank_hash {
            Some(expected) => out.push_str(&format!(
                "  \"expected_bank_hash\": {{\"definition\": \"{}\", \"hash_hex\": \"{}\"}},\n",
                expected.definition.as_str(),
                encode_hex(&expected.hash)
            )),
            None => out.push_str("  \"expected_bank_hash\": null,\n"),
        }
        out.push_str(
            "  \"bank_hash_definition\": \"hypercore-touched-closure-v1 (evidence \
             commitment; not a Solana/Agave canonical bank hash)\"\n}\n",
        );
        out
    }
}

impl fmt::Display for ReplayLadderReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "replay ladder slot {} parent {}: claim {}",
            self.slot,
            self.parent_slot
                .map(|p| p.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            self.claim.as_str()
        )?;
        writeln!(
            f,
            "closure: seed={} total={} added-programdata={} complete={}; pre-state \
             present={} known-absent={} unknown={} contradictory={}",
            self.closure.seed_total,
            self.closure.accounts.len(),
            self.closure.added_programdata_keys.len(),
            self.closure.complete,
            self.closure_coverage.present,
            self.closure_coverage.known_absent,
            self.closure_coverage.unknown,
            self.closure_coverage.contradictory_keys.len()
        )?;
        writeln!(
            f,
            "transactions: total={} covered={} uncovered={} compared={} matched={} \
             diverged={} covered-not-compared={} covered-not-matched={} not-compared={} \
             (recount matched={}/covered={}/total={})",
            self.tx_total,
            self.tx_covered,
            self.tx_uncovered,
            self.tx_compared,
            self.tx_matched,
            self.tx_diverged,
            self.tx_partition.covered_not_compared,
            self.tx_partition.covered_not_matched,
            self.tx_not_compared,
            self.tx_partition.matched,
            self.tx_partition.covered,
            self.tx_partition.total
        )?;
        writeln!(
            f,
            "final balances over closure: matched={}/{} diverged={} missing-expected={} \
             not-comparable={}",
            self.balances.matched,
            self.balances.closure_total,
            self.balances.diverged,
            self.balances.missing_expected,
            self.balances.not_comparable
        )?;
        let ps = &self.post_state;
        writeln!(
            f,
            "post-state: verdict={} state-complete={} presence={}/{} balances={}/{} \
             ownership={}/{} data={}/{} fees={}/{} root={}/{} divergences={}",
            ps.verdict.as_str(),
            ps.state_complete,
            ps.presence.matched,
            ps.presence.denominator,
            ps.balances.matched,
            ps.balances.denominator,
            ps.ownership.matched,
            ps.ownership.denominator,
            ps.data.matched,
            ps.data.denominator,
            ps.fees.matched,
            ps.fees.denominator,
            ps.root.matched,
            ps.root.denominator,
            ps.divergence_total
        )?;
        for rung in &self.rungs {
            writeln!(f, "rung {}: {}", rung.rung.as_str(), rung.status.as_str())?;
            for blocker in &rung.blockers {
                writeln!(f, "  blocker: {blocker}")?;
            }
        }
        writeln!(
            f,
            "actual bank hash (hypercore-touched-closure-v1, not Solana canonical): {}",
            encode_hex(&self.actual_bank_hash)
        )
    }
}

fn partition_json(partition: &PostStateFieldPartition) -> String {
    format!(
        "{{\"denominator\": {}, \"matched\": {}, \"diverged\": {}, \
         \"missing_expected\": {}, \"missing_actual\": {}, \"not_comparable\": {}}}",
        partition.denominator,
        partition.matched,
        partition.diverged,
        partition.missing_expected,
        partition.missing_actual,
        partition.not_comparable
    )
}

fn escape_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

/// Evaluate the ladder. Every rung is evaluated on its own exact
/// numbers; a rung with no blockers of its own is still
/// `not-comparable` when any lower rung did not pass, and the
/// claim is the highest contiguous passed rung.
pub fn evaluate_replay_ladder(inputs: &ReplayLadderInputs<'_>) -> ReplayLadderReport {
    let touched = inputs.touched;
    let report = inputs.report;
    let closure = touched_closure(touched, inputs.present, inputs.known_absent);
    let seed_coverage = pre_state_coverage(touched, inputs.present, inputs.known_absent);
    let closure_coverage =
        closure_pre_state_coverage(&closure, inputs.present, inputs.known_absent);
    let mut warnings = vec![
        IMPLICIT_ACCOUNTS_WARNING.to_string(),
        "incomplete-post-state: this entry point compares final balances only; ownership, \
         data, fees, and root post-state denominators are not-supplied (see post_state), \
         use evaluate_replay_ladder_with_post_state for the full post-state gate"
            .to_string(),
    ];

    // Rung 1: touched closure
    let mut rung1_blockers = closure.blockers.clone();
    if touched.slot != report.slot {
        rung1_blockers.push(format!(
            "touched set is for slot {} but the replay report is for slot {}",
            touched.slot, report.slot
        ));
    }
    if touched.total_txs != report.total {
        rung1_blockers.push(format!(
            "touched set covers {} transaction(s) but the replay report covers {}",
            touched.total_txs, report.total
        ));
    }

    // Rung 2: real pre-state
    let mut rung2_blockers: Vec<String> = Vec::new();
    if report.state_source.is_synthetic() {
        rung2_blockers.push(
            "synthetic labelled pre-state: invented funding is not real pre-state evidence"
                .to_string(),
        );
    }
    let source_label = report.state_source.label();
    if source_label.contains("unlabelled") || source_label.ends_with(':') {
        rung2_blockers.push(format!(
            "pre-state provenance label '{source_label}' does not name a source"
        ));
    }
    match inputs.parent_slot {
        None => rung2_blockers.push(
            "parent slot not supplied: exact-parent-slot provenance cannot be checked".to_string(),
        ),
        Some(parent) if parent >= report.slot => rung2_blockers.push(format!(
            "parent slot {parent} is not before block slot {}",
            report.slot
        )),
        Some(_) => {}
    }
    if closure_coverage.unknown > 0 {
        rung2_blockers.push(format!(
            "{} of {} closure account(s) unknown ({} writable): neither present nor \
             known-absent, so replay treated them as absent without evidence",
            closure_coverage.unknown,
            closure_coverage.closure_total,
            closure_coverage.unknown_writable
        ));
    }
    if !closure_coverage.contradictory_keys.is_empty() {
        rung2_blockers.push(format!(
            "{} closure account(s) claimed both present and known-absent",
            closure_coverage.contradictory_keys.len()
        ));
    }
    match inputs.accounting {
        None => rung2_blockers.push(
            "no fetch accounting supplied: exact-parent-slot provenance of the pre-state \
             is unproven, never assumed"
                .to_string(),
        ),
        Some(accounting) => {
            if !accounting.usable_for_replay {
                rung2_blockers.push(format!(
                    "fetch accounting is not usable for replay: {}",
                    accounting.blockers.join("; ")
                ));
            }
            if !accounting.verification.usable {
                rung2_blockers.push(format!(
                    "fetch verification failed: {}",
                    accounting.verification.blockers.join("; ")
                ));
            }
            if !accounting.missing_from_requirement_keys.is_empty() {
                rung2_blockers.push(format!(
                    "requirement never asked for {} touched account(s)",
                    accounting.missing_from_requirement_keys.len()
                ));
            }
            if accounting.coverage != seed_coverage {
                rung2_blockers.push(
                    "present/known-absent inputs do not match the accounting's seed \
                     coverage; the state judged here is not the state that was verified"
                        .to_string(),
                );
            }
            // Coverage counts cannot detect a substituted account
            // with the same count; the fetched-state hash can.
            if fetched_state_sha256(inputs.present, inputs.known_absent)
                != accounting.fetched_state_sha256
            {
                rung2_blockers.push(
                    "present/known-absent inputs do not match the accounting's \
                     fetched-state hash; an account was substituted, added, dropped, \
                     or tampered after verification"
                        .to_string(),
                );
            }
            if let Some(parent) = inputs.parent_slot
                && accounting.verification.context_slots != [parent]
            {
                rung2_blockers.push(format!(
                    "fetch context slot(s) {:?} are not exactly the parent slot {parent}",
                    accounting.verification.context_slots
                ));
            }
        }
    }
    if !closure_coverage.extra_present_keys.is_empty() {
        warnings.push(format!(
            "{} present account(s) outside the closure are bound into the bank hash as \
             extras, not silently dropped",
            closure_coverage.extra_present_keys.len()
        ));
    }

    // Rung 3: full-coverage replay
    let mut rung3_blockers: Vec<String> = Vec::new();
    let mut rung3_warnings: Vec<String> = Vec::new();
    // Recount on the same sample: summary counters are never
    // trusted to say how many matched.
    let (tx_partition, tx_inconsistencies) = recount_tx_partition(report);
    for inconsistency in &tx_inconsistencies {
        rung3_blockers.push(format!(
            "transaction partition inconsistency: {inconsistency}"
        ));
    }
    if !tx_partition.is_exact() {
        rung3_blockers.push(format!(
            "transaction partition is not exact over total {}: covered {} uncovered {}              matched {} diverged {} covered-not-compared {} covered-not-matched {}              entries {} missing-entries {} excess-entries {}",
            tx_partition.total,
            tx_partition.covered,
            tx_partition.uncovered,
            tx_partition.matched,
            tx_partition.diverged,
            tx_partition.covered_not_compared,
            tx_partition.covered_not_matched,
            tx_partition.entries_total,
            tx_partition.missing_entries,
            tx_partition.excess_entries
        ));
    }
    for (name, counter, recount) in [
        ("covered", report.covered, tx_partition.covered),
        ("uncovered", report.uncovered, tx_partition.uncovered),
        ("compared", report.compared, tx_partition.compared),
        ("matched", report.matched_txs, tx_partition.matched),
        ("diverged", report.diverged_txs, tx_partition.diverged),
        (
            "not-compared",
            report.not_compared,
            tx_partition.not_compared,
        ),
    ] {
        if counter != recount {
            rung3_blockers.push(format!(
                "report {name} counter {counter} disagrees with entry recount {recount}                  over the same {} transaction(s){}",
                report.total,
                if name == "matched" && counter > recount {
                    "; matched is inflated and is not credited"
                } else {
                    ""
                }
            ));
        }
    }
    if report.total == 0 {
        rung3_blockers.push("empty block: 0/0 transactions compared is no evidence".to_string());
    }
    if report.covered + report.uncovered != report.total {
        rung3_blockers.push(format!(
            "report counts inconsistent: covered {} + uncovered {} != total {}",
            report.covered, report.uncovered, report.total
        ));
    }
    if report.compared + report.not_compared != report.total {
        rung3_blockers.push(format!(
            "report counts inconsistent: compared {} + not-compared {} != total {}",
            report.compared, report.not_compared, report.total
        ));
    }
    if report.matched_txs + report.diverged_txs != report.compared {
        rung3_blockers.push(format!(
            "report counts inconsistent: matched {} + diverged {} != compared {}",
            report.matched_txs, report.diverged_txs, report.compared
        ));
    }
    if report.entries.len() != report.total {
        rung3_blockers.push(format!(
            "report carries {} entries for {} transactions",
            report.entries.len(),
            report.total
        ));
    }
    if report.uncovered > 0 {
        rung3_blockers.push(format!(
            "{} of {} transaction(s) uncovered and not executed; final state is missing \
             their effects",
            report.uncovered, report.total
        ));
    }
    if report.covered_after_uncovered > 0 {
        rung3_blockers.push(format!(
            "{} covered transaction(s) executed after an uncovered one, against \
             incomplete state",
            report.covered_after_uncovered
        ));
    }
    if report.not_compared > 0 {
        rung3_blockers.push(format!(
            "{} of {} transaction(s) not compared (uncovered {}, missing-expected {}, \
             incomplete-state {})",
            report.not_compared,
            report.total,
            report.not_compared_uncovered,
            report.not_compared_missing_expected,
            report.not_compared_incomplete_state
        ));
    }
    if report.diverged_txs > 0 || !report.divergences.is_empty() {
        rung3_blockers.push(format!(
            "{} diverged transaction(s), {} structured divergence(s)",
            report.diverged_txs,
            report.divergences.len()
        ));
    }
    if report.balance_divergences > 0 {
        rung3_blockers.push(format!(
            "{} expected-final-balance divergence(s) in the replay report",
            report.balance_divergences
        ));
    }
    let entry_not_matched = report
        .entries
        .iter()
        .filter(|entry| entry.verdict != ReplayTxVerdict::Matched)
        .count();
    if entry_not_matched > 0 {
        rung3_blockers.push(format!(
            "{entry_not_matched} entr(ies) not verdict-matched, whatever the counters say"
        ));
    }
    // Note: `fully_covered` inside the replay verdict additionally
    // requires replay-internal balance/root/CU pins. The ladder
    // judges those as its own rungs 4-5 from caller-supplied
    // expectations, so rung 3 requires only the matched verdict
    // under a non-synthetic state plus the exact counters above;
    // requiring both would double-gate the same evidence.
    match report.verdict {
        BlockReplayVerdict::ComparedSubsetMatched {
            synthetic_state: false,
            ..
        } => {}
        other => rung3_blockers.push(format!(
            "replay verdict is {} (not compared-subset matched under a real pre-state)",
            other.as_str()
        )),
    }
    match &report.root_comparison {
        RootComparison::Matched | RootComparison::NotPinned => {}
        RootComparison::Mismatched { .. } => {
            rung3_blockers.push("pinned state root mismatched the replay root".to_string())
        }
        other => rung3_blockers.push(format!(
            "state-root comparison is {}: inconsistent with a full-coverage real-state \
             replay claim",
            other.as_str()
        )),
    }
    if report.cu_not_compared_txs > 0 {
        rung3_warnings.push(format!(
            "{} compared transaction(s) had recorded CU that was not modelled and not \
             compared; status/fee match is not a CU match",
            report.cu_not_compared_txs
        ));
    }

    // Rung 4: final-state compare over the closure
    let lower_1_to_3_pass =
        rung1_blockers.is_empty() && rung2_blockers.is_empty() && rung3_blockers.is_empty();
    let closure_keys: BTreeSet<[u8; 32]> = closure.keys().into_iter().collect();
    let mut balances = ClosureBalanceComparison {
        closure_total: closure.accounts.len(),
        matched: 0,
        diverged: 0,
        missing_expected: 0,
        not_comparable: 0,
        diverged_keys: Vec::new(),
        missing_expected_keys: Vec::new(),
        unexpected_expected_keys: inputs
            .expected_final_balances
            .keys()
            .copied()
            .filter(|key| !closure_keys.contains(key))
            .collect(),
        comparable: lower_1_to_3_pass,
    };
    for account in &closure.accounts {
        match inputs.expected_final_balances.get(&account.pubkey) {
            None => {
                balances.missing_expected += 1;
                balances.missing_expected_keys.push(account.pubkey);
            }
            Some(_) if !balances.comparable => balances.not_comparable += 1,
            Some(want) => {
                let actual = report.final_balances.get(&account.pubkey).copied();
                if *want == actual {
                    balances.matched += 1;
                } else {
                    balances.diverged += 1;
                    balances.diverged_keys.push(account.pubkey);
                }
            }
        }
    }
    let mut rung4_blockers: Vec<String> = Vec::new();
    if balances.closure_total == 0 {
        rung4_blockers.push("closure is empty: no final state to compare".to_string());
    }
    if balances.missing_expected > 0 {
        rung4_blockers.push(format!(
            "no expected final balance for {} of {} closure account(s)",
            balances.missing_expected, balances.closure_total
        ));
    }
    if balances.diverged > 0 {
        rung4_blockers.push(format!(
            "{} of {} closure account(s) diverged on final balance",
            balances.diverged, balances.closure_total
        ));
    }
    if !balances.unexpected_expected_keys.is_empty() {
        rung4_blockers.push(format!(
            "{} expected final balance(s) for accounts outside the closure",
            balances.unexpected_expected_keys.len()
        ));
    }

    // Rung 5: bank hash
    let actual_bank_hash = touched_closure_bank_hash(inputs, &closure, &closure_coverage);
    let lower_1_to_4_pass = lower_1_to_3_pass && rung4_blockers.is_empty();
    let (rung5_status, rung5_blockers) = match inputs.expected_bank_hash {
        None => (
            RungStatus::NotPinned,
            vec![
                "no expected bank hash pinned; actual hash reported for pinning from a \
                 trusted run"
                    .to_string(),
            ],
        ),
        Some(expected) if expected.definition == BankHashDefinition::SolanaCanonical => (
            RungStatus::NotComparable,
            vec![
                "expected hash claims the Solana canonical bank-hash definition, which \
                 commits the full AccountsDB (untouched accounts, executable flags, \
                 rent epochs) that a touched-closure replay does not carry; refusing \
                 a cross-definition comparison even if the bytes were equal"
                    .to_string(),
            ],
        ),
        Some(_) if !lower_1_to_4_pass => (
            RungStatus::NotComparable,
            vec![
                "a lower rung did not pass; a bank-hash equality over partial or \
                 unproven state proves nothing and is not reported as a match"
                    .to_string(),
            ],
        ),
        Some(expected) if expected.hash == actual_bank_hash => (RungStatus::Passed, Vec::new()),
        Some(expected) => (
            RungStatus::Failed,
            vec![format!(
                "bank hash diverged: expected {} actual {} \
                 (hypercore-touched-closure-v1)",
                encode_hex(&expected.hash),
                encode_hex(&actual_bank_hash)
            )],
        ),
    };

    // Assemble: lower-rung failure caps every higher rung
    let own_blockers = [
        rung1_blockers,
        rung2_blockers,
        rung3_blockers,
        rung4_blockers,
    ];
    let own_warnings = [
        closure.warnings.clone(),
        Vec::new(),
        rung3_warnings,
        Vec::new(),
    ];
    let mut rungs: Vec<RungReport> = Vec::with_capacity(5);
    let mut lower_passed = true;
    let mut first_failed: Option<LadderRung> = None;
    for (index, rung) in LadderRung::ALL.into_iter().take(4).enumerate() {
        let blockers = own_blockers[index].clone();
        let status = if !blockers.is_empty() {
            RungStatus::Failed
        } else if !lower_passed {
            RungStatus::NotComparable
        } else {
            RungStatus::Passed
        };
        let mut blockers = blockers;
        if status == RungStatus::NotComparable {
            blockers.push(format!(
                "lower rung {} did not pass; this rung's numbers alone support no claim",
                first_failed.expect("lower failed").as_str()
            ));
        }
        if status != RungStatus::Passed && first_failed.is_none() {
            first_failed = Some(rung);
        }
        lower_passed = lower_passed && status == RungStatus::Passed;
        rungs.push(RungReport {
            rung,
            status,
            blockers,
            warnings: own_warnings[index].clone(),
        });
    }
    rungs.push(RungReport {
        rung: LadderRung::BankHash,
        status: rung5_status,
        blockers: rung5_blockers,
        warnings: Vec::new(),
    });

    let claim = match rungs
        .iter()
        .take_while(|r| r.status == RungStatus::Passed)
        .count()
    {
        0 => LadderClaim::None,
        1 => LadderClaim::TouchedClosureComplete,
        2 => LadderClaim::RealPreStateComplete,
        3 => LadderClaim::FullCoverageReplayMatched,
        4 => LadderClaim::FinalStateMatched,
        _ => LadderClaim::BankHashMatched,
    };

    let post_state = PostStateAccounting::not_supplied(closure.accounts.len(), report.total);
    ReplayLadderReport {
        slot: report.slot,
        parent_slot: inputs.parent_slot,
        closure,
        seed_coverage,
        closure_coverage,
        balances,
        post_state,
        post_state_commitment: None,
        tx_partition,
        tx_total: report.total,
        tx_covered: report.covered,
        tx_uncovered: report.uncovered,
        tx_compared: report.compared,
        tx_matched: report.matched_txs,
        tx_diverged: report.diverged_txs,
        tx_not_compared: report.not_compared,
        rungs,
        claim,
        actual_bank_hash,
        expected_bank_hash: inputs.expected_bank_hash,
        warnings,
    }
}

/// Evaluate the ladder with full post-state evidence gating
/// rungs 4-5 (see module docs). Rungs 1-3 are exactly
/// [`evaluate_replay_ladder`]'s; post-state comparability requires
/// all three to pass, otherwise every supplied post-state field is
/// not-comparable incomplete-state, however equal it looks.
pub fn evaluate_replay_ladder_with_post_state(
    inputs: &ReplayLadderInputs<'_>,
    post: &PostStateInputs<'_>,
) -> ReplayLadderReport {
    let mut report = evaluate_replay_ladder(inputs);
    // The balances-only warning no longer applies; the scope label
    // for what post-state does/does not compare replaces it.
    report
        .warnings
        .retain(|warning| !warning.starts_with("incomplete-post-state: this entry point"));
    report.warnings.push(POST_STATE_LABEL.to_string());

    let lower_passed = [
        LadderRung::TouchedClosure,
        LadderRung::RealPreState,
        LadderRung::FullCoverageReplay,
    ]
    .iter()
    .all(|rung| report.rung(*rung).status == RungStatus::Passed);
    let mut incomplete_reasons: Vec<String> = Vec::new();
    if !lower_passed {
        for rung in [
            LadderRung::TouchedClosure,
            LadderRung::RealPreState,
            LadderRung::FullCoverageReplay,
        ] {
            let rung_report = report.rung(rung);
            if rung_report.status != RungStatus::Passed {
                incomplete_reasons.push(format!(
                    "rung {} is {}: {}",
                    rung.as_str(),
                    rung_report.status.as_str(),
                    rung_report.blockers.join("; ")
                ));
            }
        }
    }

    let derived_fees: Vec<Option<u64>> = inputs
        .report
        .entries
        .iter()
        .map(|entry| entry.expected.and_then(|expected| expected.fee_lamports))
        .collect();
    let expected_fees: &[Option<u64>] = post.expected_fees.unwrap_or(&derived_fees);
    let actual_fees: Vec<Option<u64>> = inputs
        .report
        .entries
        .iter()
        .map(|entry| entry.actual.as_ref().map(|actual| actual.fee_charged))
        .collect();
    let (expected_root, root_definition) = match post.expected_root {
        Some(root) => (Some(root), post.root_definition),
        None => {
            let derived = match &inputs.report.root_comparison {
                RootComparison::Matched => Some(inputs.report.actual_state_root),
                RootComparison::Mismatched { expected, .. } => Some(*expected),
                RootComparison::NotPinned
                | RootComparison::NotComparableUncovered { .. }
                | RootComparison::NotComparableSyntheticState
                | RootComparison::NotComparablePreStateOverCap => None,
            };
            (derived, PostStateRootDefinition::HypercoreReplayV1)
        }
    };

    let closure_keys = report.closure.keys();
    let mut accounting = compare_post_state(&PostStateCompareInputs {
        closure_keys: &closure_keys,
        expected: post.expected,
        actual: post.actual,
        tx_total: inputs.report.total,
        expected_fees,
        actual_fees: &actual_fees,
        expected_root,
        actual_root: Some(inputs.report.actual_state_root),
        root_definition,
        state_complete: lower_passed,
        incomplete_reasons,
    });

    // Cross-checks: the supplied post-state must be the same
    // evidence the rest of the ladder judged. A substituted actual
    // snapshot, or two disagreeing expectations, is an
    // inconsistency — never a match. Stored messages are capped;
    // the count is exact.
    let mut inconsistencies: Vec<String> = Vec::new();
    for key in &closure_keys {
        if let Some(actual) = post.actual.get(key) {
            let snapshot_balance = actual.map(|snapshot| snapshot.lamports);
            let replay_balance = inputs.report.final_balances.get(key).copied();
            if snapshot_balance != replay_balance {
                inconsistencies.push(format!(
                    "actual post-state balance for {} is {:?} but the replay report's final \
                     balance is {:?}; the supplied actual state is not the replayed state",
                    encode_hex(key),
                    snapshot_balance,
                    replay_balance
                ));
            }
        }
        if let (Some(expected), Some(want_balance)) = (
            post.expected.get(key),
            inputs.expected_final_balances.get(key),
        ) {
            let snapshot_balance = expected.map(|snapshot| snapshot.lamports);
            if snapshot_balance != *want_balance {
                inconsistencies.push(format!(
                    "expected post-state balance for {} is {:?} but expected_final_balances \
                     says {:?}; the two expectations disagree",
                    encode_hex(key),
                    snapshot_balance,
                    want_balance
                ));
            }
        }
    }
    if let (Some(supplied), RootComparison::Mismatched { expected, .. }) =
        (post.expected_root, &inputs.report.root_comparison)
        && supplied != *expected
    {
        inconsistencies.push(
            "supplied expected root disagrees with the replay report's pinned expected root"
                .to_string(),
        );
    }
    let inconsistency_total = inconsistencies.len();
    for detail in inconsistencies.into_iter().take(100) {
        accounting.record_inconsistency(detail);
    }
    if inconsistency_total > 100 {
        accounting.record_inconsistency(format!(
            "and {} further post-state inconsistency(ies) not stored",
            inconsistency_total - 100
        ));
    }

    report.post_state_commitment = Some(post_state_commitment(
        &closure_keys,
        post,
        expected_fees,
        &actual_fees,
        expected_root,
        inputs.report.actual_state_root,
        lower_passed,
    ));
    let post_matched = accounting.is_matched();
    let post_blockers: Vec<String> = accounting
        .blockers
        .iter()
        .map(|blocker| format!("post-state: {blocker}"))
        .collect();
    report.post_state = accounting;

    if !post_matched {
        // Rung 4 fails (or stays capped) and rung 5 becomes
        // not-comparable: a bank-hash equality over diverged,
        // missing, or incomplete post-state proves nothing.
        for rung_report in &mut report.rungs {
            match rung_report.rung {
                LadderRung::FinalStateCompare => {
                    if lower_passed {
                        rung_report.status = RungStatus::Failed;
                    } else if rung_report.status == RungStatus::Passed {
                        rung_report.status = RungStatus::NotComparable;
                    }
                    rung_report.blockers.extend(post_blockers.iter().cloned());
                }
                LadderRung::BankHash
                    if matches!(rung_report.status, RungStatus::Passed | RungStatus::Failed) =>
                {
                    rung_report.status = RungStatus::NotComparable;
                    rung_report.blockers = vec![
                        "post-state did not match (see rung final-state-compare); a bank-hash \
                         comparison over diverged, missing, or incomplete post-state is \
                         not-comparable"
                            .to_string(),
                    ];
                }
                _ => {}
            }
        }
        report.claim = match report
            .rungs
            .iter()
            .take_while(|rung| rung.status == RungStatus::Passed)
            .count()
        {
            0 => LadderClaim::None,
            1 => LadderClaim::TouchedClosureComplete,
            2 => LadderClaim::RealPreStateComplete,
            3 => LadderClaim::FullCoverageReplayMatched,
            4 => LadderClaim::FinalStateMatched,
            _ => LadderClaim::BankHashMatched,
        };
    }
    report
}

/// Deterministic commitment to the supplied post-state evidence
/// (sorted closure keys; expected/actual snapshots; fees; root).
fn post_state_commitment(
    closure_keys: &[[u8; 32]],
    post: &PostStateInputs<'_>,
    expected_fees: &[Option<u64>],
    actual_fees: &[Option<u64>],
    expected_root: Option<[u8; 32]>,
    actual_root: [u8; 32],
    state_complete: bool,
) -> [u8; 32] {
    let mut preimage: Vec<u8> = Vec::new();
    let push_u64 = |preimage: &mut Vec<u8>, value: u64| {
        preimage.extend_from_slice(&value.to_be_bytes());
    };
    let push_snapshot =
        |preimage: &mut Vec<u8>, snapshot: Option<&Option<PostStateAccountSnapshot>>| match snapshot
        {
            None => preimage.push(0),
            Some(None) => preimage.push(1),
            Some(Some(account)) => {
                preimage.push(2);
                push_u64(preimage, account.lamports);
                preimage.extend_from_slice(&account.owner);
                push_u64(preimage, account.data_len);
                preimage.extend_from_slice(&account.data_sha256);
            }
        };
    preimage.push(state_complete as u8);
    push_u64(&mut preimage, closure_keys.len() as u64);
    for key in closure_keys {
        preimage.extend_from_slice(key);
        push_snapshot(&mut preimage, post.expected.get(key));
        push_snapshot(&mut preimage, post.actual.get(key));
    }
    // Unexpected keys are evidence too: bind them, sorted by map.
    for (label, map) in [
        (b"expected" as &[u8], post.expected),
        (b"actual", post.actual),
    ] {
        push_u64(&mut preimage, label.len() as u64);
        preimage.extend_from_slice(label);
        push_u64(&mut preimage, map.len() as u64);
        for (key, snapshot) in map {
            preimage.extend_from_slice(key);
            push_snapshot(&mut preimage, Some(snapshot));
        }
    }
    for fees in [expected_fees, actual_fees] {
        push_u64(&mut preimage, fees.len() as u64);
        for fee in fees {
            match fee {
                Some(fee) => {
                    preimage.push(1);
                    push_u64(&mut preimage, *fee);
                }
                None => preimage.push(0),
            }
        }
    }
    match expected_root {
        Some(root) => {
            preimage.push(1);
            preimage.extend_from_slice(&root);
        }
        None => preimage.push(0),
    }
    preimage.extend_from_slice(&actual_root);
    hash_domain(POST_STATE_COMMITMENT_DOMAIN, &[&preimage])
}

/// The Hypercore touched-closure bank hash of one evidence
/// bundle (see module docs for the exact preimage and what it
/// does not prove). Deterministic over sorted closure/extra keys.
fn touched_closure_bank_hash(
    inputs: &ReplayLadderInputs<'_>,
    closure: &TouchedClosure,
    coverage: &ClosurePreStateCoverage,
) -> [u8; 32] {
    let report = inputs.report;
    let mut preimage: Vec<u8> = Vec::new();
    let push_u64 = |preimage: &mut Vec<u8>, value: u64| {
        preimage.extend_from_slice(&value.to_be_bytes());
    };
    let push_bytes = |preimage: &mut Vec<u8>, bytes: &[u8]| {
        push_u64(preimage, bytes.len() as u64);
        preimage.extend_from_slice(bytes);
    };
    push_bytes(&mut preimage, b"hypercore-touched-closure-bank-hash");
    push_u64(&mut preimage, 1);
    push_u64(&mut preimage, report.slot);
    match inputs.parent_slot {
        Some(parent) => {
            preimage.push(1);
            push_u64(&mut preimage, parent);
        }
        None => preimage.push(0),
    }
    push_bytes(&mut preimage, report.state_source.label().as_bytes());
    // Fetch provenance verdict.
    match inputs.accounting {
        Some(accounting) => {
            preimage.push(1);
            preimage.push(accounting.usable_for_replay as u8);
            push_u64(
                &mut preimage,
                accounting.verification.context_slots.len() as u64,
            );
            for slot in &accounting.verification.context_slots {
                push_u64(&mut preimage, *slot);
            }
        }
        None => preimage.push(0),
    }
    // Closure rows.
    push_u64(&mut preimage, closure.accounts.len() as u64);
    for account in &closure.accounts {
        push_bytes(&mut preimage, &account.pubkey);
        match account.origin {
            ClosureOrigin::WireTouched => preimage.push(0),
            ClosureOrigin::ProgramData { via, depth } => {
                preimage.push(1);
                push_bytes(&mut preimage, &via);
                push_u64(&mut preimage, depth as u64);
            }
        }
        for flag in [
            account.writable,
            account.signer,
            account.fee_payer,
            account.program,
            account.lookup_table,
            account.loaded,
            account.static_key,
        ] {
            preimage.push(flag as u8);
        }
        push_u64(&mut preimage, account.tx_count as u64);
        push_u64(&mut preimage, account.writable_tx_count as u64);
        // Pre-state status.
        match (
            inputs.present.get(&account.pubkey),
            inputs.known_absent.contains(&account.pubkey),
        ) {
            (Some(present), false) => {
                preimage.push(1);
                push_u64(&mut preimage, present.lamports);
                push_bytes(&mut preimage, &present.owner);
                push_u64(&mut preimage, present.data.len() as u64);
                push_bytes(&mut preimage, &sha256(&present.data));
            }
            (None, true) => preimage.push(2),
            (Some(_), true) => preimage.push(3),
            (None, false) => preimage.push(0),
        }
        // Final balance.
        match report.final_balances.get(&account.pubkey) {
            Some(lamports) => {
                preimage.push(1);
                push_u64(&mut preimage, *lamports);
            }
            None => preimage.push(0),
        }
    }
    // Extras are bound, not dropped.
    push_u64(&mut preimage, coverage.extra_present_keys.len() as u64);
    for key in &coverage.extra_present_keys {
        push_bytes(&mut preimage, key);
        if let Some(present) = inputs.present.get(key) {
            push_u64(&mut preimage, present.lamports);
            push_bytes(&mut preimage, &present.owner);
            push_bytes(&mut preimage, &sha256(&present.data));
        }
    }
    push_u64(&mut preimage, coverage.extra_known_absent_keys.len() as u64);
    for key in &coverage.extra_known_absent_keys {
        push_bytes(&mut preimage, key);
    }
    // Replay counters + root.
    for value in [
        report.total,
        report.covered,
        report.uncovered,
        report.compared,
        report.matched_txs,
        report.diverged_txs,
        report.not_compared,
        report.covered_after_uncovered,
        report.cu_compared_txs,
        report.cu_matched_txs,
        report.cu_diverged_txs,
        report.cu_not_compared_txs,
        report.balance_divergences,
    ] {
        push_u64(&mut preimage, value as u64);
    }
    push_bytes(&mut preimage, &report.actual_state_root);
    push_bytes(&mut preimage, report.root_comparison.as_str().as_bytes());
    push_bytes(&mut preimage, report.verdict.as_str().as_bytes());
    hash_domain(TOUCHED_CLOSURE_BANK_HASH_DOMAIN, &[&preimage])
}
