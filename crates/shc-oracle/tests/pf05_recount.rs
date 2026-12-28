//! Coverage recount harness: one reproducible command that
//! recounts covered / matched / diverged / uncovered on the exact
//! same saved samples, first with caches explicitly absent (the
//! baseline, pinned), then with whatever program / pre-state
//! caches exist at run time (discovered, judged, and refused
//! fail-closed when they do not apply).
//!
//! Command (see `docs/STATUS.md`):
//!
//! ```text
//! cargo test -p shc-oracle --test pf05_recount -- --nocapture
//! ```
//!
//! It writes a machine-readable report
//! (`target/pf05-coverage-recount.json`, override with
//! `SHC_PF05_REPORT_PATH`) plus a human table
//! (`target/pf05-coverage-recount.txt`, also printed).
//!
//! Samples, exactly the saved ones, never re-sampled:
//!
//! * Devnet: nine saved bundles, 289 transactions. Baseline
//!   (no caches): covered 30, matched 2, diverged 0, uncovered
//!   259 (primary reasons: unsupported-program 254,
//!   lookup-table-missing 4, unsupported-memo-shape 1).
//! * Mainnet slot 482183926: recorded aggregate 276 total,
//!   covered 6, uncovered 270 (full bundle not saved; matched /
//!   diverged were not recorded and stay `null`, never invented),
//!   plus the 10 saved wire transactions recounted individually.
//!
//! Honest scope, in simple words: covered-but-not-matched is NOT
//! matched. Of the 30 baseline covered Devnet transactions only 2
//! were compared (both matched); 28 ran after an uncovered
//! transaction against incomplete state and are
//! covered-not-compared. A transaction flipped by sBPF routing
//! with caches present is covered, never thereby matched: routing
//! compares nothing against the recorded outcome
//! (`route.matched_txs` is always 0 and is asserted so).
//!
//! Cache use is fail-closed and named, per cache file:
//!
//! * Discovery: `SHC_PF05_CACHE_DIRS` (colon-separated dirs;
//!   empty string = no caches) or, unset, every `*.cache` under
//!   `fixtures/` recursively. Files that do not parse as an
//!   account cache are reported refused, never skipped silently.
//! * Programs: uncovered program ids are ingested into
//!   `ProgramElfCache` from the discovered fetches; routing then
//!   runs with no raw fetches so the per-program slot-proof gate
//!   decides (`program-unresolved:<id>:not-fetched`,
//!   `elf-unproven-for-slot:<id>:<kind>`, ...).
//! * Pre-state: only cluster-matching fetches whose context slot
//!   is exactly the bundle's parent slot may become pre-state
//!   (via `pre_state_from_fetches`); a fetched subset is used as
//!   a labelled *partial* pre-state, never as the block's full
//!   state. Wrong-slot / wrong-cluster fetches are counted as
//!   refused-for-prestate with the reason named.
//! * ALT contents: only from cluster-matching fetches observed
//!   strictly before the bundle slot (later contents could name
//!   addresses appended after the block).
//!
//! Remaining root causes are named and counted three ways:
//! per program id (exact gating cause, incidence, route seam,
//! ingest outcome), per missing syscall / CPI cause (parsed from
//! `execution-failed` seams; zero observed means unobserved
//! downstream, never unneeded), and per missing account type
//! (touched accounts with no pre-state evidence, partitioned by
//! role: lookup-table / program / fee-payer / signer / loaded /
//! writable / readonly, plus missing lookup tables by id).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use shc_core::sbpf::UNIMPLEMENTED_CANONICAL_SYSCALLS;
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{
    CoverageCauseCategory, PreState, RecordedCoverageAggregate, ReplayOptions, ReplayUncoveredKind,
    coverage_cause_report, coverage_cause_report_from_recorded, replay_block,
    route_custom_programs_through_sbpf, touched_accounts,
};
use shc_oracle::devnet_accounts::{
    AccountFetch, DevnetAccountsConfig, HARD_MAX_ACCOUNT_DATA_BYTES, HARD_MAX_ACCOUNTS,
    HARD_MAX_RESPONSE_BYTES, HARD_MAX_TOTAL_DATA_BYTES, PreStateRequirement, parse_account_cache,
    pre_state_from_fetches,
};
use shc_oracle::must_match::build_must_match_ledger;
use shc_oracle::sbpf_pipeline::{IngestOutcome, ProgramElfCache};

// Saved samples (same set as the other recounts).

fn saved_devnet_corpus() -> Vec<BlockBundle> {
    let texts = [
        include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907253.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907254.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907255.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944950.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944951.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17-0450z/devnet-block-533944952.bundle"),
    ];
    texts
        .iter()
        .map(|text| parse_block_bundle(text).expect("saved fixture must parse"))
        .collect()
}

fn saved_mainnet_ten() -> BlockBundle {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/real-block-sample.json"
    );
    let text = std::fs::read_to_string(path).expect("saved real-block sample fixture");
    assert!(text.contains("\"original_tx_count\": 276"));
    assert!(text.contains("\"summary_tx_count\": 10"));
    let mut txs = Vec::new();
    for chunk in text.split("\"wire_hex\": \"").skip(1) {
        let hex = chunk.split('"').next().unwrap();
        let wire_bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let expect = chunk
            .split("\"expect\": \"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let fee: u64 = chunk
            .split("\"fee_lamports\": ")
            .nth(1)
            .unwrap()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap();
        txs.push(BlockTx {
            wire_bytes,
            expected: Some(TxOutcome {
                status: OutcomeStatus::parse(expect).unwrap(),
                fee_lamports: Some(fee),
                compute_units: None,
            }),
        });
    }
    assert_eq!(txs.len(), 10);
    BlockBundle {
        name: "real-block-sample".to_string(),
        cluster: "mainnet-beta".to_string(),
        provenance: "getblock-export".to_string(),
        slot: 482_183_926,
        parent_slot: Some(482_183_925),
        blockhash: None,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    }
}

fn mainnet_recorded() -> RecordedCoverageAggregate {
    RecordedCoverageAggregate {
        total: 276,
        covered: 6,
        uncovered: 270,
        reason_kind_counts: BTreeMap::from([
            (ReplayUncoveredKind::InvalidComputeBudget, 3),
            (ReplayUncoveredKind::LookupTableMissing, 36),
            (ReplayUncoveredKind::UnsupportedProgram, 270),
            (ReplayUncoveredKind::UnsupportedSystemInstruction, 4),
        ]),
        distinct_unsupported_programs: 77,
        largest_program_txs: 73,
        covered_not_compared_incomplete_state: 0,
    }
}

// Cache discovery

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheFileReport {
    path: String,
    /// `parsed` or `refused:<reason>`.
    status: String,
    cluster: Option<String>,
    context_slot: Option<u64>,
    accounts: usize,
}

#[derive(Debug, Default)]
struct DiscoveredCaches {
    files: Vec<CacheFileReport>,
    fetches: Vec<AccountFetch>,
}

fn collect_cache_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_cache_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "cache") {
            out.push(path);
        }
    }
}

/// Discover and parse account caches under `dirs` (recursive,
/// `*.cache`, sorted for determinism). Unparseable files are
/// reported refused with the parser's reason, never dropped.
fn discover_caches(dirs: &[PathBuf]) -> DiscoveredCaches {
    let mut files = Vec::new();
    for dir in dirs {
        collect_cache_files(dir, &mut files);
    }
    files.sort();
    files.dedup();
    // Hard-max caps: program+programdata batches legitimately
    // exceed the small default fetch caps; the parser's own hard
    // bounds still refuse anything larger, named in the report.
    let config = DevnetAccountsConfig {
        max_accounts: HARD_MAX_ACCOUNTS,
        max_account_data_bytes: HARD_MAX_ACCOUNT_DATA_BYTES,
        max_total_data_bytes: HARD_MAX_TOTAL_DATA_BYTES,
        max_response_bytes: HARD_MAX_RESPONSE_BYTES,
        ..DevnetAccountsConfig::new("pf05-recount")
    };
    let mut discovered = DiscoveredCaches::default();
    for path in files {
        let shown = path.display().to_string();
        let parsed = std::fs::read_to_string(&path)
            .map_err(|e| format!("unreadable: {e}"))
            .and_then(|text| parse_account_cache(&text, &config));
        match parsed {
            Ok(fetch) => {
                discovered.files.push(CacheFileReport {
                    path: shown,
                    status: "parsed".to_string(),
                    cluster: Some(fetch.provenance.cluster.clone()),
                    context_slot: fetch.provenance.context_slot,
                    accounts: fetch.accounts.len(),
                });
                discovered.fetches.push(fetch);
            }
            Err(reason) => discovered.files.push(CacheFileReport {
                path: shown,
                status: format!("refused:{reason}"),
                cluster: None,
                context_slot: None,
                accounts: 0,
            }),
        }
    }
    discovered
}

fn cache_dirs_from_env() -> Vec<PathBuf> {
    match std::env::var("SHC_PF05_CACHE_DIRS") {
        // Explicit override; empty string means caches absent.
        Ok(value) => value
            .split(':')
            .filter(|part| !part.is_empty())
            .map(PathBuf::from)
            .collect(),
        Err(_) => vec![PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures"
        ))],
    }
}

// Recount

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SampleRecount {
    total: usize,
    /// Covered by base replay classification (before sBPF routing).
    covered_before_route: usize,
    /// Uncovered transactions flipped to covered by sBPF routing.
    /// Covered, never matched (routing compares nothing).
    flipped: usize,
    covered_after_route: usize,
    compared: usize,
    matched: usize,
    diverged: usize,
    /// covered_after_route - matched - diverged. Includes the
    /// incomplete-state covered set and every flipped tx.
    covered_not_matched: usize,
    uncovered_after_route: usize,
    primary_reason_counts: BTreeMap<String, usize>,
    gating_category_counts: BTreeMap<String, usize>,
    exact_gating_counts: BTreeMap<String, usize>,
    program_incidence_counts: BTreeMap<String, usize>,
    secondary_kind_counts: BTreeMap<String, usize>,
    route_seam_counts: BTreeMap<String, usize>,
    exact_route_seam_counts: BTreeMap<String, usize>,
    /// Missing syscall name (or `unknown-hash-0x..`) -> txs whose
    /// execution failed on it. Observed only; see
    /// `downstream_unobserved`.
    missing_syscall_counts: BTreeMap<String, usize>,
    cpi_cause_counts: BTreeMap<String, usize>,
    execution_failed_kind_counts: BTreeMap<String, usize>,
    /// Uncovered txs never executed: their syscall/CPI/pre-state
    /// needs are unobserved, so zero above is not zero need.
    downstream_unobserved: usize,
    /// Touched accounts (per-bundle incidences) with no pre-state
    /// evidence, partitioned by role.
    missing_account_type_counts: BTreeMap<String, usize>,
    missing_lookup_table_counts: BTreeMap<String, usize>,
    touched_accounts: usize,
    prestate_present: usize,
    prestate_known_absent: usize,
    prestate_unknown: usize,
    /// Per-bundle pre-state verdicts, e.g.
    /// `slot=..:absent-no-cache`, `partial:present=.. unknown=..`,
    /// `refused:<blocker>`.
    prestate_verdicts: Vec<String>,
    alt_contents_used: usize,
    ingest_outcome_counts: BTreeMap<String, usize>,
    ingest_by_program: BTreeMap<String, String>,
}

impl SampleRecount {
    fn reconciles(&self) -> bool {
        self.covered_before_route + self.uncovered_after_route + self.flipped == self.total
            && self.covered_after_route == self.covered_before_route + self.flipped
            && self.covered_after_route + self.uncovered_after_route == self.total
            && self.matched + self.diverged == self.compared
            && self.covered_not_matched + self.matched + self.diverged == self.covered_after_route
            && self.primary_reason_counts.values().sum::<usize>()
                == self.covered_before_route + self.uncovered_after_route + self.flipped
                    - self.covered_before_route
                    - self.flipped
            && self.route_seam_counts.values().sum::<usize>() == self.uncovered_after_route
            && self.exact_route_seam_counts.values().sum::<usize>() == self.uncovered_after_route
            && self.missing_account_type_counts.values().sum::<usize>() == self.prestate_unknown
            && self.prestate_present + self.prestate_known_absent + self.prestate_unknown
                == self.touched_accounts
    }
}

/// Name a missing syscall from an `execution-failed` seam detail.
/// Detail shape: `<program-hex>:<kind>:<guest error debug>`, where
/// an unimplemented syscall reads `UnknownSyscall { hash: N }`.
fn missing_syscall_name(detail: &str) -> Option<String> {
    let rest = detail.split("UnknownSyscall { hash: ").nth(1)?;
    let hash: u32 = rest
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some(
        UNIMPLEMENTED_CANONICAL_SYSCALLS
            .iter()
            .find(|(known, _)| *known == hash)
            .map(|(_, name)| (*name).to_string())
            .unwrap_or_else(|| format!("unknown-hash-0x{hash:08x}")),
    )
}

fn cpi_cause_name(detail: &str) -> Option<String> {
    for token in [
        "UnsupportedCpi",
        "CpiProgramUnsupported",
        "CpiProgramNotAllowed",
        "CpiSignerSeedsUnsupported",
        "CpiAccountNotInCaller",
        "CpiPrivilegeEscalation",
        "CpiDepthExceeded",
        "CpiReentrancy",
        "CpiComputeBudgetExceeded",
        "CpiMalformedInstruction",
        "CpiArgumentTooLarge",
        "CpiProgramAccountNotExecutable",
        "CpiWriteBackFailed",
        "CpiAccountWriteDenied",
        "CpiLamportConservationViolated",
        "CpiNativeInstructionInvalid",
        "CpiSystemProgramError",
        "CpiExecutorPanicked",
    ] {
        if detail.contains(token) {
            return Some(token.to_string());
        }
    }
    None
}

fn account_role(account: &shc_oracle::block_replay::TouchedAccount) -> &'static str {
    if account.lookup_table {
        "lookup-table"
    } else if account.program {
        "program"
    } else if account.fee_payer {
        "fee-payer"
    } else if account.signer {
        "signer"
    } else if account.loaded {
        "loaded-via-lookup"
    } else if account.writable {
        "writable"
    } else {
        "readonly"
    }
}

/// Build per-bundle replay options from discovered fetches,
/// fail-closed (see module docs). Returns options plus the
/// pre-state evidence sets used for missing-account accounting.
fn bundle_options(
    bundle: &BlockBundle,
    fetches: &[AccountFetch],
) -> (
    ReplayOptions,
    String,
    BTreeSet<[u8; 32]>,
    BTreeSet<[u8; 32]>,
) {
    let cluster_fetches: Vec<&AccountFetch> = fetches
        .iter()
        .filter(|fetch| fetch.provenance.cluster == bundle.cluster)
        .collect();
    // ALT contents: cluster-matching and observed before the slot.
    let mut alt_contents = Vec::new();
    for fetch in &cluster_fetches {
        if fetch
            .provenance
            .context_slot
            .is_some_and(|slot| slot < bundle.slot)
        {
            alt_contents.extend(fetch.alt_contents().contents);
        }
    }
    let parent_slot = bundle.parent_slot.or_else(|| bundle.slot.checked_sub(1));
    let exact_parent: Vec<AccountFetch> = cluster_fetches
        .iter()
        .filter(|fetch| fetch.provenance.context_slot == parent_slot)
        .map(|fetch| (*fetch).clone())
        .collect();
    if exact_parent.is_empty() {
        let verdict = if fetches.is_empty() {
            "absent-no-cache".to_string()
        } else if cluster_fetches.is_empty() {
            format!("refused:no-{}-cache", bundle.cluster)
        } else {
            format!(
                "refused:no-exact-parent-slot-cache(parent={})",
                parent_slot.map_or("none".to_string(), |slot| slot.to_string())
            )
        };
        return (
            ReplayOptions {
                alt_contents,
                ..ReplayOptions::default()
            },
            verdict,
            BTreeSet::new(),
            BTreeSet::new(),
        );
    }
    // Subset requirement: touched keys the exact-parent fetches
    // actually carry. A partial pre-state is labelled partial.
    let touched = touched_accounts(bundle, &alt_contents);
    let fetched_keys: BTreeSet<[u8; 32]> = exact_parent
        .iter()
        .flat_map(|fetch| fetch.accounts.iter().map(|slot| slot.pubkey))
        .collect();
    let subset: Vec<[u8; 32]> = touched
        .keys()
        .into_iter()
        .filter(|key| fetched_keys.contains(key))
        .collect();
    if subset.is_empty() {
        return (
            ReplayOptions {
                alt_contents,
                ..ReplayOptions::default()
            },
            "refused:exact-parent-cache-carries-no-touched-account".to_string(),
            BTreeSet::new(),
            BTreeSet::new(),
        );
    }
    let requirement = match parent_slot {
        Some(parent) => {
            PreStateRequirement::with_parent_slot(subset, bundle.slot, parent, "pf05-recount-cache")
        }
        None => PreStateRequirement::new(subset, bundle.slot, "pf05-recount-cache"),
    };
    let requirement = match requirement {
        Ok(requirement) => requirement,
        Err(reason) => {
            return (
                ReplayOptions {
                    alt_contents,
                    ..ReplayOptions::default()
                },
                format!("refused:{reason}"),
                BTreeSet::new(),
                BTreeSet::new(),
            );
        }
    };
    match pre_state_from_fetches(&exact_parent, &requirement) {
        Ok(conversion) => {
            let present: BTreeSet<[u8; 32]> =
                conversion.pre_state.accounts.keys().copied().collect();
            let absent: BTreeSet<[u8; 32]> = conversion.absent_keys.iter().copied().collect();
            let unknown = touched.accounts.len() - present.len() - absent.len();
            let verdict = if unknown == 0 {
                format!("full:present={} absent={}", present.len(), absent.len())
            } else {
                format!(
                    "partial:present={} absent={} unknown={unknown}",
                    present.len(),
                    absent.len()
                )
            };
            let pre_state = PreState {
                label: format!("pf05-cache-{verdict}"),
                ..conversion.pre_state
            };
            (
                ReplayOptions {
                    pre_state: Some(pre_state),
                    alt_contents,
                    ..ReplayOptions::default()
                },
                verdict,
                present,
                absent,
            )
        }
        Err(verification) => (
            ReplayOptions {
                alt_contents,
                ..ReplayOptions::default()
            },
            format!(
                "refused:{}",
                verification
                    .blockers
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "unusable".to_string())
            ),
            BTreeSet::new(),
            BTreeSet::new(),
        ),
    }
}

/// Recount one sample (one or more bundles of one cluster) with
/// the given fetches. Empty `fetches` is the caches-absent
/// baseline: synthetic labelled pre-state, empty ELF cache.
fn recount_sample(bundles: &[BlockBundle], fetches: &[AccountFetch]) -> SampleRecount {
    let mut recount = SampleRecount::default();
    // Options + base reports once per bundle; ingest and routing
    // reuse them (the recount must stay one pass, not three).
    let prepared: Vec<_> = bundles
        .iter()
        .map(|bundle| {
            let (options, verdict, present, absent) = bundle_options(bundle, fetches);
            let report = replay_block(bundle, &options);
            (options, verdict, present, absent, report)
        })
        .collect();
    // Ingest every uncovered program once, sorted, so ingest
    // outcomes are deterministic; routing then judges slot proof.
    // Cache sized to the sample (70 devnet programs exceed the
    // 64-program default); caps stay bounded and named.
    let mut cache = ProgramElfCache::new(1024, 1024 * 1024 * 1024);
    {
        let mut programs: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (_, _, _, _, report) in &prepared {
            for hex in report.uncovered_program_counts.keys() {
                if let Ok(id) = shc_oracle::block_bundle::decode_hex32(hex) {
                    programs.insert(id);
                }
            }
        }
        let program_ids: Vec<[u8; 32]> = programs.into_iter().collect();
        let fetch_refs: Vec<&AccountFetch> = fetches.iter().collect();
        for outcome in cache.ingest(&fetch_refs, &program_ids) {
            let kind = match &outcome {
                IngestOutcome::CacheRefused { error, .. } => {
                    format!("cache-refused:{}", error.kind())
                }
                other => other.kind().to_string(),
            };
            *recount
                .ingest_outcome_counts
                .entry(kind.clone())
                .or_insert(0) += 1;
            recount.ingest_by_program.insert(
                shc_oracle::block_bundle::encode_hex(&outcome.program_id()),
                kind,
            );
        }
    }
    let mut reports = Vec::new();
    for (bundle, (options, verdict, present, absent, report)) in bundles.iter().zip(prepared) {
        recount
            .prestate_verdicts
            .push(format!("slot={}:{verdict}", bundle.slot));
        recount.alt_contents_used += options.alt_contents.len();
        let route = route_custom_programs_through_sbpf(bundle, &options, &mut cache, &[]);
        assert!(route.reconciles(), "route must reconcile: {route:?}");
        assert_eq!(route.matched_txs, 0, "routing never matches");
        recount.total += report.total;
        recount.covered_before_route += report.covered;
        recount.flipped += route.flipped_txs;
        recount.compared += report.compared;
        recount.matched += report.matched_txs;
        recount.diverged += report.diverged_txs;
        recount.uncovered_after_route += route.uncovered_after;
        for (kind, count) in &report.primary_reason_counts {
            *recount
                .primary_reason_counts
                .entry(kind.as_str().to_string())
                .or_insert(0) += count;
        }
        for (table, count) in &report.missing_lookup_table_counts {
            *recount
                .missing_lookup_table_counts
                .entry(table.clone())
                .or_insert(0) += count;
        }
        for (seam, count) in &route.seam_counts {
            *recount
                .route_seam_counts
                .entry(seam.as_str().to_string())
                .or_insert(0) += count;
        }
        for (exact, count) in &route.exact_seam_counts {
            *recount
                .exact_route_seam_counts
                .entry(exact.clone())
                .or_insert(0) += count;
            if let Some(detail) = exact.strip_prefix("execution-failed:") {
                // detail = <program-hex>:<kind>:<guest error>
                let mut parts = detail.splitn(3, ':');
                let _program = parts.next();
                if let Some(kind) = parts.next() {
                    *recount
                        .execution_failed_kind_counts
                        .entry(kind.to_string())
                        .or_insert(0) += count;
                }
                if let Some(name) = missing_syscall_name(detail) {
                    *recount.missing_syscall_counts.entry(name).or_insert(0) += count;
                }
                if let Some(name) = cpi_cause_name(detail) {
                    *recount.cpi_cause_counts.entry(name).or_insert(0) += count;
                }
            }
        }
        // Missing-account accounting against pre-state evidence.
        let touched = touched_accounts(bundle, &options.alt_contents);
        recount.touched_accounts += touched.accounts.len();
        for account in &touched.accounts {
            if present.contains(&account.pubkey) {
                recount.prestate_present += 1;
            } else if absent.contains(&account.pubkey) {
                recount.prestate_known_absent += 1;
            } else {
                recount.prestate_unknown += 1;
                *recount
                    .missing_account_type_counts
                    .entry(account_role(account).to_string())
                    .or_insert(0) += 1;
            }
        }
        reports.push(report);
    }
    let causes = coverage_cause_report(&reports);
    assert!(causes.reconciles(), "causes must reconcile: {causes:?}");
    for category in CoverageCauseCategory::all() {
        recount.gating_category_counts.insert(
            category.as_str().to_string(),
            causes.gating_category_counts[&category],
        );
    }
    recount.exact_gating_counts = causes.exact_gating_counts;
    recount.program_incidence_counts = causes.program_incidence_counts;
    recount.secondary_kind_counts = causes
        .secondary_kind_counts
        .iter()
        .map(|(kind, count)| (kind.as_str().to_string(), *count))
        .collect();
    recount.downstream_unobserved = causes.downstream_unobserved;
    recount.covered_after_route = recount.covered_before_route + recount.flipped;
    recount.covered_not_matched = recount.covered_after_route - recount.matched - recount.diverged;
    assert!(recount.reconciles(), "recount must reconcile: {recount:?}");
    recount
}

// Report rendering (machine-readable JSON + human table)

fn json_escape(text: &str) -> String {
    let mut out = String::new();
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

fn counts_json(counts: &BTreeMap<String, usize>, indent: &str) -> String {
    if counts.is_empty() {
        return "{}".to_string();
    }
    let rows: Vec<String> = counts
        .iter()
        .map(|(key, count)| format!("{indent}  \"{}\": {count}", json_escape(key)))
        .collect();
    format!("{{\n{}\n{indent}}}", rows.join(",\n"))
}

fn sample_json(name: &str, recount: &SampleRecount, indent: &str) -> String {
    let verdicts: Vec<String> = recount
        .prestate_verdicts
        .iter()
        .map(|verdict| format!("\"{}\"", json_escape(verdict)))
        .collect();
    format!(
        "{{\n\
         {i}  \"sample\": \"{name}\",\n\
         {i}  \"total\": {total},\n\
         {i}  \"covered_before_route\": {covered_before},\n\
         {i}  \"flipped_by_sbpf_route\": {flipped},\n\
         {i}  \"covered_after_route\": {covered_after},\n\
         {i}  \"compared\": {compared},\n\
         {i}  \"matched\": {matched},\n\
         {i}  \"diverged\": {diverged},\n\
         {i}  \"covered_not_matched\": {covered_not_matched},\n\
         {i}  \"uncovered_after_route\": {uncovered},\n\
         {i}  \"primary_reason_counts\": {primary},\n\
         {i}  \"gating_category_counts\": {gating},\n\
         {i}  \"exact_gating_counts\": {exact_gating},\n\
         {i}  \"program_incidence_counts\": {incidence},\n\
         {i}  \"secondary_kind_counts\": {secondary},\n\
         {i}  \"route_seam_counts\": {seams},\n\
         {i}  \"exact_route_seam_counts\": {exact_seams},\n\
         {i}  \"missing_syscall_counts\": {syscalls},\n\
         {i}  \"cpi_cause_counts\": {cpi},\n\
         {i}  \"execution_failed_kind_counts\": {exec_failed},\n\
         {i}  \"downstream_unobserved\": {downstream},\n\
         {i}  \"missing_account_type_counts\": {missing_types},\n\
         {i}  \"missing_lookup_table_counts\": {missing_tables},\n\
         {i}  \"touched_accounts_bundle_incidences\": {touched},\n\
         {i}  \"prestate_present\": {present},\n\
         {i}  \"prestate_known_absent\": {absent},\n\
         {i}  \"prestate_unknown\": {unknown},\n\
         {i}  \"prestate_verdicts\": [{verdicts}],\n\
         {i}  \"alt_contents_used\": {alt},\n\
         {i}  \"ingest_outcome_counts\": {ingest},\n\
         {i}  \"ingest_by_program\": {ingest_by_program}\n\
         {i}}}",
        i = indent,
        total = recount.total,
        covered_before = recount.covered_before_route,
        flipped = recount.flipped,
        covered_after = recount.covered_after_route,
        compared = recount.compared,
        matched = recount.matched,
        diverged = recount.diverged,
        covered_not_matched = recount.covered_not_matched,
        uncovered = recount.uncovered_after_route,
        primary = counts_json(&recount.primary_reason_counts, &format!("{indent}  ")),
        gating = counts_json(&recount.gating_category_counts, &format!("{indent}  ")),
        exact_gating = counts_json(&recount.exact_gating_counts, &format!("{indent}  ")),
        incidence = counts_json(&recount.program_incidence_counts, &format!("{indent}  ")),
        secondary = counts_json(&recount.secondary_kind_counts, &format!("{indent}  ")),
        seams = counts_json(&recount.route_seam_counts, &format!("{indent}  ")),
        exact_seams = counts_json(&recount.exact_route_seam_counts, &format!("{indent}  ")),
        syscalls = counts_json(&recount.missing_syscall_counts, &format!("{indent}  ")),
        cpi = counts_json(&recount.cpi_cause_counts, &format!("{indent}  ")),
        exec_failed = counts_json(
            &recount.execution_failed_kind_counts,
            &format!("{indent}  ")
        ),
        downstream = recount.downstream_unobserved,
        missing_types = counts_json(&recount.missing_account_type_counts, &format!("{indent}  ")),
        missing_tables = counts_json(&recount.missing_lookup_table_counts, &format!("{indent}  ")),
        touched = recount.touched_accounts,
        present = recount.prestate_present,
        absent = recount.prestate_known_absent,
        unknown = recount.prestate_unknown,
        verdicts = verdicts.join(", "),
        alt = recount.alt_contents_used,
        ingest = counts_json(&recount.ingest_outcome_counts, &format!("{indent}  ")),
        ingest_by_program = {
            let as_counts: BTreeMap<String, usize> = BTreeMap::new();
            let _ = as_counts;
            if recount.ingest_by_program.is_empty() {
                "{}".to_string()
            } else {
                let rows: Vec<String> = recount
                    .ingest_by_program
                    .iter()
                    .map(|(program, kind)| {
                        format!(
                            "{indent}    \"{}\": \"{}\"",
                            json_escape(program),
                            json_escape(kind)
                        )
                    })
                    .collect();
                format!("{{\n{}\n{indent}  }}", rows.join(",\n"))
            }
        },
    )
}

fn ranked(counts: &BTreeMap<String, usize>) -> Vec<(&String, &usize)> {
    let mut rows: Vec<(&String, &usize)> = counts.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    rows
}

fn human_sample(title: &str, recount: &SampleRecount, out: &mut String) {
    out.push_str(&format!(
        "\n{title}\n  total={} covered={} (before-route={} flipped={}) matched={} diverged={} \
         covered-not-matched={} uncovered={}\n",
        recount.total,
        recount.covered_after_route,
        recount.covered_before_route,
        recount.flipped,
        recount.matched,
        recount.diverged,
        recount.covered_not_matched,
        recount.uncovered_after_route,
    ));
    let section = |out: &mut String, label: &str, counts: &BTreeMap<String, usize>| {
        out.push_str(&format!("  {label}:\n"));
        if counts.is_empty() {
            out.push_str("    (none observed)\n");
        }
        for (key, count) in ranked(counts) {
            out.push_str(&format!("    {count:>4}  {key}\n"));
        }
    };
    section(
        out,
        "primary reasons (partition of uncovered-before-route)",
        &recount.primary_reason_counts,
    );
    section(out, "gating categories", &recount.gating_category_counts);
    section(
        out,
        "route seams (partition of uncovered-after-route)",
        &recount.route_seam_counts,
    );
    section(
        out,
        "exact gating causes (per program id)",
        &recount.exact_gating_counts,
    );
    section(
        out,
        "missing syscalls (observed only)",
        &recount.missing_syscall_counts,
    );
    section(out, "CPI causes (observed only)", &recount.cpi_cause_counts);
    out.push_str(&format!(
        "  downstream unobserved (syscall/CPI/prestate needs not yet observable): {}\n",
        recount.downstream_unobserved
    ));
    section(
        out,
        "missing account types (touched, no pre-state evidence)",
        &recount.missing_account_type_counts,
    );
    section(
        out,
        "missing lookup tables (by id)",
        &recount.missing_lookup_table_counts,
    );
    section(
        out,
        "program ingest outcomes",
        &recount.ingest_outcome_counts,
    );
    out.push_str(&format!(
        "  pre-state: touched={} present={} known-absent={} unknown={} alt-contents-used={}\n",
        recount.touched_accounts,
        recount.prestate_present,
        recount.prestate_known_absent,
        recount.prestate_unknown,
        recount.alt_contents_used,
    ));
    for verdict in &recount.prestate_verdicts {
        out.push_str(&format!("    prestate {verdict}\n"));
    }
}

// Tests

#[test]
fn baseline_no_caches_reproduces_30_289_and_6_276() {
    // Caches explicitly absent: empty fetch list, empty ELF cache,
    // synthetic labelled pre-state. This is the honesty anchor —
    // if the harness ever invents coverage, this fails.
    let devnet = recount_sample(&saved_devnet_corpus(), &[]);
    assert_eq!(
        (
            devnet.total,
            devnet.covered_after_route,
            devnet.matched,
            devnet.diverged,
            devnet.uncovered_after_route
        ),
        (289, 30, 2, 0, 259)
    );
    assert_eq!(devnet.flipped, 0);
    assert_eq!(devnet.compared, 2);
    // Covered-but-not-matched is NOT matched: 28 covered txs ran
    // after an uncovered one and were never compared.
    assert_eq!(devnet.covered_not_matched, 28);
    assert_eq!(
        devnet.primary_reason_counts,
        BTreeMap::from([
            ("lookup-table-missing".to_string(), 4),
            ("unsupported-memo-shape".to_string(), 1),
            ("unsupported-program".to_string(), 254),
        ])
    );
    assert_eq!(
        devnet.gating_category_counts,
        BTreeMap::from([
            ("alt".to_string(), 0),
            ("cpi".to_string(), 0),
            ("missing-syscall".to_string(), 0),
            ("other".to_string(), 1),
            ("prestate".to_string(), 0),
            ("unsupported-program".to_string(), 258),
        ])
    );
    assert_eq!(
        devnet.route_seam_counts,
        BTreeMap::from([
            ("accounts-unresolved".to_string(), 4),
            ("not-custom-program".to_string(), 1),
            ("program-unresolved".to_string(), 254),
        ])
    );
    assert_eq!(devnet.exact_gating_counts.len(), 65);
    assert_eq!(devnet.program_incidence_counts.len(), 70);
    assert_eq!(devnet.program_incidence_counts.values().sum::<usize>(), 281);
    assert_eq!(
        devnet.ingest_outcome_counts,
        BTreeMap::from([("not-fetched".to_string(), 70)])
    );
    // No program executed, so no syscall/CPI cause is observed;
    // downstream_unobserved carries the honest denominator.
    assert!(devnet.missing_syscall_counts.is_empty());
    assert!(devnet.cpi_cause_counts.is_empty());
    assert_eq!(devnet.downstream_unobserved, 259);
    assert_eq!(devnet.prestate_present, 0);
    assert_eq!(devnet.prestate_unknown, devnet.touched_accounts);
    assert!(
        devnet
            .prestate_verdicts
            .iter()
            .all(|verdict| verdict.ends_with(":absent-no-cache"))
    );
    // Ledger cross-check on the same corpus.
    let ledger = build_must_match_ledger(&saved_devnet_corpus(), &[]);
    assert!(ledger.is_fully_classified());
    assert_eq!(ledger.matched(), devnet.matched);
    assert_eq!(ledger.unexplained_divergences(), devnet.diverged);

    // Mainnet: recorded aggregate 6/276 (matched/diverged not
    // recorded, never invented) + saved ten recounted.
    let recorded = coverage_cause_report_from_recorded(&mainnet_recorded())
        .expect("270/270 unsupported-program makes the partition derivable");
    assert_eq!(
        (recorded.total, recorded.covered, recorded.uncovered),
        (276, 6, 270)
    );
    assert!(recorded.reconciles());
    let ten = recount_sample(&[saved_mainnet_ten()], &[]);
    assert_eq!(
        (
            ten.total,
            ten.covered_after_route,
            ten.matched,
            ten.diverged,
            ten.uncovered_after_route
        ),
        (10, 0, 0, 0, 10)
    );
    assert_eq!(ten.flipped, 0);
    eprintln!(
        "PF05 baseline devnet seams={:?} missing-account-types={:?} touched={}",
        devnet.route_seam_counts, devnet.missing_account_type_counts, devnet.touched_accounts
    );
    eprintln!(
        "PF05 baseline mainnet-ten seams={:?}",
        ten.route_seam_counts
    );
}

#[test]
fn recount_with_discovered_caches_writes_report() {
    let dirs = cache_dirs_from_env();
    let discovered = discover_caches(&dirs);
    let devnet_corpus = saved_devnet_corpus();
    let mainnet_ten = saved_mainnet_ten();
    let baseline_devnet = recount_sample(&devnet_corpus, &[]);
    let baseline_ten = recount_sample(std::slice::from_ref(&mainnet_ten), &[]);
    let with_devnet = recount_sample(&devnet_corpus, &discovered.fetches);
    let with_ten = recount_sample(std::slice::from_ref(&mainnet_ten), &discovered.fetches);
    // Determinism: same caches, byte-identical recount.
    assert_eq!(
        with_devnet,
        recount_sample(&devnet_corpus, &discovered.fetches)
    );
    // With-cache numbers are not pinned (more fixture caches may
    // land and legitimately flip txs); the invariants are:
    // same samples, reconciled partitions, matched only from
    // compared base replay, flipped never matched.
    for (baseline, with) in [(&baseline_devnet, &with_devnet), (&baseline_ten, &with_ten)] {
        assert_eq!(with.total, baseline.total);
        assert!(with.reconciles());
        assert!(with.matched <= with.compared);
        assert_eq!(
            with.covered_not_matched,
            with.covered_after_route - with.matched - with.diverged
        );
    }
    let recorded = coverage_cause_report_from_recorded(&mainnet_recorded())
        .expect("recorded aggregate derivable");
    let cache_files_json: Vec<String> = discovered
        .files
        .iter()
        .map(|file| {
            format!(
                "    {{\"path\": \"{}\", \"status\": \"{}\", \"cluster\": {}, \
                 \"context_slot\": {}, \"accounts\": {}}}",
                json_escape(&file.path),
                json_escape(&file.status),
                file.cluster
                    .as_ref()
                    .map_or("null".to_string(), |c| format!("\"{}\"", json_escape(c))),
                file.context_slot
                    .map_or("null".to_string(), |slot| slot.to_string()),
                file.accounts,
            )
        })
        .collect();
    let json = format!(
        "{{\n  \"format\": \"hypercore-coverage-recount 1\",\n  \"scope\": \"same saved samples; \
         covered-not-matched is not matched; flipped is covered, never matched; \
         mainnet recorded matched/diverged are null (not recorded)\",\n  \"cache_files\": [\n{}\n  ],\n  \
         \"baseline_no_caches\": {{\n    \"devnet_289\": {},\n    \"mainnet_saved_ten\": {},\n    \
         \"mainnet_recorded_276\": {{\"total\": 276, \"covered\": 6, \"uncovered\": 270, \
         \"matched\": null, \"diverged\": null, \"distinct_unsupported_programs\": 77, \
         \"largest_program_txs\": 73}}\n  }},\n  \"with_discovered_caches\": {{\n    \
         \"devnet_289\": {},\n    \"mainnet_saved_ten\": {}\n  }},\n  \"delta_devnet\": \
         {{\"covered\": {}, \"matched\": {}, \"diverged\": {}, \"uncovered\": {}, \"flipped\": {}}}\n}}\n",
        cache_files_json.join(",\n"),
        sample_json("devnet-289", &baseline_devnet, "    "),
        sample_json("mainnet-saved-ten", &baseline_ten, "    "),
        sample_json("devnet-289", &with_devnet, "    "),
        sample_json("mainnet-saved-ten", &with_ten, "    "),
        with_devnet.covered_after_route as i64 - baseline_devnet.covered_after_route as i64,
        with_devnet.matched as i64 - baseline_devnet.matched as i64,
        with_devnet.diverged as i64 - baseline_devnet.diverged as i64,
        with_devnet.uncovered_after_route as i64 - baseline_devnet.uncovered_after_route as i64,
        with_devnet.flipped,
    );
    assert_eq!(
        (recorded.total, recorded.covered, recorded.uncovered),
        (276, 6, 270)
    );
    let mut human = String::new();
    human.push_str("PF05 coverage recount (same saved samples)\n");
    human.push_str(&format!(
        "cache files discovered: {} ({} parsed)\n",
        discovered.files.len(),
        discovered.fetches.len()
    ));
    for file in &discovered.files {
        human.push_str(&format!(
            "  {} status={} cluster={:?} context-slot={:?} accounts={}\n",
            file.path, file.status, file.cluster, file.context_slot, file.accounts
        ));
    }
    human_sample(
        "BASELINE (caches absent) devnet 289",
        &baseline_devnet,
        &mut human,
    );
    human_sample(
        "BASELINE (caches absent) mainnet saved ten",
        &baseline_ten,
        &mut human,
    );
    human.push_str(
        "\nBASELINE mainnet recorded 276: covered=6 uncovered=270 matched=null diverged=null \
         (not recorded; full bundle not saved)\n",
    );
    human_sample(
        "WITH DISCOVERED CACHES devnet 289",
        &with_devnet,
        &mut human,
    );
    human_sample(
        "WITH DISCOVERED CACHES mainnet saved ten",
        &with_ten,
        &mut human,
    );
    human.push_str(&format!(
        "\nDELTA devnet (with-caches minus baseline): covered {:+} matched {:+} diverged {:+} \
         uncovered {:+} flipped {}\n",
        with_devnet.covered_after_route as i64 - baseline_devnet.covered_after_route as i64,
        with_devnet.matched as i64 - baseline_devnet.matched as i64,
        with_devnet.diverged as i64 - baseline_devnet.diverged as i64,
        with_devnet.uncovered_after_route as i64 - baseline_devnet.uncovered_after_route as i64,
        with_devnet.flipped,
    ));
    eprintln!("{human}");
    let report_path = std::env::var("SHC_PF05_REPORT_PATH").map_or_else(
        |_| {
            PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../target/pf05-coverage-recount.json"
            ))
        },
        PathBuf::from,
    );
    if let Some(parent) = report_path.parent() {
        std::fs::create_dir_all(parent).expect("create report dir");
    }
    std::fs::write(&report_path, &json).expect("write machine-readable recount report");
    let human_path = report_path.with_extension("txt");
    std::fs::write(&human_path, &human).expect("write human recount table");
    eprintln!(
        "PF05 report written: {} + {}",
        report_path.display(),
        human_path.display()
    );
    // The written report must carry the pinned baseline.
    let written = std::fs::read_to_string(&report_path).expect("read back report");
    assert!(written.contains("\"covered_after_route\": 30"));
    assert!(written.contains("\"uncovered_after_route\": 259"));
    assert!(written.contains("\"matched\": null"));
}

#[test]
fn bogus_cache_is_refused_and_baseline_unchanged() {
    // Fail-closed discovery: a garbage .cache file is named
    // refused and flips nothing.
    let dir = std::env::temp_dir().join(format!("pf05-bogus-cache-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("bogus.cache"), "not an account cache\n").expect("write bogus");
    let discovered = discover_caches(std::slice::from_ref(&dir));
    assert_eq!(discovered.files.len(), 1);
    assert!(
        discovered.files[0].status.starts_with("refused:"),
        "{}",
        discovered.files[0].status
    );
    assert!(discovered.fetches.is_empty());
    let recount = recount_sample(&saved_devnet_corpus(), &discovered.fetches);
    assert_eq!(
        (
            recount.covered_after_route,
            recount.matched,
            recount.uncovered_after_route
        ),
        (30, 2, 259)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_syscall_and_cpi_causes_are_named() {
    // sol_keccak256 is a canonical unimplemented syscall; its
    // murmur hash must resolve to the name, not an opaque number.
    let (hash, name) = UNIMPLEMENTED_CANONICAL_SYSCALLS[0];
    assert_eq!(name, "sol_keccak256");
    let detail = format!("abcd:guest-error:UnknownSyscall {{ hash: {hash} }}");
    assert_eq!(
        missing_syscall_name(&detail).as_deref(),
        Some("sol_keccak256")
    );
    assert_eq!(
        missing_syscall_name("abcd:guest-error:UnknownSyscall { hash: 3735928559 }").as_deref(),
        Some("unknown-hash-0xdeadbeef")
    );
    assert_eq!(missing_syscall_name("abcd:guest-error:GuestAbort"), None);
    assert_eq!(
        cpi_cause_name("abcd:guest-error:UnsupportedCpi { hash: 1 }").as_deref(),
        Some("UnsupportedCpi")
    );
    assert_eq!(cpi_cause_name("abcd:guest-error:GuestAbort"), None);
}
