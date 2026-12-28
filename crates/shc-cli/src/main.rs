//! Hypercore CLI: own-validator core inspection tools.
//!
//! Subcommands: `doctor`, `bench`, `census`, `differential`, `pq-study`,
//! `snapshot`, `journal`, `state`, `block-export`, `block-replay`, `devnet`,
//! `validator` (config check / doctor / dry-run observer / pipeline-local).
//! `validator pipeline-local --config PATH [--json]` runs the observer
//! pipeline end to end locally over synthetic evidence, then graceful
//! shutdown, printing every status line classified live/model/blocked;
//! UDP egress, validator hardware, real-cluster replay coverage,
//! BLS consensus, Devnet join, voting and leader production are
//! always blocked there, never live.
//! All output is local and labelled; synthetic benchmark numbers are never
//! presented as network throughput. `devnet` is read-only (public RPC
//! `getSlot`/`getBlock`); it sends no transaction and joins no cluster.

#![forbid(unsafe_code)]
#![allow(
    clippy::manual_clamp,
    clippy::type_complexity,
    clippy::too_many_arguments,
    clippy::vec_init_then_push,
    clippy::redundant_locals,
    clippy::field_reassign_with_default,
    dead_code
)]

mod bench;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bench::{
    BenchConfig, SignedBenchConfig, SignedClusterConfig, SignedClusterVerdict, result_human,
    result_json, run_bench, run_signed_bench, run_signed_cluster_smoke,
    signed_cluster_result_human, signed_cluster_result_json, signed_result_human,
    signed_result_json,
};
use shc_core::auth::sign_message;
#[cfg(feature = "pq")]
use shc_core::auth::verify_signature;
use shc_core::hash::to_hex;
use shc_core::operator_status::sample_status;
use shc_core::persist::{self, Journal, Snapshot};
use shc_core::replay_cost::{measure_replay_cost, replay_cost_human};
use shc_core::sched_compare::{
    compare_schedulers, comparison_human, workload_hot, workload_independent, workload_mixed,
};
use shc_core::state::{AccountState, State};
use shc_core::types::{AccountId, account_id};
use shc_core::validator_runtime::{
    BootstrapEvidence, ConfigReport, GossipObserveEvidence, LOCAL_PIPELINE_ALWAYS_BLOCKED,
    MISSING_VALIDATOR_OPERATIONS, OPERATOR_LABEL, ReconstructEvidence, ReplayBatch, ResourceSample,
    ShredBatch, ShutdownCoordinator, ShutdownStep, StatusClass, VALIDATOR_GATE_BLOCKERS,
    ValidatorNodeConfig, ValidatorRuntime, VoteObserveEvidence, parse_validator_config,
    run_local_observer_pipeline,
};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction, system_transfer_data,
};
use shc_oracle::block_bundle::parse_block_bundle;
use shc_oracle::block_export::{ExportConfig, OversizedTxPolicy, export_block};
use shc_oracle::block_replay::{ReplayOptions, replay_block};
use shc_oracle::census::{census_live, census_offline};
use shc_oracle::compare::run_and_compare;
use shc_oracle::devnet::{MAX_DEVNET_BLOCKS, format_utc_label, run_devnet_read_replay};
use shc_oracle::fixture::parse_bundle;
#[cfg(feature = "pq")]
use shc_oracle::pq::{
    measure_falcon512_verify, measure_mldsa44_verify, pq_pipeline_costs, pq_pipeline_costs_human,
    pq_reports,
};
use shc_oracle::wire_fixture::{parse_wire_bundle, run_wire_bundle};

fn print_help() {
    println!(
        "hypercore — Solana Hypercore own-validator core\n\
         \n\
         USAGE:\n\
         \x20 hypercore --version\n\
         \x20 hypercore doctor\n\
         \x20 hypercore bench [--profile independent|hot-account|mixed] [--txs N]\n\
         \x20                 [--accounts N] [--workers N] [--seed N] [--json]\n\
         \x20 hypercore bench --signed [--txs N] [--accounts N] [--workers N]\n\
         \x20                 [--seed N] [--json]\n\
         \x20 hypercore bench --signed-cluster [--nodes N] [--txs N] [--accounts N]\n\
         \x20                 [--workers N] [--seed N] [--json]\n\
         \x20 hypercore census --offline <file.json> | hypercore census --live [--blocks N]\n\
         \x20 hypercore differential <bundle-file> [more-bundle-files...]\n\
         \x20 hypercore pq-study [--iterations N]\n\
         \x20 hypercore snapshot verify <file>\n\
         \x20 hypercore snapshot root <file>\n\
         \x20 hypercore journal verify <snapshot-file> <journal-file>\n\
         \x20 hypercore state demo <dir> [--force]\n\
         \x20 hypercore compare-schedulers [--txs N] [--accounts N] [--workers N] [--seed N]\n\
         \x20 hypercore replay-cost [--txs N] [--workers N] [--seed N]\n\
         \x20 hypercore operator-status [--json]\n\
         \x20 hypercore block-export --slot N --fetched-at LABEL [--cluster mainnet-beta|devnet|testnet]\n\
         \x20                        [--skip-oversized (>4096B only)] [--summary N]\n\
         \x20 hypercore block-replay <bundle-file> [--json]\n\
         \x20 hypercore devnet [--blocks N] [--slot N] [--fetched-at LABEL]\n\
         \x20                  [--out-dir DIR] [--skip-oversized] [--force] [--json]\n\
         \x20 hypercore validator config check --config PATH [--json]\n\
         \x20 hypercore validator doctor [--config PATH] [--json]\n\
         \x20 hypercore validator dry-run observer --config PATH [--json]\n\
         \x20 hypercore validator pipeline-local --config PATH [--json]\n\
         \n\
         Benchmarks are synthetic and local. Census is bounded read-only public data.\n\
         Devnet is read-only test mode: getSlot/getBlock on the public devnet RPC,\n\
         cached bundle fixtures + local replay; no keys, funds, or transactions sent.\n\
         Validator commands are observer dry-run/config/doctor/pipeline-local\n\
         only: pipeline-local runs the observer pipeline end to end locally\n\
         over synthetic evidence with live/model/blocked status lines and\n\
         graceful shutdown (exit 0 = local model passed, NOT validator\n\
         ready; UDP/hardware/coverage/BLS/Devnet join/voting stay\n\
         blocked). They refuse\n\
         validator mode, mainnet, join, voting, and leader production by name;\n\
         no keys, stake, funds, or cluster join. Differential compares Hypercore\n\
         against fixture expectations only;\n\
         no Agave equivalence is claimed. Snapshot/journal/state demo are local\n\
         persistence inspection tools; no network or mainnet state is touched."
    );
}

/// Strict `--flag value` / `--flag=value` / `--flag` parser.
///
/// Every subcommand declares its exact boolean and value flags in
/// `main` (see `validate_args`); unknown, duplicate, or missing-value
/// flags are errors, never silently ignored or treated as absent.
/// `--` ends flag parsing: everything after it is positional, so
/// dash-prefixed file names work. A value that itself starts with
/// `--` must use the `--flag=value` form.
struct Args {
    items: Vec<String>,
}

impl Args {
    fn flag(&self, name: &str) -> Option<String> {
        let mut i = 0;
        while i < self.items.len() {
            let item = &self.items[i];
            if item == "--" {
                break;
            }
            if item == name {
                return self.items.get(i + 1).cloned();
            }
            if let Some(value) = item
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
            {
                return Some(value.to_string());
            }
            i += 1;
        }
        None
    }

    fn has(&self, name: &str) -> bool {
        self.items
            .iter()
            .take_while(|item| item.as_str() != "--")
            .any(|item| item == name)
    }

    fn positional(&self) -> Vec<String> {
        const BOOLEAN_FLAGS: [&str; 8] = [
            "--json",
            "--signed",
            "--signed-cluster",
            "--help",
            "--skip-oversized",
            "--live",
            "--force",
            "-h",
        ];
        let mut out = Vec::new();
        let mut i = 0;
        let mut after_separator = false;
        while i < self.items.len() {
            let item = &self.items[i];
            if after_separator {
                out.push(item.clone());
            } else if item == "--" {
                after_separator = true;
            } else if item.starts_with("--") {
                let name = item.split('=').next().unwrap_or(item);
                if !item.contains('=') && !BOOLEAN_FLAGS.contains(&name) {
                    i += 1; // skip this flag's value
                }
            } else {
                out.push(item.clone());
            }
            i += 1;
        }
        out
    }

    /// Reject unknown/duplicate flags and missing values. `booleans`
    /// take no value; `values` require exactly one.
    fn validate(&self, booleans: &[&str], values: &[&str]) -> Result<(), String> {
        let mut seen: Vec<String> = Vec::new();
        let mut i = 0;
        while i < self.items.len() {
            let item = &self.items[i];
            if item == "--" {
                break;
            }
            if let Some(flag) = item.strip_prefix("--") {
                let (name, inline) = match flag.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (flag, None),
                };
                let full = format!("--{name}");
                if seen.iter().any(|x| x == &full) {
                    return Err(format!("duplicate flag {full}"));
                }
                if booleans.contains(&full.as_str()) {
                    if inline.is_some() {
                        return Err(format!("flag {full} takes no value"));
                    }
                    seen.push(full.clone());
                } else if values.contains(&full.as_str()) {
                    seen.push(full.clone());
                    match inline {
                        Some(value) if !value.is_empty() => {}
                        Some(_) => return Err(format!("flag {full} requires a non-empty value")),
                        None => match self.items.get(i + 1) {
                            Some(value) if !value.starts_with("--") => i += 1,
                            _ => {
                                return Err(format!(
                                    "flag {full} requires a value (use {full}=VALUE if the value starts with --)"
                                ));
                            }
                        },
                    }
                } else {
                    return Err(format!("unknown flag {full}"));
                }
            } else if item.starts_with('-') && item.len() > 1 {
                return Err(format!(
                    "unknown flag {item} (use -- before dash-prefixed file names)"
                ));
            }
            i += 1;
        }
        Ok(())
    }
}

/// Strip terminal control characters (including newline/tab, so a
/// crafted value cannot forge extra log lines) from caller/RPC-
/// controlled text before human output. JSON output paths escape
/// separately and do not use this.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            // Control chars plus bidi/zero-width spoofing characters
            // a crafted path/RPC error must not forge log
            // lines or visually reorder operator output.
            if c.is_control()
                || matches!(c,
                    '\u{00ad}' | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}' | '\u{feff}')
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// Build identity for `--version`/doctor. Commit/toolchain
/// are embedded only when the builder sets them (release workflow
/// does); otherwise they honestly report `unknown`, never invented.
/// Feature set and target are compile-time facts.
fn build_identity() -> String {
    let features = if cfg!(feature = "pq") {
        "pq"
    } else {
        "none (PQ-free)"
    };
    format!(
        "commit={} features={} target={}/{} toolchain={}",
        option_env!("HYPERCORE_BUILD_COMMIT").unwrap_or("unknown"),
        features,
        std::env::consts::OS,
        std::env::consts::ARCH,
        option_env!("HYPERCORE_RUSTC_VERSION").unwrap_or("unknown"),
    )
}

/// Bounded whole-file read: regular files only, size checked before
/// and while reading, so FIFOs/devices/huge files cannot block or
/// exhaust memory ahead of the parsers' own caps.
fn read_bounded(path: &str, cap: u64) -> Result<String, String> {
    use std::io::Read;
    // Open first (non-blocking on unix, so a FIFO/device swapped in
    // after any path check cannot block), then fstat the handle:
    // the object checked is the object read.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o4000); // O_NONBLOCK
    }
    let file = options
        .open(path)
        .map_err(|err| format!("cannot open {path}: {err}"))?;
    let meta = file
        .metadata()
        .map_err(|err| format!("cannot stat {path}: {err}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > cap {
        return Err(format!(
            "{path} is {} bytes, over the {cap}-byte cap",
            meta.len()
        ));
    }
    let mut text = String::new();
    file.take(cap + 1)
        .read_to_string(&mut text)
        .map_err(|err| format!("cannot read {path}: {err}"))?;
    if text.len() as u64 > cap {
        return Err(format!("{path} exceeds the {cap}-byte cap"));
    }
    Ok(text)
}

const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Atomic write that refuses to follow a symlinked target: write a
/// temp file in the same directory, then rename over the target.
/// Existing targets are refused unless `force`.
fn write_atomic(path: &Path, contents: &str, force: bool) -> Result<(), String> {
    write_atomic_bytes(path, contents.as_bytes(), force)
}

fn write_atomic_bytes(path: &Path, contents: &[u8], force: bool) -> Result<(), String> {
    // Preserve an existing file's mode on --force overwrite;
    // new files are 0644 so group readers (service group) are not
    // locked out by a forced 0600.
    let mut mode: u32 = 0o644;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink {}",
                path.display()
            ));
        }
        if !force {
            return Err(format!(
                "{} already exists (pass --force to overwrite)",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            mode = meta.permissions().mode() & 0o777;
        }
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    // O_EXCL create with an unpredictable suffix: a pre-planted
    // symlink at a guessed temp path is never followed.
    let mut tmp = PathBuf::new();
    let mut file = None;
    for attempt in 0..16u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        tmp = dir.join(format!(
            ".hypercore-tmp-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        match options.open(&tmp) {
            Ok(opened) => {
                file = Some(opened);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("cannot create {}: {err}", tmp.display())),
        }
    }
    let mut file = file.ok_or_else(|| "cannot create a unique temp file".to_string())?;
    {
        use std::io::Write;
        file.write_all(contents)
            .and_then(|()| file.sync_all())
            .map_err(|err| {
                let _ = std::fs::remove_file(&tmp);
                format!("cannot write {}: {err}", tmp.display())
            })?;
    }
    drop(file);
    std::fs::rename(&tmp, path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp);
        format!(
            "cannot rename {} to {}: {err}",
            tmp.display(),
            path.display()
        )
    })?;
    // fsync the directory so the rename itself is durable.
    if let Ok(dir_file) = std::fs::File::open(dir) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

/// Create `dir` if needed; refuse a symlinked dir. Returns the
/// canonical absolute path for honest reporting.
fn ensure_safe_dir(dir: &Path) -> Result<PathBuf, String> {
    // Refuse symlinks in ANY existing component, not only the final
    // one: a symlinked parent must not redirect writes.
    // Missing components are created one at a time and re-checked.
    let absolute = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| format!("cannot resolve cwd: {err}"))?
            .join(dir)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlinked directory component {}",
                        current.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "{} exists and is not a directory",
                        current.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)
                    .map_err(|err| format!("cannot create {}: {err}", current.display()))?;
                // Re-check after creation (check-then-use race).
                let meta = std::fs::symlink_metadata(&current)
                    .map_err(|err| format!("cannot stat {}: {err}", current.display()))?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "refusing non-directory created at {}",
                        current.display()
                    ));
                }
            }
            Err(err) => {
                return Err(format!("cannot stat {}: {err}", current.display()));
            }
        }
    }
    std::fs::canonicalize(&absolute)
        .map_err(|err| format!("cannot resolve {}: {err}", absolute.display()))
}

fn parse_usize(args: &Args, name: &str, default: usize) -> Result<usize, String> {
    match args.flag(name) {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| format!("invalid value for {name}: {value}")),
        None => Ok(default),
    }
}

/// Bounded numeric flag: a typo'd huge value is a clear error, not
/// an OOM/abort deep inside a workload generator.
fn parse_bounded(
    args: &Args,
    name: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, String> {
    let value = parse_usize(args, name, default)?;
    if !(min..=max).contains(&value) {
        return Err(format!("{name} must be {min}..={max}, got {value}"));
    }
    Ok(value)
}

fn parse_u64(args: &Args, name: &str, default: u64) -> Result<u64, String> {
    match args.flag(name) {
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| format!("invalid value for {name}: {value}")),
        None => Ok(default),
    }
}

/// No address lookup tables: legacy transactions and the demo need none.
/// Lookup-table resolution for v0 transactions goes through this same map
/// when tables are supplied by a caller that has them.
fn empty_lookups() -> BTreeMap<AccountId, Vec<AccountId>> {
    BTreeMap::new()
}

fn cmd_doctor() -> ExitCode {
    println!("hypercore doctor");
    println!(
        "  os/arch: {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    match std::thread::available_parallelism() {
        Ok(cores) => println!("  available parallelism: {cores}"),
        Err(err) => println!("  available parallelism: unknown ({err})"),
    }
    println!("  crates: shc-core, shc-oracle, shc-cli");
    println!(
        "  build: hypercore {} {}",
        env!("CARGO_PKG_VERSION"),
        build_identity()
    );
    println!("  identity: own validator implementation; not an Agave/Firedancer fork or clone");
    println!(
        "  scope: core execution, scheduler, state, authorization (Ed25519 signature \
         verification), sanitization, and persistence (snapshots + journal replay)"
    );
    println!(
        "  included locally: v1+legacy/v0 pipeline, compute-budget, blockhash/nonce, system program, sBPF syscall subset, localhost networking simulation, consensus simulation, small-operator accounting"
    );
    println!(
        "  not included: canonical gossip/consensus compatibility, full CPI (only an opt-in CPI subset exists), mainnet validator operation"
    );
    println!(
        "  post-quantum: pq-study is measurement only; no PQ scheme is used for \
         transaction admission"
    );
    println!("  doctor is informational; exit is non-zero only if core count is unknown");
    if std::thread::available_parallelism().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_bench(args: &Args) -> ExitCode {
    // Mutually exclusive modes / mode-irrelevant flags are errors,
    // never silently ignored.
    if args.has("--signed") && args.has("--signed-cluster") {
        eprintln!("bench: --signed and --signed-cluster are mutually exclusive");
        return ExitCode::from(2);
    }
    if (args.has("--signed") || args.has("--signed-cluster")) && args.flag("--profile").is_some() {
        eprintln!("bench: --profile applies only to the unsigned bench");
        return ExitCode::from(2);
    }
    if !args.has("--signed-cluster") && args.flag("--nodes").is_some() {
        eprintln!("bench: --nodes applies only with --signed-cluster");
        return ExitCode::from(2);
    }
    if args.has("--signed-cluster") {
        let cfg = match (|| -> Result<SignedClusterConfig, String> {
            Ok(SignedClusterConfig {
                nodes: parse_bounded(args, "--nodes", 4, 1, 64)?,
                txs: parse_bounded(args, "--txs", 10_000, 1, 2_000_000)?,
                accounts: parse_bounded(args, "--accounts", 20_000, 2, 4_000_000)?,
                workers_per_node: parse_bounded(args, "--workers", 4, 1, 64)?,
                seed: parse_u64(args, "--seed", 1)?,
                ..SignedClusterConfig::default()
            })
        })() {
            Ok(cfg) => cfg,
            Err(err) => {
                eprintln!("bench: {}", clean(&err));
                return ExitCode::from(2);
            }
        };
        // Combined budget: per-flag maxima multiplied across
        // nodes must not exhaust memory/CPU.
        if cfg.nodes.saturating_mul(cfg.txs) > 8_000_000
            || cfg.nodes.saturating_mul(cfg.accounts) > 16_000_000
            || cfg.nodes.saturating_mul(cfg.workers_per_node) > 256
        {
            eprintln!(
                "bench: combined budget exceeded (nodes x txs <= 8000000, nodes x accounts <= 16000000, nodes x workers <= 256); got nodes={} txs={} accounts={} workers={}",
                cfg.nodes, cfg.txs, cfg.accounts, cfg.workers_per_node
            );
            return ExitCode::from(2);
        }
        let result = run_signed_cluster_smoke(&cfg);
        if args.has("--json") {
            println!("{}", signed_cluster_result_json(&result));
        } else {
            print!("{}", signed_cluster_result_human(&result));
        }
        return if result.accounting.verdict == SignedClusterVerdict::Invalid {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }
    if args.has("--signed") {
        let cfg = match (|| -> Result<SignedBenchConfig, String> {
            Ok(SignedBenchConfig {
                txs: parse_bounded(args, "--txs", 100_000, 1, 2_000_000)?,
                accounts: parse_bounded(args, "--accounts", 200_000, 2, 4_000_000)?,
                workers: parse_bounded(args, "--workers", 4, 1, 256)?,
                seed: parse_u64(args, "--seed", 1)?,
            })
        })() {
            Ok(cfg) => cfg,
            Err(err) => {
                eprintln!("bench: {}", clean(&err));
                return ExitCode::from(2);
            }
        };
        let result = run_signed_bench(&cfg);
        if args.has("--json") {
            println!("{}", signed_result_json(&result));
        } else {
            print!("{}", signed_result_human(&result));
        }
        return if result.failed == 0 && result.committed == result.offered {
            ExitCode::SUCCESS
        } else {
            eprintln!(
                "bench --signed: committed {}/{} failed {}",
                result.committed, result.offered, result.failed
            );
            ExitCode::FAILURE
        };
    }
    if let Some(profile) = args.flag("--profile")
        && !matches!(profile.as_str(), "independent" | "hot-account" | "mixed")
    {
        eprintln!(
            "bench: unknown --profile {} (independent|hot-account|mixed)",
            clean(&profile)
        );
        return ExitCode::from(2);
    }
    let cfg = match (|| -> Result<BenchConfig, String> {
        Ok(BenchConfig {
            profile: args
                .flag("--profile")
                .unwrap_or_else(|| "independent".to_string()),
            txs: parse_bounded(args, "--txs", 100_000, 1, 2_000_000)?,
            accounts: parse_bounded(args, "--accounts", 200_000, 2, 4_000_000)?,
            workers: parse_bounded(args, "--workers", 4, 1, 256)?,
            seed: parse_u64(args, "--seed", 1)?,
        })
    })() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("bench: {}", clean(&err));
            return ExitCode::from(2);
        }
    };
    let result = run_bench(&cfg);
    if args.has("--json") {
        println!("{}", result_json(&result));
    } else {
        print!("{}", result_human(&result));
    }
    if result.failed == 0 && result.committed == result.offered {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_census(args: &Args) -> ExitCode {
    // Network access is never the silent default: exactly one of
    // --offline FILE or --live must be given explicitly.
    // Usage errors exit 2, runtime/read failures exit 1.
    let (report, usage_error) = match (args.flag("--offline"), args.has("--live")) {
        (Some(path), false) => {
            if args.flag("--blocks").is_some() {
                (Err("--blocks applies only with --live".to_string()), true)
            } else {
                (
                    read_bounded(&path, MAX_INPUT_BYTES).and_then(|text| census_offline(&text)),
                    false,
                )
            }
        }
        (None, true) => match parse_bounded(args, "--blocks", 2, 1, 20) {
            Ok(blocks) => (census_live(blocks), false),
            Err(err) => (Err(err), true),
        },
        _ => (
            Err("give exactly one of --offline <file.json> or --live [--blocks N]".to_string()),
            true,
        ),
    };
    match report {
        Ok(report) => {
            println!("census source: {}", clean(&report.source));
            println!("  blocks sampled: {}", report.blocks_sampled);
            println!("  transactions sampled: {}", report.txs_sampled);
            println!("  legacy txs: {}", report.legacy_txs);
            println!("  v0 txs: {}", report.v0_txs);
            println!("  other-version txs: {}", report.other_version_txs);
            println!("  lookup-table txs: {}", report.lookup_txs);
            println!("  avg CU/tx: {:.2}", report.avg_cu_per_tx);
            println!("  median CU/tx: {:.2}", report.median_cu_per_tx);
            println!("  p95 CU/tx: {:.2}", report.p95_cu_per_tx);
            println!("  avg accounts/tx: {:.2}", report.avg_accounts_per_tx);
            println!(
                "  avg loaded accounts/tx: {:.2}",
                report.avg_loaded_accounts_per_tx
            );
            println!("  max accounts/tx: {}", report.max_accounts_per_tx);
            println!("  avg signers/tx: {:.2}", report.avg_signers_per_tx);
            println!(
                "  avg instructions/tx: {:.2}",
                report.avg_instructions_per_tx
            );
            println!("  hot accounts (writable, tx count):");
            for (account, count) in &report.hot_accounts {
                println!("    {} {count}", clean(account));
            }
            for note in &report.notes {
                println!("  note: {}", clean(note));
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("census: {}", clean(&err));
            if usage_error {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn cmd_differential(args: &Args) -> ExitCode {
    let files = args.positional();
    if files.is_empty() {
        eprintln!("differential: give at least one bundle file");
        return ExitCode::from(2);
    }
    // Combined input budget: file count and total bytes.
    if files.len() > 64 {
        eprintln!(
            "differential: at most 64 bundle files per run, got {}",
            files.len()
        );
        return ExitCode::from(2);
    }
    let mut total_bytes: u64 = 0;
    let mut all_matched = true;
    for path in &files {
        let text = match read_bounded(path, MAX_INPUT_BYTES) {
            Ok(text) => text,
            Err(err) => {
                eprintln!("differential: {}", clean(&err));
                all_matched = false;
                continue;
            }
        };
        total_bytes = total_bytes.saturating_add(text.len() as u64);
        if total_bytes > 256 * 1024 * 1024 {
            eprintln!("differential: combined input exceeds 256 MiB budget");
            return ExitCode::from(2);
        }
        // Wire bundles (signed Solana-format transactions) carry a
        // `bundle ` header line; detection is by content, not by
        // filename, so a renamed bundle still parses correctly
        // Everything else is a Phase 1 fixture bundle.
        let is_wire = text
            .lines()
            .next()
            .is_some_and(|l| l.starts_with("bundle "));
        if is_wire {
            let bundle = match parse_wire_bundle(&text) {
                Ok(bundle) => bundle,
                Err(err) => {
                    eprintln!("differential: {}: {}", clean(path), clean(&err));
                    all_matched = false;
                    continue;
                }
            };
            let report = run_wire_bundle(&bundle);
            println!(
                "{}: matched={} mismatches={} root={}",
                clean(&bundle.name),
                report.matched,
                report.mismatches.len(),
                to_hex(&report.actual_root)
            );
            for mismatch in &report.mismatches {
                println!("  mismatch: {}", clean(mismatch));
            }
            all_matched &= report.matched;
            continue;
        }
        let bundle = match parse_bundle(&text) {
            Ok(bundle) => bundle,
            Err(err) => {
                eprintln!("differential: {}: {}", clean(path), clean(&err));
                all_matched = false;
                continue;
            }
        };
        let report = run_and_compare(&bundle);
        println!(
            "{}: matched={} mismatches={} root={}",
            clean(&bundle.name),
            report.matched,
            report.mismatches.len(),
            report.actual_root_hex
        );
        for mismatch in &report.mismatches {
            println!("  mismatch: {}", clean(mismatch));
        }
        all_matched &= report.matched;
    }
    if all_matched {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(not(feature = "pq"))]
fn cmd_pq_study(_args: &Args) -> ExitCode {
    eprintln!(
        "pq-study: built without the pq feature (PQ-free default build); rebuild with --features pq to measure"
    );
    ExitCode::FAILURE
}

#[cfg(feature = "pq")]
fn cmd_pq_study(args: &Args) -> ExitCode {
    // Cap is a wall-clock budget: Falcon/ML-DSA verify at
    // 200k iterations runs for minutes with no progress output.
    let iterations = match parse_bounded(args, "--iterations", 2_000, 1, 50_000) {
        Ok(value) => value,
        Err(err) => {
            eprintln!("pq-study: {}", clean(&err));
            return ExitCode::from(2);
        }
    };
    for report in pq_reports() {
        println!(
            "{}: public_key={}B signature={}B",
            report.scheme, report.public_key_bytes, report.signature_bytes
        );
        for note in &report.notes {
            println!("  note: {}", clean(note));
        }
    }
    let mldsa_rate = measure_mldsa44_verify(iterations);
    match mldsa_rate {
        Some(rate) => println!("ML-DSA-44 measured verify: {rate:.0}/s single-thread local"),
        None => println!("ML-DSA-44 measured verify: unavailable"),
    }
    let falcon_rate = measure_falcon512_verify(iterations);
    match falcon_rate {
        Some(rate) => println!("Falcon-512 measured verify: {rate:.0}/s single-thread local"),
        None => println!("Falcon-512 measured verify: unavailable"),
    }
    // Ed25519 baseline measured the same way: strict verify, single thread.
    let (ed_sig, ed_key) = sign_message(&[3u8; 32], b"hypercore pq-study ed25519 baseline");
    let ed_start = std::time::Instant::now();
    let mut ed_ok = 0usize;
    for _ in 0..iterations {
        if verify_signature(&ed_key, &ed_sig, b"hypercore pq-study ed25519 baseline") {
            ed_ok += 1;
        }
    }
    let ed_secs = ed_start.elapsed().as_secs_f64();
    let ed_rate = if ed_ok == iterations && ed_secs > 0.0 {
        Some(iterations as f64 / ed_secs)
    } else {
        None
    };
    match ed_rate {
        Some(rate) => println!("Ed25519 measured verify_strict: {rate:.0}/s single-thread local"),
        None => println!("Ed25519 measured verify_strict: unavailable"),
    }
    // Base transaction bytes excluding signature: a legacy system transfer
    // message is about 150 bytes; stated as model input, not a measurement.
    let costs = pq_pipeline_costs(ed_rate, mldsa_rate, falcon_rate, 150);
    print!("{}", pq_pipeline_costs_human(&costs));
    println!(
        "Measurement only. PQ schemes are NOT authorized for Hypercore transaction admission; Ed25519 is."
    );
    if mldsa_rate.is_some() && falcon_rate.is_some() && ed_rate.is_some() {
        ExitCode::SUCCESS
    } else {
        eprintln!("pq-study: at least one verify rate unavailable; not a pass");
        ExitCode::FAILURE
    }
}

fn load_snapshot_or_report(path: &str) -> Result<Snapshot, ExitCode> {
    persist::load_snapshot(Path::new(path)).map_err(|err| {
        eprintln!("snapshot: cannot load {}: {}", clean(path), clean(&err));
        ExitCode::FAILURE
    })
}

fn cmd_snapshot(args: &Args) -> ExitCode {
    let positional = args.positional();
    let (verb, file) = match positional.as_slice() {
        [verb, file] => (verb.as_str(), file.as_str()),
        _ => {
            eprintln!("usage: hypercore snapshot verify <file> | hypercore snapshot root <file>");
            return ExitCode::from(2);
        }
    };
    if !matches!(verb, "verify" | "root") {
        eprintln!("snapshot: unknown verb: {}", clean(verb));
        eprintln!("usage: hypercore snapshot verify <file> | hypercore snapshot root <file>");
        return ExitCode::from(2);
    }
    let snapshot = match load_snapshot_or_report(file) {
        Ok(snapshot) => snapshot,
        Err(code) => return code,
    };
    let root_hex = to_hex(&snapshot.state_root());
    match verb {
        "verify" => {
            println!("snapshot: {}", clean(file));
            println!("  accounts: {}", snapshot.state.len());
            println!("  seen: {}", snapshot.seen.len());
            println!("  next_seq: {}", snapshot.next_seq);
            println!("  state_root: {root_hex}");
            ExitCode::SUCCESS
        }
        "root" => {
            println!("{root_hex}");
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("snapshot: unknown verb: {}", clean(other));
            eprintln!("usage: hypercore snapshot verify <file> | hypercore snapshot root <file>");
            ExitCode::from(2)
        }
    }
}

fn cmd_journal(args: &Args) -> ExitCode {
    let positional = args.positional();
    let (snapshot_file, journal_file) = match positional.as_slice() {
        [verb, snapshot_file, journal_file] if verb == "verify" => {
            (snapshot_file.as_str(), journal_file.as_str())
        }
        _ => {
            eprintln!("usage: hypercore journal verify <snapshot-file> <journal-file>");
            return ExitCode::from(2);
        }
    };
    let snapshot = match load_snapshot_or_report(snapshot_file) {
        Ok(snapshot) => snapshot,
        Err(code) => return code,
    };
    let records = match persist::read_journal(Path::new(journal_file)) {
        Ok(records) => records,
        Err(err) => {
            eprintln!(
                "journal: cannot read {}: {}",
                clean(journal_file),
                clean(&err)
            );
            return ExitCode::FAILURE;
        }
    };
    match persist::replay(snapshot, &records, empty_lookups(), 2) {
        Ok((_pipeline, report)) => {
            println!("journal: {}", clean(journal_file));
            println!("  batches: {}", report.batches);
            println!("  outcomes: {}", report.outcomes);
            println!("  final_root: {}", to_hex(&report.final_root));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("journal: replay failed: {}", clean(&err));
            ExitCode::FAILURE
        }
    }
}

/// Deterministic, inspectable persistence proof.
///
/// Seeds one funded fee payer, builds three signed system transfers,
/// runs them through the pipeline, saves the pre-batch (genesis) and
/// post-batch snapshots plus a journal holding the batch and the root
/// it produced, then reloads genesis + journal, replays, and checks
/// the replayed root equals the in-memory final root. Re-running into
/// the same directory reproduces the same inputs and the same root.
fn cmd_state_demo(args: &Args) -> ExitCode {
    let positional = args.positional();
    let dir = match positional.as_slice() {
        [verb, dir] if verb == "demo" => PathBuf::from(dir),
        _ => {
            eprintln!("usage: hypercore state demo <dir> [--force]");
            return ExitCode::from(2);
        }
    };
    match run_state_demo(&dir, args.has("--force")) {
        Ok(verified) => {
            if verified {
                ExitCode::SUCCESS
            } else {
                eprintln!("state demo: replay root does not match final root");
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("state demo: {}", clean(&err));
            ExitCode::FAILURE
        }
    }
}

fn save_snapshot_atomic(path: &Path, snapshot: &Snapshot) -> Result<(), String> {
    // Same O_EXCL unpredictable-temp path as write_atomic;
    // no predictable *.bin.tmp-<pid> a planted symlink can hijack.
    let bytes = persist::encode_snapshot(snapshot);
    write_atomic_bytes(path, &bytes, true)
}

fn run_state_demo(dir: &Path, force: bool) -> Result<bool, String> {
    let dir = ensure_safe_dir(dir)?;
    // Refuse to mix demo files into a directory holding anything else,
    // and never write through a pre-planted symlink. Re-running into a
    // previous demo dir (only the three demo files) is allowed.
    const DEMO_FILES: [&str; 3] = ["genesis-snapshot.bin", "snapshot.bin", "journal.bin"];
    for entry in
        std::fs::read_dir(&dir).map_err(|err| format!("cannot list {}: {err}", dir.display()))?
    {
        let entry = entry.map_err(|err| format!("cannot list {}: {err}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let is_link = entry.file_type().map(|t| t.is_symlink()).unwrap_or(false);
        if is_link {
            return Err(format!(
                "refusing symlinked entry {} in demo dir",
                entry.path().display()
            ));
        }
        // --force only permits overwriting the demo files themselves;
        // a directory holding anything else is refused either way
        // so demo outputs never land in a real data dir.
        let _ = force;
        if !DEMO_FILES.contains(&name.as_str()) {
            return Err(format!(
                "demo dir {} holds non-demo file {name}; use an empty or previous demo dir",
                dir.display()
            ));
        }
    }
    let genesis_path = dir.join("genesis-snapshot.bin");
    let snapshot_path = dir.join("snapshot.bin");
    let journal_path = dir.join("journal.bin");

    // Deterministic demo identity. This seed is public test material for
    // the local demo only; it must never hold real funds. The fee payer
    // id is the Ed25519 public key for the seed, which `sign_message`
    // returns alongside each signature.
    let seed = [7u8; 32];
    let (_, fee_payer) = sign_message(&seed, b"hypercore state demo fee payer");
    let recipients = [account_id(1001), account_id(1002), account_id(1003)];
    let amounts = [1_000u64, 2_000, 3_000];
    let funded_lamports = 10_000_000u64;
    let recent_blockhash = [9u8; 32];

    let mut genesis = State::new();
    genesis.insert(
        fee_payer,
        AccountState {
            lamports: funded_lamports,
            owner: [0u8; 32],
            data: Vec::new(),
            nonce: 0,
            version: 0,
        },
    );
    let genesis_snapshot = Snapshot {
        state: genesis,
        seen: Vec::new(),
        next_seq: 0,
    };
    save_snapshot_atomic(&genesis_path, &genesis_snapshot)?;

    // Three signed legacy system transfers, built with the wire
    // builders and signed over the exact message bytes. Account keys:
    // fee payer (signer, writable), recipient (writable), system
    // program (readonly unsigned, last).
    let mut wire_txs: Vec<Vec<u8>> = Vec::with_capacity(recipients.len());
    for (recipient, lamports) in recipients.iter().zip(amounts.iter()) {
        let header = MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        };
        let keys = [fee_payer, *recipient, SYSTEM_PROGRAM_ID];
        let instruction = CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(*lamports),
        };
        let message = encode_legacy_message(&header, &keys, &recent_blockhash, &[instruction]);
        let (signature, signer) = sign_message(&seed, &message);
        if signer != fee_payer {
            return Err("demo signer does not match fee payer".to_string());
        }
        wire_txs.push(encode_transaction(&[signature], &message));
    }

    // Process the batch through the pipeline (sanitize, authorize,
    // execute), starting from the genesis snapshot.
    let seq_start = genesis_snapshot.next_seq;
    let mut pipeline = persist::pipeline_from_snapshot(genesis_snapshot, empty_lookups());
    let report = pipeline.process_batch(&wire_txs, 2);
    let final_root = pipeline.engine().state.state_root();
    let final_snapshot = persist::snapshot_of(&pipeline);

    // Metrics from the pipeline report, cross-checked against state
    // below: every recipient must hold exactly its transfer amount,
    // and the lamports that left the state must equal the fees the
    // outcomes say were charged.
    let succeeded = report.metrics.committed;
    let fees_charged: u64 = report.outcomes.iter().map(|o| o.fee_charged).sum();
    let balances_exact = recipients
        .iter()
        .zip(amounts.iter())
        .all(|(recipient, lamports)| {
            pipeline
                .engine()
                .state
                .get(recipient)
                .map(|account| account.lamports)
                == Some(*lamports)
        });
    let fees_match_state = u128::from(funded_lamports) - pipeline.engine().state.total_lamports()
        == u128::from(fees_charged);

    save_snapshot_atomic(&snapshot_path, &final_snapshot)?;

    // Journal the batch with the root it produced. Remove any journal
    // from a previous demo run first: the demo owns these files, and
    // appending to a stale journal would make the proof
    // non-deterministic.
    match std::fs::remove_file(&journal_path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!("cannot clear {}: {err}", journal_path.display()));
        }
    }
    let mut journal = Journal::open(&journal_path)?;
    journal.append_batch(seq_start, &wire_txs, final_root)?;

    // Reload from disk only: genesis snapshot + journal replay must
    // reproduce the in-memory final root (replay also checks the root
    // recorded in the journal), and the saved final snapshot must
    // carry that same root.
    let reloaded_genesis = persist::load_snapshot(&genesis_path)?;
    let records = persist::read_journal(&journal_path)?;
    let (_replayed, replay) = persist::replay(reloaded_genesis, &records, empty_lookups(), 2)?;
    let reloaded_final = persist::load_snapshot(&snapshot_path)?;
    let verified = replay.final_root == final_root
        && reloaded_final.state_root() == final_root
        && report.state_root == final_root
        && succeeded == wire_txs.len()
        && balances_exact
        && fees_match_state;

    println!("state demo: {}", clean(&dir.display().to_string()));
    println!(
        "  fee_payer: {} (PUBLIC deterministic test key, seed is in source; NEVER fund this address)",
        to_hex(&fee_payer)
    );
    println!(
        "  genesis_snapshot: {}",
        clean(&genesis_path.display().to_string())
    );
    println!(
        "  snapshot: {}",
        clean(&snapshot_path.display().to_string())
    );
    println!("  journal: {}", clean(&journal_path.display().to_string()));
    println!("  transactions: {}", wire_txs.len());
    println!("  offered: {}", report.metrics.offered);
    println!("  accepted: {}", report.metrics.accepted);
    println!("  succeeded: {succeeded}");
    println!("  fees_charged: {fees_charged}");
    println!("  accounts: {}", final_snapshot.state.len());
    println!("  seen: {}", final_snapshot.seen.len());
    println!("  next_seq: {}", final_snapshot.next_seq);
    println!("  state_root: {}", to_hex(&final_root));
    println!("  replay_batches: {}", replay.batches);
    println!("  replay_outcomes: {}", replay.outcomes);
    println!("  replay_root: {}", to_hex(&replay.final_root));
    println!("  verified: {verified}");
    Ok(verified)
}

fn cmd_compare_schedulers(args: &Args) -> ExitCode {
    let (txs, accounts, workers, seed) = match (|| -> Result<_, String> {
        Ok((
            parse_bounded(args, "--txs", 20_000, 1, 2_000_000)?,
            parse_bounded(args, "--accounts", 20_000, 2, 4_000_000)?,
            parse_bounded(args, "--workers", 4, 1, 256)?,
            parse_u64(args, "--seed", 1)?,
        ))
    })() {
        Ok(values) => values,
        Err(err) => {
            eprintln!("compare-schedulers: {}", clean(&err));
            return ExitCode::from(2);
        }
    };
    if txs.saturating_add(accounts) > 4_000_000 {
        eprintln!("compare-schedulers: combined budget txs+accounts <= 4000000 exceeded");
        return ExitCode::from(2);
    }
    let mut all_match = true;
    for (label, (state, workload)) in [
        ("independent", workload_independent(txs, accounts, seed)),
        ("hot-account", workload_hot(txs, seed)),
        ("mixed", workload_mixed(txs, accounts, seed)),
    ] {
        let comparison = compare_schedulers(label, state, &workload, workers, 3);
        all_match &= comparison.roots_match && comparison.outcomes_match;
        print!("{}", comparison_human(&comparison));
    }
    if all_match {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_replay_cost(args: &Args) -> ExitCode {
    let (txs, workers, seed) = match (|| -> Result<_, String> {
        Ok((
            // Signing 2M txs in generation is minutes of CPU with
            // no progress; 500k is the wall-clock budget.
            parse_bounded(args, "--txs", 10_000, 1, 500_000)?,
            parse_bounded(args, "--workers", 4, 1, 256)?,
            parse_u64(args, "--seed", 1)?,
        ))
    })() {
        Ok(values) => values,
        Err(err) => {
            eprintln!("replay-cost: {}", clean(&err));
            return ExitCode::from(2);
        }
    };
    // Deterministic signed system transfers, generation excluded from timers.
    let mut state = State::new();
    let mut wire_txs = Vec::with_capacity(txs);
    for i in 0..txs {
        let mut seed_bytes = [0u8; 32];
        seed_bytes[..8].copy_from_slice(&(seed.wrapping_add(i as u64)).to_le_bytes());
        seed_bytes[8] = 0x5a;
        let dest = account_id(seed.wrapping_add(1_000_000).wrapping_add(i as u64));
        let header = MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        };
        // Placeholder payer replaced after key derivation below.
        let (_, payer) = sign_message(&seed_bytes, b"");
        let keys = [payer, dest, SYSTEM_PROGRAM_ID];
        let instruction = CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(1),
        };
        let mut blockhash = [0u8; 32];
        blockhash[..8].copy_from_slice(&(i as u64).to_le_bytes());
        blockhash[8] = 0xa5;
        let message = encode_legacy_message(&header, &keys, &blockhash, &[instruction]);
        let (signature, signer) = sign_message(&seed_bytes, &message);
        debug_assert_eq!(signer, payer);
        state.insert(
            payer,
            AccountState {
                lamports: 1_000_000,
                owner: [0; 32],
                data: Vec::new(),
                nonce: 0,
                version: 0,
            },
        );
        wire_txs.push(encode_transaction(&[signature], &message));
    }
    let cost = measure_replay_cost(
        "synthetic signed system transfers (local)",
        state,
        BTreeMap::new(),
        &wire_txs,
        workers,
    );
    print!("{}", replay_cost_human(&cost));
    if cost.committed == txs {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_state(args: &Args) -> ExitCode {
    match args.positional().first().map(String::as_str) {
        Some("demo") => cmd_state_demo(args),
        _ => {
            eprintln!("usage: hypercore state demo <dir> [--force]");
            ExitCode::from(2)
        }
    }
}

fn cmd_operator_status(args: &Args) -> ExitCode {
    // Deterministic SAMPLE, not live status: say so on
    // stderr too, so a monitoring wrapper capturing only the exit
    // code / stdout cannot mistake this for a health signal.
    eprintln!("operator-status: deterministic sample data, NOT live node status");
    let status = sample_status();
    if args.has("--json") {
        println!("{}", status.render_json());
    } else {
        print!("{}", status.render_text());
    }
    ExitCode::SUCCESS
}

fn cmd_block_export(args: &Args) -> ExitCode {
    let slot = match parse_u64(args, "--slot", 0) {
        Ok(0) | Err(_) => {
            eprintln!(
                "usage: hypercore block-export --slot N --fetched-at LABEL [--cluster mainnet-beta|devnet|testnet] [--skip-oversized (>4096B only)] [--summary N]"
            );
            return ExitCode::from(2);
        }
        Ok(v) => v,
    };
    let Some(label) = args.flag("--fetched-at") else {
        eprintln!("block-export: --fetched-at LABEL is required (caller-supplied, never invented)");
        return ExitCode::from(2);
    };
    let cluster = args
        .flag("--cluster")
        .unwrap_or_else(|| "mainnet-beta".to_string());
    let mut config = match ExportConfig::for_cluster(&cluster, label) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("block-export: {}", clean(&err));
            return ExitCode::from(2);
        }
    };
    if args.has("--skip-oversized") {
        config.oversized_tx_policy = OversizedTxPolicy::SkipAndFlag;
    }
    // Validate --summary BEFORE any network export.
    let summary = match args.flag("--summary") {
        Some(n) => match n.parse::<usize>() {
            Ok(n) if n <= 100_000 => Some(n),
            _ => {
                eprintln!(
                    "block-export: invalid --summary value: {} (0..=100000)",
                    clean(&n)
                );
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    match export_block(&config, slot) {
        Ok(exported) => {
            if let Some(n) = summary {
                println!("{}", exported.to_summary_json(n));
            } else {
                print!("{}", exported.to_bundle_text());
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("block-export: {}", clean(&err));
            ExitCode::FAILURE
        }
    }
}

fn cmd_block_replay(args: &Args) -> ExitCode {
    let files = args.positional();
    let [path] = files.as_slice() else {
        eprintln!("usage: hypercore block-replay <bundle-file> [--json]");
        return ExitCode::from(2);
    };
    let text = match read_bounded(path, MAX_INPUT_BYTES) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("block-replay: {}", clean(&err));
            return ExitCode::FAILURE;
        }
    };
    // Bundle text may carry `#` provenance comment lines from block-export.
    let body: String = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    match parse_block_bundle(&body) {
        Ok(bundle) => {
            let report = replay_block(&bundle, &ReplayOptions::default());
            if args.has("--json") {
                println!("{}", report.to_json());
            } else {
                print!("{report}");
            }
            // Uncovered is reported coverage, not failure; divergence is.
            if report.diverged_txs == 0
                && report.balance_divergences == 0
                && report.divergences.is_empty()
            {
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "block-replay: {} diverged tx(s) (covered {}, uncovered {})",
                    report.diverged_txs, report.covered, report.uncovered
                );
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("block-replay: {}", clean(&err));
            ExitCode::FAILURE
        }
    }
}

/// Devnet read/replay test mode (read-only).
///
/// Fetches a few recent finalized devnet blocks (or blocks from an
/// explicit `--slot`), caches each as a bundle fixture under
/// `--out-dir` (default `fixtures/devnet`) plus a JSON replay
/// report, and prints exact covered/matched/diverged/uncovered
/// counts. No keys, no funds, no transaction sent, no validator
/// join. Re-running replay on a cached fixture needs no RPC:
/// `hypercore block-replay fixtures/devnet/devnet-block-<slot>.bundle`.
fn cmd_devnet(args: &Args) -> ExitCode {
    let blocks = match parse_usize(args, "--blocks", 2) {
        Ok(n) if (1..=MAX_DEVNET_BLOCKS).contains(&n) => n,
        _ => {
            eprintln!(
                "usage: hypercore devnet [--blocks 1..={MAX_DEVNET_BLOCKS}] [--slot N] \
                 [--fetched-at LABEL] [--out-dir DIR] [--skip-oversized] [--json]"
            );
            return ExitCode::from(2);
        }
    };
    let start_slot = match args.flag("--slot") {
        Some(value) => match value.parse::<u64>() {
            Ok(0) | Err(_) => {
                eprintln!("devnet: invalid --slot value: {}", clean(&value));
                return ExitCode::from(2);
            }
            Ok(slot) => Some(slot),
        },
        None => None,
    };
    // Actual fetch time (UTC) unless the caller supplies a label.
    let label = match args.flag("--fetched-at") {
        Some(label) => label,
        None => match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(elapsed) => format_utc_label(elapsed.as_secs()),
            Err(err) => {
                eprintln!("devnet: system clock before Unix epoch: {err}");
                return ExitCode::FAILURE;
            }
        },
    };
    // Default is a fresh cwd-relative output dir, NOT the tracked
    // fixtures/devnet evidence dir; pass --out-dir fixtures/devnet
    // --force deliberately to refresh tracked fixtures.
    let out_dir = PathBuf::from(
        args.flag("--out-dir")
            .unwrap_or_else(|| "hypercore-devnet-out".to_string()),
    );
    let force = args.has("--force");
    let run = match run_devnet_read_replay(&label, blocks, start_slot, args.has("--skip-oversized"))
    {
        Ok(run) => run,
        Err(err) => {
            eprintln!("devnet: {}", clean(&err));
            return ExitCode::FAILURE;
        }
    };
    // Cache fixtures + report even when some slots failed, so the
    // evidence (including the failure record) survives the run.
    let out_dir = match ensure_safe_dir(&out_dir) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("devnet: {}", clean(&err));
            return ExitCode::FAILURE;
        }
    };
    let mut written: Vec<PathBuf> = Vec::new();
    for block in &run.blocks {
        let path = out_dir.join(format!(
            "devnet-block-{}.bundle",
            block.exported.provenance.slot
        ));
        if let Err(err) = write_atomic(&path, &block.exported.to_bundle_text(), force) {
            eprintln!("devnet: {}", clean(&err));
            return ExitCode::FAILURE;
        }
        written.push(path);
    }
    let report_path = out_dir.join("devnet-replay-report.json");
    if let Err(err) = write_atomic(&report_path, &run.to_json(), force) {
        eprintln!("devnet: {}", clean(&err));
        return ExitCode::FAILURE;
    }
    if args.has("--json") {
        print!("{}", run.to_json());
    } else {
        print!("{}", run.to_human());
    }
    for path in &written {
        println!("  fixture: {}", clean(&path.display().to_string()));
    }
    println!("  report: {}", clean(&report_path.display().to_string()));
    if run.complete() {
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "devnet: incomplete run ({} of {} blocks exported; see failures above)",
            run.blocks.len(),
            run.requested_blocks
        );
        ExitCode::FAILURE
    }
}

// Validator operator commands: config check / doctor / dry-run observer.
// Observer-only by construction. Validator mode, mainnet, join, voting,
// and leader production are refused by name with exact blockers; no
// keys, stake, funds, sockets (dry-run is synthetic local evidence),
// or cluster join exist on this path.

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn load_validator_config(args: &Args) -> Result<(String, ValidatorNodeConfig), String> {
    // No cwd-relative example default: evaluating readiness
    // against example hardware declarations is a false green. The
    // operator must name the config explicitly.
    let path = args.flag("--config").ok_or_else(|| {
        "--config PATH is required (no example-file default; pass the real operator config, e.g. /etc/hypercore/validator.toml)".to_string()
    })?;
    let text = read_bounded(&path, 1024 * 1024)?;
    let config = parse_validator_config(&text).map_err(|err| format!("{path}: {err}"))?;
    Ok((path, config))
}

fn print_config_report(
    path: &str,
    config: &ValidatorNodeConfig,
    report: &ConfigReport,
    json: bool,
) {
    if json {
        let checks: Vec<String> = report
            .checks
            .iter()
            .map(|check| {
                format!(
                    "{{\"name\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\"}}",
                    check.name,
                    check.status.as_str(),
                    json_escape(&check.detail)
                )
            })
            .collect();
        let blockers: Vec<String> = report
            .blockers
            .iter()
            .map(|blocker| format!("\"{}\"", json_escape(blocker)))
            .collect();
        println!(
            "{{\"schema\":\"shc-validator-config/v1\",\"config\":\"{}\",\"mode\":\"{}\",\"cluster\":\"{}\",\"hardware_profile\":\"{}\",\"observer_dry_run_ready\":{},\"validator_ready\":{},\"joined_cluster\":false,\"casts_votes\":false,\"checks\":[{}],\"blockers\":[{}],\"label\":\"{}\"}}",
            json_escape(path),
            config.mode.as_str(),
            config.cluster.as_str(),
            config.hardware_profile.as_str(),
            report.observer_dry_run_ready,
            report.validator_ready,
            checks.join(","),
            blockers.join(","),
            json_escape(report.label),
        );
        return;
    }
    println!("validator config check: {}", clean(path));
    println!(
        "  mode={} cluster={} hardware_profile={}",
        config.mode, config.cluster, config.hardware_profile
    );
    for check in &report.checks {
        println!(
            "  [{}] {}: {}",
            check.status,
            check.name,
            clean(&check.detail)
        );
    }
    for blocker in &report.blockers {
        println!("  blocker: {}", clean(blocker));
    }
    println!(
        "  observer_dry_run_ready: {}",
        report.observer_dry_run_ready
    );
    println!(
        "  validator_ready: {} (always false in this runtime)",
        report.validator_ready
    );
    println!("  joined_cluster: false");
    println!("  casts_votes: false");
    println!("  label: {}", clean(report.label));
}

fn cmd_validator_config_check(args: &Args) -> ExitCode {
    if args.flag("--config").is_none() {
        eprintln!("validator config check: --config PATH is required");
        return ExitCode::from(2);
    }
    match load_validator_config(args) {
        Ok((path, config)) => {
            let report = config.validate();
            print_config_report(&path, &config, &report, args.has("--json"));
            if report.observer_dry_run_ready {
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "validator config check: not ready (see failed/blocked/unknown checks above)"
                );
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("validator config check: {}", clean(&err));
            ExitCode::FAILURE
        }
    }
}

/// Doctor: probe what std can honestly probe (OS/arch, core count,
/// config/data-dir presence and permissions) and report everything
/// else as unknown. Declared hardware is never presented as measured.
/// Unknown is never a pass: no config, unprobed cores, declared
/// cores above probed cores, a missing/world-writable data dir, or a
/// group/world-writable config all exit non-zero, in text and JSON.
fn cmd_validator_doctor(args: &Args) -> ExitCode {
    let probed_cores = std::thread::available_parallelism().map(|n| n.get() as u64);
    let loaded = if args.flag("--config").is_some() {
        match load_validator_config(args) {
            Ok(pair) => Some(pair),
            Err(err) => {
                eprintln!("validator doctor: {}", clean(&err));
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    // (name, status, detail) doctor checks beyond config validation.
    let mut doctor_checks: Vec<(&str, &str, String)> = Vec::new();
    let mut ready = false;
    if let Some((path, config)) = &loaded {
        let report = config.validate();
        ready = report.observer_dry_run_ready;
        // Probed cores must cover the stricter of profile/mode floor.
        let floor = config.hardware_profile.minimums().cores.max(
            shc_core::validator_runtime::HardwareProfileKind::minimum_for_mode(config.mode)
                .minimums()
                .cores,
        );
        match &probed_cores {
            Ok(cores) if *cores < floor => {
                ready = false;
                doctor_checks.push((
                    "probed_cores",
                    "fail",
                    format!("this machine exposes {cores} cores, below the floor {floor}"),
                ));
            }
            Ok(cores) => {
                doctor_checks.push(("probed_cores", "pass", format!("{cores} >= floor {floor}")))
            }
            Err(err) => {
                ready = false;
                doctor_checks.push((
                    "probed_cores",
                    "unknown",
                    format!("core count unprobed ({err}); unknown never passes"),
                ));
            }
        }
        if let Ok(cores) = probed_cores
            && config.hardware.cores > cores
        {
            ready = false;
            doctor_checks.push((
                "declared_cores",
                "unknown",
                format!(
                    "declared cores {} exceed probed cores {cores}; declaration is not evidence",
                    config.hardware.cores
                ),
            ));
        }
        // Symlinked data dir / config are refused, not
        // followed to a target whose mode merely looks right.
        if std::fs::symlink_metadata(&config.data_dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            ready = false;
            doctor_checks.push((
                "data_dir",
                "fail",
                format!(
                    "data_dir is a symlink: {}; point data_dir at the real directory",
                    config.data_dir
                ),
            ));
        }
        match std::fs::metadata(&config.data_dir) {
            Ok(meta) if meta.is_dir() => {
                let canonical = std::fs::canonicalize(&config.data_dir)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| config.data_dir.clone());
                doctor_checks.push((
                    "data_dir",
                    "pass",
                    format!("exists: {} (canonical {canonical})", config.data_dir),
                ));
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let mode = meta.permissions().mode() & 0o777;
                    // Ownership + writability by THIS user (the
                    // service user when run correctly), not just
                    // world-writability. Free space is not
                    // probed by std and stays unknown in the report.
                    let euid = effective_uid();
                    let owner = meta.uid();
                    // access(2)-style probe: create+remove a
                    // unique file; this sees ACLs/groups the mode
                    // bits alone cannot. Falls back to mode model.
                    let probe = std::path::Path::new(&config.data_dir)
                        .join(format!(".hypercore-doctor-probe-{}", std::process::id()));
                    let probe_ok = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&probe)
                        .map(|_| {
                            let _ = std::fs::remove_file(&probe);
                            true
                        })
                        .unwrap_or(false);
                    let writable = probe_ok
                        || (owner == euid && mode & 0o200 != 0)
                        || mode & 0o002 != 0
                        || group_writable(meta.gid(), mode);
                    if mode & 0o002 != 0 {
                        ready = false;
                        doctor_checks.push((
                            "data_dir_permissions",
                            "fail",
                            format!("world-writable (mode {mode:o}); fix ownership/permissions"),
                        ));
                    } else if !writable {
                        ready = false;
                        doctor_checks.push((
                            "data_dir_permissions",
                            "fail",
                            format!(
                                "not writable by uid {euid} (owner uid {owner}, mode {mode:o}); run doctor as the service user and fix ownership"
                            ),
                        ));
                    } else {
                        doctor_checks.push((
                            "data_dir_permissions",
                            "pass",
                            format!("writable by uid {euid}, not world-writable (owner uid {owner}, mode {mode:o})"),
                        ));
                    }
                }
            }
            Ok(_) => {
                ready = false;
                doctor_checks.push((
                    "data_dir",
                    "fail",
                    format!("exists but is not a directory: {}", config.data_dir),
                ));
            }
            Err(err) => {
                ready = false;
                doctor_checks.push(("data_dir", "unknown", format!("not present yet: {} ({err}); create it as the service user before starting; unknown never passes", config.data_dir)));
            }
        }
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            ready = false;
            doctor_checks.push((
                "config_permissions",
                "fail",
                format!("config is a symlink: {path}; install the real file (root:hypercore 0640)"),
            ));
        }
        match std::fs::metadata(path) {
            Ok(meta) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let mode = meta.permissions().mode() & 0o777;
                    let euid = effective_uid();
                    // A config the service user can rewrite
                    // between healthcheck loads is a failure, even
                    // at mode 0600 owner=service. Require root-owned
                    // (or at least not writable by this user/groups).
                    let service_writable = (meta.uid() == euid && mode & 0o200 != 0)
                        || group_writable(meta.gid(), mode)
                        || mode & 0o002 != 0;
                    if mode & 0o027 != 0 {
                        ready = false;
                        doctor_checks.push((
                            "config_permissions",
                            "fail",
                            format!(
                                "group/world-writable or world-readable (mode {mode:o}); tighten to 0640 or stricter"
                            ),
                        ));
                    } else if service_writable {
                        ready = false;
                        doctor_checks.push((
                            "config_permissions",
                            "fail",
                            format!(
                                "config is writable by uid {euid}/its groups (owner uid {}, mode {mode:o}); install root:hypercore 0640 so the service cannot rewrite it",
                                meta.uid()
                            ),
                        ));
                    } else {
                        doctor_checks.push((
                            "config_permissions",
                            "pass",
                            format!(
                                "not writable by service uid {euid} (owner uid {}, mode {mode:o})",
                                meta.uid()
                            ),
                        ));
                    }
                }
                #[cfg(not(unix))]
                let _ = meta;
            }
            Err(err) => {
                ready = false;
                doctor_checks.push((
                    "config_permissions",
                    "unknown",
                    format!("cannot stat config: {err}"),
                ));
            }
        }
    }
    if args.has("--json") {
        let (config_json, observer_ready) = match &loaded {
            Some((path, config)) => (
                format!(
                    ",\"config\":\"{}\",\"mode\":\"{}\",\"cluster\":\"{}\"",
                    json_escape(path),
                    config.mode.as_str(),
                    config.cluster.as_str()
                ),
                ready,
            ),
            None => (String::new(), false),
        };
        let missing: Vec<String> = MISSING_VALIDATOR_OPERATIONS
            .iter()
            .map(|item| format!("\"{}\"", json_escape(item)))
            .collect();
        let checks: Vec<String> = doctor_checks
            .iter()
            .map(|(name, status, detail)| {
                format!(
                    "{{\"name\":\"{name}\",\"status\":\"{status}\",\"detail\":\"{}\"}}",
                    json_escape(detail)
                )
            })
            .collect();
        println!(
            "{{\"schema\":\"shc-validator-doctor/v1\",\"build\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"probed_cores\":{},\"ram\":\"unknown\",\"nvme\":\"unknown\",\"bandwidth\":\"unknown\",\"observer_dry_run_ready\":{},\"validator_ready\":false,\"joined_cluster\":false,\"casts_votes\":false{},\"doctor_checks\":[{}],\"missing_validator_operations\":[{}],\"label\":\"{}\"}}",
            json_escape(&build_identity()),
            std::env::consts::OS,
            std::env::consts::ARCH,
            probed_cores
                .as_ref()
                .map(|n| n.to_string())
                .unwrap_or_else(|_| "null".to_string()),
            observer_ready,
            config_json,
            checks.join(","),
            missing.join(","),
            json_escape(OPERATOR_LABEL),
        );
        return if ready {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    println!("validator doctor (observer dry-run readiness only)");
    println!(
        "  build: hypercore {} {}",
        env!("CARGO_PKG_VERSION"),
        build_identity()
    );
    println!(
        "  os/arch: {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    match &probed_cores {
        Ok(cores) => println!("  probed cores (available_parallelism): {cores}"),
        Err(err) => println!("  probed cores: unknown ({err})"),
    }
    println!(
        "  ram/nvme/bandwidth/disk: unknown (not probed; declared config values are not measurements)"
    );
    if let Some((path, config)) = &loaded {
        let report = config.validate();
        print_config_report(path, config, &report, false);
        for (name, status, detail) in &doctor_checks {
            println!("  [{status}] {name}: {}", clean(detail));
        }
    } else {
        println!(
            "  config: none supplied (pass --config PATH); hardware gates not evaluated; not ready"
        );
    }
    println!("  missing vs real validator operation (all blockers, none waivable by config):");
    for item in MISSING_VALIDATOR_OPERATIONS {
        println!("    - {item}");
    }
    println!("  observer_dry_run_ready: {ready}");
    println!("  validator_ready: false (always false in this runtime)");
    println!("  joined_cluster: false");
    println!("  casts_votes: false");
    println!("  label: {OPERATOR_LABEL}");
    if ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Effective uid/gid from /proc/self/status (no unsafe, no libc).
/// Returns u32::MAX when unknown, which fails ownership checks
/// closed rather than passing them.
fn proc_id(field: &str) -> u32 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return u32::MAX;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            // "Uid:\treal\teffective\tsaved\tfs"
            let mut parts = rest.split_whitespace();
            let _real = parts.next();
            if let Some(effective) = parts.next()
                && let Ok(id) = effective.parse::<u32>()
            {
                return id;
            }
        }
    }
    u32::MAX
}
fn effective_uid() -> u32 {
    proc_id("Uid:")
}
fn effective_gid() -> u32 {
    proc_id("Gid:")
}

/// Supplementary group ids from /proc/self/status: group
/// writability must consider them, not only the effective gid.
/// ACLs are not visible via std; mode+owner+groups is the model,
/// and the data-dir probe below covers the effective result there.
fn supplementary_gids() -> Vec<u32> {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return Vec::new();
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Groups:") {
            return rest
                .split_whitespace()
                .filter_map(|g| g.parse::<u32>().ok())
                .collect();
        }
    }
    Vec::new()
}

fn group_writable(meta_gid: u32, mode: u32) -> bool {
    mode & 0o020 != 0 && (meta_gid == effective_gid() || supplementary_gids().contains(&meta_gid))
}

fn dry_hash(n: u8) -> [u8; 32] {
    let mut digest = [0u8; 32];
    digest[0] = n;
    digest[1] = 0xC0;
    digest
}

/// Dry-run observer: drive the runtime state machine with fixed
/// synthetic evidence to observer-ready, evaluate readiness, then
/// walk the graceful-shutdown model. No network, keys, or cluster.
fn cmd_validator_dry_run_observer(args: &Args) -> ExitCode {
    if args.flag("--config").is_none() {
        eprintln!("validator dry-run observer: --config PATH is required");
        return ExitCode::from(2);
    }
    let (path, config) = match load_validator_config(args) {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("validator dry-run observer: {}", clean(&err));
            return ExitCode::FAILURE;
        }
    };
    let report = config.validate();
    if !report.observer_dry_run_ready {
        print_config_report(&path, &config, &report, args.has("--json"));
        eprintln!("validator dry-run observer: refused; config is not observer-dry-run ready");
        return ExitCode::FAILURE;
    }
    let run = (|| -> Result<(ValidatorRuntime, ShutdownCoordinator), String> {
        let mut rt =
            ValidatorRuntime::new(config.runtime_config()).map_err(|err| err.to_string())?;
        rt.complete_bootstrap(BootstrapEvidence {
            genesis_hash: dry_hash(1),
            snapshot_slot: 100,
            snapshot_root: dry_hash(2),
            epoch: 7,
            at_ms: 0,
        })
        .map_err(|err| err.to_string())?;
        rt.complete_gossip_observe(GossipObserveEvidence {
            observed_tip_slot: 110,
            peer_count: 50,
            gossip_records: 500,
            at_ms: 1_000,
        })
        .map_err(|err| err.to_string())?;
        rt.record_shred_batch(ShredBatch {
            first_slot: 101,
            last_slot: 110,
            shreds_received: 1_000,
            duplicate_shreds: 10,
            coding_shreds: 200,
            window_ms: 1_000,
            at_ms: 2_000,
        })
        .map_err(|err| err.to_string())?;
        rt.complete_shred_ingest(3_000)
            .map_err(|err| err.to_string())?;
        rt.complete_reconstruct(ReconstructEvidence {
            first_slot: 101,
            last_slot: 110,
            blocks_reconstructed: 10,
            entries_reconstructed: 500,
            missing_shreds_recovered: 5,
            at_ms: 4_000,
        })
        .map_err(|err| err.to_string())?;
        rt.record_replay_batch(ReplayBatch {
            first_slot: 101,
            last_slot: 110,
            txs_executed: 5_000,
            txs_failed: 25,
            window_ms: 1_000,
            local_root: dry_hash(3),
            expected_root: dry_hash(3),
            at_ms: 5_000,
        })
        .map_err(|err| err.to_string())?;
        let ram_total = config.hardware.ram_gib.saturating_mul(1024 * 1024 * 1024);
        rt.record_resource_sample(ResourceSample {
            observed_tip_slot: 110,
            cpu_permille: 2_500,
            ram_used_bytes: ram_total / 4,
            ram_total_bytes: ram_total,
            at_ms: 5_500,
        })
        .map_err(|err| err.to_string())?;
        rt.complete_replay(6_000).map_err(|err| err.to_string())?;
        rt.complete_vote_observe(VoteObserveEvidence {
            observed_votes: 300,
            distinct_validators: 100,
            highest_voted_slot: 110,
            finalized_slot_observed: Some(105),
            at_ms: 7_000,
        })
        .map_err(|err| err.to_string())?;
        // Participation must refuse even after a clean observer run.
        if rt.request_join_cluster().is_ok()
            || rt.request_voting().is_ok()
            || rt.request_leader_production().is_ok()
        {
            return Err("participation request unexpectedly succeeded".to_string());
        }
        let mut shutdown =
            ShutdownCoordinator::new(config.shutdown_deadline_ms).map_err(|err| err.to_string())?;
        shutdown.request(8_000).map_err(|err| err.to_string())?;
        for (index, step) in ShutdownStep::ALL.into_iter().enumerate() {
            shutdown
                .complete_step(step, 8_100 + index as u64 * 100)
                .map_err(|err| err.to_string())?;
        }
        Ok((rt, shutdown))
    })();
    let (rt, shutdown) = match run {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("validator dry-run observer: {}", clean(&err));
            return ExitCode::FAILURE;
        }
    };
    let metrics = rt.metrics();
    let readiness = rt.readiness(&config, 7_500);
    let shutdown_report = shutdown.report();
    let ok = rt.is_observer_ready()
        && readiness.observer_ready
        && shutdown_report.graceful
        && !metrics.joined_cluster
        && !metrics.casts_votes;
    if args.has("--json") {
        println!(
            "{{\"schema\":\"shc-validator-dry-run/v1\",\"config\":\"{}\",\"mode\":\"{}\",\"cluster\":\"{}\",\"synthetic_evidence\":true,\"network\":false,\"state\":\"{}\",\"health\":\"{}\",\"observer_ready\":{},\"validator_ready\":false,\"joined_cluster\":false,\"casts_votes\":false,\"slot_lag\":{},\"shreds_per_sec\":{},\"replay_tps\":{},\"root_checks\":{},\"root_matches\":{},\"shutdown_phase\":\"{}\",\"shutdown_graceful\":{},\"label\":\"{}\"}}",
            json_escape(&path),
            config.mode.as_str(),
            config.cluster.as_str(),
            metrics.state.as_str(),
            readiness.status.as_str(),
            readiness.observer_ready,
            metrics
                .slot_lag
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string()),
            metrics
                .shreds_per_sec
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string()),
            metrics
                .replay_tps
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string()),
            metrics.root_checks,
            metrics.root_matches,
            shutdown_report.phase.as_str(),
            shutdown_report.graceful,
            json_escape(OPERATOR_LABEL),
        );
    } else {
        println!("validator dry-run observer: {}", clean(&path));
        println!("  evidence: synthetic local fixtures only; no network, no keys, no cluster join");
        for transition in rt.transitions() {
            println!(
                "  transition: {} -> {} at {}ms",
                transition.from, transition.to, transition.at_ms
            );
        }
        println!("  state: {} (model, synthetic evidence)", metrics.state);
        println!(
            "  health: {} (model, synthetic evidence; live={}, observer_ready={})",
            readiness.status, readiness.live, readiness.observer_ready
        );
        for check in &readiness.checks {
            println!(
                "  [{}] {}: {}",
                check.status,
                check.name,
                clean(&check.detail)
            );
        }
        println!(
            "  slot_lag={:?} shreds_per_sec={:?} replay_tps={:?} root_matches={}/{}",
            metrics.slot_lag,
            metrics.shreds_per_sec,
            metrics.replay_tps,
            metrics.root_matches,
            metrics.root_checks
        );
        println!(
            "  shutdown: phase={} graceful={} completed={:?}",
            shutdown_report.phase,
            shutdown_report.graceful,
            shutdown_report
                .completed_steps
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
        );
        println!("  participation: join/voting/leader refused (gate proofs absent; see runbook)");
        println!("  validator_ready: false");
        println!("  joined_cluster: false");
        println!("  casts_votes: false");
        println!("  label: {OPERATOR_LABEL}");
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        eprintln!("validator dry-run observer: readiness/shutdown gates did not all pass");
        ExitCode::FAILURE
    }
}

/// Pipeline-local: the one documented end-to-end local command.
///
/// `hypercore validator pipeline-local --config PATH [--json]`
/// validates the operator config, drives the observer pipeline
/// (bootstrap -> gossip-observe -> shred-ingest -> reconstruct ->
/// replay -> vote-observe -> observer-ready) over synthetic
/// evidence, confirms join/vote/leader still refuse, exercises
/// the single-vote guard (duplicate slot refused, no vote signed
/// or sent), then shuts down gracefully. Every status line is
/// classified live/model/blocked by the core; UDP egress,
/// validator hardware, replay coverage, BLS consensus, Devnet
/// join, voting, and leader production are always blocked
/// (`LOCAL_PIPELINE_ALWAYS_BLOCKED`, re-checked below so the
/// command fails rather than printing a promoted line). Exit 0
/// means the local model
/// pipeline passed; it never means validator-ready, joined, or
/// voting. No sockets, keys, stake, or cluster contact.
fn cmd_validator_pipeline_local(args: &Args) -> ExitCode {
    if args.flag("--config").is_none() {
        eprintln!("validator pipeline-local: --config PATH is required");
        return ExitCode::from(2);
    }
    let (path, config) = match load_validator_config(args) {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("validator pipeline-local: {}", clean(&err));
            return ExitCode::FAILURE;
        }
    };
    let config_report = config.validate();
    if !config_report.observer_dry_run_ready {
        print_config_report(&path, &config, &config_report, args.has("--json"));
        eprintln!(
            "validator pipeline-local: refused; config is not observer-dry-run ready \
             (overall: blocked; not validator-ready, not joined, not voting)"
        );
        return ExitCode::FAILURE;
    }
    // The one live measurement this command supplies; failure to
    // probe is unknown and classifies blocked in the core.
    let probed_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .ok();
    let report = match run_local_observer_pipeline(&config, probed_cores) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("validator pipeline-local: {}", clean(&err.to_string()));
            return ExitCode::FAILURE;
        }
    };
    // Honesty guard: every always-blocked line must be present
    // and blocked, or this command fails instead of succeeding
    // on a status output that promoted UDP/hardware/coverage/
    // BLS/join/voting/leader beyond what is proven.
    let always_blocked_ok = LOCAL_PIPELINE_ALWAYS_BLOCKED.iter().all(|name| {
        report
            .statuses
            .iter()
            .any(|s| s.name == *name && s.class == StatusClass::Blocked)
    });
    let ok = always_blocked_ok
        && report.observer_ready_model
        && report.shutdown.graceful
        && report.double_vote_refused
        && report.vote_after_shutdown_refused
        && !report.accepts_new_work_after_shutdown
        && !report.validator_ready
        && !report.joined_cluster
        && !report.casts_votes;
    if args.has("--json") {
        let statuses: Vec<String> = report
            .statuses
            .iter()
            .map(|status| {
                format!(
                    "{{\"name\":\"{}\",\"class\":\"{}\",\"detail\":\"{}\"}}",
                    status.name,
                    status.class.as_str(),
                    json_escape(&status.detail)
                )
            })
            .collect();
        let transitions: Vec<String> = report
            .transitions
            .iter()
            .map(|transition| {
                format!(
                    "{{\"from\":\"{}\",\"to\":\"{}\",\"at_ms\":{}}}",
                    transition.from.as_str(),
                    transition.to.as_str(),
                    transition.at_ms
                )
            })
            .collect();
        let shutdown_steps: Vec<String> = report
            .shutdown
            .completed_steps
            .iter()
            .map(|step| format!("\"{}\"", step.as_str()))
            .collect();
        println!(
            "{{\"schema\":\"shc-validator-pipeline-local/v1\",\"config\":\"{}\",\"mode\":\"{}\",\"cluster\":\"{}\",\"overall_class\":\"{}\",\"synthetic_evidence\":true,\"network\":false,\"state\":\"{}\",\"readiness\":\"{}\",\"observer_ready_model\":{},\"validator_ready\":false,\"joined_cluster\":false,\"casts_votes\":false,\"slot_lag\":{},\"shreds_per_sec\":{},\"replay_tps\":{},\"root_checks\":{},\"root_matches\":{},\"vote_intents_recorded\":{},\"double_vote_refused\":{},\"vote_after_shutdown_refused\":{},\"shutdown_phase\":\"{}\",\"shutdown_graceful_model\":{},\"shutdown_steps\":[{}],\"accepts_new_work_after_shutdown\":{},\"transitions\":[{}],\"statuses\":[{}],\"label\":\"{}\"}}",
            json_escape(&path),
            config.mode.as_str(),
            config.cluster.as_str(),
            report.overall_class.as_str(),
            report.state.as_str(),
            report.readiness_status.as_str(),
            report.observer_ready_model,
            report
                .slot_lag
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string()),
            report
                .shreds_per_sec
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string()),
            report
                .replay_tps
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string()),
            report.root_checks,
            report.root_matches,
            report.vote_intents_recorded,
            report.double_vote_refused,
            report.vote_after_shutdown_refused,
            report.shutdown.phase.as_str(),
            report.shutdown.graceful,
            shutdown_steps.join(","),
            report.accepts_new_work_after_shutdown,
            transitions.join(","),
            statuses.join(","),
            json_escape(report.label),
        );
    } else {
        println!("validator pipeline-local: {}", clean(&path));
        println!(
            "  overall: {} (local model pipeline only; NOT validator-ready, \
             not joined, not voting)",
            report.overall_class
        );
        for status in &report.statuses {
            println!(
                "  [{}] {}: {}",
                status.class,
                status.name,
                clean(&status.detail)
            );
        }
        for transition in &report.transitions {
            println!(
                "  transition: {} -> {} at {}ms",
                transition.from, transition.to, transition.at_ms
            );
        }
        println!(
            "  state: {} (model) readiness: {} (model, synthetic evidence) observer_ready_model: {}",
            report.state, report.readiness_status, report.observer_ready_model
        );
        println!(
            "  slot_lag={:?} shreds_per_sec={:?} replay_tps={:?} root_matches={}/{} \
             (synthetic evidence)",
            report.slot_lag,
            report.shreds_per_sec,
            report.replay_tps,
            report.root_matches,
            report.root_checks
        );
        println!(
            "  vote guard: intents_recorded={} double_vote_refused={} \
             vote_after_shutdown_refused={} (model intents; no vote signed or sent)",
            report.vote_intents_recorded,
            report.double_vote_refused,
            report.vote_after_shutdown_refused
        );
        println!(
            "  shutdown: phase={} graceful_model={} completed={:?} \
             accepts_new_work={}",
            report.shutdown.phase,
            report.shutdown.graceful,
            report
                .shutdown
                .completed_steps
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>(),
            report.accepts_new_work_after_shutdown
        );
        println!("  participation: join/voting/leader refused (blocked above)");
        println!("  validator_ready: false");
        println!("  joined_cluster: false");
        println!("  casts_votes: false");
        println!("  label: {}", report.label);
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "validator pipeline-local: local model gates did not all pass \
             (overall: blocked)"
        );
        ExitCode::FAILURE
    }
}

fn cmd_validator(args: &Args) -> ExitCode {
    // Strict flags: only --config PATH and --json, each at most once.
    // Unknown flags must never be silently ignored by an operator tool.
    {
        let mut i = 0;
        let mut seen_config = false;
        let mut seen_json = false;
        while i < args.items.len() {
            match args.items[i].as_str() {
                "--json" if !seen_json => {
                    seen_json = true;
                    i += 1;
                }
                "--config" if !seen_config => {
                    seen_config = true;
                    match args.items.get(i + 1) {
                        Some(value) if !value.starts_with("--") => i += 2,
                        _ => {
                            eprintln!("validator: --config requires a path value");
                            return ExitCode::from(2);
                        }
                    }
                }
                flag if flag.starts_with("--config=") && !seen_config => {
                    seen_config = true;
                    if flag.len() == "--config=".len() {
                        eprintln!("validator: --config requires a non-empty path value");
                        return ExitCode::from(2);
                    }
                    i += 1;
                }
                flag if flag.starts_with('-') && flag.len() > 1 => {
                    eprintln!("validator: unknown or duplicate flag {}", clean(flag));
                    return ExitCode::from(2);
                }
                _ => i += 1,
            }
        }
    }
    let positional = args.positional();
    match positional
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["config", "check"] => cmd_validator_config_check(args),
        ["doctor"] => cmd_validator_doctor(args),
        ["dry-run", "observer"] => cmd_validator_dry_run_observer(args),
        ["pipeline-local"] => cmd_validator_pipeline_local(args),
        ["run"] | ["start"] | ["join"] | ["vote"] | ["leader"] | ["dry-run", "validator"] => {
            eprintln!(
                "validator {}: refused. Canonical participation is not implemented; \
                 no keys, stake, funds, mainnet, or cluster join in this runtime.",
                positional.join(" ")
            );
            for blocker in VALIDATOR_GATE_BLOCKERS {
                eprintln!("  blocker: {blocker}");
            }
            ExitCode::FAILURE
        }
        _ => {
            eprintln!(
                "usage: hypercore validator config check --config PATH [--json]\n\
                 \x20      hypercore validator doctor [--config PATH] [--json]\n\
                 \x20      hypercore validator dry-run observer --config PATH [--json]\n\
                 \x20      hypercore validator pipeline-local --config PATH [--json]"
            );
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    // Non-UTF8 argv is a clean error, not a panic (args_os, not args).
    let mut raw: Vec<String> = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(arg) => raw.push(arg),
            Err(_) => {
                eprintln!("error: argument is not valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    let Some(command) = raw.first().cloned() else {
        eprintln!("error: no command given");
        print_help();
        return ExitCode::from(2);
    };
    if matches!(command.as_str(), "--version" | "-V" | "version") && raw.len() == 1 {
        println!("hypercore {}", env!("CARGO_PKG_VERSION"));
        println!("  {}", build_identity());
        return ExitCode::SUCCESS;
    }
    let args = Args {
        items: raw.into_iter().skip(1).collect(),
    };
    // --help only as the sole argument (global or per-command); a
    // --help mixed with other flags/values is a usage error, never a
    // silent success that swallows the rest of the command line.
    if matches!(command.as_str(), "--help" | "-h" | "help") && args.items.is_empty() {
        print_help();
        return ExitCode::SUCCESS;
    }
    if args.items.len() == 1 && matches!(args.items[0].as_str(), "--help" | "-h") {
        // Per-command usage, not the global help.
        let usage = match command.as_str() {
            "doctor" => "usage: hypercore doctor",
            "bench" => {
                "usage: hypercore bench [--signed|--signed-cluster] [--profile independent|hot-account|mixed] [--nodes N] [--txs N] [--accounts N] [--workers N] [--seed N] [--json]"
            }
            "census" => {
                "usage: hypercore census --offline <file.json> | hypercore census --live [--blocks N]"
            }
            "differential" => "usage: hypercore differential <bundle-file> [more-bundle-files...]",
            "pq-study" => "usage: hypercore pq-study [--iterations N]",
            "snapshot" => "usage: hypercore snapshot verify|root <file>",
            "journal" => "usage: hypercore journal verify <snapshot-file> <journal-file>",
            "state" => "usage: hypercore state demo <dir> [--force]",
            "compare-schedulers" => {
                "usage: hypercore compare-schedulers [--txs N] [--accounts N] [--workers N] [--seed N]"
            }
            "replay-cost" => "usage: hypercore replay-cost [--txs N] [--workers N] [--seed N]",
            "operator-status" => {
                "usage: hypercore operator-status [--json]  (deterministic sample, not live status)"
            }
            "block-export" => {
                "usage: hypercore block-export --slot N --fetched-at LABEL [--cluster mainnet-beta|devnet|testnet] [--skip-oversized] [--summary N]"
            }
            "block-replay" => "usage: hypercore block-replay <bundle-file> [--json]",
            "devnet" => {
                "usage: hypercore devnet [--blocks N] [--slot N] [--fetched-at LABEL] [--out-dir DIR] [--skip-oversized] [--force] [--json]"
            }
            "validator" => {
                "usage: hypercore validator config check --config PATH [--json] | hypercore validator doctor [--config PATH] [--json] | hypercore validator dry-run observer --config PATH [--json] | hypercore validator pipeline-local --config PATH [--json]"
            }
            _ => "",
        };
        if usage.is_empty() {
            eprintln!("unknown command: {}", clean(&command));
            return ExitCode::from(2);
        }
        println!("{usage}");
        println!("Run `hypercore --help` for the full command list and scope labels.");
        return ExitCode::SUCCESS;
    }
    // Exact flag surface per subcommand: unknown, duplicate,
    // or missing-value flags fail before any work or network access.
    let spec: Option<(&[&str], &[&str])> = match command.as_str() {
        "doctor" => Some((&[], &[])),
        "bench" => Some((
            &["--json", "--signed", "--signed-cluster"],
            &[
                "--profile",
                "--txs",
                "--accounts",
                "--workers",
                "--seed",
                "--nodes",
            ],
        )),
        "census" => Some((&["--live"], &["--blocks", "--offline"])),
        "differential" => Some((&[], &[])),
        "pq-study" => Some((&[], &["--iterations"])),
        "snapshot" | "journal" => Some((&[], &[])),
        "state" => Some((&["--force"], &[])),
        "compare-schedulers" => Some((&[], &["--txs", "--accounts", "--workers", "--seed"])),
        "replay-cost" => Some((&[], &["--txs", "--workers", "--seed"])),
        "operator-status" => Some((&["--json"], &[])),
        "block-export" => Some((
            &["--skip-oversized"],
            &["--slot", "--fetched-at", "--cluster", "--summary"],
        )),
        "block-replay" => Some((&["--json"], &[])),
        "devnet" => Some((
            &["--skip-oversized", "--force", "--json"],
            &["--blocks", "--slot", "--fetched-at", "--out-dir"],
        )),
        // validator keeps its own stricter parser in cmd_validator.
        "validator" => None,
        _ => None,
    };
    if let Some((booleans, values)) = spec
        && let Err(err) = args.validate(booleans, values)
    {
        eprintln!("{command}: {}", clean(&err));
        return ExitCode::from(2);
    }
    // Strict positionals: commands that take none reject
    // stray arguments instead of silently ignoring them.
    let max_positional: Option<usize> = match command.as_str() {
        "doctor" | "bench" | "census" | "pq-study" | "compare-schedulers" | "replay-cost"
        | "operator-status" | "block-export" | "devnet" => Some(0),
        "block-replay" => Some(1),
        "snapshot" | "state" => Some(2),
        "journal" => Some(3),
        _ => None, // differential (many), validator (own parser)
    };
    if let Some(max) = max_positional {
        let positional = args.positional();
        if positional.len() > max {
            eprintln!(
                "{command}: unexpected positional argument(s): {}",
                clean(&positional[max..].join(" "))
            );
            return ExitCode::from(2);
        }
    }
    match command.as_str() {
        "doctor" => cmd_doctor(),
        "bench" => cmd_bench(&args),
        "census" => cmd_census(&args),
        "differential" => cmd_differential(&args),
        "pq-study" => cmd_pq_study(&args),
        "snapshot" => cmd_snapshot(&args),
        "journal" => cmd_journal(&args),
        "state" => cmd_state(&args),
        "compare-schedulers" => cmd_compare_schedulers(&args),
        "replay-cost" => cmd_replay_cost(&args),
        "operator-status" => cmd_operator_status(&args),
        "block-export" => cmd_block_export(&args),
        "block-replay" => cmd_block_replay(&args),
        "devnet" => cmd_devnet(&args),
        "validator" => cmd_validator(&args),
        other => {
            eprintln!("unknown command: {}", clean(other));
            print_help();
            ExitCode::from(2)
        }
    }
}
