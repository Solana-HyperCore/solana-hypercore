//! Bounded read-only capture of a REAL devnet pre-state fixture.
//!
//! In simple words: ask devnet for a few named accounts, note the
//! exact context slot the answer belongs to, then ask for the next
//! produced block and check its `parentSlot` is that context slot.
//! If it is, the fetched accounts are that block's exact pre-state
//! (state after the parent block, before this block) — captured
//! prospectively, because `getMultipleAccounts` has no historical
//! slot parameter and later state is never relabelled as pre-state.
//!
//! Usage: `fetch_devnet_prestate <fetched-at-label> <out-dir>`
//! Writes `prestate-accounts.cache`, `prestate-report.json`, and
//! `block-<slot>-summary.json` into `<out-dir>`. No keys, no
//! funds, no transaction sent; at most 8 account fetches and 24
//! block exports, sequential, no retry hammering.

use std::process::ExitCode;

use shc_oracle::block_export::{ExportConfig, export_block};
use shc_oracle::devnet_accounts::{
    DevnetAccountsConfig, PreStateRequirement, fetch_accounts, parse_pubkey_base58,
    pre_state_report_json, verify_pre_state_fetches,
};

/// Named real accounts: system / lookup-table / memo / token
/// programs plus the clock and rent sysvars. Program accounts are
/// small and stable; the clock sysvar changes every slot, so its
/// hash pins the capture to the context slot.
const KEYS_BASE58: [&str; 6] = [
    "11111111111111111111111111111111",
    "AddressLookupTab1e1111111111111111111111111",
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "SysvarC1ock11111111111111111111111111111111",
    "SysvarRent111111111111111111111111111111111",
];

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let (label, out_dir) = match args.as_slice() {
        [_, label, out_dir] => (label.clone(), out_dir.clone()),
        _ => {
            return Err("usage: fetch_devnet_prestate <fetched-at-label> <out-dir>".to_string());
        }
    };
    let keys: Vec<[u8; 32]> = KEYS_BASE58
        .iter()
        .map(|text| parse_pubkey_base58(text))
        .collect::<Result<_, _>>()?;
    let accounts_config = DevnetAccountsConfig::new(label.clone());
    let export_config = ExportConfig::devnet(label.clone());

    let mut last_blocker = String::new();
    for attempt in 1..=8u32 {
        let fetch = fetch_accounts(&accounts_config, &keys)?;
        let context_slot = fetch.provenance.context_slot.ok_or_else(|| {
            "devnet prestate blocker: endpoint reported no context slot".to_string()
        })?;
        println!(
            "attempt {attempt}: getMultipleAccounts context-slot={context_slot} \
             requested={} found={} missing={}",
            fetch.provenance.requested_count,
            fetch.provenance.found_count,
            fetch.provenance.missing_count
        );
        // First produced block after the context slot must have
        // parentSlot == context slot; skipped slots simply fail
        // the export and are named, never guessed around.
        for offset in 1..=3u64 {
            let block_slot = context_slot + offset;
            match export_block(&export_config, block_slot) {
                Ok(block) => {
                    let parent = block.provenance.parent_slot;
                    println!(
                        "  getBlock slot={block_slot} parent-slot={} txs={}",
                        parent
                            .map(|slot| slot.to_string())
                            .unwrap_or_else(|| "unknown".to_string()),
                        block.provenance.original_tx_count
                    );
                    if parent != Some(context_slot) {
                        last_blocker = format!(
                            "block {block_slot} parentSlot {parent:?} != context slot \
                             {context_slot}; fetched state is not its exact pre-state"
                        );
                        continue;
                    }
                    let requirement = PreStateRequirement::with_parent_slot(
                        keys.clone(),
                        block_slot,
                        context_slot,
                        format!("devnet-prestate-capture-{label}"),
                    )?;
                    let fetches = vec![fetch];
                    let verification = verify_pre_state_fetches(&fetches, &requirement);
                    if !verification.usable {
                        return Err(format!(
                            "devnet prestate blocker: verification refused a parent-exact \
                             capture: {:?}",
                            verification.blockers
                        ));
                    }
                    std::fs::create_dir_all(&out_dir)
                        .map_err(|err| format!("could not create {out_dir}: {err}"))?;
                    let cache = fetches[0].to_cache_text()?;
                    let report = pre_state_report_json(&requirement, &fetches, &verification);
                    std::fs::write(format!("{out_dir}/prestate-accounts.cache"), cache)
                        .map_err(|err| format!("could not write cache fixture: {err}"))?;
                    std::fs::write(format!("{out_dir}/prestate-report.json"), &report)
                        .map_err(|err| format!("could not write report: {err}"))?;
                    std::fs::write(
                        format!("{out_dir}/block-{block_slot}-summary.json"),
                        block.to_summary_json(0),
                    )
                    .map_err(|err| format!("could not write block summary: {err}"))?;
                    println!(
                        "usable pre-state: block-slot={block_slot} parent/context-slot=\
                         {context_slot} found={} absent={} out-dir={out_dir}",
                        verification.found,
                        verification.absent_keys.len()
                    );
                    print!("{report}");
                    return Ok(());
                }
                Err(blocker) => {
                    println!("  getBlock slot={block_slot} blocker: {blocker}");
                    last_blocker = blocker;
                }
            }
        }
    }
    Err(format!(
        "devnet prestate blocker: no parent-exact capture in 8 attempts; last blocker: \
         {last_blocker}"
    ))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(blocker) => {
            eprintln!("{blocker}");
            ExitCode::FAILURE
        }
    }
}
