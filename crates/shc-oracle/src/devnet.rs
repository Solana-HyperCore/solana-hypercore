//! Devnet read/replay test mode (read-only).
//!
//! In simple words: this asks the public Solana devnet RPC endpoint
//! for a few recent finalized blocks, saves each block's exact
//! transaction wire bytes as a cached bundle fixture, then replays
//! the covered subset locally and reports exactly what matched, what
//! diverged, and what is uncovered. Example: a devnet block has 40
//! transactions, 3 are System/Compute-Budget/Memo shaped (covered)
//! and 37 invoke other programs (uncovered). The report says
//! covered=3, uncovered=37 — it never says "the block matched".
//!
//! What this is not: no keys are loaded, no funds are held or moved,
//! no transaction is sent, and Hypercore does not join devnet as a
//! validator. The only RPC methods used are the read-only `getSlot`
//! (finalized) and `getBlock` (finalized, base64 wire bytes) through
//! [`crate::block_export`], whose endpoint allowlist pins this mode
//! to `https://api.devnet.solana.com` with the `devnet` cluster
//! label. Requests are few and sequential: one `getSlot` (skipped
//! when the caller names a slot) plus one `getBlock` per requested
//! block (at most [`MAX_DEVNET_BLOCKS`]), with at most one
//! transaction-version retry per block inside the exporter. Results
//! are cached as bundle fixtures by the caller so replay can be
//! re-run offline with `hypercore block-replay <fixture>` and no
//! further RPC traffic.
//!
//! Replay honesty is inherited from [`crate::block_replay`]: covered
//! transactions execute against a synthetic, labelled pre-state
//! (no devnet account state is fetched), uncovered transactions are
//! skipped and counted with reasons, lookup-table contents are not
//! fetched, and the strongest verdict is "compared subset matched".
//! See `docs/ARCHITECTURE.md` for the measured run report.

use std::collections::BTreeMap;

use crate::block_export::{
    ExportConfig, ExportedBlock, OversizedTxPolicy, export_range, fetch_finalized_slot,
};
use crate::block_replay::{BlockReplayReport, ReplayOptions, replay_block};

/// Most blocks one devnet read/replay run may request. Deliberately
/// far below the exporter's hard cap: this mode is a small, polite
/// sample of a public endpoint, not a bulk download.
pub const MAX_DEVNET_BLOCKS: usize = 3;

/// Slots to step back from the observed finalized slot before
/// sampling, so every requested block is comfortably finalized and
/// available from the public endpoint (avoids racing the tip).
pub const FINALIZED_LAG_SLOTS: u64 = 2;

/// One exported devnet block plus its local replay report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevnetBlockResult {
    pub exported: ExportedBlock,
    pub replay: BlockReplayReport,
}

/// One devnet read/replay run: what was asked for, what came back,
/// and what failed. Failures are data, never silently dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevnetRun {
    /// Caller-supplied fetch-time label, verbatim (the CLI supplies
    /// the actual UTC time; this module invents nothing).
    pub fetched_at_label: String,
    /// Endpoint used; always the public devnet RPC endpoint.
    pub endpoint: String,
    /// Finalized slot observed via `getSlot`, when the caller did
    /// not name an explicit start slot.
    pub finalized_slot_observed: Option<u64>,
    /// First slot requested.
    pub first_slot: u64,
    /// Blocks requested (1..=[`MAX_DEVNET_BLOCKS`]).
    pub requested_blocks: usize,
    /// Exported + replayed blocks, in slot order.
    pub blocks: Vec<DevnetBlockResult>,
    /// `(slot, blocker)` for each requested slot that failed.
    pub failures: Vec<(u64, String)>,
    /// True when the exporter's total-transaction cap stopped the
    /// range early (see `RangeExport::range_truncated`).
    pub range_truncated: bool,
    /// Requested slots never asked for because of that cap.
    pub unfetched_slots: usize,
}

/// Exact aggregate replay counts across a run. Invariants mirror
/// [`BlockReplayReport`]: `covered + uncovered == total` and
/// `matched + diverged == compared`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DevnetTotals {
    pub blocks: usize,
    pub total: usize,
    pub covered: usize,
    pub uncovered: usize,
    pub compared: usize,
    pub matched: usize,
    pub diverged: usize,
    pub not_compared: usize,
    pub covered_after_uncovered: usize,
    /// Uncovered reason kind -> transactions (once per kind per tx).
    pub reason_counts: BTreeMap<String, usize>,
    /// Unsupported program id (hex) -> uncovered transactions.
    pub uncovered_program_counts: BTreeMap<String, usize>,
}

impl DevnetRun {
    pub fn totals(&self) -> DevnetTotals {
        let mut totals = DevnetTotals {
            blocks: self.blocks.len(),
            ..DevnetTotals::default()
        };
        for block in &self.blocks {
            let r = &block.replay;
            totals.total += r.total;
            totals.covered += r.covered;
            totals.uncovered += r.uncovered;
            totals.compared += r.compared;
            totals.matched += r.matched_txs;
            totals.diverged += r.diverged_txs;
            totals.not_compared += r.not_compared;
            totals.covered_after_uncovered += r.covered_after_uncovered;
            for (kind, count) in &r.reason_counts {
                *totals
                    .reason_counts
                    .entry(kind.as_str().to_string())
                    .or_insert(0) += count;
            }
            for (program, count) in &r.uncovered_program_counts {
                *totals
                    .uncovered_program_counts
                    .entry(program.clone())
                    .or_insert(0) += count;
            }
        }
        totals
    }

    /// True only when every requested block was exported and
    /// replayed (no failures, nothing unfetched).
    pub fn complete(&self) -> bool {
        self.failures.is_empty()
            && self.unfetched_slots == 0
            && self.blocks.len() == self.requested_blocks
    }
}

/// First slot to sample for `block_count` blocks ending
/// [`FINALIZED_LAG_SLOTS`] behind `finalized_slot`. Pure and
/// checked: a finalized slot too small to step back from is an
/// error, never a wrapped or invented slot.
pub fn first_sample_slot(finalized_slot: u64, block_count: usize) -> Result<u64, String> {
    if block_count == 0 || block_count > MAX_DEVNET_BLOCKS {
        return Err(format!(
            "devnet blocks must be between 1 and {MAX_DEVNET_BLOCKS}, got {block_count}"
        ));
    }
    let last = finalized_slot
        .checked_sub(FINALIZED_LAG_SLOTS)
        .ok_or_else(|| {
            format!(
                "finalized slot {finalized_slot} is too small to sample \
             {FINALIZED_LAG_SLOTS} slots behind it"
            )
        })?;
    let first = last.checked_sub(block_count as u64 - 1).ok_or_else(|| {
        format!("finalized slot {finalized_slot} is too small to sample {block_count} blocks")
    })?;
    if first == 0 {
        return Err(format!(
            "finalized slot {finalized_slot} is too small to sample {block_count} blocks \
             behind the tip (first sampled slot would be 0)"
        ));
    }
    Ok(first)
}

/// Run devnet read/replay: optionally observe the finalized slot,
/// export `block_count` finalized blocks starting at `start_slot`
/// (or sampled behind the finalized tip), and replay each locally.
///
/// Read-only: `getSlot` + `getBlock` only, sequential, at most
/// `1 + block_count` requests plus the exporter's bounded version
/// retry. `skip_oversized` maps to the exporter's opt-in
/// skip-and-flag policy for >4,096-byte transactions; by default
/// such a block is a recorded failure, not a silent omission.
pub fn run_devnet_read_replay(
    fetched_at_label: &str,
    block_count: usize,
    start_slot: Option<u64>,
    skip_oversized: bool,
) -> Result<DevnetRun, String> {
    if block_count == 0 || block_count > MAX_DEVNET_BLOCKS {
        return Err(format!(
            "devnet blocks must be between 1 and {MAX_DEVNET_BLOCKS}, got {block_count}"
        ));
    }
    let mut config = ExportConfig::devnet(fetched_at_label);
    config.max_blocks = MAX_DEVNET_BLOCKS;
    // Devnet blocks are small next to mainnet; keep the exporter's
    // per-block cap but bound the whole run's kept transactions.
    config.max_total_txs = config.max_txs_per_block;
    if skip_oversized {
        config.oversized_tx_policy = OversizedTxPolicy::SkipAndFlag;
    }
    config.validate()?;

    let (finalized_slot_observed, first_slot) = match start_slot {
        Some(slot) => {
            if slot == 0 {
                return Err("devnet start slot must be at least 1".to_string());
            }
            (None, slot)
        }
        None => {
            let finalized = fetch_finalized_slot(&config)?;
            (Some(finalized), first_sample_slot(finalized, block_count)?)
        }
    };

    let range = export_range(&config, first_slot, block_count)?;
    let blocks = range
        .blocks
        .into_iter()
        .map(|exported| {
            let replay = replay_block(&exported.bundle, &ReplayOptions::default());
            DevnetBlockResult { exported, replay }
        })
        .collect();
    Ok(DevnetRun {
        fetched_at_label: fetched_at_label.to_string(),
        endpoint: config.endpoint.clone(),
        finalized_slot_observed,
        first_slot,
        requested_blocks: block_count,
        blocks,
        failures: range.failures,
        range_truncated: range.range_truncated,
        unfetched_slots: range.unfetched_slots,
    })
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

impl DevnetRun {
    /// Human report: exact counts per block and in total, failures
    /// named, and the read-only / non-equivalence limits stated.
    pub fn to_human(&self) -> String {
        let t = self.totals();
        let mut out = String::new();
        out.push_str(
            "devnet read/replay (read-only: getSlot/getBlock only; no keys, \
                      no funds, no transaction sent, not a validator join)\n",
        );
        out.push_str(&format!("  endpoint: {}\n", self.endpoint));
        out.push_str(&format!("  fetched-at: {}\n", self.fetched_at_label));
        match self.finalized_slot_observed {
            Some(slot) => out.push_str(&format!("  finalized slot observed: {slot}\n")),
            None => out.push_str("  finalized slot observed: not queried (explicit slot)\n"),
        }
        out.push_str(&format!(
            "  requested: {} block(s) from slot {}\n",
            self.requested_blocks, self.first_slot
        ));
        for block in &self.blocks {
            let p = &block.exported.provenance;
            let r = &block.replay;
            out.push_str(&format!(
                "  slot {}: exported {}/{} txs (truncated={}, incomplete={}) \
                 covered={} uncovered={} compared={} matched={} diverged={} \
                 not-compared={} verdict={}\n",
                p.slot,
                p.exported_tx_count,
                p.original_tx_count,
                p.truncated,
                p.incomplete,
                r.covered,
                r.uncovered,
                r.compared,
                r.matched_txs,
                r.diverged_txs,
                r.not_compared,
                r.verdict.as_str()
            ));
        }
        for (slot, blocker) in &self.failures {
            out.push_str(&format!("  slot {slot}: FAILED: {blocker}\n"));
        }
        if self.range_truncated || self.unfetched_slots > 0 {
            out.push_str(&format!(
                "  range truncated: {} (unfetched slots: {})\n",
                self.range_truncated, self.unfetched_slots
            ));
        }
        out.push_str(&format!(
            "  totals: blocks={} total={} covered={} uncovered={} compared={} \
             matched={} diverged={} not-compared={} covered-after-uncovered={}\n",
            t.blocks,
            t.total,
            t.covered,
            t.uncovered,
            t.compared,
            t.matched,
            t.diverged,
            t.not_compared,
            t.covered_after_uncovered
        ));
        for (kind, count) in &t.reason_counts {
            out.push_str(&format!("  uncovered {kind}: {count}\n"));
        }
        let mut programs: Vec<(&String, &usize)> = t.uncovered_program_counts.iter().collect();
        programs.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (program, count) in programs.iter().take(10) {
            out.push_str(&format!("  uncovered program {program}: {count} txs\n"));
        }
        if programs.len() > 10 {
            out.push_str(&format!(
                "  uncovered programs: {} more in JSON report\n",
                programs.len() - 10
            ));
        }
        out.push_str(
            "  note: covered transactions replayed against a synthetic labelled \
             pre-state (no devnet account state fetched); lookup-table contents \
             not fetched. This is a compared-subset result, not devnet/mainnet \
             or Agave/Firedancer equivalence.\n",
        );
        out
    }

    /// Deterministic JSON report (fixed key order). Per-block replay
    /// detail is the full [`BlockReplayReport::to_json`] rendering,
    /// embedded verbatim.
    pub fn to_json(&self) -> String {
        let t = self.totals();
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"format\": \"hypercore-devnet-read-replay 1\",\n");
        out.push_str(
            "  \"mode\": \"read-only (getSlot/getBlock; no keys, no funds, \
                      no transaction sent, not a validator join)\",\n",
        );
        out.push_str(&format!(
            "  \"endpoint\": \"{}\",\n",
            json_escape(&self.endpoint)
        ));
        out.push_str("  \"cluster\": \"devnet\",\n");
        out.push_str(&format!(
            "  \"fetched_at_label\": \"{}\",\n",
            json_escape(&self.fetched_at_label)
        ));
        out.push_str(&format!(
            "  \"finalized_slot_observed\": {},\n",
            self.finalized_slot_observed
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string())
        ));
        out.push_str(&format!("  \"first_slot\": {},\n", self.first_slot));
        out.push_str(&format!(
            "  \"requested_blocks\": {},\n",
            self.requested_blocks
        ));
        out.push_str(&format!("  \"complete\": {},\n", self.complete()));
        out.push_str(&format!(
            "  \"range_truncated\": {},\n",
            self.range_truncated
        ));
        out.push_str(&format!(
            "  \"unfetched_slots\": {},\n",
            self.unfetched_slots
        ));
        out.push_str("  \"failures\": [");
        for (i, (slot, blocker)) in self.failures.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!(
                "{{\"slot\": {slot}, \"blocker\": \"{}\"}}",
                json_escape(blocker)
            ));
        }
        out.push_str("],\n");
        out.push_str(&format!(
            "  \"totals\": {{\"blocks\": {}, \"total\": {}, \"covered\": {}, \
             \"uncovered\": {}, \"compared\": {}, \"matched\": {}, \"diverged\": {}, \
             \"not_compared\": {}, \"covered_after_uncovered\": {}}},\n",
            t.blocks,
            t.total,
            t.covered,
            t.uncovered,
            t.compared,
            t.matched,
            t.diverged,
            t.not_compared,
            t.covered_after_uncovered
        ));
        out.push_str("  \"uncovered_reason_counts\": {");
        let reasons: Vec<String> = t
            .reason_counts
            .iter()
            .map(|(k, v)| format!("\"{}\": {v}", json_escape(k)))
            .collect();
        out.push_str(&reasons.join(", "));
        out.push_str("},\n");
        out.push_str("  \"uncovered_program_counts\": {");
        let programs: Vec<String> = t
            .uncovered_program_counts
            .iter()
            .map(|(k, v)| format!("\"{}\": {v}", json_escape(k)))
            .collect();
        out.push_str(&programs.join(", "));
        out.push_str("},\n");
        out.push_str("  \"blocks\": [");
        for (i, block) in self.blocks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let p = &block.exported.provenance;
            out.push_str("\n    {\n");
            out.push_str(&format!("      \"slot\": {},\n", p.slot));
            out.push_str(&format!(
                "      \"parent_slot\": {},\n",
                p.parent_slot
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".to_string())
            ));
            out.push_str(&format!(
                "      \"blockhash_base58\": {},\n",
                p.blockhash_base58
                    .as_ref()
                    .map(|v| format!("\"{}\"", json_escape(v)))
                    .unwrap_or_else(|| "null".to_string())
            ));
            out.push_str(&format!(
                "      \"block_time\": {},\n",
                p.block_time
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".to_string())
            ));
            out.push_str(&format!(
                "      \"original_tx_count\": {},\n",
                p.original_tx_count
            ));
            out.push_str(&format!(
                "      \"exported_tx_count\": {},\n",
                p.exported_tx_count
            ));
            out.push_str(&format!("      \"truncated\": {},\n", p.truncated));
            out.push_str(&format!("      \"incomplete\": {},\n", p.incomplete));
            // Embed the full replay JSON, indented by 6 spaces.
            let replay_json = block.replay.to_json();
            let indented: Vec<String> = replay_json
                .trim_end()
                .lines()
                .map(|line| format!("      {line}"))
                .collect();
            out.push_str("      \"replay\": ");
            out.push_str(indented.join("\n").trim_start());
            out.push_str("\n    }");
        }
        if !self.blocks.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

/// Format Unix seconds as an ISO-8601 UTC label
/// (`YYYY-MM-DDTHH:MM:SSZ`), std-only civil-date conversion. The CLI
/// uses this for the actual fetch time; pure and unit-tested so the
/// recorded date is never hand-typed wrong.
pub fn format_utc_label(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let (hour, minute, second) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    // Civil-from-days algorithm (Howard Hinnant), epoch 1970-01-01.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// Tests: synthetic/offline only. No test touches the network; the live
// run is the CLI command recorded in docs/ARCHITECTURE.md.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_export::parse_get_block_response;

    #[test]
    fn sample_slot_steps_back_from_finalized_tip() {
        // 2 blocks ending 2 behind finalized 1000 -> 997, 998.
        assert_eq!(first_sample_slot(1000, 2), Ok(997));
        assert_eq!(first_sample_slot(1000, 1), Ok(998));
        assert_eq!(first_sample_slot(1000, 3), Ok(996));
        assert!(first_sample_slot(1000, 0).is_err());
        assert!(first_sample_slot(1000, MAX_DEVNET_BLOCKS + 1).is_err());
        assert!(first_sample_slot(2, 1).is_err());
        assert!(first_sample_slot(0, 1).is_err());
    }

    #[test]
    fn utc_label_known_instants() {
        assert_eq!(format_utc_label(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_label(1_700_000_000), "2023-11-14T22:13:20Z");
        // Leap day.
        assert_eq!(format_utc_label(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_utc_label(1_797_419_517), "2026-12-16T11:11:57Z");
    }

    /// SYNTHETIC devnet-shaped getBlock response: 2 malformed-wire
    /// transactions (uncovered) — enough to prove aggregate counting
    /// and rendering offline. Not devnet data.
    fn synthetic_run() -> DevnetRun {
        let zeros = "1".repeat(32);
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{
              "blockhash":"{zeros}","previousBlockhash":"{zeros}",
              "parentSlot":41,"blockHeight":40,"blockTime":1700000000,
              "transactions":[
                {{"version":"legacy","meta":{{"err":null,"fee":5000}},
                  "transaction":["AQID","base64"]}},
                {{"version":0,"meta":{{"err":null,"fee":5000}},
                  "transaction":["/w==","base64"]}}
              ]}}}}"#
        );
        let config = ExportConfig::devnet("2026-01-01T00:00:00Z");
        assert_eq!(config.endpoint, "https://api.devnet.solana.com");
        assert_eq!(config.cluster, "devnet");
        assert_eq!(config.name_prefix, "devnet-block");
        let exported =
            parse_get_block_response(body.as_bytes(), 42, &config).expect("synthetic converts");
        assert_eq!(exported.bundle.cluster, "devnet");
        assert_eq!(exported.bundle.name, "devnet-block-42");
        let replay = replay_block(&exported.bundle, &ReplayOptions::default());
        DevnetRun {
            fetched_at_label: "2026-01-01T00:00:00Z".to_string(),
            endpoint: config.endpoint.clone(),
            finalized_slot_observed: Some(45),
            first_slot: 42,
            requested_blocks: 1,
            blocks: vec![DevnetBlockResult { exported, replay }],
            failures: Vec::new(),
            range_truncated: false,
            unfetched_slots: 0,
        }
    }

    #[test]
    fn totals_and_rendering_are_exact_and_honest() {
        let run = synthetic_run();
        let t = run.totals();
        assert_eq!((t.blocks, t.total, t.covered, t.uncovered), (1, 2, 0, 2));
        assert_eq!((t.compared, t.matched, t.diverged), (0, 0, 0));
        assert_eq!(t.not_compared, 2);
        assert_eq!(t.reason_counts["malformed-wire"], 2);
        assert!(run.complete());
        let human = run.to_human();
        assert!(human.contains("covered=0 uncovered=2"), "{human}");
        assert!(human.contains("no transaction sent"), "{human}");
        assert!(human.contains("not devnet/mainnet"), "{human}");
        let json = run.to_json();
        assert!(json.contains("\"cluster\": \"devnet\""), "{json}");
        assert!(json.contains("\"finalized_slot_observed\": 45"), "{json}");
        assert!(json.contains("\"slot\": 42"), "{json}");
        assert!(json.contains("\"uncovered\": 2"), "{json}");
    }

    #[test]
    fn run_rejects_out_of_bounds_without_network() {
        // Validation happens before any RPC: these return Err offline.
        assert!(run_devnet_read_replay("2026-01-01T00:00:00Z", 0, None, false).is_err());
        assert!(
            run_devnet_read_replay("2026-01-01T00:00:00Z", MAX_DEVNET_BLOCKS + 1, None, false)
                .is_err()
        );
        assert!(run_devnet_read_replay("2026-01-01T00:00:00Z", 1, Some(0), false).is_err());
        assert!(run_devnet_read_replay("bad label!", 1, Some(42), false).is_err());
    }
}
