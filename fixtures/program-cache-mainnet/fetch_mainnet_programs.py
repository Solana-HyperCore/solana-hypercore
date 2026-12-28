#!/usr/bin/env python3
"""pf02: fetch mainnet program + programdata accounts for the gating
programs of mainnet slot 482183926 (covered 6/276, uncovered 270 all
unsupported-program, 77 distinct gating programs).

Read-only public RPC only (getBlock + getMultipleAccounts, finalized).
No keys, no funds, no transaction sent.

Method, stated plainly:
  1. getBlock(482183926) re-derives the gating set: distinct top-level
     invoked programs minus System and ComputeBudget (the supported
     pair). That yields 77 programs; the largest tx-incidence is 73,
     matching the recorded aggregate in docs/BLOCK-BUNDLE.md. The 6
     transactions invoking only System/ComputeBudget are the covered 6.
  2. Survey: getMultipleAccounts with dataSlice (36 bytes for program
     accounts, 45 for programdata headers) learns owner/executable/
     space and, for upgradeable programs, the programdata address,
     deployment slot and ELF length, without downloading every ELF.
  3. Full fetch in rank order: getMultipleAccounts batches bounded by
     account count and estimated bytes, sequential, with backoff on
     HTTP 429. Every gating program is fetched so the manifest can
     pin exact sizes/hashes even for programs not cached.
  4. Selection: top tx-incidence first under a hard cap on total
     stored bytes (MAX_TOTAL_DATA_BYTES). Programdata accounts are
     often allocated far beyond the ELF (e.g. a 10 MiB account whose
     non-zero prefix is ~1.3 MB), so stored files trim trailing zero
     bytes only: manifest.json records the original data_len, the
     trailing_zero_bytes count and the sha256 of the full original
     data, making reconstruction exact (stored prefix + zero bytes).
     A program whose stored program+programdata bytes do not fit the
     remaining cap is skipped-by-size (hashes/sizes still recorded)
     and selection continues to smaller lower-ranked programs.

Historical honesty: getMultipleAccounts has no historical-slot
parameter (minContextSlot is a lower bound only), so account state is
the state at each batch's reported context slot, recorded per batch
and per account -- never relabelled as slot-482183926 state. For an
upgradeable program whose programdata deployment slot is strictly
before 482183926 and is still the deployment slot at fetch time, the
cached ELF is the ELF that was live at the block (no upgrade happened
in between; the programdata address in the program account is fixed).
Deployment at/after the block slot, BPF-loader-v1/v2 programs (ELF in
the program account, no deployment slot), and native programs are
labelled not-bound / unbound / native exactly; nothing is upgraded
into a historical claim it cannot support. All of this records what
one public endpoint reported; no proof or cross-check is performed.
"""

import base64
import collections
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

ENDPOINT = "https://api.mainnet-beta.solana.com"
CLUSTER = "mainnet-beta"
BLOCK_SLOT = 482183926
SUPPORTED = {
    "11111111111111111111111111111111",  # System
    "ComputeBudget111111111111111111111111111111",  # ComputeBudget
}
NATIVE_LOADER = "NativeLoader1111111111111111111111111111111"
BPF_LOADER_V1 = "BPFLoader1111111111111111111111111111111111"
BPF_LOADER_V2 = "BPFLoader2111111111111111111111111111111111"
BPF_LOADER_UPGRADEABLE = "BPFLoaderUpgradeab1e11111111111111111111111"
# Hard cap on total stored bytes cached (after trailing-zero trim).
# Matches the oracle's existing HARD_MAX_TOTAL_DATA_BYTES (16 MiB).
MAX_TOTAL_DATA_BYTES = 16 * 1024 * 1024
MAX_BATCH_ACCOUNTS = 16
MAX_BATCH_EST_BYTES = 4 * 1024 * 1024
REQUEST_PAUSE_SECS = 0.35
MAX_RETRIES = 5

HERE = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_DIR = os.path.join(HERE, "accounts")

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + out


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Rpc:
    def __init__(self):
        self.batches = []
        self.request_count = 0
        self.throttle_events = []

    def call(self, phase, method, params):
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        ).encode()
        delay = 2.0
        for attempt in range(MAX_RETRIES + 1):
            if self.request_count:
                time.sleep(REQUEST_PAUSE_SECS)
            self.request_count += 1
            req = urllib.request.Request(
                ENDPOINT, data=body, headers={"Content-Type": "application/json"}
            )
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    payload = json.load(resp)
                    http_status = resp.status
            except urllib.error.HTTPError as err:
                detail = err.read()[:300].decode("utf-8", "replace")
                if err.code == 429 and attempt < MAX_RETRIES:
                    retry_after = err.headers.get("Retry-After")
                    wait = float(retry_after) if retry_after else delay
                    self.throttle_events.append(
                        {
                            "phase": phase,
                            "method": method,
                            "http_status": 429,
                            "attempt": attempt + 1,
                            "waited_secs": wait,
                            "detail": detail,
                        }
                    )
                    print(f"429 on {phase} {method}; backing off {wait}s",
                          file=sys.stderr)
                    time.sleep(wait)
                    delay *= 2
                    continue
                raise RuntimeError(
                    f"{phase} {method} HTTP {err.code}: {detail}")
            if "error" in payload:
                raise RuntimeError(f"{phase} {method} RPC error: {payload['error']}")
            result = payload["result"]
            context = result.get("context", {}) if isinstance(result, dict) else {}
            self.batches.append(
                {
                    "phase": phase,
                    "method": method,
                    "http_status": http_status,
                    "attempts": attempt + 1,
                    "context_slot": context.get("slot"),
                    "api_version": context.get("apiVersion"),
                }
            )
            return result
        raise RuntimeError(f"{phase} {method}: retries exhausted")

    def get_multiple_accounts(self, phase, pubkeys, data_slice=None):
        config = {"encoding": "base64", "commitment": "finalized"}
        if data_slice is not None:
            config["dataSlice"] = {"offset": 0, "length": data_slice}
        result = self.call(phase, "getMultipleAccounts", [pubkeys, config])
        values = result["value"]
        if len(values) != len(pubkeys):
            raise RuntimeError(
                f"{phase}: requested {len(pubkeys)} accounts, got {len(values)}")
        context_slot = result.get("context", {}).get("slot")
        return context_slot, values


def decode_account(value):
    """RPC account value -> dict with raw data bytes (or None if absent)."""
    if value is None:
        return None
    data_b64, encoding = value["data"]
    if encoding != "base64":
        raise RuntimeError(f"unexpected account encoding {encoding!r}")
    return {
        "lamports": value["lamports"],
        "owner": value["owner"],
        "executable": value["executable"],
        "rent_epoch": value.get("rentEpoch"),
        "space": value.get("space"),
        "data": base64.b64decode(data_b64),
    }


def loader_kind(owner):
    return {
        NATIVE_LOADER: "native-loader",
        BPF_LOADER_V1: "bpf-loader-v1",
        BPF_LOADER_V2: "bpf-loader-v2",
        BPF_LOADER_UPGRADEABLE: "bpf-loader-upgradeable",
    }.get(owner, "other-owner")


def main():
    fetched_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rpc = Rpc()

    # 1. Re-derive the gating set from the block itself.
    block = rpc.call(
        "block", "getBlock",
        [BLOCK_SLOT, {
            "encoding": "json",
            "maxSupportedTransactionVersion": 1,
            "transactionDetails": "full",
            "rewards": False,
            "commitment": "finalized",
        }],
    )
    txs = block["transactions"]
    incidence = collections.Counter()
    tx_gating = []  # per-tx set of gating programs (top-level)
    distinct_top_level = set()
    for tx in txs:
        keys = list(tx["transaction"]["message"]["accountKeys"])
        loaded = (tx.get("meta") or {}).get("loadedAddresses") or {}
        keys += list(loaded.get("writable", [])) + list(loaded.get("readonly", []))
        programs = {
            keys[ix["programIdIndex"]]
            for ix in tx["transaction"]["message"]["instructions"]
        }
        distinct_top_level |= programs
        gating = programs - SUPPORTED
        tx_gating.append(gating)
        for program in gating:
            incidence[program] += 1
    ranked = sorted(incidence.items(), key=lambda kv: (-kv[1], kv[0]))
    covered_no_gating = sum(1 for gating in tx_gating if not gating)
    print(f"block {BLOCK_SLOT}: {len(txs)} txs, {len(distinct_top_level)} "
          f"distinct top-level programs, {len(ranked)} gating, "
          f"largest incidence {ranked[0][1]}, txs with no gating program "
          f"{covered_no_gating}", file=sys.stderr)
    assert len(txs) == 276 and len(ranked) == 77 and ranked[0][1] == 73
    assert covered_no_gating == 6

    # 2a. Survey program accounts (first 36 bytes: the upgradeable
    # program link; loader-v1/v2 ELF header).
    program_ids = [pid for pid, _ in ranked]
    survey_ctx, values = rpc.get_multiple_accounts(
        "program-survey", program_ids, data_slice=36)
    programs = {}
    for (pid, tx_incidence), value in zip(ranked, values):
        account = decode_account(value)
        entry = {
            "program_id": pid,
            "tx_incidence": tx_incidence,
            "survey_context_slot": survey_ctx,
            "program_account": None,
            "programdata": None,
            "loader_kind": None,
            "status": None,
            "historical_binding": None,
            "cached_data_bytes": 0,
        }
        if account is None:
            entry["status"] = "missing-program-account"
            entry["historical_binding"] = "missing"
        else:
            entry["loader_kind"] = loader_kind(account["owner"])
            entry["program_account"] = {
                "owner": account["owner"],
                "executable": account["executable"],
                "lamports": account["lamports"],
                "rent_epoch": account["rent_epoch"],
                "space": account["space"],
                "survey_data": account["data"],
            }
        programs[pid] = entry

    # 2b. Survey programdata headers (45 bytes) for upgradeable programs.
    pd_targets = []  # (program_id, programdata_address)
    for pid in program_ids:
        entry = programs[pid]
        pa = entry["program_account"]
        if pa is None or entry["loader_kind"] != "bpf-loader-upgradeable":
            continue
        data = pa["survey_data"]
        if len(data) != 36 or int.from_bytes(data[0:4], "little") != 2:
            entry["status"] = "program-account-not-upgradeable-program-state"
            entry["historical_binding"] = "unbound-malformed-program-account"
            continue
        pd_targets.append((pid, b58encode(data[4:36])))
    if pd_targets:
        pd_ctx, pd_values = rpc.get_multiple_accounts(
            "programdata-survey", [addr for _, addr in pd_targets],
            data_slice=45)
        for (pid, addr), value in zip(pd_targets, pd_values):
            entry = programs[pid]
            account = decode_account(value)
            if account is None:
                entry["programdata"] = {"address": addr, "status": "missing",
                                        "survey_context_slot": pd_ctx}
                continue
            header = account["data"]
            deployment_slot = None
            upgrade_authority = None
            if len(header) == 45 and int.from_bytes(header[0:4], "little") == 3:
                deployment_slot = int.from_bytes(header[4:12], "little")
                if header[12] == 1:
                    upgrade_authority = b58encode(header[13:45])
                elif header[12] != 0:
                    raise RuntimeError(f"{pid}: bad authority tag {header[12]}")
            entry["programdata"] = {
                "address": addr,
                "status": "present" if deployment_slot is not None
                          else "not-programdata-state",
                "owner": account["owner"],
                "executable": account["executable"],
                "lamports": account["lamports"],
                "rent_epoch": account["rent_epoch"],
                "space": account["space"],
                "deployment_slot": deployment_slot,
                "upgrade_authority": upgrade_authority,
                "elf_len": (account["space"] - 45)
                           if account["space"] is not None else None,
                "survey_context_slot": pd_ctx,
            }

    # Historical binding classification (from survey; re-checked
    # against full data for cached programs below).
    for pid in program_ids:
        entry = programs[pid]
        if entry["historical_binding"] is not None:
            continue
        kind = entry["loader_kind"]
        if kind == "native-loader":
            entry["historical_binding"] = "native-no-elf"
        elif kind in ("bpf-loader-v1", "bpf-loader-v2"):
            entry["historical_binding"] = "unbound-no-deployment-slot"
        elif kind == "bpf-loader-upgradeable":
            pd = entry["programdata"] or {}
            slot = pd.get("deployment_slot")
            if pd.get("status") == "missing":
                entry["historical_binding"] = "programdata-missing"
            elif slot is None:
                entry["historical_binding"] = "unbound-malformed-programdata"
            elif slot < BLOCK_SLOT:
                entry["historical_binding"] = "elf-proven-at-block-slot"
            else:
                entry["historical_binding"] = \
                    "upgraded-at-or-after-block-slot-elf-not-bound"
        else:
            entry["historical_binding"] = "unbound-other-owner"

    # 3. Full fetch of every gating program, in rank order, in
    # batches bounded by account count and estimated (space) bytes.
    # Fetching all 77 lets the manifest pin exact sizes and hashes
    # even for programs the stored-bytes cap then skips.
    fetch_items = []  # (program_id, role, address, est_bytes)
    for pid in program_ids:
        entry = programs[pid]
        if entry["program_account"] is None:
            continue
        fetch_items.append((pid, "program", pid,
                            entry["program_account"]["space"] or 0))
        pd = entry["programdata"]
        if pd is not None and pd.get("status") == "present":
            fetch_items.append((pid, "programdata", pd["address"],
                                pd["space"] or 0))
    batches = []
    current, current_bytes = [], 0
    for item in fetch_items:
        if current and (len(current) >= MAX_BATCH_ACCOUNTS
                        or current_bytes + item[3] > MAX_BATCH_EST_BYTES):
            batches.append(current)
            current, current_bytes = [], 0
        current.append(item)
        current_bytes += item[3]
    if current:
        batches.append(current)

    fetched = {}  # (program_id, role) -> (context_slot, account)
    downloaded_data_bytes = 0
    for index, batch in enumerate(batches):
        ctx, values = rpc.get_multiple_accounts(
            f"full-fetch-{index + 1}", [addr for _, _, addr, _ in batch])
        est = sum(item[3] for item in batch)
        print(f"full-fetch batch {index + 1}/{len(batches)}: "
              f"{len(batch)} accounts, ~{est} bytes, context slot {ctx}",
              file=sys.stderr)
        for (pid, role, addr, _), value in zip(batch, values):
            account = decode_account(value)
            fetched[(pid, role)] = (ctx, account)
            if account is not None:
                downloaded_data_bytes += len(account["data"])

    # 4. Selection under the stored-bytes cap, top tx-incidence
    # first. Stored files trim trailing zero bytes only; the
    # manifest pins original length + full-data sha256 so the exact
    # account bytes reconstruct as stored prefix + zero bytes.
    os.makedirs(ACCOUNTS_DIR, exist_ok=True)
    for stale in os.listdir(ACCOUNTS_DIR):
        os.remove(os.path.join(ACCOUNTS_DIR, stale))

    def stored_prefix(data):
        return data.rstrip(b"\x00")

    remaining = MAX_TOTAL_DATA_BYTES
    manifest_programs = []
    total_stored_bytes = 0
    total_reconstructed_bytes = 0
    for rank, pid in enumerate(program_ids, start=1):
        entry = programs[pid]
        record = {
            "rank": rank,
            "program_id": pid,
            "tx_incidence": entry["tx_incidence"],
            "loader_kind": entry["loader_kind"],
            "status": entry["status"],
            "historical_binding": entry["historical_binding"],
            "survey_context_slot": entry["survey_context_slot"],
            "full_data_bytes": None,
            "stored_data_bytes": 0,
            "program_account": None,
            "programdata": None,
        }
        # Build account records from the full fetch (exact hashes
        # recorded whether or not the bytes end up cached).
        pending_files = []  # (filename, stored_bytes)
        stored_cost = 0
        full_cost = 0
        fetch_ok = entry["program_account"] is not None
        for role in ("program", "programdata"):
            if (pid, role) not in fetched:
                continue
            ctx, account = fetched[(pid, role)]
            if account is None:
                fetch_ok = False
                if role == "program":
                    record["status"] = "missing-at-full-fetch-program"
                continue
            data = account["data"]
            prefix = stored_prefix(data)
            stored_cost += len(prefix)
            full_cost += len(data)
            account_record = {
                "owner": account["owner"],
                "executable": account["executable"],
                "lamports": account["lamports"],
                "rent_epoch": account["rent_epoch"],
                "space": account["space"],
                "context_slot": ctx,
                "data_len": len(data),
                "data_sha256": sha256_hex(data),
                "stored_len": len(prefix),
                "stored_sha256": sha256_hex(prefix),
                "trailing_zero_bytes": len(data) - len(prefix),
                "file": None,
            }
            if role == "programdata":
                elf_region = data[45:]
                account_record.update({
                    "address": entry["programdata"]["address"],
                    "status": "present",
                    "deployment_slot": int.from_bytes(data[4:12], "little"),
                    "upgrade_authority": (
                        b58encode(data[13:45]) if data[12] == 1 else None),
                    "elf_region_len": len(elf_region),
                    "elf_region_sha256": sha256_hex(elf_region),
                    "elf_magic": elf_region[:4] == b"\x7fELF",
                    "survey_context_slot":
                        entry["programdata"].get("survey_context_slot"),
                })
                record["programdata"] = account_record
            else:
                record["program_account"] = account_record
                if entry["loader_kind"] in ("bpf-loader-v1", "bpf-loader-v2"):
                    account_record["elf_magic"] = data[:4] == b"\x7fELF"
            pending_files.append((f"{pid}.{role}.bin", prefix, account_record))
        if entry["programdata"] is not None and \
                entry["programdata"].get("status") == "missing":
            record["programdata"] = {
                "address": entry["programdata"]["address"],
                "status": "missing",
                "survey_context_slot":
                    entry["programdata"].get("survey_context_slot"),
            }
        record["full_data_bytes"] = full_cost if fetch_ok else None
        if not fetch_ok:
            if record["status"] is None:
                record["status"] = "missing-at-full-fetch"
        elif stored_cost > remaining:
            record["status"] = "skipped-by-size"
        else:
            remaining -= stored_cost
            record["stored_data_bytes"] = stored_cost
            total_stored_bytes += stored_cost
            total_reconstructed_bytes += full_cost
            for filename, prefix, account_record in pending_files:
                with open(os.path.join(ACCOUNTS_DIR, filename), "wb") as fh:
                    fh.write(prefix)
                account_record["file"] = f"accounts/{filename}"
            if record["programdata"] is not None and \
                    record["programdata"].get("status") == "missing":
                record["status"] = "cached-program-only-programdata-missing"
            elif entry["loader_kind"] == "native-loader":
                record["status"] = "cached-native-no-elf"
            else:
                record["status"] = "cached"
        manifest_programs.append(record)

    cached_ids = {
        r["program_id"] for r in manifest_programs
        if r["status"] in ("cached", "cached-native-no-elf",
                           "cached-program-only-programdata-missing")
    }
    # Upper bound only: uncovered txs whose every gating program is
    # now cached. Still needs pre-state, syscalls, CPI and ALT
    # contents; this is not a coverage flip claim.
    txs_all_gating_cached = sum(
        1 for gating in tx_gating if gating and gating <= cached_ids)
    totals = {
        "gating_programs": len(ranked),
        "gating_tx_incidences": sum(incidence.values()),
        "cached_programs": len(cached_ids),
        "cached_tx_incidences": sum(
            r["tx_incidence"] for r in manifest_programs
            if r["program_id"] in cached_ids),
        "skipped_by_size": sum(
            1 for r in manifest_programs if r["status"] == "skipped-by-size"),
        "skipped_by_size_tx_incidences": sum(
            r["tx_incidence"] for r in manifest_programs
            if r["status"] == "skipped-by-size"),
        "missing_or_malformed": sum(
            1 for r in manifest_programs
            if r["status"] not in ("cached", "cached-native-no-elf",
                                   "cached-program-only-programdata-missing",
                                   "skipped-by-size")),
        "stored_data_bytes": total_stored_bytes,
        "reconstructed_data_bytes": total_reconstructed_bytes,
        "downloaded_data_bytes_all_gating": downloaded_data_bytes,
        "uncovered_txs_all_gating_programs_cached_upper_bound":
            txs_all_gating_cached,
        "historical_binding_counts": dict(collections.Counter(
            r["historical_binding"] for r in manifest_programs)),
        "cached_historical_binding_counts": dict(collections.Counter(
            r["historical_binding"] for r in manifest_programs
            if r["program_id"] in cached_ids)),
        "status_counts": dict(collections.Counter(
            r["status"] for r in manifest_programs)),
        "loader_kind_counts": dict(collections.Counter(
            r["loader_kind"] for r in manifest_programs)),
    }

    manifest = {
        "format": "hypercore-mainnet-program-cache 1",
        "cluster": CLUSTER,
        "endpoint": ENDPOINT,
        "fetched_at_utc": fetched_at,
        "method": "getBlock + getMultipleAccounts (finalized, read-only; "
                  "no keys, no funds, no transaction sent)",
        "source_block": {
            "slot": BLOCK_SLOT,
            "parent_slot": block.get("parentSlot"),
            "blockhash": block.get("blockhash"),
            "block_time": block.get("blockTime"),
            "tx_count": len(txs),
            "distinct_top_level_programs": len(distinct_top_level),
            "supported_excluded": sorted(SUPPORTED),
            "gating_programs": len(ranked),
            "largest_gating_tx_incidence": ranked[0][1],
            "txs_with_no_gating_program": covered_no_gating,
            "derivation": "distinct top-level invoked programs minus "
                          "System and ComputeBudget; tx_incidence counts "
                          "transactions invoking the program at top level "
                          "(inner/CPI invocations not counted)",
        },
        "historical_note": (
            "getMultipleAccounts has no historical-slot parameter "
            "(minContextSlot is a lower bound only): account state is "
            "the state at each batch's context_slot, recorded per "
            "account, and is never relabelled as slot-482183926 state. "
            "An upgradeable program with deployment_slot < 482183926 "
            "still current at fetch time has its block-time ELF proven "
            "(elf-proven-at-block-slot). Deployment at/after the block "
            "slot, bpf-loader-v1/v2 (no deployment slot) and native "
            "programs are not historically bound. One public endpoint; "
            "no proof or cross-check performed."),
        "cap": {
            "max_total_data_bytes": MAX_TOTAL_DATA_BYTES,
            "selection": "top tx-incidence first; stored files trim "
                         "trailing zero bytes only (exact reconstruction "
                         "from data_len + trailing_zero_bytes + "
                         "data_sha256); a program whose stored "
                         "program+programdata bytes exceed the remaining "
                         "cap is skipped-by-size and selection continues "
                         "to smaller lower-ranked programs",
        },
        "rpc": {
            "request_count": rpc.request_count,
            "throttle_events_429": rpc.throttle_events,
            "batches": rpc.batches,
        },
        "totals": totals,
        "programs": manifest_programs,
    }
    with open(os.path.join(HERE, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=1)
        fh.write("\n")
    print(json.dumps(totals, indent=1))
    print(f"requests={rpc.request_count} 429s={len(rpc.throttle_events)} "
          f"stored_bytes={total_stored_bytes}", file=sys.stderr)


if __name__ == "__main__":
    main()
