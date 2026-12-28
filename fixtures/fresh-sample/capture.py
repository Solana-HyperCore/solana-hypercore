#!/usr/bin/env python3
"""Track pf22: prospective exact capture of a fresh Devnet sample.

Why this design (simple words first):
  Historical pre-state cannot be fetched after the fact (pf03:
  getMultipleAccounts has no historical-slot parameter). But a
  snapshot taken *before* looking at a block can be exact
  pre-state for that block: getMultipleAccounts with
  commitment=finalized returns account state of the rooted bank at
  its context slot C. The next block whose parent_slot == C
  executed on exactly that state. So:

  1. Derive a candidate universe U (<=400 accounts) from the last
     40 finalized blocks only. Nothing after that history range is
     looked at before the snapshots, so U is blind to the sample
     block.
  2. Snapshot U in parallel batches of <=100 (one
     getMultipleAccounts call per batch). An attempt is an exact
     single-slot snapshot only when every batch reports the same
     context slot C; attempts whose batch contexts differ are kept
     in the manifest as race evidence and are not merged (only
     their first batch, a single call at one context slot, remains
     a usable smaller candidate).
  3. Only then reveal each candidate's child block (first block
     with parent_slot == C), score candidates by how much of the
     child U covers, and pick the best. Selection is disclosed;
     exactness does not depend on it, because every snapshot
     predates every child reveal.
  4. Cross-check exactness against chain metadata: snapshot
     lamports vs the parent block's postBalances (last touch) and
     vs the child block's preBalances (first touch).
  5. Fetch invoked program+programdata pairs after the reveal
     (program-cache role): an ELF is bound for the child slot only
     when its deployment slot is strictly before the child slot
     and it was observed at/after it (immutable loaders excepted,
     labelled as such). ALT contents come from the snapshot when
     the table was in U (exact at C), else from a post-reveal
     fetch bound by last_extended_slot < child slot and checked
     against the block's loaded addresses; unbound tables are not
     declared in the bundle.

  What is NOT claimed: accounts outside U have no pre-state here;
  txs touching them stay uncovered. Post-state account data is
  captured only if a snapshot attempt happened to land exactly on
  the child slot; otherwise post-state comparison uses the child
  block's meta postBalances (lamports), never relabelled data.

Read-only RPC against the public Devnet endpoint, paced requests,
hard stop on HTTP 429. Stdlib only.
"""

import argparse
import base64
import collections
import concurrent.futures
import datetime
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

ENDPOINT = "https://api.devnet.solana.com"
CLUSTER = "devnet"
OUT_DIR = os.path.dirname(os.path.abspath(__file__))

SYSVARS = [
    "SysvarC1ock11111111111111111111111111111111",
    "SysvarRent111111111111111111111111111111111",
    "SysvarS1otHashes111111111111111111111111111",
    "SysvarEpochSchedu1e111111111111111111111111",
    "SysvarStakeHistory1111111111111111111111111",
    "SysvarLastRestartS1ot1111111111111111111111",
    "SysvarFees111111111111111111111111111111111",
    "SysvarRecentB1ockHashes11111111111111111111",
]
NATIVE_PROGRAMS = {
    "11111111111111111111111111111111",  # system
    "ComputeBudget111111111111111111111111111111",
    "Ed25519SigVerify111111111111111111111111111",
    "KeccakSecp256k11111111111111111111111111111",
    "Vote111111111111111111111111111111111111111",
    "Stake11111111111111111111111111111111111111",
    "AddressLookupTab1e1111111111111111111111111",
    "Config1111111111111111111111111111111111111",
    "NativeLoader1111111111111111111111111111111",
    "BPFLoader2111111111111111111111111111111111",
    "BPFLoaderUpgradeab1e11111111111111111111111",
}
UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"
LOADER_V2 = "BPFLoader2111111111111111111111111111111111"
LOADER_V1 = "BPFLoader1111111111111111111111111111111111"
NATIVE_LOADER = "NativeLoader1111111111111111111111111111111"
ALT_PROGRAM = "AddressLookupTab1e1111111111111111111111111"

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(text):
    n = 0
    for ch in text:
        n = n * 58 + B58_ALPHABET.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def b58encode(raw):
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + out


def key_hex(pubkey_b58):
    raw = b58decode(pubkey_b58)
    assert len(raw) == 32, (pubkey_b58, len(raw))
    return raw.hex()


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


REQUEST_LOG = []


def rpc(method, params, pace=0.0):
    if pace:
        time.sleep(pace)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(
        ENDPOINT, data=body, headers={"Content-Type": "application/json"}
    )
    started = now_iso()
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            payload = json.load(resp)
    except urllib.error.HTTPError as exc:
        REQUEST_LOG.append(
            {"method": method, "started_at": started, "http_status": exc.code}
        )
        if exc.code == 429:
            raise SystemExit("HTTP 429 from public RPC: hard stop, not retrying")
        raise
    elapsed = time.monotonic() - t0
    REQUEST_LOG.append(
        {"method": method, "started_at": started, "elapsed_s": round(elapsed, 3)}
    )
    if "error" in payload:
        raise RuntimeError(f"{method} error: {payload['error']}")
    return payload["result"]


def get_block_json(slot):
    return rpc(
        "getBlock",
        [
            slot,
            {
                "commitment": "finalized",
                "encoding": "json",
                "transactionDetails": "full",
                "rewards": False,
                "maxSupportedTransactionVersion": 1,
            },
        ],
        pace=0.22,
    )


def tx_account_keys(tx):
    """Meta balance order: static keys, loaded writable, loaded readonly."""
    message = tx["transaction"]["message"]
    loaded = tx["meta"].get("loadedAddresses") or {}
    return (
        list(message["accountKeys"])
        + list(loaded.get("writable", []))
        + list(loaded.get("readonly", []))
    )


def tx_touched(tx):
    message = tx["transaction"]["message"]
    touched = set(tx_account_keys(tx))
    for lookup in message.get("addressTableLookups", []):
        touched.add(lookup["accountKey"])
    return touched


def tx_programs(tx):
    message = tx["transaction"]["message"]
    keys = tx_account_keys(tx)
    programs = []
    for ix in message["instructions"]:
        programs.append(keys[ix["programIdIndex"]])
    for inner in tx["meta"].get("innerInstructions") or []:
        for ix in inner.get("instructions", []):
            programs.append(keys[ix["programIdIndex"]])
    return programs


def snapshot_attempt(universe, attempt_index):
    batches = [universe[i : i + 100] for i in range(0, len(universe), 100)]

    def fetch(batch):
        started = now_iso()
        t0 = time.monotonic()
        result = rpc(
            "getMultipleAccounts",
            [batch, {"commitment": "finalized", "encoding": "base64"}],
        )
        return {
            "requested": batch,
            "context_slot": result["context"]["slot"],
            "api_version": result["context"].get("apiVersion"),
            "value": result["value"],
            "started_at": started,
            "finished_at": now_iso(),
            "elapsed_s": round(time.monotonic() - t0, 3),
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(batches)) as pool:
        results = list(pool.map(fetch, batches))
    contexts = [r["context_slot"] for r in results]
    accounts = {}
    for result in results:
        for pubkey, value in zip(result["requested"], result["value"]):
            accounts[pubkey] = value
    return {
        "attempt": attempt_index,
        "batch_context_slots": contexts,
        "equal_context": len(set(contexts)) == 1,
        "context_slot": contexts[0] if len(set(contexts)) == 1 else None,
        "batches": results,
        "accounts": accounts,
    }


def account_record(value):
    """Normalize an RPC account value (or None) for fixture writing."""
    if value is None:
        return None
    data_b64, encoding = value["data"]
    assert encoding == "base64"
    return {
        "lamports": value["lamports"],
        "owner": value["owner"],
        "executable": bool(value["executable"]),
        "rent_epoch": value.get("rentEpoch"),
        "space": value.get("space"),
        "data": base64.b64decode(data_b64) if data_b64 else b"",
    }


def write_replay_cache(path, label, slot, accounts):
    """hypercore-replay-cache 1 (see crates/shc-oracle block_replay)."""
    lines = [
        "hypercore-replay-cache 1",
        f"label {label}",
        f"cluster {CLUSTER}",
        f"slot {slot}",
        "synthetic false",
    ]
    for pubkey in sorted(accounts, key=lambda p: b58decode(p)):
        record = accounts[pubkey]
        if record is None:
            lines.append(f"account {key_hex(pubkey)} missing")
        else:
            data = record["data"]
            data_hex = data.hex() if data else "-"
            lines.append(
                f"account {key_hex(pubkey)} present lamports={record['lamports']} "
                f"owner={key_hex(record['owner'])} "
                f"executable={'true' if record['executable'] else 'false'} "
                f"data-sha256={hashlib.sha256(data).hexdigest()} data-hex={data_hex}"
            )
    lines.append("end")
    body = "\n".join(lines) + "\n"
    body += f"integrity {hashlib.sha256(body.encode()).hexdigest()}\n"
    with open(path, "w") as fh:
        fh.write(body)
    return body


def decode_alt(data):
    if len(data) < 56 or (len(data) - 56) % 32 != 0:
        return None
    discriminant = int.from_bytes(data[0:4], "little")
    if discriminant != 1:
        return None
    deactivation = int.from_bytes(data[4:12], "little")
    last_extended = int.from_bytes(data[12:20], "little")
    addresses = [
        b58encode(data[56 + i * 32 : 56 + (i + 1) * 32])
        for i in range((len(data) - 56) // 32)
    ]
    return {
        "deactivation_slot": deactivation,
        "last_extended_slot": last_extended,
        "addresses": addresses,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--history-blocks", type=int, default=40)
    parser.add_argument("--universe-cap", type=int, default=400)
    parser.add_argument("--attempts", type=int, default=10)
    args = parser.parse_args()

    started_at = now_iso()
    polls = []
    for commitment in ["processed", "confirmed", "finalized"]:
        slot = rpc("getSlot", [{"commitment": commitment}], pace=0.22)
        polls.append({"commitment": commitment, "slot": slot, "at": now_iso()})
        print(f"getSlot {commitment} = {slot}")

    finalized = polls[-1]["slot"]
    block_slots = rpc(
        "getBlocks",
        [finalized - 80, finalized, {"commitment": "finalized"}],
        pace=0.22,
    )
    history_slots = block_slots[-args.history_blocks :]
    history = []
    for slot in history_slots:
        block = get_block_json(slot)
        if block is not None:
            history.append((slot, block))
    history_max_slot = max(slot for slot, _ in history)
    print(
        f"history: {len(history)} blocks {history[0][0]}..{history_max_slot} "
        f"(universe blind to slots > {history_max_slot})"
    )

    # Candidate universe from history only.
    block_freq = collections.Counter()
    tx_freq = collections.Counter()
    last_seen = {}
    for slot, block in history:
        touched_in_block = set()
        for tx in block["transactions"]:
            touched = tx_touched(tx)
            touched_in_block |= touched
            for pubkey in touched:
                tx_freq[pubkey] += 1
                last_seen[pubkey] = slot
        for pubkey in touched_in_block:
            block_freq[pubkey] += 1
    ranked = sorted(
        block_freq,
        key=lambda p: (-block_freq[p], -tx_freq[p], -last_seen[p], p),
    )
    universe = []
    for pubkey in SYSVARS + ranked:
        if pubkey not in universe:
            universe.append(pubkey)
        if len(universe) >= args.universe_cap:
            break
    print(f"universe: {len(universe)} accounts (cap {args.universe_cap})")

    # Prospective snapshots. No block after history_max_slot has
    # been fetched at this point.
    attempts = []
    for index in range(args.attempts):
        attempt = snapshot_attempt(universe, index)
        attempts.append(attempt)
        print(
            f"attempt {index}: batch contexts {attempt['batch_context_slots']} "
            f"equal={attempt['equal_context']}"
        )
        if index + 1 < args.attempts:
            time.sleep(0.9)

    max_context = max(
        context for a in attempts for context in a["batch_context_slots"]
    )
    # Wait until candidate children are finalized, then reveal.
    deadline = time.monotonic() + 120
    while True:
        slot = rpc("getSlot", [{"commitment": "finalized"}], pace=0.5)
        polls.append({"commitment": "finalized", "slot": slot, "at": now_iso()})
        if slot >= max_context + 2 or time.monotonic() > deadline:
            break
    reveal_finalized = polls[-1]["slot"]
    print(f"reveal: finalized={reveal_finalized} max snapshot context={max_context}")

    # Candidate snapshots: equal-context full attempts, plus the
    # first batch (single call, one context) of every attempt.
    candidates = []
    seen_contexts = set()
    for attempt in attempts:
        if attempt["equal_context"] and attempt["context_slot"] not in seen_contexts:
            seen_contexts.add(attempt["context_slot"])
            candidates.append(
                {
                    "kind": "full-universe-equal-context",
                    "attempt": attempt["attempt"],
                    "context_slot": attempt["context_slot"],
                    "accounts": attempt["accounts"],
                    "universe": universe,
                }
            )
    for attempt in attempts:
        first = attempt["batches"][0]
        if first["context_slot"] in seen_contexts:
            continue
        seen_contexts.add(first["context_slot"])
        candidates.append(
            {
                "kind": "first-batch-single-call",
                "attempt": attempt["attempt"],
                "context_slot": first["context_slot"],
                "accounts": dict(zip(first["requested"], first["value"])),
                "universe": first["requested"],
            }
        )

    child_cache = {}

    def child_block(context_slot):
        if context_slot in child_cache:
            return child_cache[context_slot]
        slots = rpc(
            "getBlocks",
            [context_slot + 1, context_slot + 24, {"commitment": "finalized"}],
            pace=0.22,
        )
        found = None
        for slot in slots:
            block = get_block_json(slot)
            if block is None:
                continue
            if block["parentSlot"] == context_slot:
                found = (slot, block)
                break
            if block["parentSlot"] > context_slot:
                break
        child_cache[context_slot] = found
        return found

    evaluations = []
    for candidate in candidates:
        found = child_block(candidate["context_slot"])
        if found is None:
            evaluations.append(
                {
                    "kind": candidate["kind"],
                    "attempt": candidate["attempt"],
                    "context_slot": candidate["context_slot"],
                    "child_slot": None,
                }
            )
            continue
        child_slot, block = found
        universe_set = set(candidate["universe"])
        prefix = 0
        prefix_custom = 0
        fully = 0
        in_prefix = True
        for tx in block["transactions"]:
            touched = tx_touched(tx)
            custom = any(p not in NATIVE_PROGRAMS for p in tx_programs(tx))
            if touched <= universe_set:
                fully += 1
                if in_prefix:
                    prefix += 1
                    if custom:
                        prefix_custom += 1
            else:
                in_prefix = False
        candidate["child_slot"] = child_slot
        candidate["child_block"] = block
        candidate["score"] = (
            1 if prefix_custom > 0 else 0,
            prefix,
            fully,
            -len(block["transactions"]),
            1 if candidate["kind"].startswith("full") else 0,
        )
        evaluations.append(
            {
                "kind": candidate["kind"],
                "attempt": candidate["attempt"],
                "context_slot": candidate["context_slot"],
                "child_slot": child_slot,
                "child_txs": len(block["transactions"]),
                "prefix_txs_fully_in_universe": prefix,
                "prefix_custom_program_txs": prefix_custom,
                "txs_fully_in_universe": fully,
            }
        )
        print(
            f"candidate ctx={candidate['context_slot']} child={child_slot} "
            f"txs={len(block['transactions'])} prefix={prefix} "
            f"prefix_custom={prefix_custom} fully={fully} kind={candidate['kind']}"
        )

    usable = [c for c in candidates if c.get("child_block") is not None]
    if not usable:
        raise SystemExit("no candidate child block found; nothing written")
    chosen = max(usable, key=lambda c: c["score"])
    context_slot = chosen["context_slot"]
    child_slot = chosen["child_slot"]
    child = chosen["child_block"]
    snapshot = {
        pubkey: account_record(value) for pubkey, value in chosen["accounts"].items()
    }
    print(
        f"chosen: context(parent)={context_slot} child={child_slot} "
        f"txs={len(child['transactions'])} kind={chosen['kind']}"
    )

    # Parent block (for blockhash chain + postBalances cross-check).
    parent = get_block_json(context_slot)
    assert parent is not None and parent["blockhash"] == child["previousBlockhash"]

    # Child wire bytes (base64) + meta; must agree with json reveal.
    child_b64 = rpc(
        "getBlock",
        [
            child_slot,
            {
                "commitment": "finalized",
                "encoding": "base64",
                "transactionDetails": "full",
                "rewards": False,
                "maxSupportedTransactionVersion": 1,
            },
        ],
        pace=0.22,
    )
    assert child_b64["blockhash"] == child["blockhash"]
    assert len(child_b64["transactions"]) == len(child["transactions"])

    # ALT contents: snapshot first (exact at parent), else bound fetch.
    alt_tables = []
    for tx in child["transactions"]:
        for lookup in tx["transaction"]["message"].get("addressTableLookups", []):
            if lookup["accountKey"] not in alt_tables:
                alt_tables.append(lookup["accountKey"])
    alt_rows = []
    bundle_lookups = []
    for table in alt_tables:
        row = {"table": table}
        record = snapshot.get(table)
        decoded = None
        if record is not None:
            decoded = decode_alt(record["data"])
            if decoded is not None:
                row.update(
                    source="snapshot-at-parent-slot",
                    context_slot=context_slot,
                    bound=True,
                    **decoded,
                )
        if decoded is None:
            fetched = rpc(
                "getMultipleAccounts",
                [[table], {"commitment": "finalized", "encoding": "base64"}],
                pace=0.22,
            )
            fetch_context = fetched["context"]["slot"]
            value = fetched["value"][0]
            record = account_record(value)
            decoded = decode_alt(record["data"]) if record else None
            bound = bool(
                decoded
                and decoded["last_extended_slot"] < child_slot
                and fetch_context >= child_slot
            )
            row.update(
                source="post-reveal-fetch",
                context_slot=fetch_context,
                bound=bound,
                **(decoded or {"addresses": []}),
            )
        # Cross-check loaded addresses against decoded contents.
        loaded_ok = True
        if row["bound"]:
            for tx in child["transactions"]:
                message = tx["transaction"]["message"]
                loaded = tx["meta"].get("loadedAddresses") or {}
                writable = loaded.get("writable", [])
                readonly = loaded.get("readonly", [])
                w_off = r_off = 0
                for lookup in message.get("addressTableLookups", []):
                    w_idx = lookup["writableIndexes"]
                    r_idx = lookup["readonlyIndexes"]
                    if lookup["accountKey"] == table:
                        for j, idx in enumerate(w_idx):
                            if row["addresses"][idx] != writable[w_off + j]:
                                loaded_ok = False
                        for j, idx in enumerate(r_idx):
                            if row["addresses"][idx] != readonly[r_off + j]:
                                loaded_ok = False
                    w_off += len(w_idx)
                    r_off += len(r_idx)
            row["loaded_addresses_match"] = loaded_ok
            if loaded_ok and row["addresses"]:
                bundle_lookups.append((table, row["addresses"]))
            else:
                row["bound"] = False
        alt_rows.append(row)

    # Bundle v2 with integrity hash (canonical prefix per block_bundle.rs).
    prefix_lines = [
        "hypercore-block-bundle 2",
        f"name devnet-block-{child_slot}",
        f"cluster {CLUSTER}",
        "provenance pf22-prospective-capture",
        f"slot {child_slot}",
        f"parent-slot {context_slot}",
        f"blockhash {key_hex(child['blockhash'])}",
    ]
    for table, addresses in bundle_lookups:
        prefix_lines.append(
            "lookup " + key_hex(table) + " " + " ".join(key_hex(a) for a in addresses)
        )
    meta_rows = []
    for index, (tx_json, tx_b64) in enumerate(
        zip(child["transactions"], child_b64["transactions"])
    ):
        wire_b64, encoding = tx_b64["transaction"]
        assert encoding == "base64"
        wire = base64.b64decode(wire_b64)
        meta = tx_json["meta"]
        status = "committed" if meta.get("err") is None else "execution-failed"
        prefix_lines.append(
            f"tx {index} {wire.hex()} expect={status} fee={meta['fee']}"
        )
        keys = tx_account_keys(tx_json)
        meta_rows.append(
            {
                "tx_index": index,
                "signature": tx_json["transaction"]["signatures"][0],
                "version": tx_json.get("version"),
                "account_keys": keys,
                "static_keys": tx_json["transaction"]["message"]["accountKeys"],
                "loaded_writable": (meta.get("loadedAddresses") or {}).get(
                    "writable", []
                ),
                "loaded_readonly": (meta.get("loadedAddresses") or {}).get(
                    "readonly", []
                ),
                "alt_tables": [
                    lookup["accountKey"]
                    for lookup in tx_json["transaction"]["message"].get(
                        "addressTableLookups", []
                    )
                ],
                "programs": tx_programs(tx_json),
                "touched": sorted(tx_touched(tx_json)),
                "touched_in_snapshot": sorted(tx_touched(tx_json) & set(snapshot)),
                "touched_missing_from_snapshot": sorted(
                    tx_touched(tx_json) - set(snapshot)
                ),
                "fee": meta["fee"],
                "err": meta.get("err"),
                "pre_balances": meta["preBalances"],
                "post_balances": meta["postBalances"],
                "compute_units_consumed": meta.get("computeUnitsConsumed"),
            }
        )
        assert len(keys) == len(meta["preBalances"]) == len(meta["postBalances"])
    prefix_text = "\n".join(prefix_lines) + "\n"
    integrity = hashlib.sha256(
        b"hypercore-block-bundle-v2-integrity\0" + prefix_text.encode()
    ).hexdigest()
    bundle_text = (
        "# hypercore fresh-sample export (pf22 prospective capture)\n"
        f"# endpoint: {ENDPOINT}\n"
        f"# cluster: {CLUSTER}\n"
        f"# snapshot context (parent) slot: {context_slot}\n"
        f"# child slot: {child_slot} (parent-slot verified, blockhash chain verified)\n"
        "# pre-state: fixtures/fresh-sample/prestate.cache, captured before this\n"
        "#   block was revealed; universe derived from earlier history only\n"
        "# outcomes: meta.err null -> committed, else execution-failed; fee from meta\n"
        "# compute units not recorded in bundle (model CU is not canonical CU);\n"
        "#   meta computeUnitsConsumed is in meta.jsonl\n"
        + prefix_text
        + f"integrity {integrity}\nend\n"
    )
    bundle_name = f"devnet-block-{child_slot}.bundle"
    with open(os.path.join(OUT_DIR, bundle_name), "w") as fh:
        fh.write(bundle_text)

    # Pre-state fixture (exact at parent slot for universe accounts).
    write_replay_cache(
        os.path.join(OUT_DIR, "prestate.cache"),
        f"pf22-prestate-parent-{context_slot}",
        context_slot,
        snapshot,
    )

    # Exact post-state only if a blind attempt landed on the child slot.
    poststate_info = {"captured": False}
    for attempt in attempts:
        if attempt["equal_context"] and attempt["context_slot"] == child_slot:
            post_accounts = {
                pubkey: account_record(value)
                for pubkey, value in attempt["accounts"].items()
            }
            write_replay_cache(
                os.path.join(OUT_DIR, "poststate.cache"),
                f"pf22-poststate-child-{child_slot}",
                child_slot,
                post_accounts,
            )
            poststate_info = {
                "captured": True,
                "attempt": attempt["attempt"],
                "context_slot": child_slot,
                "accounts": len(post_accounts),
                "note": "blind snapshot attempt landed exactly on the child slot",
            }
            break
    if not poststate_info["captured"]:
        poststate_info["note"] = (
            "no blind snapshot attempt landed on the child slot; by reveal "
            f"time finalized was {reveal_finalized} (> child {child_slot}), and "
            "public RPC cannot serve the child slot's account data after the "
            "fact. Post-state comparison therefore uses meta postBalances "
            "(lamports) from meta.jsonl, never relabelled account data."
        )

    # Program + programdata fetch (post-reveal, program-cache role).
    programs = []
    for tx in child["transactions"]:
        for program in tx_programs(tx):
            if program not in programs:
                programs.append(program)
    program_accounts_fetch = rpc(
        "getMultipleAccounts",
        [programs, {"commitment": "finalized", "encoding": "base64"}],
        pace=0.22,
    )
    program_info = {}
    for program, value in zip(programs, program_accounts_fetch["value"]):
        record = account_record(value)
        info = {"program": program, "present": record is not None}
        if record is not None:
            info["owner"] = record["owner"]
            info["executable"] = record["executable"]
            data = record["data"]
            if record["owner"] == UPGRADEABLE_LOADER and len(data) == 36:
                info["kind"] = "upgradeable"
                info["programdata"] = b58encode(data[4:36])
            elif record["owner"] in (LOADER_V2, LOADER_V1):
                info["kind"] = "immutable-loader-elf-in-program-account"
                info["elf_len"] = len(data)
                info["elf_sha256"] = hashlib.sha256(data).hexdigest()
            elif record["owner"] == NATIVE_LOADER:
                info["kind"] = "native-no-elf"
            else:
                info["kind"] = "unknown-owner"
        program_info[program] = info

    # Paired batches: program+programdata in one call share a context.
    program_rows = []
    batch_groups = [programs[i : i + 4] for i in range(0, len(programs), 4)]
    for batch_index, group in enumerate(batch_groups):
        keys = []
        for program in group:
            keys.append(program)
            programdata = program_info[program].get("programdata")
            if programdata:
                keys.append(programdata)
        fetched = rpc(
            "getMultipleAccounts",
            [keys, {"commitment": "finalized", "encoding": "base64"}],
            pace=0.22,
        )
        fetch_context = fetched["context"]["slot"]
        accounts = {
            pubkey: account_record(value)
            for pubkey, value in zip(keys, fetched["value"])
        }
        file_name = f"program-cache-batch-{batch_index:02d}.cache"
        write_replay_cache(
            os.path.join(OUT_DIR, file_name),
            f"pf22-program-cache-batch-{batch_index:02d}",
            fetch_context,
            accounts,
        )
        for program in group:
            info = dict(program_info[program])
            info["batch_file"] = file_name
            info["observation_context_slot"] = fetch_context
            record = accounts.get(program)
            info["present_at_observation"] = record is not None
            if info.get("kind") == "upgradeable":
                pd_record = accounts.get(info["programdata"])
                info["programdata_present"] = pd_record is not None
                if pd_record is not None:
                    data = pd_record["data"]
                    deployment = int.from_bytes(data[4:12], "little")
                    elf = data[45:]
                    info["deployment_slot"] = deployment
                    info["elf_len"] = len(elf)
                    info["elf_sha256"] = hashlib.sha256(elf).hexdigest()
                    info["elf_bound_for_child_slot"] = bool(
                        deployment < child_slot and fetch_context >= child_slot
                    )
                else:
                    info["elf_bound_for_child_slot"] = False
            elif info.get("kind") == "immutable-loader-elf-in-program-account":
                # Immutable loader: ELF cannot change after deploy;
                # observed at/after the child slot, it is the ELF
                # that was live there. No deployment slot exists.
                info["deployment_slot"] = None
                info["elf_bound_for_child_slot"] = bool(
                    fetch_context >= child_slot and record is not None
                )
            else:
                info["elf_bound_for_child_slot"] = False
            program_rows.append(info)
        print(
            f"program batch {batch_index}: {len(group)} programs "
            f"context={fetch_context}"
        )

    # Exactness cross-checks against chain metadata.
    def balance_check(block, field, first_touch):
        seen = set()
        compared = matched = 0
        mismatches = []
        order = (
            range(len(block["transactions"]))
            if first_touch
            else reversed(range(len(block["transactions"])))
        )
        for index in order:
            tx = block["transactions"][index]
            keys = tx_account_keys(tx)
            balances = tx["meta"][field]
            for pubkey, lamports in zip(keys, balances):
                if pubkey in seen:
                    continue
                seen.add(pubkey)
                if pubkey not in snapshot:
                    continue
                compared += 1
                record = snapshot[pubkey]
                snapshot_lamports = record["lamports"] if record else 0
                if snapshot_lamports == lamports:
                    matched += 1
                else:
                    mismatches.append(
                        {
                            "pubkey": pubkey,
                            "snapshot_lamports": snapshot_lamports,
                            "meta_lamports": lamports,
                            "tx_index": index,
                        }
                    )
        return {"compared": compared, "matched": matched, "mismatches": mismatches}

    parent_check = balance_check(parent, "postBalances", first_touch=False)
    child_check = balance_check(child, "preBalances", first_touch=True)
    print(f"parent postBalances check: {parent_check['matched']}/{parent_check['compared']}")
    print(f"child preBalances check: {child_check['matched']}/{child_check['compared']}")

    # Meta + parent meta + universe + alt files.
    with open(os.path.join(OUT_DIR, "meta.jsonl"), "w") as fh:
        for row in meta_rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    parent_rows = []
    for index, tx in enumerate(parent["transactions"]):
        parent_rows.append(
            {
                "tx_index": index,
                "signature": tx["transaction"]["signatures"][0],
                "account_keys": tx_account_keys(tx),
                "fee": tx["meta"]["fee"],
                "err": tx["meta"].get("err"),
                "pre_balances": tx["meta"]["preBalances"],
                "post_balances": tx["meta"]["postBalances"],
            }
        )
    with open(os.path.join(OUT_DIR, "parent-meta.jsonl"), "w") as fh:
        for row in parent_rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    with open(os.path.join(OUT_DIR, "alt-contents.jsonl"), "w") as fh:
        for row in alt_rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    universe_doc = {
        "derivation": (
            f"touched accounts (static + ALT-loaded + ALT tables) of the last "
            f"{len(history)} finalized blocks {history[0][0]}..{history_max_slot}, "
            "ranked by blocks-touched desc, tx-count desc, last-seen desc; "
            "sysvars forced first; capped. Derived before any snapshot and "
            "blind to every slot after the history range."
        ),
        "history_first_slot": history[0][0],
        "history_last_slot": history_max_slot,
        "history_blocks": len(history),
        "cap": args.universe_cap,
        "accounts": [
            {
                "pubkey": pubkey,
                "blocks_touched": block_freq.get(pubkey, 0),
                "tx_count": tx_freq.get(pubkey, 0),
                "last_seen_slot": last_seen.get(pubkey),
                "forced_sysvar": pubkey in SYSVARS,
            }
            for pubkey in universe
        ],
    }
    with open(os.path.join(OUT_DIR, "universe.json"), "w") as fh:
        json.dump(universe_doc, fh, indent=1, sort_keys=True)
        fh.write("\n")

    chosen_eval = next(
        e
        for e in evaluations
        if e.get("child_slot") == child_slot and e["context_slot"] == context_slot
    )
    manifest = {
        "format": "hypercore-fresh-sample-manifest 1",
        "track": "pf22 prospective capture",
        "endpoint": ENDPOINT,
        "cluster": CLUSTER,
        "started_at": started_at,
        "finished_at": now_iso(),
        "method": (
            "Universe derived from history blocks only; parallel finalized "
            "getMultipleAccounts snapshot attempts before revealing any child "
            "block; exact snapshot = all batch context slots equal C (or a "
            "single-call first batch); child = first block with "
            "parent_slot == C; snapshot at rooted bank C is exact pre-state "
            "for that child, for universe accounts only. Accounts outside "
            "the universe have no pre-state in this sample and are never "
            "relabeled. Program ELFs fetched post-reveal and bound by "
            "deployment slot < child slot <= observation context."
        ),
        "slot_polls": polls,
        "history": {
            "first_slot": history[0][0],
            "last_slot": history_max_slot,
            "blocks": len(history),
            "note": "universe blind to slots after last_slot",
        },
        "universe": {
            "cap": args.universe_cap,
            "accounts": len(universe),
            "file": "universe.json",
        },
        "snapshot_attempts": [
            {
                "attempt": a["attempt"],
                "batch_context_slots": a["batch_context_slots"],
                "equal_context": a["equal_context"],
                "context_spread": max(a["batch_context_slots"])
                - min(a["batch_context_slots"]),
                "batches": [
                    {
                        "requested": len(b["requested"]),
                        "context_slot": b["context_slot"],
                        "api_version": b["api_version"],
                        "started_at": b["started_at"],
                        "finished_at": b["finished_at"],
                        "elapsed_s": b["elapsed_s"],
                    }
                    for b in a["batches"]
                ],
            }
            for a in attempts
        ],
        "race_evidence": {
            "attempts": len(attempts),
            "equal_context_attempts": sum(1 for a in attempts if a["equal_context"]),
            "unequal_context_attempts": sum(
                1 for a in attempts if not a["equal_context"]
            ),
            "max_batch_context_spread_slots": max(
                max(a["batch_context_slots"]) - min(a["batch_context_slots"])
                for a in attempts
            ),
            "snapshot_context_range": [
                min(c for a in attempts for c in a["batch_context_slots"]),
                max(c for a in attempts for c in a["batch_context_slots"]),
            ],
            "reveal_finalized_slot": reveal_finalized,
            "note": (
                "Finalized context advances roughly one slot per 400ms and "
                "public RPC offers no slot pin (minContextSlot is a lower "
                "bound), so multi-batch snapshots race the advancing bank: "
                "unequal-context attempts above are that race, recorded and "
                "not merged. A single call is one context slot by "
                "construction. Historical account data for a past slot "
                "(e.g. exact post-state data after reveal) is unavailable "
                "from this endpoint, as pf03 proved for the saved sample."
            ),
        },
        "candidate_evaluations": evaluations,
        "selection_rule": (
            "max by (prefix has custom-program tx, prefix txs fully in "
            "universe, txs fully in universe, fewer child txs, full-universe "
            "preferred); all candidates disclosed in candidate_evaluations"
        ),
        "chosen": {
            "kind": chosen["kind"],
            "attempt": chosen["attempt"],
            "parent_slot_context": context_slot,
            "child_slot": child_slot,
            "child_parent_gap_slots": child_slot - context_slot,
            "child_blockhash": child["blockhash"],
            "parent_blockhash": parent["blockhash"],
            "previous_blockhash_matches_parent": parent["blockhash"]
            == child["previousBlockhash"],
            "child_txs": len(child["transactions"]),
            "snapshot_accounts": len(snapshot),
            "snapshot_present": sum(1 for v in snapshot.values() if v is not None),
            "snapshot_absent": sum(1 for v in snapshot.values() if v is None),
            "evaluation": chosen_eval,
        },
        "exactness_cross_checks": {
            "snapshot_vs_parent_post_balances_last_touch": parent_check,
            "snapshot_vs_child_pre_balances_first_touch": child_check,
            "note": (
                "Lamports only (meta carries no data/owner). Absent snapshot "
                "accounts compare as 0 lamports. A mismatch would falsify "
                "the context-slot semantics this capture relies on."
            ),
        },
        "programs": program_rows,
        "alt_tables": alt_rows,
        "poststate": poststate_info,
        "files": {},
        "request_log": REQUEST_LOG,
        "honest_limits": [
            "Pre-state is exact only for universe accounts; txs touching accounts outside the universe are incomplete and must stay uncovered/not-compared.",
            "Snapshot trust is the public RPC endpoint's rooted-bank state, cross-checked by parent/child meta balances and the blockhash chain; it is not a local validator replay.",
            "Program ELF binding for upgradeable programs rests on deployment slot < child slot <= observation context; an upgrade and re-upgrade entirely inside that window with the same deployment slot is impossible (deployment slot is the last upgrade slot), but ELF length at the child slot is not separately proven.",
            "Post-state account data is present only if poststate.captured is true; otherwise only meta postBalances (lamports) are available.",
            "Candidate selection among blind snapshots is disclosed; this sample is selected for coverage, not a random block.",
        ],
    }
    for name in sorted(os.listdir(OUT_DIR)):
        if name == "manifest.json":
            continue
        path = os.path.join(OUT_DIR, name)
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                data = fh.read()
            manifest["files"][name] = {
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
    with open(os.path.join(OUT_DIR, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"wrote fixtures to {OUT_DIR}")
    print(
        f"parent={context_slot} child={child_slot} txs={len(child['transactions'])} "
        f"prefix={chosen_eval['prefix_txs_fully_in_universe']} "
        f"prefix_custom={chosen_eval['prefix_custom_program_txs']} "
        f"fully={chosen_eval['txs_fully_in_universe']}"
    )


if __name__ == "__main__":
    main()
