<div align="center">
  <img src="../assets/brand/logo-mark.svg" alt="Solana Hypercore" width="72">
</div>

# Benchmarks

<p align="center"><em>How local synthetic benchmarks are run, timed, and quoted — with their limits named.</em></p>

> [!IMPORTANT]
> **Status — local, synthetic, measured on one machine.** Signed and unsigned benches measure different pipelines and must never be compared as the same workload, or quoted as network or mainnet throughput. “Finalized” here equals committed in the local engine only; it is never network finality. Current recorded figures and the unproven 100K target are consolidated on the [status page](STATUS.md).

---

## Contents

- [In simple words](#in-simple-words)
- [Run a benchmark](#run-a-benchmark)
- [Signed bench: what is timed and what is not](#signed-bench-what-is-timed-and-what-is-not)
- [The five numbers](#the-five-numbers)
- [Derived figures](#derived-figures)
- [Reading a result exactly](#reading-a-result-exactly)
- [Methodology: making a result reproducible](#methodology-making-a-result-reproducible)
- [Current recorded figure](#current-recorded-figure)
- [What a benchmark does not prove](#what-a-benchmark-does-not-prove)
- [Related documents](#related-documents)

---

## In simple words

A benchmark here times this code, on this machine, on made-up
transactions. Example: "100,000 signed transfers, independent profile, 4
workers, seed 1" is a complete claim. "Hypercore does X TPS" without the
profile, counts, workers, and seed is not a claim this project makes.

Signed and unsigned benches measure different things. The unsigned bench
feeds internal transactions straight to the engine. The signed bench
(`bench --signed`) feeds real signed wire bytes through the whole
admission pipeline: shape check, signature check, account resolution,
conversion, scheduling, execution, commit. Never compare the two as if
they were the same workload, and never quote either as network or
mainnet throughput.

The signed admission pipeline, stage by stage (the unsigned bench feeds
internal transactions straight to the engine instead):

```mermaid
flowchart LR
    A["Signed wire bytes"] --> B["Sanitize<br/>shape check"]
    B --> C["Authorize<br/>strict Ed25519"]
    C --> D["Resolve / convert"]
    D --> E["Schedule"]
    E --> F["Execute"]
    F --> G["Commit"]
    H["Unsigned internal transactions"] --> E
```

## Run a benchmark

```sh
cargo run -p shc-cli -- bench --help
cargo run --release -p shc-cli -- bench --profile independent --txs 100000 --accounts 200000 --workers 4 --seed 1
cargo run --release -p shc-cli -- bench --signed --txs 100000 --accounts 200000 --workers 4 --seed 1
```

The `--help` output lists the exact options. Unsigned workload profiles
are `independent` (transactions touch disjoint accounts), `hot-account`
(transactions contend on shared accounts), and `mixed` (a combination).
The signed bench takes no `--profile`; its workload shape is part of its
labelled report, and that shape must be quoted with its numbers.
Workloads are synthetic, generated deterministically from a recorded
seed, and labelled synthetic in the report. Record the full command —
including whether `--signed` was used — profile, transaction count,
account count, worker count, and seed alongside any number you quote. A
number without that configuration is not quotable.

For a result worth quoting, build in release mode and say so in the
report. Debug-build numbers describe the debug build only.

## Signed bench: what is timed and what is not

- **Generation is excluded.** Key derivation, genesis funding, workload
  construction, and signing every transaction happen before every timed
  phase. The signed bench measures checking and executing signed
  transactions, not making them. Generation time is never folded into
  any rate.
- **Stages are reported separately.** A signed report carries three
  separately timed phases over the same generated wire transactions:
  sanitize (structural wire parsing only, single-threaded), authorize
  (strict Ed25519 verification of the sanitized batch, parallel across
  `workers`), and end-to-end (a fresh pipeline processing every wire
  transaction: sanitize + authorize + resolve/convert + schedule +
  execute + commit). `sanitize_tps` is successfully sanitized
  transactions divided by sanitize time; `authorize_tps` is successfully
  authorized transactions divided by authorize time;
  `end_to_end_committed_tps` is committed divided by end-to-end time.
  Quote a stage number as that stage only. In particular, an
  authorize-only rate is not a transaction rate, and an end-to-end rate
  must not be presented as if signature checking were free.
- **Workload shape.** Each signed transaction is a legacy system-program
  transfer of 1 lamport, one signature, from a generated sender to that
  sender's own distinct destination, with a distinct synthetic recent
  blockhash per transaction (not a real blockhash; no recency is checked).
  Distinct senders number `min(max(accounts, 1), txs)`; transaction `i`
  is sent by sender `i mod senders`, so when transactions outnumber
  senders, senders repeat round-robin and their transactions serialize
  on the sender/destination write conflict. That reuse is the contention
  knob: `--accounts` at or above `--txs` is the independent shape, small
  `--accounts` is the contended shape. The report's `accounts` is the
  effective sender count actually used. Sender keys are derived
  deterministically from the seed and are predictable by design.
- The signed workload is still synthetic: generated keys, generated
  accounts, system-transfer instructions only, caller-supplied ALT data
  where lookups are used. It is labelled synthetic local in every report.
  It is not mainnet traffic and does not include networking, consensus,
  rent, sysvars, compute-budget semantics, priority fees, blockhash age
  validation, or program execution beyond system transfer, because none
  of those exist in this subset.
- Test keys generated for a bench are throwaway measurement fixtures.
  They must never hold real funds.

**Stage rates at a glance** (full definitions in the text above):

| Stage | What is timed | Rate definition |
| --- | --- | --- |
| Sanitize | Structural wire parsing only, single-threaded | `sanitize_tps` = successfully sanitized / sanitize time |
| Authorize | Strict Ed25519 verification of the sanitized batch, parallel across `workers` | `authorize_tps` = successfully authorized / authorize time |
| End-to-end | Fresh pipeline: sanitize + authorize + resolve/convert + schedule + execute + commit | `end_to_end_committed_tps` = committed / end-to-end time |

Generation is excluded from every timed phase. Quote a stage number as
that stage only.

## The five numbers

Every benchmark report carries five counts. They are defined exactly as
follows, and the definitions are part of the result:

- **Offered** — transactions generated for the run and presented to the
  pipeline or engine. This is the input size, nothing more. In a signed
  bench, offered means signed wire transactions presented for admission.
- **Accepted** — offered transactions that passed admission. In a signed
  bench that means sanitize, authorize, resolve, and convert all passed:
  well-formed wire bytes, valid strict Ed25519 signatures with the fee
  payer as signer, ALT lookups resolved within the 64-account-lock cap,
  and instructions convertible to the system-transfer subset. In an
  unsigned bench it means admitted to the engine as non-duplicates.
  Offered minus accepted is the **rejected** count: malformed,
  unauthorized, unresolvable, or unconvertible transactions. Rejected
  transactions charge no fee and change no state. Rejected is not failed.
- **Executed** — accepted transactions for which the engine produced an
  outcome after scheduling. Every accepted transaction produces an
  outcome, success or failure.
- **Committed** — executed transactions whose outcome succeeded and whose
  state diff was committed.
- **Finalized** — in this local engine, commit is final, so finalized
  equals committed. The report labels it this way. There is no consensus
  in this subset, so "finalized" here must never be read as network
  finality or as agreement by any set of validators.

The report also carries a failed count. In the pipeline metrics,
`failed_execution` is executed transactions whose outcome was a failure
(for example insufficient funds or a duplicate id); such a transaction
was authorized and admitted, and its fee is whatever execution charged.
A rejected transaction was never admitted and charges nothing. One
labelling trap: the signed bench's summary `failed` field is
`offered - committed`, counting admission rejections and execution
failures together. Do not quote that field as an execution-failure
count; derive rejected as `offered - accepted` and execution failures
as `executed - committed`. The counts must reconcile exactly:

```text
offered = rejected + accepted
accepted = executed
executed = committed + failed
finalized = committed   (local engine only, labelled as such)
```

If a report's counts do not reconcile this way, the run is invalid and
its numbers must not be quoted.

## Derived figures

- **Committed TPS** is committed divided by the measured end-to-end
  elapsed time of that local run. It describes this engine, this
  workload profile, this configuration, and this machine. It must always
  be quoted with the profile, the signed/unsigned mode, and the
  configuration, and never as a network or mainnet rate.
- **Stage rates** (sanitize, authorize) are that stage's transaction
  count divided by that stage's measured time, labelled by stage. Stage
  rates do not add up to an end-to-end rate; stages overlap and share
  work in ways a sum does not capture.
- **Latency percentiles** (p50, p95, p99, in microseconds) describe the
  per-transaction latency sample measured in that run. The report labels
  how the sample was measured; read the label before quoting a
  percentile, and quote the measurement method with the number.
  Percentiles from different measurement methods are not comparable.
- **State root** is the deterministic commitment over the final committed
  state. Its purpose is correctness checking: the same workload and seed
  must produce the same root, and parallel execution must produce the
  sequential reference root. A root mismatch invalidates the run
  regardless of speed.

## Reading a result exactly

- A hot-account result and an independent result measure different
  contention regimes. Neither one is "the" throughput of the engine.
- A signed result and an unsigned result measure different pipelines.
  The difference between them is the cost of wire parsing, strict
  signature verification, resolution, and conversion on that workload —
  nothing more general than that.
- Synthetic profiles are not mainnet traffic. The census tool reports
  sampled mainnet statistics separately, labelled by source; do not
  present a synthetic profile as if it were observed traffic, and do not
  blend census observations into a benchmark claim.
- Worker count is part of the result. A multi-worker number quoted
  without its worker count, account count, and profile is incomplete.
- One run is one sample. Machine load and hardware differences move
  numbers; report the machine class with any number shared outside the
  project, and prefer repeated runs with the spread shown over a single
  best run.
- Rejected and failed transactions are part of the workload outcome, not
  noise to be hidden. Quote committed alongside offered, rejected, and
  failed so the success share is visible.

## Methodology: making a result reproducible

A quotable result is a configuration plus a measurement, never a
bare number. Record all of the following with every run shared
outside the immediate working session:

1. **Exact command**, including `--signed` or its absence, profile,
   transaction count, account count, worker count, and seed.
2. **Build**: release or debug, default features or opt-in features
   (the default build is PQ-free), and the source head the binary was
   built from.
3. **Machine**: CPU model, cores visible to the process, RAM, and
   whether the machine was shared or contended during the run.
   Contended numbers describe contention as much as code; label them
   and re-measure on an uncontended machine before quoting externally.
4. **Repetitions and spread**: repeated runs with the median and
   range shown, not a single best run. One run is one sample.
5. **The five numbers**, reconciled exactly (offered, accepted,
   executed, committed, finalized-local), with rejected and failed
   counts visible. A run whose counts do not reconcile is invalid.
6. **State root**, so a reader can confirm the run computed the
   correct result, not merely a fast one. Speed with a wrong root is
   a failed run.
7. **What was excluded from timing** — for the signed bench, workload
   generation and signing — stated next to the figure, every time.

Quote template: “*N* committed TPS, signed bench, *T* transactions,
*A* accounts, *W* workers, seed *S*, release build at head *H*, on
*machine*, median of *R* runs (range *lo–hi*), generation and signing
excluded, root verified.” Anything shorter is incomplete.

## Current recorded figure

The recorded signed bench is **12,596 TPS on a local synthetic
workload** with distinct senders. It is authorization-bound: every
unique signer check runs strict Ed25519 verification, and no
verification was weakened to obtain the number. Profile, machine
conditions, and limits: [authorization performance](BENCHMARKS.md).
**100,000 TPS remains an unproven research target** — not a local
result, not a cluster result, and not a claim. The proof rules are
in this document and the
[signed cluster proof path](BENCHMARKS.md); headline status
is on the [status page](STATUS.md) and the limit is registered as
[KI-003](../KNOWN_ISSUES.md#ki-003--100000-tps-is-unproven-local-numbers-are-synthetic).
Benchmark output is quoted with its full command, workload, and
hardware; there is no committed results bundle to quote from.

## What a benchmark does not prove

- It does not prove mainnet throughput, validator performance, or
  behaviour under consensus, networking, or real program execution; none
  of those exist in this subset.
- It does not prove safety. Safety properties are established by the
  test suite and stated in [`docs/SECURITY-MODEL.md`](SECURITY-MODEL.md), never by speed.
- It does not establish any target or guarantee. Numbers are reported as
  measured for the named run, with their configuration, and nothing
  beyond that run is promised.

---

## Related documents

- [Signed cluster proof path](BENCHMARKS.md)
- [Known issues](../KNOWN_ISSUES.md) — KI-003 (100K unproven)
- [Replay cost](BENCHMARKS.md)
- [Authorization performance](BENCHMARKS.md)
- [Status](STATUS.md)
- [Security](SECURITY-MODEL.md)

## Consolidated performance notes

- **Authorization-bound signed bench.** The recorded 12,596 TPS
  figure is local synthetic, distinct senders, and bound by strict
  Ed25519 verification; workload generation and signing are excluded
  from timing. It is not network TPS and not the 100K proof.
- **Replay cost.** Measured local breakdowns show authorization
  dominates replay time; sampled-replay models and cache/precheck
  kill thresholds are arithmetic on measured inputs, not evidence
  of lower-cost verified replay against a reference client.
- **Signed cluster accounting.** Cluster figures use five-number
  accounting per node (offered, accepted, executed, committed,
  finalized-local), slowest-node rate, and identical roots on every
  node. Local cluster runs are smoke/synthetic evidence only.
- **Cost models.** Operator cost, hardware tiers, cost-per-CU, and
  small-operator budgets are models from measured inputs with
  assumptions stated; operator prices are supplied by the operator,
  never invented, and model outputs must not be quoted as
  measurements. CU models that measure different things must not be
  mixed in one comparison.
- **PQ verify rates.** Post-quantum verification throughput figures
  are in-process measurements on the measuring machine for the
  opt-in evaluation code; they support no admission or
  quantum-safety claim.
