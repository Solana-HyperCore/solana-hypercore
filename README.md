<div align="center">

<img src="assets/brand/emblem.png" alt="Solana Hypercore" width="220">

# Solana Hypercore

### The Solana validator built for speed with proof.

**Deterministic execution · Verified replay · Zero unsafe Rust · Small-operator participation**

[![CI](https://github.com/Solana-HyperCore/solana-Hypercore/actions/workflows/ci.yml/badge.svg)](https://github.com/Solana-HyperCore/solana-Hypercore/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.100.1%20pinned-orange.svg)](rust-toolchain.toml)
[![Tests](https://img.shields.io/badge/tests-3%2C775%20passing-brightgreen.svg)](#engineering-evidence)
[![Bug Bounty](https://img.shields.io/badge/bug%20bounty-LIVE-red.svg)](SECURITY.md)

[Website](https://solanahypercore.com) ·
[Documentation](https://docs.solanahypercore.com) ·
[X · @hypercorefdn](https://x.com/hypercorefdn) ·
[Quickstart](#quickstart) ·
[Architecture](#architecture) ·
[Performance](#performance-engineering) ·
[Security & Bug Bounty](#security--bug-bounty) ·
[Known Issues](KNOWN_ISSUES.md) ·
[contact@solanahypercore.com](mailto:contact@solanahypercore.com)

</div>

---

Solana is strongest when more than one validator implementation checks the
same work. **Hypercore** is an additional, clean-room Solana validator
engineered to reach the same result — same balances, same fees, same state
root — under canonical Solana protocol rules, with every performance claim
backed by a reproducible measurement.

Hypercore is built around three rules:

> **No proof → no performance claim.**
> **No correctness → no release.**
> **No measurement → no optimization.**

## Why Hypercore

|  |  |
|---|---|
| **Deterministic execution** | A strict pipeline — sanitize → authorize → resolve → schedule → execute → commit — where parallel execution is tested to produce exactly the sequential reference outcomes and state root. |
| **Verified replay** | Real-block replay with exact covered / compared / matched / diverged accounting. Every number names its workload, hardware, and scope. |
| **Zero unsafe Rust** | `#![forbid(unsafe_code)]` in every workspace crate, compiler-enforced. Strict Ed25519 verification on every required signature, established libraries only. |
| **Performance engineering** | Conflict-graph scheduling, authorization batching, and cost-per-compute-unit accounting, engineered toward a **100,000 TPS** sustained cluster target. |
| **Small operators** | Replay verifiers, state-diff relays, archive contributors, and watchers let small machines earn credit for proven work — a bigger, more decentralized verification network. |
| **Post-quantum research** | Opt-in ML-DSA and hybrid signature evaluation, measured and labelled, preparing the validator for the post-quantum era. |
| **Security first** | Adversarial testing on every untrusted-input surface, fail-closed behaviour everywhere, and a live bug bounty paying up to **25,000 SOL**. |

## Features

- **Wire formats** — legacy and v0 transaction sanitization with
  address-lookup-table resolution, plus a v1 parser subset, all
  adversarially tested.
- **Authorization** — strict Ed25519 verification (`verify_strict`) on every
  required signature; the fee payer must sign; unauthorized transactions
  charge no fee and change no state.
- **Execution** — compute-budget and priority-fee handling, durable-nonce
  checks, all eight system-program instructions with atomic rollback, and a
  metered sBPF execution subset with CPI.
- **Native programs** — System, compute-budget, memo, Ed25519 precompile,
  loader, and SPL Token / ALT / Stake / Vote covered subsets with
  exact-shape rejection outside each subset.
- **Versioned state** — state diffs with stale-write rejection, atomic
  commit, snapshot plus hash-chained journal persistence with replay
  verification and corruption detection.
- **Differential tooling** — fixture bundles, bounded read-only mainnet
  census, real-block export and replay, and Devnet read/replay.
- **Cluster models** — multi-process cluster harness, shred fragmentation
  and repair models, leader/vote/finality simulation, and canonical-shaped
  gossip/Turbine models.
- **Operator tooling** — one-command validator status, config validation,
  doctor checks, contribution accounting, and autopilot recommendations.

## Architecture

```mermaid
flowchart LR
    TX["Signed transaction<br/>legacy · v0 · v1"] --> SAN["Sanitize<br/>wire rules, caps"]
    SAN --> AUTH["Authorize<br/>strict Ed25519"]
    AUTH --> RES["Resolve<br/>ALT + account access"]
    RES --> SCH["Schedule<br/>conflict graph"]
    SCH --> EXEC["Execute<br/>system program · sBPF"]
    EXEC --> COMMIT["Commit<br/>versioned state diff"]
    COMMIT --> ROOT["State root"]
    COMMIT --> PERSIST["Snapshot + journal<br/>hash-chained, replayable"]

    ORACLE["Differential oracle<br/>fixtures · census · real blocks"] -.->|compare outcomes + roots| ROOT
    SMALL["Small operators<br/>sampled replay · relay · archive"] -.->|verify covered fraction| ROOT
    PQ["PQ signatures<br/>opt-in evaluation"] -.->|authorization study| AUTH
```

Three Rust crates, one workspace, pinned toolchain:

| Crate | Responsibility |
|---|---|
| [`shc-core`](crates/shc-core) | Deterministic core: wire sanitization, authorization, scheduler, versioned state, execution, sBPF, persistence, cluster and consensus models, small-operator accounting. |
| [`shc-oracle`](crates/shc-oracle) | Differential fixture bundles, bounded mainnet census, real-block export/replay, Devnet read/replay, post-quantum cost study. |
| [`shc-cli`](crates/shc-cli) | The `hypercore` command-line entry point: benchmarks, differential runs, persistence checks, operator status, validator tooling, studies. |

Full design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) ·
[docs.solanahypercore.com](https://docs.solanahypercore.com)

## Performance engineering

Hypercore is engineered toward **100,000 TPS sustained** — a multi-machine
cluster proof with identical state roots on every node and zero
missing/duplicate transactions. That is the acceptance target, and progress
toward it is measured in the open:

| Measurement | Result | Scope |
|---|---:|---|
| Signed bench, single node | **12,596 TPS** | Local synthetic workload, distinct senders, strict Ed25519 verification on every transaction |
| Signed cluster, slowest node | **13,520 TPS** | 4 nodes × 1,000,000 signed transfers, identical state roots, 74-second local run |
| Scheduler vs greedy baseline | **+23.9%** independent · **+7.3%** mixed · **−2.0%** hot-account | 20,000 transactions, roots matched — negative results published, not hidden |
| Acceptance target | **100,000 TPS** | Sustained, multi-machine, identical roots — the engineering goal |

TPS is always reported with five-number accounting — **offered, accepted,
executed, committed, rooted** — never collapsed into one headline number.
Methodology and quoting rules: [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

## Engineering evidence

| Evidence | Result |
|---|---|
| Test suite | **3,775 passed / 0 failed / 11 ignored** — reproduce with `make test` |
| Static gates | `fmt` + `clippy -D warnings` clean in CI, zero `unsafe` in workspace crates |
| Differential fixtures | **9 / 9 bundles matched** |
| Real-block replay | Exact covered/compared/matched/diverged accounting on Devnet and mainnet samples — see [Status](docs/STATUS.md) |
| Small-operator accounting | Copied, fake, or unassigned receipts earn **zero credit**; honest receipts credited proportionally |

Every claim in this repository carries a reproducible command, a measured
result with workload and hardware named, and a status label. The full
ledger is [`docs/STATUS.md`](docs/STATUS.md).

## Quickstart

Requirements: Rust via `rustup` — the pinned toolchain in
[`rust-toolchain.toml`](rust-toolchain.toml) installs on first use.

```sh
git clone https://github.com/Solana-HyperCore/solana-Hypercore.git
cd solana-Hypercore

# Build the hypercore CLI
cargo build --release --locked -p shc-cli

# Sanity check
./target/release/hypercore doctor
./target/release/hypercore --version
./target/release/hypercore --help
```

### Run the checks

```sh
make check   # fmt + clippy -D warnings + workspace tests + release build
```

### Benchmarks and differential checks

```sh
# Signed bench — real wire bytes, real Ed25519 verification
./target/release/hypercore bench --signed --txs 100000 --accounts 100000 --workers 4 --seed 1

# Signed cluster smoke — 4 nodes, identical state roots
./target/release/hypercore bench --signed-cluster --nodes 4 --txs 10000

# Differential fixtures and scheduler comparison
./target/release/hypercore differential fixtures/*.bundle
./target/release/hypercore compare-schedulers
```

### Validator operator

```sh
# Start from the example configuration
cp docs/validator.toml.example validator.toml

./target/release/hypercore validator config check --config validator.toml
./target/release/hypercore validator doctor --config validator.toml
./target/release/hypercore validator pipeline-local --config validator.toml
```

Operator guide: [`docs/VALIDATOR-RUNBOOK.md`](docs/VALIDATOR-RUNBOOK.md) ·
[docs.solanahypercore.com](https://docs.solanahypercore.com)

## Security & bug bounty

Security is a precondition for running a validator, not a feature.
Hypercore uses established signature cryptography only, bounds untrusted
input before decoding, fails closed on anything unimplemented, and
adversarially tests every untrusted-input surface. The full model is in
[`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md).

### 🛡️ Bug bounty — LIVE

We pay serious rewards for serious, reproducible findings. Reports are
filed through **GitHub Security (Private Vulnerability Reporting)**, each
report requires an exact **1 SOL** refundable triage deposit with the
deposit transaction hash in the report and a full running proof of
concept. Reward and refund are paid only to the deposit-sending address.

**Why exactly 1 SOL?** We build on Solana because we believe in it, and Hypercore exists to make it faster, stronger, and more secure. The refundable deposit stops AI slop, spam, and low-effort reports from consuming triage time, so review goes to genuine findings. Exactly 1 SOL is meaningful enough to deter slop, accessible to genuine researchers, and simple to verify on-chain. Valid findings and valid duplicates are refunded in full; only invalid reports forfeit.

| Severity | Reward (SOL) | Approx. USD at ATH |
|---|---:|---:|
| **Critical** | **2,500 – 25,000** | ≈ $736k – $7.36M |
| **High** | **1,000 – 2,500** | ≈ $294k – $736k |
| **Medium** | **100 – 1,000** | ≈ $29k – $294k |
| **Low** | **50 – 100** | ≈ $14.7k – $29.4k |
| **Info** | **Up to 50** | ≈ up to $14.7k |

USD values are shown at the SOL all-time high of $294.33 (January 2025)
only, as a historical reference; the SOL price fluctuates, so no
current-price USD figure is published. SOL amounts are authoritative.
**Rewards are not guaranteed.** The Hypercore team reviews the demonstrated impact of each valid finding and decides its severity classification, reward type, and final amount, which may be within or below the published band for that severity. The deposit refund rules for valid findings and valid duplicates are unchanged.

**Reward vesting:** 25% of any reward is unlocked and paid immediately. The remaining 75% is locked for 12 months from the reward date and released after that lock period. The triage deposit is not subject to vesting: valid findings and valid duplicates receive the full 1 SOL deposit refund immediately after the final decision. Permissionless findings pay at the top of the band. Before
researching, read [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) — a duplicate of a
known issue is invalid and earns no reward. Full terms:
[`SECURITY.md`](SECURITY.md).

## Small operators

A full validator processes everything, on time, and votes — that takes
serious hardware. But verification scales further when small machines share
the work: re-executing a sampled fraction of the stream, relaying state
diffs, storing a shard of history, or watching state roots. Twenty 2-core
machines each verifying a 5% sample cover the whole stream once; sixty
cover it three times.

Contribution credit is earned only by **proven** work — self-reported,
copied, fake, or unassigned receipts earn zero. Role boundaries are exact
and enforced in code: small contributors strengthen verification, and are
never presented as consensus validators. Design:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Status

Hypercore is in active production engineering. The execution engine,
verified replay, differential tooling, and operator systems above are built
and measured locally; cluster activation proceeds through the published
gates in [`docs/STATUS.md`](docs/STATUS.md) — canonical networking and
consensus compatibility, full sBPF parity, external-oracle replay at scale,
the 100,000 TPS sustained cluster proof, and independent security audit.
Devnet join, voting, and leader block production are tracked as activation
gates, and mainnet operation follows them. Every known limit is registered
in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) with its status and what unblocks
it — the same register bug-bounty hunters read first.

## Documentation

| Resource | Contents |
|---|---|
| [solanahypercore.com](https://solanahypercore.com) | Official website |
| [docs.solanahypercore.com](https://docs.solanahypercore.com) | Detailed documentation |
| [x.com/hypercorefdn](https://x.com/hypercorefdn) | Official X account |
| [`docs/README.md`](docs/README.md) | Documentation index |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Architecture and design |
| [`docs/STATUS.md`](docs/STATUS.md) | Status ledger and activation gates |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Benchmark methodology and quoting rules |
| [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) | Threat model and security boundaries |
| [`docs/VALIDATOR-RUNBOOK.md`](docs/VALIDATOR-RUNBOOK.md) | Validator operator runbook |
| [`docs/RELEASE.md`](docs/RELEASE.md) | Release procedure |
| [`SECURITY.md`](SECURITY.md) | Security policy and live bug bounty |
| [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) | Known-issues register |
| [`CONTRACT.md`](CONTRACT.md) | Interface and behaviour contract |
| [`CHANGELOG.md`](CHANGELOG.md) | Notable changes |

## Repository structure

```text
solana-Hypercore/
├── assets/brand/            # official brand files
├── crates/
│   ├── shc-core/            # deterministic core
│   ├── shc-oracle/          # differential, census, real-block, PQ study
│   └── shc-cli/             # `hypercore` binary
├── docs/                    # architecture, status, benchmarks, runbook, release
├── fixtures/                # differential bundles and samples
├── SECURITY.md              # security policy + live bug bounty
├── KNOWN_ISSUES.md          # known-issues register
├── Makefile                 # make check / test / doctor / bench-smoke
├── rust-toolchain.toml      # pinned Rust toolchain
├── LICENSE                  # Apache License 2.0
└── NOTICE                   # attribution
```

## Contributing

Hypercore is developed evidence-first, and every contribution is held to
the same standard:

1. Read [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) first.
2. Every behaviour change ships with tests, including failure paths.
3. Untrusted-input surfaces ship with adversarial coverage.
4. Performance changes ship with a reproducible command and a measured
   result — including when the result is negative.
5. Run `make check` before proposing a change; it must pass clean.

Security findings are never public issues or pull requests — follow
[`SECURITY.md`](SECURITY.md).

## License

Licensed under the **Apache License, Version 2.0**. See
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

Copyright 2026 Hypercore Foundation.

---

<div align="center">

**Solana Hypercore** — the Solana validator built for speed with proof.

[solanahypercore.com](https://solanahypercore.com) ·
[docs.solanahypercore.com](https://docs.solanahypercore.com) ·
[Bug Bounty](SECURITY.md) ·
[Known Issues](KNOWN_ISSUES.md) ·
[X · @hypercorefdn](https://x.com/hypercorefdn) ·
[contact@solanahypercore.com](mailto:contact@solanahypercore.com)

</div>
