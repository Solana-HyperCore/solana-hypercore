<div align="center">

<img src="../assets/brand/logo-mark.svg" alt="Solana Hypercore" width="72">

</div>

# Solana Hypercore — Documentation

**An evidence-first Solana validator — every claim labelled proven,
partial, or gated.**

> [!IMPORTANT]
> Hypercore is **not** production-ready, **not** running on mainnet,
> and does **not** handle real funds. Devnet join, voting, and block
> production are **not proven**. Headline status lives on one page:
> [Status](STATUS.md). Concrete defects are in
> [Known issues](../KNOWN_ISSUES.md).

## Documents

| Document | What it covers |
|---|---|
| [Status](STATUS.md) | Single proven / partial / not-proven page, replay coverage, performance labels, activation gates |
| [Architecture](ARCHITECTURE.md) | Crates, wire subsets, pipeline, scheduler, persistence, protocol-subset notes |
| [Security model](SECURITY-MODEL.md) | Assets, adversaries, invariants, trust boundaries, dependency gates, non-claims |
| [Validator runbook](VALIDATOR-RUNBOOK.md) | Observer dry-run install, config, doctor procedure, hardware notes |
| [Benchmarks](BENCHMARKS.md) | How to run a benchmark, five-number accounting, quoting rules, cost models |
| [Release](RELEASE.md) | Versioning, release procedure, supply-chain checks, verifying a release |
| [validator.toml.example](validator.toml.example) | Example operator config (refuses to run unchanged by design) |

Root documents: [Project README](../README.md) ·
[Known issues](../KNOWN_ISSUES.md) ·
[Security policy](../SECURITY.md) ·
[Contributing](../CONTRIBUTING.md) ·
[Changelog](../CHANGELOG.md)

Internal audit lots were run in December 2026; the report files have
been removed and every Acknowledged finding is registered in
[Known issues](../KNOWN_ISSUES.md). That is internal/self-review, not an
independent external audit.

## Status labels

| Label | Meaning |
|---|---|
| **Proven** | A rerunnable command, test, or measurement proves the stated scope — and only that scope. |
| **Partial** | Part is implemented or measured; named gaps remain. Quote both together. |
| **Gated** | Pending named verification evidence. Never quote as done. Unknown is not safe. |
