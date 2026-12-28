# Changelog

All notable changes to Solana Hypercore are recorded here.
`hypercore --version` reports the crate version of the binary
you built; release artifacts are published through the reviewed
release procedure in `.github/workflows/release.yml`.

## Versioning policy

Supported versions are listed in `SECURITY.md`. Versions follow
semantic versioning for the CLI surface in `CONTRACT.md`, each
release will be a draft reviewed by the owner with SBOM +
checksums + provenance attestation (`.github/workflows/release.yml`),
and this file will record it under its version heading. Until
then changes are recorded under `Unreleased` and `0.1.0` is the
pre-release version marker.

## Unreleased

- Audit reports removed: `docs/audits/` deleted at the owner's
  direction. Every Acknowledged finding from the December 2026
  internal audit lots is now registered in `KNOWN_ISSUES.md`
  (duplicate reports are known issues: invalid, no reward). No
  independent external audit has happened; it remains an activation
  gate.

- Documentation consolidation: `docs/` reduced to the production set
  (index, architecture, status, security model, validator runbook,
  benchmarks, release, example config).
  Grant/proposal drafts, checklists, research notes, and per-topic
  proof documents were merged into the kept documents where their
  content was still true and then removed; status and limits remain
  governed by `docs/STATUS.md` and `KNOWN_ISSUES.md`.

- Professional README and documentation pass: rewritten `README.md`
  with proof-at-a-glance accounting, a single status page
  (`docs/STATUS.md`), and `KNOWN_ISSUES.md` as the public register of
  known limits (read before reporting). Fresh-sample coverage is
  stated exactly beside the saved-sample count, never blended into
  it: saved Devnet samples 30/289 covered; fresh sample slot
  536787966, 11 transactions, compared 1, matched 1, diverged 0,
  flipped 4.
- Repository cleanup deletions: `bench-results/`, `deploy/` (the
  example config is now `docs/validator.toml.example` and the
  systemd unit text is kept inline in the validator-runtime tests),
  `scripts/`, and the obsolete documents `docs/BENCHMARKS.md`,
  `docs/BENCHMARKS.md`, `docs/STATUS.md`,
  `docs/STATUS.md`, `docs/STATUS.md`,
  `docs/SECURITY-MODEL.md`, and `docs/README.md`.
  Brand assets are canonicalized to the four files in
  `assets/brand/` (`cover.svg`, `logo-mark.svg`, `logo.png`,
  `favicon.png`). Large fixture caches are local-only; their
  manifests are kept in the tree.
- Added `Makefile`: `make check` is the standard gate (fmt, clippy
  `-D warnings`, workspace tests, release build), with `make test`,
  `make doctor`, and `make bench-smoke` alongside.
- CI replacement pending: a cargo-native `ci.yml` is prepared, but
  GitHub CI green is not claimed — the workflow still has to be
  placed via the GitHub web UI and a green run observed. Removing
  `deploy/` and `scripts/` breaks the old workflow steps that
  referenced them until the replacement is placed (KI-010).

- pf24 integration: collateral tests updated to canonical reality
  (pf23 stack frame model, unaligned guest memory, 8-name
  unimplemented-syscall gap with Edwards curve ops implemented,
  pf07 immutable-programdata reserved-bytes acceptance);
  `shc_oracle::program_cache` / `shc_oracle::prestate_cache`
  wired in `lib.rs` (path-includes removed); clippy/fmt clean
  workspace-wide including collateral pf03/pf05/pf10/pf12/pf17/
  pf22/pf23 lints; audit-package bound documented as 256 MiB.
  Cache-push decision: large fetched cache data
  (`fixtures/program-cache/batch-*.cache`,
  `fixtures/program-cache-mainnet/accounts/*.bin`,
  `fixtures/fresh-sample/*.cache`) is not pushed to GitHub;
  manifests, fetch/capture scripts and small fixtures are, and
  pf01/pf02/pf04/pf22 verify manifest pins in CI with explicit
  `CACHE-DATA-ABSENT` skips for byte verification (partial cache
  fails). See KI-010 in `KNOWN_ISSUES.md`. CI link Bus error fixed via
  `[profile.test] debug = 0` + strip in workspace `Cargo.toml`
  (test binary 126.8 MB -> 3.0 MB measured; assertions kept).

- Wire fixture state roots re-pinned after the audit-lot
  remediation changed wire-pipeline execution semantics; all
  nine differential bundles match with zero mismatches. Devnet
  replay verdicts now use the strict incomplete-state rule:
  covered transactions after an uncovered transaction never
  count as matched (127 total, 18 covered, 0 matched,
  0 diverged, 109 uncovered).

- Audit lot 4 track E fixes: CI cache no longer carries extracted
  registry sources, advisory DB tree authenticated against the
  reviewed pin, PQ opt-in (default build PQ-free), candidate
  execution sandboxed/bounded, explicit systemd start timeouts,
  sentinel example thresholds, CLI combined budgets/exit codes/
  build identity, docs/README accuracy, release/pin-bump workflow
  skeletons. See the audit fix report for Fixed/Acknowledged per ID.

- Audit lot 3 track E fixes: CI token persistence, upgrade-script
  privilege separation and health-gate validation, advisory-DB
  freshness from the pinned commit date, evidence-gate test-count
  marker, strict CLI positionals and `--version`, PQ-free observer
  deploy procedure, and stale-document corrections.
