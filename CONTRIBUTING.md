# Contributing to Solana Hypercore

Hypercore is an evidence-first Solana validator: deterministic
execution, verified replay, and measurable performance, with every
claim labelled proven, partial, or gated. Contributions are held to
the same standard the project holds itself to.

> [!IMPORTANT]
> Read [docs/STATUS.md](docs/STATUS.md) first. Hypercore is not
> production-ready, not on mainnet, and does not handle real funds.
> Devnet join, voting, and block production are not proven, and the
> bug bounty program in [SECURITY.md](SECURITY.md) is **not live** —
> do not send any deposit. Contribution access follows the
> public-release gate; until then this document is the standard a
> change must meet, whoever makes it.

## The evidence rules

1. **Every behaviour change ships with tests**, including failure
   paths. A change without a test that fails when the behaviour is
   wrong is not finished.
2. **Untrusted-input surfaces ship with adversarial coverage.**
   Wire bytes, ELF, files, network frames, and receipts are assumed
   hostile: malformed, oversized, duplicate, and tampered inputs must
   be rejected deterministically, with bounds enforced before
   decoding.
3. **Performance changes ship with a reproducible command and a
   measured result** — workload, configuration, machine, and label
   (synthetic local / model / real sample) named. Negative results
   are published, not deleted. Benchmark quoting rules are in
   [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
4. **Claims name their evidence and their limits.** Unverified means
   gated, never done. Status claims consolidate in
   [docs/STATUS.md](docs/STATUS.md); defects and limitations go in
   [KNOWN_ISSUES.md](KNOWN_ISSUES.md); the detailed ledger is
   [docs/STATUS.md](docs/STATUS.md).
   Do not restate status numbers in subsystem documents where they
   will drift — link to the status page instead.
5. **Run the gate before proposing a change.**
   `make check` must pass clean (formatting, clippy with warnings
   denied, workspace tests, release build), followed by
   `make doctor` and `make bench-smoke`. `make check` does not
   automate an unsafe scan, documentation-link check, supply-chain
   check, or dependency-advisory audit; those remain review items
   (see [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) and
   [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md)), and anything not
   actually checked is gated, never assumed clean.

## Engineering boundaries

- **Own implementation.** Hypercore is not a fork or clone of Agave
  or Firedancer. Those clients are external references and oracles
  only; do not copy their code, consensus, or account-locking
  implementation.
- **No custom cryptography, consensus, or token.** Established
  libraries only. BLS verification and the ChaCha leader-schedule
  draw are blocked on recorded dependency decisions
  ([docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md),
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)) — hand-rolling
  either is prohibited, however small it looks.
- **Zero `unsafe` in workspace crates.** Every crate root carries
  `#![forbid(unsafe_code)]`, which the compiler enforces; adding an
  `allow(unsafe_code)` anywhere is a review blocker.
- **Dependencies are exact-pinned and justified.** A new dependency
  needs a decision record: why, which established library, licence,
  audit status, and what it replaces. Exact pins, registry-only
  sources, and licence state are recorded in
  [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) and
  [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md); every cargo command
  in the `Makefile` that resolves dependencies uses `--locked`.
- **Fail closed.** A capability without proof refuses by name with
  its blockers printed. Unknown hardware, stale samples, missing
  pre-state, and unverifiable certificates fail or are labelled
  uncovered — never silently passed, rounded up, or counted as
  matched.
- **No secrets, ever.** No keys, keypairs, seeds, or credentials in
  code, config, fixtures, issues, or chat. Secret-shaped config keys
  are a parse refusal by design.
- **Post-quantum code stays opt-in evaluation only** and is never
  accepted for admission. The default build is PQ-free and must stay
  that way.

## Documentation changes

- Keep the simple explanation first, then the professional detail.
- Preserve technical truth when consolidating: removing scattered
  status phrasing is welcome, removing a named limit or gap is not.
- Internal links must resolve; check them in review — `make check`
  does not check documentation links.
- Dated snapshots are historical records. Correct them with a dated
  note or supersede them from [docs/STATUS.md](docs/STATUS.md);
  do not silently rewrite history.

## Security reports

Do not open a public issue for a vulnerability. Follow
[SECURITY.md](SECURITY.md). Note again that the bounty program there
is not live until its activation checklist is complete and launch is
announced by the owner.

## Licence

By contributing, you agree that your contribution is licensed under
the **Apache License, Version 2.0**, the licence of this repository.
See [LICENSE](LICENSE) and [NOTICE](NOTICE).
