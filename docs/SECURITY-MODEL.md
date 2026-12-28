<div align="center">

<img src="../assets/brand/logo-mark.svg" alt="Solana Hypercore" width="72">

</div>

# Security model

**What Hypercore protects, from whom, by which invariants — and what
it deliberately does not claim.**

> [!IMPORTANT]
> This is the concise model. The detailed record of checks,
> adversarial coverage, and non-claims is [Security](SECURITY-MODEL.md);
> vulnerability reporting and the (not yet live) bug bounty are in the
> [root security policy](../SECURITY.md). Current status is on the
> [status page](STATUS.md): not production-ready, not on mainnet, no
> real funds, no independent external audit yet.

**Related:** [Status](STATUS.md) · [Security](SECURITY-MODEL.md) ·
[Architecture](ARCHITECTURE.md) ·
[Security audit pack](SECURITY-MODEL.md) ·
[Supply-chain security](SECURITY-MODEL.md) ·
[Validator runbook](VALIDATOR-RUNBOOK.md)

---

## In simple words

A transaction may move money only after strict signature verification
succeeds. Anything malformed, oversized, duplicated, or tampered is
rejected before execution, charges no fee, and changes no state.
Anything Hypercore cannot yet verify — a BLS certificate, a leader
schedule, a historical account state — is refused or labelled
uncovered, never assumed correct. Unknown is not safe.

Example: an attacker copies a real transfer and changes the amount.
The signature no longer matches the bytes, strict verification fails,
and the changed copy never reaches execution. The fee payer loses
nothing.

## Assets

| Asset | Why it matters |
|---|---|
| Account state and balances | Incorrect execution is incorrect money movement |
| State root | The deterministic commitment every node must reproduce; a root mismatch invalidates a run |
| Authorization integrity | Only the key holder may move funds; malleated or weak signatures must never pass |
| Operator machine | A validator binary must not be a resource-exhaustion or privilege-escalation vector on the host that runs it |
| Validator identity/vote keys | The validator process holds no secret keys; the isolated-signer model in [Keyguard](ARCHITECTURE.md) signs only structured, policy-shaped requests and refuses everything else. Live key custody remains a release gate, not a shipped procedure |
| Build and release artifacts | Operators must be able to verify what they run; see [Release](RELEASE.md) and [supply-chain security](SECURITY-MODEL.md) |

## Adversaries and untrusted input

All input from outside the process is untrusted until checked:
transaction wire bytes, program ELF, fixture/bundle files,
snapshot/journal files, RPC responses and fetched account/program
data, and operator-supplied configuration. The assumed attacker can
craft arbitrary bytes, replay captured transactions, flood duplicates
and hot accounts, tamper with files at rest, and serve malicious or
stale data from an endpoint. The attacker is **not** assumed able to
break Ed25519 or SHA-256, and no custom cryptography is introduced
for them to break: established libraries only, with the disclosed
exception of own-code SHA-256 (FIPS 180-4, test-vector checked) used
for integrity.

## Invariants

1. **Authorization before execution.** Every required signature passes
   strict Ed25519 verification (`verify_strict`: malleated `s + L`,
   small-order/weak keys, and all-zero signatures are rejected)
   before any state change. Rejection before execution charges no
   fee and changes no state.
2. **Bounded before decoded.** Size caps, account-lock caps, and
   index/header consistency are enforced before allocation-heavy
   decoding, so malformed input cannot exhaust memory or CPU by
   declaration.
3. **Determinism.** The same admitted workload and seed produce the
   same state root, and parallel execution reproduces the sequential
   reference root. A mismatch is a correctness failure, never a
   rounding difference.
4. **Fail-closed gates.** Capabilities without proof refuse by name:
   validator mode, cluster join, voting, leader production, and
   `mainnet-beta` are rejected in configuration; BLS certificate
   verification is blocked until an established library is integrated
   under the recorded [dependency decision](SECURITY-MODEL.md);
   unknown hardware, stale health samples, and zero root checks fail
   readiness.
5. **No secrets in config or chat.** Secret-shaped configuration keys
   are a parse refusal. Key material never belongs in the config
   file, the repository, or a support conversation.
6. **Tamper-evidence is labelled as such.** Snapshot/journal
   integrity detects tampering; it does not authenticate the writer
   (no MAC, no signature) and is never presented as authentication.
7. **Coverage is counted, not rounded.** Replay results report
   covered, matched, diverged, and uncovered separately; a
   transaction that could not be compared is never counted as
   matched. See [Status](STATUS.md).
8. **Zero `unsafe` in workspace crates**, enforced by the compiler
   with `#![forbid(unsafe_code)]` in every workspace crate.
   Dependencies contain their own `unsafe`; that is a dependency-risk
   statement, not a workspace claim.

## Trust boundaries

- **Caller-supplied data is trusted only where stated.** Address
  lookup table contents, for example, are caller-supplied in the
  local model and are not fetched or verified on chain; documents
  that rely on them say so.
- **Fetched data is verified against pins.** Program/pre-state caches
  are checked against manifest pins; a partial cache fails rather
  than silently degrading. Absent cache data in CI is an explicit,
  labelled skip of byte verification, never a silent pass.
- **The operator host is trusted, the network is not.** The observer
  service runs unprivileged under systemd (unit text kept inline in
  the validator-runtime tests; no shipped `deploy/` unit) with a
  read-only view of everything except its data directory; no keys,
  stake, or funds may be placed in its config or environment. See
  the [validator runbook](VALIDATOR-RUNBOOK.md) and the example
  config at [validator.toml.example](validator.toml.example).
- **Self-testing is not an audit.** Internal audits, the mutation
  corpus, and the [security audit pack](SECURITY-MODEL.md) are
  preparation and self-review. An independent security audit is a
  gate before any production claim.

## Non-goals and non-claims

- No mainnet safety, production readiness, or handling of real funds.
- No consensus, networking, finality, or liveness property is claimed
  for the current code; "finalized" in local reports means locally
  committed.
- No BLS, ChaCha leader-schedule, or post-quantum admission claim:
  BLS verification is fail-closed, ChaCha derivation awaits a
  dependency decision, and PQ signatures are opt-in evaluation only,
  never accepted for admission. No quantum safety is claimed.
- No equivalence with Agave or Firedancer beyond the shipped
  differential fixtures and saved samples.
- No live key custody: the [Keyguard](ARCHITECTURE.md) isolated-signer
  model is local code with fault-injection tests, not a deployed
  custody system. No procedure in this repository should be read as
  instructions for custodying real validator keys.

## Reporting

Security reports follow the [root security policy](../SECURITY.md).
The bug bounty program described there is **not live** until its
activation checklist is complete and the owner announces launch; do
not send any SOL deposit to anyone claiming to represent it before
then.

## Consolidated security notes

- **Authorization and adversarial coverage.** Signed transactions
  are sanitized and strictly authorized (`verify_strict`); wire,
  ELF, file, and receipt parsers are exercised by a deterministic
  mutation corpus (malformed, oversized, duplicate, tampered
  inputs). That corpus is self-testing, not coverage-guided fuzzing
  and not an independent audit.
- **Dependencies and supply chain.** External crates are
  exact-pinned in `Cargo.lock`; dependency sources, licences, and
  advisories are checked with the cargo-native audit in CI
  (`cargo audit --deny warnings` in the supply-chain job) plus the
  release checks in [Release](RELEASE.md). Workspace crates forbid
  `unsafe`; the one custom-crypto exception and the PQ evaluation
  crates are named in the root security policy. No dependency is
  called audited unless it is.
- **BLS and ChaCha dependency gates.** No BLS12-381 library and no
  ChaCha RNG crate are pinned. Adding either requires an audited
  exact pin, canonical encoding/DST decisions where applicable,
  and differential vectors including invalid cases. Until then BLS
  verification and exact leader-schedule derivation fail closed.
- **Audit history.** Internal/self-review audit lots were run in
  December 2026; the report files have been removed from this
  repository and every Acknowledged finding is registered in
  [Known issues](../KNOWN_ISSUES.md). That is not an independent
  external audit; an external audit remains an activation gate.
