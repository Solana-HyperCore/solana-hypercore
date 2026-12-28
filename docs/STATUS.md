<div align="center">

<img src="../assets/brand/logo-mark.svg" alt="Solana Hypercore" width="72">

</div>

# Status

**The single status page for Solana Hypercore: what is proven, what is
partial, and what is not proven — in one place.**

> [!IMPORTANT]
> Hypercore is **not** production-ready, **not** running on mainnet,
> and does **not** handle real funds. Devnet join, voting, and block
> production are **not proven**. Any statement elsewhere in this
> repository that appears to claim more than this page should be read
> against this page, the [final-product checklist](STATUS.md),
> and [known issues](../KNOWN_ISSUES.md) — and reported as a
> documentation defect if it still disagrees.

**Related:** [Documentation index](README.md) ·
[Known issues](../KNOWN_ISSUES.md) ·
[Final-product checklist](STATUS.md) ·
[Devnet-ready checklist](STATUS.md)

---

## Snapshot

| Item | Value |
|---|---|
| Snapshot head | `413f331` |
| Test suite (recorded snapshot) | **3,775 passed / 0 failed / 11 ignored** local gate 2026-12-28; rerun `make test` before quoting |
| Operating stage | Local execution, replay, and observer dry-run only |
| Devnet join / vote / block production | **Not proven** |
| Mainnet operation | **Not claimed; refused in code** (`mainnet-beta` is rejected by config validation) |
| Bug bounty | **Not live** — see the root security policy; do not send any deposit |
| Version | `0.1.0` pre-release marker (see [Release](RELEASE.md)) |

This page is a dated snapshot, not a live feed. Test counts and
coverage figures move as work lands; rerun
`make test` (`cargo test --workspace --locked`) for the current count before quoting any number from
this page. GitHub CI green is pending placement of the prepared
cargo-native workflow via the web UI plus an observed green run
([KI-010](../KNOWN_ISSUES.md#ki-010--ci-systemd-verify-step-has-no-install-step));
local results are quoted as local, never as CI results. The rules
for what may be called proven are stated here: a rerunnable command,
a test that fails when the claim is false, and a measured result
with its scope named. Unknown is not safe, and unverified is never
"done".

## Proven, within the stated scope

- **Deterministic local execution core.** Signed wire transactions are
  sanitized, strictly authorized (Ed25519 `verify_strict`), resolved,
  scheduled, executed, and committed in a fixed order; parallel
  execution must reproduce the sequential state root. See
  [Architecture](ARCHITECTURE.md).
- **sBPF subset in the replay path**, including CPI/PDA handling
  within the implemented subset. This is a subset, not canonical
  program-execution parity: syscall coverage, compute-unit parity,
  and long-tail program behaviour remain partial (see below).
- **Differential replay on saved real samples**, counted exactly —
  covered, matched, diverged, and uncovered are separate numbers and
  are never collapsed (table below).
- **Fail-closed validator surface.** Validator mode, cluster join,
  voting, and leader production are refused by name with their
  blockers printed; the observer dry-run and one-command local
  pipeline report every live capability as blocked. See the
  [validator runbook](VALIDATOR-RUNBOOK.md).
- **Adversarial coverage of untrusted input** (wire, ELF, files,
  receipts): malformed, oversized, duplicate, and tampered inputs are
  tested with a deterministic mutation corpus. This is self-testing,
  not an independent audit. See [Security](SECURITY-MODEL.md) and the
  [security model](SECURITY-MODEL.md).

## Replay coverage on saved samples

Coverage is measured on fixed saved samples, never re-sampled to
improve the numbers. "Covered" means Hypercore can execute the
transaction; "matched" means the result was actually compared against
the recorded outcome. Covered-but-not-compared is **not** matched.

| Sample | Total | Covered | Matched | Diverged | Uncovered |
|---|---:|---:|---:|---:|---:|
| Devnet, 9 saved bundles | 289 | 30 | 2 | 0 | 259 |
| Mainnet, recorded aggregate | 276 | 6 | 6 | 0 | 270 |

How to read this honestly:

- Of the 30 covered Devnet transactions, only 2 were compared against
  the recorded outcome (both matched, 0 diverged). The rest ran after
  an uncovered transaction against incomplete state and are
  covered-not-compared.
- The main limitation is **historical pre-state**: the exact account
  state before those historical transactions is not available from
  public RPC, so most saved transactions cannot yet be replayed
  against a trustworthy starting state. This is a data-availability
  limit of the saved samples, counted openly — not hidden inside a
  percentage.
- A **fresh sample** captured with its pre-state produced the first
  real matched transaction through the program-fetch/pre-state path,
  which is the direction coverage grows: fresh captures with complete
  pre-state, not reinterpretation of the historical samples. Exact
  fresh-sample accounting, reported beside — never blended into —
  the 30/289 saved-sample count above: **slot 536787966, 11
  transactions, compared 1, matched 1, diverged 0, flipped 4**
  (flipped transactions after uncovered ones are not compared and
  carry no post-state claim).
- None of this is Devnet participation, bank-hash parity, or
  equivalence with Agave or Firedancer. Matching a sample proves
  matching that sample.

Per-transaction accounting rules: [block bundles](ARCHITECTURE.md) and
the [must-match ledger](STATUS.md). Coverage limits and
what unblocks them: [KI-004](../KNOWN_ISSUES.md#ki-004--real-block-replay-coverage-is-a-small-covered-subset)
and [KI-005](../KNOWN_ISSUES.md#ki-005--exact-historical-pre-state-is-unavailable-from-public-rpc).

## Performance, labelled exactly

- Recorded signed bench: **12,596 TPS, local synthetic workload**,
  distinct senders, authorization-bound (every unique signer check is
  a strict Ed25519 verification). Workload generation and signing are
  excluded from timing. See [Benchmarks](BENCHMARKS.md) for what is
  timed and [authorization performance](BENCHMARKS.md) for the profile.
- **100,000 TPS is a research target, not a result.** It is not
  proven locally, not proven on a cluster, and not claimed. The proof
  that would count — multi-machine signed cluster, sustained rate,
  identical roots on every node, validator-class hardware, published
  workload and duration — is specified in the
  [signed cluster proof path](BENCHMARKS.md) and
  [Benchmarks](BENCHMARKS.md).
- Unsigned bench figures exclude authorization and must never be
  quoted as signed, network, or mainnet throughput. Five-number
  accounting (offered, accepted, executed, committed, finalized-local)
  applies to every report; see [Benchmarks](BENCHMARKS.md).

## Not proven — the gates that remain

Each item below is **gated**: pending the named evidence, never to be
quoted as done. Detail and per-item evidence live in the
[final-product checklist](STATUS.md) and
[known issues](../KNOWN_ISSUES.md); this section is the summary, not a
second ledger.

- **Devnet participation.** Joining Devnet, voting, and producing
  accepted blocks as leader are not proven. Networking and consensus
  exist as local models and compatibility maps, not as a live peer.
  Gates: [Devnet-ready checklist](STATUS.md),
  [canonical networking](ARCHITECTURE.md),
  [consensus model](ARCHITECTURE.md).
- **BLS certificate verification.** No BLS library is integrated;
  verification is fail-closed and a threshold-met certificate is still
  blocked, never accepted. The dependency decision and its criteria
  are recorded in the
  [BLS dependency decision](SECURITY-MODEL.md).
- **Leader-schedule derivation (ChaCha).** The exact
  ChaCha/WeightedIndex draw stream needs a dependency decision
  (`rand` / `rand_chacha` are not in the tree) plus a reference epoch
  schedule to differential-test against. Hand-rolling ChaCha would
  break the no-custom-crypto rule and will not be done.
- **Full sBPF / canonical parity.** Complete syscall surface,
  compute-unit parity, rent/sysvar/compute-budget semantics, and
  long-run identical roots against a reference client on real blocks
  at scale remain partial or gated.
- **100K TPS** (above) and measured small-operator economics.
- **Independent security audit and continuous fuzzing.** Internal
  audits and self-review exist; no independent external audit has
  been completed. The bug bounty program is **not live** until its
  activation checklist is complete and announced by the owner.
- **Post-quantum admission.** PQ code is opt-in evaluation only,
  never accepted for admission, and no quantum-safety claim is made.
  See the [PQ study](SECURITY-MODEL.md).

## How status is maintained

- This page carries the headline claims. Other documents describe
  their subsystem and link here for status instead of restating
  numbers that then drift apart.
- The [final-product checklist](STATUS.md) is the
  detailed proven/partial/gated ledger with evidence links.
- [Known issues](../KNOWN_ISSUES.md) carries concrete defects and
  limitations.
- Dated snapshots in older documents are historical records of their
  date; where they conflict with this page, this page and the
  checklist govern.

## Activation gates (consolidated)

The former final-product and Devnet-ready checklists are consolidated
here. Nothing below is proven until its named evidence exists.

- **Level A — Devnet observer:** continuous read-only following with
  measured lag, fork/skip handling, and restart/resync evidence on
  real Devnet traffic.
- **Level B — Devnet validator:** join, gossip/Turbine/repair as a
  live peer, vote, and produce blocks accepted by the cluster, on
  validator-class hardware with real UDP networking. Not proven.
- **Level C — Production / mainnet:** Level B plus independent
  external audit, continuous fuzzing, release/upgrade/rollback
  operations, and sustained identical roots against a reference
  client at scale. Not claimed; mainnet is refused in code.
- **Level D — Protocol change:** any capacity or PQ-admission change
  is a Solana SIMD governance matter with ecosystem review and
  validator adoption, never a unilateral Hypercore switch.
- **Performance gate:** 100,000 TPS requires a multi-machine signed
  cluster, sustained rate, identical roots, validator-class
  hardware, and a published workload/duration. The recorded
  12,596 TPS is local synthetic only.
- **Comparison gate:** beating Agave or Firedancer requires the same
  workload, same hardware class, same feature set, denominator
  shown, and proof anyone can rerun. No such claim is made.
- **Uniqueness, stated falsifiably:** the claim is the combination —
  evidence-first status, must-match replay accounting, fail-closed
  validator surface, small-operator contribution accounting, and PQ
  evaluation — each with a kill criterion. Grant or proposal drafts
  are not product evidence and are not kept in this repository.
