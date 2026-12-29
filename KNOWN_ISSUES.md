<div align="center">

<img src="assets/brand/logo-mark.svg" alt="Solana Hypercore" width="72">

</div>

# Known issues — read before reporting

**Everything on this page is already known, already tracked, and already
labelled with its exact limit. A report that duplicates an item here is a
known issue: invalid, no reward, with deposit handling exactly as written
in [SECURITY.md](SECURITY.md).**

Hypercore is a Solana validator in active production engineering. It has
**not** joined Devnet or any cluster, cast no vote, and produced no leader
block. It is **not** production-ready, **not** mainnet-supported, and does
not handle real funds. The gaps below are the reason those statements are
true. They are published so researchers spend their time on findings that
are actually new.

> [!IMPORTANT]
> **The bug bounty program is LIVE.** Deposit address, exact 1 SOL
> deposit, mandatory transaction hash, and reward bands are in
> [SECURITY.md](SECURITY.md). Duplicates of entries on this page are
> invalid and earn no reward. See KI-013 to KI-015.

**Related:** [README](README.md) · [Security policy and bug bounty](SECURITY.md) ·
[Final-product checklist](docs/STATUS.md) ·
[Devnet activation gates](docs/STATUS.md) ·
[Status](docs/STATUS.md)

---

## How to use this page

1. **Search this page first.** If your finding matches an entry below —
   same root cause, same stated limit — it is a known issue. Do not submit
   it as a bounty report: it is invalid and earns no reward, and the
   deposit outcome follows [SECURITY.md](SECURITY.md) (publicly known
   reports are invalid findings there).
2. **Worse than stated is new.** If you can prove impact *beyond* what an
   entry states — for example a fail-closed path that actually accepts,
   fabricates a value, or authorizes something it must refuse — that is a
   new finding, not a duplicate. Report it with a full running proof of
   concept as [SECURITY.md](SECURITY.md) requires.
3. **Severity here is not bounty severity.** The severity/impact field
   below describes the known gap's effect on release readiness. Bounty
   severity is determined by demonstrated impact under
   [SECURITY.md](SECURITY.md), and only once the program is live.
4. **Numbers are snapshots.** Test counts, coverage counts, and benchmark
   figures name their scope and must be rerun before quoting. A number
   moving after a rerun is expected behaviour, not a finding.

## Index

| ID | Issue | Class |
|---|---|---|
| [KI-001](#ki-001--devnet-join-vote-and-leader-block-production-are-not-proven) | Devnet join, vote, and leader block production are not proven | Release blocker |
| [KI-002](#ki-002--mainnet-is-not-supported) | Mainnet is not supported | Release blocker |
| [KI-003](#ki-003--100000-tps-is-unproven-local-numbers-are-synthetic) | 100,000 TPS is unproven; local numbers are synthetic | Release blocker |
| [KI-004](#ki-004--real-block-replay-coverage-is-a-small-covered-subset) | Real-block replay coverage is a small covered subset | Major gap |
| [KI-005](#ki-005--exact-historical-pre-state-is-unavailable-from-public-rpc) | Exact historical pre-state is unavailable from public RPC | Major gap |
| [KI-006](#ki-006--bls-verification-has-no-integrated-library-and-fails-closed) | BLS verification has no integrated library and fails closed | Release blocker |
| [KI-007](#ki-007--leader-schedule-chacha-draw-stream-dependency-decision-is-open) | Leader-schedule ChaCha draw-stream dependency decision is open | Major gap |
| [KI-008](#ki-008--eight-crypto-syscalls-are-unimplemented-and-fail-closed) | Eight crypto syscalls are unimplemented and fail closed | Major gap |
| [KI-009](#ki-009--compute-unit-parity-is-not-proven) | Compute-unit parity is not proven | Major gap |
| [KI-010](#ki-010--ci-systemd-verify-step-has-no-install-step) | GitHub CI green pending cargo-native workflow replacement | Process |
| [KI-011](#ki-011--rustsec-advisory-db-pin-expires-around-2026-12-31) | RustSec advisory DB pin expires around 2026-12-31 | Process |
| [KI-012](#ki-012--audit-reports-removed-acknowledged-findings-registered-here-no-external-audit) | Audit reports removed; acknowledged findings registered here; no external audit | Major gap |
| [KI-013](#ki-013--bug-bounty-program-live) | Bug bounty program LIVE | Process |
| [KI-014](#ki-014--high-severity-reward-band-confirmed-by-owner) | High-severity reward band confirmed by owner | Process |
| [KI-015](#ki-015--github-security-reporting-is-the-primary-channel) | GitHub Security reporting is the primary channel | Process |
| [KI-016](#ki-016--post-quantum-code-is-research-mode-and-never-authorizes-admission) | Post-quantum code is research-mode, never authorizes admission | By design |
| [KI-017](#ki-017--small-operator-credit-no-token-no-payout-promise) | Small-operator credit: no token, no payout promise | By design |
| [KI-018](#ki-018--quoted-test-count-is-an-evidence-gate-snapshot) | Quoted test count is a recorded snapshot; rerun before quoting | Process |
| [KI-019](#ki-019--some-wire-rules-are-stricter-than-canonical) | Some wire rules are stricter than canonical | Major gap |
| [KI-020](#ki-020--snapshot-and-journal-integrity-is-tamper-evidence-not-authentication) | Snapshot/journal integrity is tamper-evidence, not authentication | Major gap |
| [KI-021](#ki-021--own-code-sha-256-is-the-one-custom-crypto-exception) | Own-code SHA-256 is the one custom-crypto exception | Known risk |
| [KI-022](#ki-022--large-cache-fixtures-are-not-on-github-cache-data-absent-in-ci) | Large cache fixtures are not on GitHub (`CACHE-DATA-ABSENT` in CI) | Process |
| [KI-023](#ki-023--no-continuous-coverage-guided-fuzzing-yet) | No continuous coverage-guided fuzzing yet | Major gap |
| [KI-024](#ki-024--canonical-v1-transaction-semantics-are-partial) | Canonical v1 transaction semantics are partial | Major gap |

---

## KI-001 — Devnet join, vote, and leader block production are not proven

- **Severity / impact:** Release blocker. Hypercore has contacted no peer,
  joined no cluster, cast no vote, and produced no leader block. Peer
  networking (gossip/Turbine/repair over QUIC/UDP), BLS consensus, and
  validator-class hardware operation are unproven. The current environment
  blocks UDP peer traffic and the available hardware is small (shared
  4-vCPU class), so join/vote/block cannot be proven here.
- **Status:** Gated — pending evidence. Validator CLI commands refuse
  validator mode, mainnet, join, voting, and leader production by name;
  `validator_ready`, `joined_cluster`, and `casts_votes` are always false.
  Local canonical-shaped networking/consensus models and read-only Devnet
  RPC replay exist; neither is cluster participation.
- **Workaround:** Use the observer dry-run and local pipeline commands in
  the [README quickstart](README.md#quickstart), and read-only Devnet
  replay. Do not run Hypercore as a Devnet or mainnet validator.
- **What unblocks it:** Level A peer observation and Level B criteria in
  [docs/STATUS.md](docs/STATUS.md): UDP
  egress, validator-class hardware, private mixed-client cluster proof
  with reference clients accepting Hypercore votes/blocks, and explicit
  owner approval to join and hold Devnet keys/funds.

## KI-002 — Mainnet is not supported

- **Severity / impact:** Release blocker. There is no supported mainnet
  mode, no real-funds handling, and no production-readiness claim.
  `cluster = "mainnet-beta"` is refused by config validation in every
  mode.
- **Status:** Gated. Mainnet operation requires every final-product gate,
  an independent external audit, and explicit owner approval.
- **Workaround:** None, and none should be attempted. Local execution,
  synthetic benchmarks, and read-only block export/replay are the
  supported surfaces.
- **What unblocks it:** Level C of
  [docs/STATUS.md](docs/STATUS.md) and
  every item in [docs/STATUS.md](docs/STATUS.md)
  proven with its named evidence.

## KI-003 — 100,000 TPS is unproven; local numbers are synthetic

- **Severity / impact:** Release blocker for the performance claim. The
  100,000 TPS minimum is an acceptance target, not a result. The recorded
  signed bench is **12,596 TPS, local synthetic** (distinct senders,
  authorization-bound; see [docs/BENCHMARKS.md](docs/BENCHMARKS.md)), and the
  signed-cluster slowest node measured 13,520 TPS over a 74-second local
  synthetic run. Neither is network, Devnet, mainnet, or 100K proof, and
  Hypercore does not claim to beat Agave or Firedancer.
- **Status:** Gated — pending evidence. Authorization (strict Ed25519
  verification) is the measured bottleneck.
- **Workaround:** Quote local numbers only with workload, hardware, and
  scope attached, per [docs/BENCHMARKS.md](docs/BENCHMARKS.md). Cluster
  speed is always the slowest node's speed; node rates are never added.
- **What unblocks it:** A sustained private-cluster run at ≥100,000
  committed TPS on validator-class hardware (4+ machines), identical
  state roots on every node, zero missing/duplicate transactions, with
  workload and duration published.

## KI-004 — Real-block replay coverage is a small covered subset

- **Severity / impact:** Major gap. Saved-sample replay covers a minority
  of real transactions, so equivalence with a reference client at scale is
  not proven. Exact accounting: Devnet saved samples covered **30/289**
  (19/127 + 8/35 + 3/127; compared 2, matched 2, diverged 0, uncovered
  259); mainnet saved block covered **6/276** (matched 6, diverged 0,
  uncovered 270). The 2 Token-covered Devnet transactions are
  covered-after-uncovered and are not matched. Quoting "30 covered" or
  "6/6" without the uncovered count is a known misquote, not a finding.
- **Status:** Partial — covered subsets proven locally, scale gated.
  Divergence against a reference client is a release blocker; none is
  observed in the compared subset, which is small.
- **Workaround:** Always quote covered / compared / matched / diverged /
  uncovered together. Beside — never blended into — the 30/289 saved-sample
  count, the fresh prospective sample (slot 536787966, exact
  parent-slot snapshot, 11 transactions) produced the first real
  matched transaction under exact pre-state (compared 1, matched 1,
  diverged 0, flipped 4);
  flipped transactions after uncovered ones are not compared and carry no
  post-state claim.
- **What unblocks it:** Broader native-program and sBPF coverage with
  per-program differential tests, exact pre-state (KI-005), and a
  published real-block corpus replayed against a reference client with an
  empty or fully explained divergence log.

## KI-005 — Exact historical pre-state is unavailable from public RPC

- **Severity / impact:** Major gap. Saved Devnet bundles were captured
  without the full touched-account state at the parent slot, and public
  RPC cannot serve that historical state after the fact. With program
  caches landed, **241 transactions** are blocked on
  `missing-prestate` (`refused:no-exact-parent-slot-cache`): fetched state
  is millions of slots newer than the saved blocks, and later state is
  never relabelled as pre-state. Saved-sample replay therefore uses
  synthetic, labelled pre-state and compares status and fee only — no
  post-state root claim.
- **Status:** Partial. Exact-parent capture is proven prospectively: 6
  named accounts at context slot 534045035 (parent slot of block
  534045036), and the fresh sample's (slot 536787966, 11 transactions:
  compared 1, matched 1, diverged 0, flipped 4) first real matched
  transaction under an exact parent-slot snapshot. Full touched-account replay of the saved
  samples remains blocked.
- **Workaround:** Capture pre-state prospectively at the parent slot
  before replaying a block, as the fresh-sample capture does. Do not
  substitute current state for historical pre-state.
- **What unblocks it:** Prospective capture for larger samples (including
  lookup-table contents), or an archival source of exact historical
  account state, followed by post-state balance/ownership/data/root
  comparison.

## KI-006 — BLS verification has no integrated library and fails closed

- **Severity / impact:** Release blocker for consensus compatibility.
  Alpenglow/Votor certificates are BLS aggregate signatures; no BLS12-381
  library is integrated, so no certificate is verified and no finality
  claim is made. Certificate arithmetic runs over unauthenticated
  vote-shaped data as a local model only.
- **Status:** Open dependency decision, fail-closed by construction:
  `bls_gate_status()` is always `BlockedNoEstablishedLibrary`, the
  require-verification entry points never return success, and a verified
  certificate type cannot be constructed. See
  [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).
  Hand-rolling BLS, pairing, or hash-to-curve is forbidden.
- **Workaround:** None. Treat all certificate/finality output as model
  arithmetic, never as verified finality.
- **What unblocks it:** An owner-approved, established, audited BLS
  library pinned to the canonical scheme, integrated behind the existing
  gate criteria with differential tests against reference vectors. A
  report that "BLS is missing" duplicates this entry; a report that a
  certificate is *accepted* without verification would be new and
  critical.

## KI-007 — Leader-schedule ChaCha draw-stream dependency decision is open

- **Severity / impact:** Major gap. Every leader-schedule derivation step
  except the ChaCha draw stream is reproduced (seed, stake ordering,
  weighted-index zone arithmetic); the draw stream itself needs an
  established `rand_chacha` dependency that is not in the tree, and
  hand-rolling ChaCha would break the no-custom-crypto rule. The same seam
  blocks the canonical Turbine stake-weighted shuffle.
- **Status:** Open dependency decision, fail-closed: derivation executes
  only over a caller-supplied draw stream and is never labelled canonical
  (`canonical_exactness_proven: false` while the seam is open).
  Substituting a different RNG or weighted-index variant is explicitly
  refused because it would silently diverge from the canonical schedule.
- **Workaround:** Import a reference leader schedule, or supply the draw
  stream externally for local modelling. Do not treat model output as the
  canonical schedule.
- **What unblocks it:** An owner dependency decision adding the pinned
  established crates, plus differential proof against a reference epoch
  schedule with an exact epoch stake snapshot.

## KI-008 — Eight crypto syscalls are unimplemented and fail closed

- **Severity / impact:** Major gap. Programs calling these canonical
  syscalls cannot execute to completion; they are rejected, never faked.
  The exact list (`UNIMPLEMENTED_CANONICAL_SYSCALLS` in
  `crates/shc-core/src/sbpf.rs`) is:
  `sol_keccak256`, `sol_secp256k1_recover`, `sol_blake3`, `sol_poseidon`,
  `sol_curve_pairing_map`, `sol_alt_bn128_group_op`,
  `sol_alt_bn128_compression`, `sol_big_mod_exp`.
  Each quotes 0 compute cost, rejects with `UnknownSyscall`, and writes
  nothing — no fabricated digest, point, recovery, or fee value.
- **Status:** Known gap, pinned by tests. Edwards curve operations
  (`sol_curve_group_op`, `sol_curve_multiscalar_mul`, curve id 0) are
  implemented; Ristretto under those hashes aborts as an unsupported
  curve id rather than returning a guessed verdict.
- **Workaround:** Programs needing these syscalls are uncovered in replay
  accounting (KI-004); there is no emulation switch, by design.
- **What unblocks it:** Established, audited implementations for each
  primitive (no hand-rolled crypto), canonical compute costs, and
  differential tests per syscall. A report that one of the eight is
  missing duplicates this entry; a report that one returns a fabricated
  success value would be new and critical.

## KI-009 — Compute-unit parity is not proven

- **Severity / impact:** Major gap. Hypercore does not yet charge exactly
  the reference client's compute units on real blocks. In saved-sample
  replay, CU is not recorded and not compared (status and fee only). The
  exact fixed model proven so far is 150 CU per top-level System and
  Compute-Budget instruction in the covered subset; sBPF metering and
  other paths are model-labelled, not canonical parity.
- **Status:** Gated — pending evidence. CU models are never mixed in
  cost accounting; see [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
- **Workaround:** Quote CU figures only with their model named. Do not
  use Hypercore CU numbers for fee or capacity decisions against a real
  cluster.
- **What unblocks it:** Same CU consumed/charged as a reference client on
  real blocks across the covered program set, with per-transaction
  comparison published.

## KI-010 — CI systemd verify step has no install step

- **Severity / impact:** Process. GitHub CI is **not green and not yet
  replaced**. The old workflow's "systemd unit verify" step ran
  `systemd-analyze verify` on units whose `ExecStart` points at
  `/usr/local/bin/hypercore`, with no step installing the just-built
  binary there, so a fresh runner failed with "Command … is not
  executable" (reproduced locally, exit 1). The cleanup has since
  removed `deploy/` and `scripts/` (the example config is now
  `docs/validator.toml.example`; the systemd unit text is kept inline
  in the validator-runtime tests), so any old CI step that referenced
  those paths is broken until the workflow is replaced — a red run
  from those steps is expected, not a new finding.
- **Status:** A new cargo-native `ci.yml` replacement is prepared
  (`make check`: fmt, clippy, workspace tests, and release build
  through cargo, with no `deploy/` or `scripts/` steps). GitHub CI
  green is **pending**: the replacement workflow still has to be
  placed through the GitHub web UI by the owner, and a green run has
  to be observed on GitHub before CI may be called green. Prepared
  is not placed, and placed is not green. Weakening the unit contract
  (for example the `-` ignore-failure prefix) is refused by the unit
  validator and is not an accepted fix.
- **Workaround:** Run `make check` locally (fmt, clippy
  `-D warnings`, workspace tests, release build). Quote local
  results as local, never as CI results.
- **What unblocks it:** The owner placing the prepared cargo-native
  `ci.yml` via the GitHub web UI, followed by an observed green run
  on GitHub. A red CI run from the old systemd-verify or
  deleted-path steps, by itself, duplicates this entry.

## KI-011 — RustSec advisory DB pin expires around 2026-12-31

- **Severity / impact:** Process. The last reviewed RustSec advisory
  DB snapshot was pinned on 2026-12-24 with a 7-day freshness window,
  so that reviewed snapshot goes stale around **2026-12-31**. The
  cleanup removed `scripts/` (including the old pin file and the
  dependency-audit script), so until the cargo-native CI replacement
  is placed (KI-010) there is no automated advisory check running —
  absence of a red job must not be read as "dependencies audited".
- **Status:** Known expiry plus a known automation gap, both tracked
  here. A stale reviewed snapshot is not by itself a vulnerability in
  the locked dependencies, and no advisory result is claimed while
  the check is not running.
- **Workaround:** Review the current advisory DB against `Cargo.lock`
  manually before quoting any dependency-safety statement, and record
  the reviewed snapshot date with the statement.
- **What unblocks it:** The placed cargo-native CI (KI-010) carrying a
  deliberately reviewed, dated advisory snapshot, bumped after review
  — never by editing a date alone. Reports of "advisory snapshot is
  stale / check not running" duplicate this entry; a real advisory
  affecting a locked version would be new.

## KI-012 — Audit reports removed; acknowledged findings registered here; no external audit

- **Severity / impact:** Major gap. Internal/self-review audit lots were
  run in December 2026. At the owner's direction the audit report files
  have been removed from this repository, and every Acknowledged finding
  is registered in the appendix below instead. **No independent external
  audit has happened**, and self-testing is not an audit.
- **Status:** Known. Findings in the acknowledged appendix are publicly
  known and out of scope for the bounty: duplicate reports are invalid,
  no reward.
- **Workaround:** Search the appendix below before reporting; treat every
  "audited" claim as internal-only until an external report exists.
- **What unblocks it:** A named external auditor, a scoped published
  report, and findings fixed and re-tested.

## KI-013 — Bug bounty program LIVE

- **Severity / impact:** Process. The bug bounty program in
  [SECURITY.md](SECURITY.md) is **live**: exact 1 SOL deposit to
  `Apjhv7BLNppYc78tUiXhJqRbJwUMG2WxkMve2KjwEMww`, mandatory deposit
  transaction hash, GitHub Security reporting primary, reward/refund
  only to the deposit-sending address.
- **Status:** LIVE.
- **Workaround:** None needed. Read this page first; duplicates are
  invalid, no reward.
- **What unblocks it:** Nothing; program is live.

## KI-014 — High-severity reward band confirmed by owner

- **Severity / impact:** Process, resolved. Owner confirmed
  2026-12-28: High **1,000–2,500 SOL** (ATH ≈ $294k–$736k).
  Full bands: Info up to 50, Low 50–100, Medium 100–1,000,
  High 1,000–2,500, Critical 2,500–25,000 SOL, approx. USD at ATH in
  [SECURITY.md](SECURITY.md). Reward vesting: 25% paid immediately,
  75% locked for 12 months from the reward date; the deposit refund
  is paid in full immediately after the decision and is not locked.
- **Status:** Confirmed, program live (KI-013).
- **Workaround:** None needed.
- **What unblocks it:** Nothing.

## KI-015 — GitHub Security reporting is the primary channel

- **Severity / impact:** Process. Reports are filed through the
  GitHub Security tab (Private Vulnerability Reporting) of
  `Solana-HyperCore/solana-Hypercore`; security@solanahypercore.com is fallback only.
  Do not open a public issue for a security problem.
- **Status:** Live reporting channel per [SECURITY.md](SECURITY.md).
- **Workaround:** Use the fallback mailbox only if the Security tab
  is unavailable to you.
- **What unblocks it:** Nothing; program is live.

## KI-016 — Post-quantum code is research-mode and never authorizes admission

- **Severity / impact:** By design. ML-DSA-44/65, provisional Falcon-512,
  and hybrid Ed25519+PQ code are an opt-in cost study
  (`--features pq`; the default build links no PQ crates). The libraries
  are unaudited, Falcon/FIPS 206 is not final, and
  `admission_authorized` is always false: PQ signatures never authorize
  transaction admission, canonical admission remains Ed25519, and hybrid
  is not claimed quantum-safe.
- **Status:** Gated. Cost evidence exists; readiness does not.
- **Workaround:** Use `pq-study` for measurement only. Do not describe any
  part of Hypercore as quantum-safe.
- **What unblocks it:** A standards-final scheme, an audited library,
  known-answer vectors in CI, transaction-format fit, and protocol
  adoption through the SIMD process. A report that PQ admission is
  refused duplicates this entry; a report that a PQ signature *is*
  accepted for admission would be new and critical.

## KI-017 — Small-operator credit: no token, no payout promise

- **Severity / impact:** By design. Small-operator contribution accounting
  credits only proven work (self-reported, copied, fake, or unassigned
  receipts earn zero), small contributors are not equal consensus
  validators, and there is no token and no payout promise: earnings exist
  only if a protocol or customer actually pays. Identity cost is still
  gated, so pre-registered Sybil resistance is modelled, not proven.
- **Status:** Partial — accounting model proven locally, identity cost and
  measured operator economics gated. See
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Workaround:** Treat credit as an accounting model, never as income.
- **What unblocks it:** A proven identity-cost mechanism, measured
  operator economics, and an actual payer/protocol basis before any
  earnings statement.

## KI-018 — Quoted test count is an evidence-gate snapshot

- **Severity / impact:** Process. The quoted test result — **3775 passed /
  0 failed / 11 ignored** at head `413f331` — is a recorded snapshot,
  not a permanent property of the tree. The old evidence-gate script
  that machine-checked the quote was removed in the cleanup, so no
  automated drift check runs until the cargo-native CI replacement is
  placed and observed green (KI-010); a stale quote is a documentation
  defect to fix, not a finding. The 11 ignored tests are
  live/benchmark/timing harnesses run explicitly.
- **Status:** Known convention: quoted counts name their head and must
  be rerun before quoting; see [docs/STATUS.md](docs/STATUS.md).
- **Workaround:** Rerun `make test`
  (`cargo test --workspace --locked`) before quoting any test
  count, and quote the fresh result with its scope.
- **What unblocks it:** Nothing to unblock; rerun before quoting. A count
  differing on a later tree duplicates this entry.

## KI-019 — Some wire rules are stricter than canonical

- **Severity / impact:** Major gap. The sanitizer rejects some shapes a
  canonical client may accept, including duplicate account keys,
  fee-payer-first/writable/signer requirements, program-must-be-static,
  zero-instruction rejection, and repeated address-lookup-table
  accounts/indexes. Until reconciled, Hypercore is a stricter subset, not
  yet a fully compatible client.
- **Status:** Partial — rules documented in
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), none yet reconciled.
- **Workaround:** Expect rejection of the documented shapes; do not treat
  a documented stricter rejection as a divergence bug.
- **What unblocks it:** A semantic-differences list driven to zero — each
  rule removed to match canonical behaviour with tests, or written up as
  a protocol proposal. Accepting something canonical rejects, with state
  impact, would be new.

## KI-020 — Snapshot and journal integrity is tamper-evidence, not authentication

- **Severity / impact:** Major gap. Local snapshot + hash-chained journal
  persistence detects corruption and tampering after the fact, but carries
  no MAC, signature, or authentication, and is not a production database
  or validator store (no compaction, concurrent writers, or crash-recovery
  guarantees at validator scale).
- **Status:** Partial — proven locally for the stated scope, production
  store gated.
- **Workaround:** Use snapshot/journal tools for local inspection and
  replay verification only; protect the files with filesystem controls.
- **What unblocks it:** An authenticated, crash-safe store with
  state-growth/compaction measurements and recovery tests, plus
  authenticated snapshot bootstrap before any cluster use.

## KI-021 — Own-code SHA-256 is the one custom-crypto exception

- **Severity / impact:** Known risk. Signature cryptography uses an
  established library with strict verification and there is no custom
  consensus or token, with one disclosed exception: an own-code SHA-256
  (`crates/shc-core/src/hash.rs`, FIPS 180-4, vector-tested, externally
  unaudited) used for integrity hashing.
- **Status:** Known and disclosed in [README.md](README.md) and
  [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).
- **Workaround:** None needed for local use; do not rely on it beyond its
  stated integrity role.
- **What unblocks it:** Replacement with an established audited
  implementation, or external audit coverage of the existing code. A
  report that the exception exists duplicates this entry; a demonstrated
  incorrect digest would be new.

## KI-022 — Large cache fixtures are not on GitHub (`CACHE-DATA-ABSENT` in CI)

- **Severity / impact:** Process. Large fetched cache data (program,
  mainnet-account, and fresh-sample caches) is not pushed to GitHub;
  manifests, fetch/capture tooling beside those manifests, and small
  fixtures are. In CI, the
  affected tests verify manifest pins and print an explicit
  `CACHE-DATA-ABSENT` line for the skipped byte verification — never a
  silent pass — and replay counts depending on cache data are not claimed
  in CI mode. A partial cache fails.
- **Status:** Known, deliberate decision: large fixture caches are
  local-only and their manifests are kept in the tree. CI behaviour
  for absent cache data is part of the pending cargo-native workflow
  replacement (KI-010) and is not claimed green until observed.
- **Workaround:** Refetch the caches with the capture/fetch tooling
  kept beside the fixture manifests (under `fixtures/`) for full
  local byte verification.
- **What unblocks it:** Nothing required; the labelled-skip behaviour is
  the design. A `CACHE-DATA-ABSENT` line in CI duplicates this entry; a
  silent pass without the line would be new.

## KI-023 — No continuous coverage-guided fuzzing yet

- **Severity / impact:** Major gap. Adversarial suites and seeded
  mutation corpora run in the gate, but there is no continuous
  coverage-guided fuzzing campaign (no cargo-fuzz/libFuzzer schedule) for
  the wire parser or sBPF loader/interpreter.
- **Status:** Partial — self adversarial coverage proven locally,
  standing fuzzing gated.
- **Workaround:** Treat parser robustness as tested, not fuzz-proven.
- **What unblocks it:** Fuzz targets run in CI or on a schedule with
  corpus and crash log published, reviewed in the external audit
  (KI-012).

## KI-024 — Canonical v1 transaction semantics are partial

- **Severity / impact:** Major gap. A v1 parser and signed-pipeline subset
  are integrated locally (4,096 B cap, signature/address/instruction caps,
  config mask), but canonical v1 sanitize/authorize/resolve semantics at
  scale are not proven — and v1 is the majority shape in the saved census
  sample, so this gates real-block coverage (KI-004).
- **Status:** Partial — integrated subset, canonical semantics gated. See
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Workaround:** Expect uncovered v1 shapes in replay accounting; do not
  treat a documented v1 subset limit as a new divergence.
- **What unblocks it:** Differential bundles carrying real v1 transactions
  at matching outcomes/roots, with the semantic-differences list
  (KI-019) reconciled for v1.

---

## Acknowledged audit findings — known, do not report as new

Internal/self-review audit lots were run in December 2026. At the owner's direction the audit report files have been removed from this repository; every finding those lots left **Acknowledged** (including acknowledged remainders of partially fixed findings) is registered below instead, so researchers do not spend time rediscovering them. **A report duplicating any entry below is a known issue: invalid, no reward**, with deposit handling per [SECURITY.md](SECURITY.md). Proving impact *beyond* the stated title/severity is new and reportable under the live program. No independent external audit has happened; an external audit remains a production gate (KI-012).

**142 acknowledged findings** (Critical 3, High 35, Medium 79, Low 25), deduplicated across audit lots 2–4; the earlier internal lot is superseded by those lots.

### Acknowledged — Critical

| ID | Acknowledged finding | Status |
|---|---|---|
| D-D-02 | Bond, operator, and work key are not custody-bound | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-01 | Copied canonical root verifies as work | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-01 | Validator cannot join, vote, or produce blocks | Acknowledged — known issue, duplicate invalid/no reward |

### Acknowledged — High

| ID | Acknowledged finding | Status |
|---|---|---|
| A-A-02 | Admission control is fail-open: plain process_batch ignores an installed controller | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-03 | Advisory pin-bump PRs created with GITHUB_TOKEN will not trigger CI | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-01 | Blockhash lifetime enforcement is opt-in and fail-open by default | Acknowledged — known issue, duplicate invalid/no reward |
| B3-53 | Caller-asserted identity/stake/time is the recurring trust root | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-14 | Challenge seed can be ground or withheld; assignment is not a VRF | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-03 | Consensus votes/proposals are unauthenticated; no Tower/Alpenglow certificates | Acknowledged — known issue, duplicate invalid/no reward |
| C-C-08 | CPI program-account binding is presence-only; owner/executable is unverified | Acknowledged — known issue, duplicate invalid/no reward |
| B3-15 | CRDS table: first-come Sybil fill, no eviction, byte-unbounded hard caps | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-04 | Documented install/upgrade flow stages the candidate unreadable by the service user that must preflight it | Acknowledged — known issue, duplicate invalid/no reward |
| B3-03 | First (possibly forged) vote wins; equivocator's first vote stays counted | Acknowledged — known issue, duplicate invalid/no reward |
| B3-30 | First-writer parent/ancestor records are unauthenticated and evictable | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-07 | Gossip peer quotas key on caller-asserted identity; no stake weighting | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-26 | Key isolation has no real external signer; digest signing is an oracle | Acknowledged — known issue, duplicate invalid/no reward |
| B3-10 | Live observer: first snapshot and first schedule are trusted absolutely | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-01 | Live RPC curl subprocess is PATH-resolved and inherits loader/TLS environment in two of three call sites | Acknowledged — known issue, duplicate invalid/no reward |
| E4-05 | Marked "current" test count is already drifted, so the evidence gate is red and README's drift claim is wrong | Acknowledged — known issue, duplicate invalid/no reward |
| C-C-12 | Native programs are classified/shape-validated, not executed | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-04 | Net-runtime Hello identity is claimed, not authenticated | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-02 | No QUIC transport; UDP ingestion is loopback/ephemeral only | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-18 | Persistence hashes are unkeyed; authentication is opt-in | Acknowledged — known issue, duplicate invalid/no reward |
| B3-22 | Plain (unauthenticated) ingest credits completeness, FEC recovery, and repair fulfilment | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-04 | PQ key registry is caller-held, not consensus state | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-06 | PQ libraries are unaudited / provisional; no side-channel review | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-05 | PQ replay protection has no durable store | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-02 | Release workflow: unpinned attestation action, tag/target mismatch, no pre-release gate | Acknowledged — known issue, duplicate invalid/no reward |
| B3-31 | Repair peer registry: unauthenticated endpoint/stake/version, first-come fill | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-12 | Repair serve gate is not bound to signed-request verification | Acknowledged — known issue, duplicate invalid/no reward |
| B3-37 | RPC has no rate limiting; batch + simulate is an amplification path | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-18 | RPC sendTransaction queues without signature verification or preflight | Acknowledged — known issue, duplicate invalid/no reward |
| C-C-04 | sBPF/CPI execution is a research subset, not consensus execution | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-11 | Secret material handling is best-effort, with no HSM/KMS | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-22 | Snapshot bootstrap has no consensus proof and no Agave format | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-15 | TPU priority is caller-supplied and unverified, yet evicts queued transactions | Acknowledged — known issue, duplicate invalid/no reward |
| B3-44 | TPU queue: unverified priority and source identity enable starvation/Sybil | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-22 | Turbine fanout ordering is a non-canonical model; neighbour forwards missing | Acknowledged — known issue, duplicate invalid/no reward |

### Acknowledged — Medium

| ID | Acknowledged finding | Status |
|---|---|---|
| A-A-06 | A forged state diff can rewrite system-owned accounts and create program-owned data accounts | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-12 | Account locks cover only declared accounts; lookup tables are operator-trusted and unlocked | Acknowledged — known issue, duplicate invalid/no reward |
| A4-05 | Account version/nonce reset on delete-and-recreate defeats stale-diff guard (ABA) | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-19 | Account-data cloning amplification in execution | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-10 | Activation authority is caller-constructed, not governance | Acknowledged — known issue, duplicate invalid/no reward |
| B3-51 | Admission controller trusts declared class/cost inputs | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-14 | Admission cost model undercharges data-heavy and Memo work | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-15 | Admission fairness: one source can fill the queue; bursts reset on restart | Acknowledged — known issue, duplicate invalid/no reward |
| B3-25 | Ancestor/orphan resolution trusts assertions and placeholders | Acknowledged — known issue, duplicate invalid/no reward |
| E4-15 | Audit bundle seals successfully over a failed dependency audit; scope misses root build config; verify ignores bundle subdirectories remainder | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-11 | Audit-package manifest records content only: modes, exec bits, and empty dirs are invisible | Acknowledged — known issue, duplicate invalid/no reward |
| C4-11 | Bank state-root construction allocates six vectors per account; live_accounts scans the whole index and each account's history | Acknowledged — known issue, duplicate invalid/no reward |
| E4-16 | Bench bundle can "pass" on self-reported numbers: TPS unverified, roots pinned only for smoke config, dirty tree and binary swap u remainder | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-09 | bench-bundle honours an external CARGO_TARGET_DIR and runs steps against a stale binary after a failed build | Acknowledged — known issue, duplicate invalid/no reward |
| D4-45 | Bound commitment salt entropy and early/late equivocation gaps | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-10 | check.sh unsets CARGO_TARGET_DIR then reads it: the external-target opt-in is dead code | Acknowledged — known issue, duplicate invalid/no reward |
| E4-08 | CI does not run several claimed gates; shellcheck is optional and main-branch runs can be cancelled | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-05 | CI installs shellcheck unpinned via sudo apt, and the runner image floats | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-12 | CLI bench budgets are per-flag only; combined maxima are a local resource-exhaustion footgun | Acknowledged — known issue, duplicate invalid/no reward |
| E4-10 | Dependabot grouping/coverage gaps: grouped minor+patch, no cooldown, toolchain and advisory pin untracked | Acknowledged — known issue, duplicate invalid/no reward |
| B4-10 | Diff sync declares completion from target-reported height without root verification | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-08 | docs/SUPPLY-CHAIN.md quotes a stale Cargo.lock hash and a superseded run record | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-03 | Duplicate, expired and unsupported transactions pay full auth/convert cost before rejection | Acknowledged — known issue, duplicate invalid/no reward |
| B3-19 | Duplicate-shred assembler: unauthenticated conflict destroys honest assembly | Acknowledged — known issue, duplicate invalid/no reward |
| B3-32 | Empty/malformed repair responses burn attempts without peer penalty | Acknowledged — known issue, duplicate invalid/no reward |
| B3-50 | Fragment reassembly: first-copy squatting with self-computed digests | Acknowledged — known issue, duplicate invalid/no reward |
| B3-16 | Future wallclock and maximal outset pin CRDS values | Acknowledged — known issue, duplicate invalid/no reward |
| B4-16 | Gossip pull/push selection is O(table) with reparsing per request | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-14 | Headline status claims contradict each other across README, CONTRACT, SECURITY, and checklist dates | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-24 | Identity workflow evidence is caller-supplied and unverified | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-13 | Internal Transaction encode/decode + execute_batch composition has no authorization at all | Acknowledged — known issue, duplicate invalid/no reward |
| D4-36 | Keypair check ignores ACLs, skips owner check off Linux, and binds no content | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-07 | Known-answer coverage is partial, not ACVP/Wycheproof | Acknowledged — known issue, duplicate invalid/no reward |
| B4-32 | Live observer support exclusion resets each snapshot, accepting regressed votes | Acknowledged — known issue, duplicate invalid/no reward |
| A4-10 | Lookup-table resolution is a stale, operator-trusted snapshot; table account can mutate mid-batch | Acknowledged — known issue, duplicate invalid/no reward |
| C4-13 | Native strict CPI gate passes shapes whose real execution prerequisites are unchecked | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-15 | No secret scanning in CI; .gitignore leaves release/upgrade artefacts committable | Acknowledged — known issue, duplicate invalid/no reward |
| E4-23 | No signed release/provenance pipeline; upgrade hash is operator-typed from the same channel as the binary | Acknowledged — known issue, duplicate invalid/no reward |
| C-M-12 | Non-zero guest exit treated as success for rollback | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-13 | Parent-link eviction removes the highest slot, not the oldest | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-13 | Priority fees buy no ordering, and the fee-paying admission class is never used | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-05 | Public trust-boundary APIs let callers bypass authorization and invariants | Acknowledged — known issue, duplicate invalid/no reward |
| B3-20 | Pull filter is a CPU-amplification and eclipse lever | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-07 | Purge tombstones grow unboundedly and do not survive restore | Acknowledged — known issue, duplicate invalid/no reward |
| B4-13 | QUIC admission labels anonymous asserted stake as Staked | Acknowledged — known issue, duplicate invalid/no reward |
| B3-48 | QUIC boundary model keys connections by address, not identity/stake | Acknowledged — known issue, duplicate invalid/no reward |
| B4-14 | QUIC max_stream_bytes budget is configured but never enforced | Acknowledged — known issue, duplicate invalid/no reward |
| B4-11 | Reader-thread error frames can interleave with runtime replies | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-16 | Receipt/credit ledgers are in-memory and single-checker | Acknowledged — known issue, duplicate invalid/no reward |
| B4-28 | Repair nonce replay set clears entirely at 65,536 entries | Acknowledged — known issue, duplicate invalid/no reward |
| B3-26 | Repair nonces are deterministic, collidable, and replay window clears wholesale | Acknowledged — known issue, duplicate invalid/no reward |
| B3-28 | Repair peer selection trusts claimed stake and is predictable | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-11 | Repair replay cache fails closed under flood and purges approximately | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-10 | Repair request nonces are predictable sequential counters | Acknowledged — known issue, duplicate invalid/no reward |
| B4-30 | Repair tick/select_peer amplification: full sort and full peer scan per dispatch | Acknowledged — known issue, duplicate invalid/no reward |
| D4-13 | Replay-guard snapshot has no rollback resistance | Acknowledged — known issue, duplicate invalid/no reward |
| B3-14 | Runtime proposals are unauthenticated and parentless; fork choice ignores ancestry | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-07 | SBOM and supply-chain check omit every non-Cargo input; workspace components get crates.io purls | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-11 | Scheduler canonical-order precondition is unenforced | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-10 | Scheduler materializes reader fan-in edges and allocates hash sets per transaction | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-09 | Seen-id window: over-reservation, large default memory, silent restore truncation | Acknowledged — known issue, duplicate invalid/no reward |
| B3-33 | Serve gate: Sybil identities, duplicate-window eviction, unweighted amplification | Acknowledged — known issue, duplicate invalid/no reward |
| B4-27 | Shred-ingest repair candidate generation is unbounded relative to batch size | Acknowledged — known issue, duplicate invalid/no reward |
| B3-23 | Signature verification runs before low-cost admission gates in authenticated ingest | Acknowledged — known issue, duplicate invalid/no reward |
| B4-12 | Single runtime thread can be stalled by one slow peer | Acknowledged — known issue, duplicate invalid/no reward |
| B3-24 | Slot table can be pinned by in-progress attacker slots; first slot has no horizon | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-23 | Snapshot-sync manifest carries no identity; shard/partial claims can mislead | Acknowledged — known issue, duplicate invalid/no reward |
| D-D-25 | Stake workflow is a model: bare-pubkey signers and non-canonical ramp | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-08 | State root is O(entire state) after any commit, with a full preimage allocation | Acknowledged — known issue, duplicate invalid/no reward |
| A4-06 | State root recomputed over all accounts and data on every batch | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-18 | systemd units and timer: timeout/env mismatch, tmpfiles mode enforcement, no alert wiring | Acknowledged — known issue, duplicate invalid/no reward |
| B3-49 | TCP simulation node: unauthenticated state mutation and permanent stall | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-18 | Thread spawning per stage/wave with inconsistent caps and static-chunk stragglers | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-16 | TPU dedup eviction can forget a still-queued transaction | Acknowledged — known issue, duplicate invalid/no reward |
| B3-45 | TPU drain is quadratic; config rates/bursts uncapped | Acknowledged — known issue, duplicate invalid/no reward |
| B4-31 | TPU priority and expiry are caller-asserted; no fairness or eviction | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-04 | Transaction id binds only the first signature, so distinct multi-signer transactions alias | Acknowledged — known issue, duplicate invalid/no reward |
| B4-29 | Turbine retransmit budget charges per shred, not per child (up to 200× amplification) | Acknowledged — known issue, duplicate invalid/no reward |
| B3-43 | WS clock poisoning and account-update suppression across forks | Acknowledged — known issue, duplicate invalid/no reward |

### Acknowledged — Low

| ID | Acknowledged finding | Status |
|---|---|---|
| A-A-20 | Admission clock and prune-scan edge cases | Acknowledged — known issue, duplicate invalid/no reward |
| A4-22 | Authorization re-parses the signed message on every transaction | Acknowledged — known issue, duplicate invalid/no reward |
| E-E-13 | Build identity in --version/doctor is forgeable and unsanitised; version is a placeholder | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-16 | Checked wire builders still copy before rejecting; infallible builders panic | Acknowledged — known issue, duplicate invalid/no reward |
| B3-52 | Contact-info socket resolution and deshred bounds | Acknowledged — known issue, duplicate invalid/no reward |
| E3-08 | Copyright identity mismatch (NOTICE/README vs founder) — fixed 2026-12-28, copyright now Hypercore Foundation | Acknowledged — known issue, duplicate invalid/no reward |
| B3-54 | Deterministic predictable selection/nonces throughout | Acknowledged — known issue, duplicate invalid/no reward |
| B4-39 | Equivocation evidence caps silently drop records | Acknowledged — known issue, duplicate invalid/no reward |
| A4-24 | Fee-payer purge loses the nonce increment; state seeding bypasses purge invariant | Acknowledged — known issue, duplicate invalid/no reward |
| B4-40 | fully_authenticated overstates what was individually authenticated | Acknowledged — known issue, duplicate invalid/no reward |
| A4-23 | Installed admission controller is silently bypassed by process_batch | Acknowledged — known issue, duplicate invalid/no reward |
| B-B-20 | JSON-RPC notifications are answered and execute side effects | Acknowledged — known issue, duplicate invalid/no reward |
| D4-52 | KAT bundle provenance validation permits inflated labels | Acknowledged — known issue, duplicate invalid/no reward |
| D4-58 | Legacy encode_partial silently truncates lengths | Acknowledged — known issue, duplicate invalid/no reward |
| C4-17 | Memo covered-shape account helper (duplicate/writable rejection) is not used by pipeline or replay | Acknowledged — known issue, duplicate invalid/no reward |
| E3-07 | No signed releases / SLSA provenance; duplicate-crate strictness not enforced in CI | Acknowledged — known issue, duplicate invalid/no reward |
| A4-19 | Pipeline configuration knobs are unvalidated trust boundaries | Acknowledged — known issue, duplicate invalid/no reward |
| D4-64 | PQ/KAT report types are forgeable; audit status and measurements can drift | Acknowledged — known issue, duplicate invalid/no reward |
| B4-36 | QUIC close_stream resurrects idle-expired connections; admit never expires first | Acknowledged — known issue, duplicate invalid/no reward |
| A-A-17 | Raw batch verification silently diverges from single verification above 4 KiB messages | Acknowledged — known issue, duplicate invalid/no reward |
| B3-35 | Repair config extremes and tick complexity | Acknowledged — known issue, duplicate invalid/no reward |
| C4-18 | System program self-withdrawal and absent-account semantics are inconsistent | Acknowledged — known issue, duplicate invalid/no reward |
| E3-19 | systemd units have no TimeoutStartSec bound | Acknowledged — known issue, duplicate invalid/no reward |
| A4-20 | Thread spawning per stage/wave and per-transaction hash-set allocations | Acknowledged — known issue, duplicate invalid/no reward |
| B4-41 | TPU forwarding drain is destructive with no failure recovery | Acknowledged — known issue, duplicate invalid/no reward |

---

---

## Appendix B — 50-engineer deep audit, 2026-12-29

Ten squads of five roles audited consensus, networking, execution, state, crypto, admission, RPC/CLI, small-operator, supply-chain, and DoS/docs surfaces against the code and deduplicated against KI-001–KI-024 and Appendix A. Every entry below is **already known and acknowledged**: a report duplicating it is invalid and earns no reward, with deposit handling per [SECURITY.md](SECURITY.md). Severity is the acknowledged potential if the component is wired as-is; several components are model/library code with no production caller yet, which does not make restating them a new finding. Proving impact materially beyond an entry remains a new finding under the rule at the top of this page.

### Acknowledged 2026-12-29 — Critical (8)
- **B2-C-01 Model-finality pin revocable; conflicting root promoted via forged equivocation vote.** `consensus_runtime.rs:893,1147-1180` — Unauthenticated conflicting vote excludes pivotal validator, pin tally drops, pin removed and competing root promoted; finality non-monotonic. Duplicate of this entry: invalid, no reward.
- **B2-C-02 Two Keyguard instances double-sign (no inter-process exclusion).** `keyguard.rs:896,1016,1033,1893` — No flock/single-instance check; two servers with same seeds/state both pass double-sign check, sign conflicting hashes, last writer erases evidence. Duplicate of this entry: invalid, no reward.
- **B2-C-03 Keyguard has no trusted current slot; signer lockable at slot 2^32.** `keyguard.rs:1332,1385,1431` — First request may name ceiling slot, or ~9,938 requests walk slot forward; rollback refused forever, future votes pre-signed. Duplicate of this entry: invalid, no reward.
- **B2-C-04 Votor twin can cast mutually exclusive round-2 votes.** `votor_safety_twin.rs:1408-1500,956` — NotarizeFallback and SkipFallback both cast same slot; >3 notar-fallback intents emitted before cap; self-equivocation if wired. Duplicate of this entry: invalid, no reward.
- **B2-C-05 ALT SlotHashes from 300-entry blockhash queue closes tables ~212 slots early.** `pipeline.rs:743-756, blockhash_nonce.rs:113, alt_program.rs:127` — Canonical 512-slot set synthesized from 300 queue; deactivated tables resolvable/closable early, lamports withdrawable before cooldown. Duplicate of this entry: invalid, no reward.
- **B2-C-06 Compaction/recovery install overwrites journal append after fingerprint check.** `persist_compact.rs:2742,2955-2976,3109` — Append landing after final fingerprint is overwritten by staged journal; synced acknowledged batch silently lost. Duplicate of this entry: invalid, no reward.
- **B2-C-07 Small-operator verified-identity types cannot bind bond/operator/work key.** `small_operator_identity.rs:192-264, small_operator.rs:118-183` — Registration has no work pubkey, evaluated identity drops bond_id; attacker key substitution passes composition guard. Duplicate of this entry: invalid, no reward.
- **B2-C-08 Turbine QUIC reassembler bricks after 4,096 shreds; forged first copy poisons identity.** `canonical_net.rs:2684,3412-3435,3499-3512` — Completed set never pruned, no leader/Merkle check; genuine shred suppressed forever, ingress stalls within one large slot. Duplicate of this entry: invalid, no reward.

### Acknowledged 2026-12-29 — High (40)
- **B2-H-01 Equivocation quarantine does not carry across bound-credit epochs; id rotation bypasses replay quarantine.** `small_operator_work_proof.rs:1367-1415,2973-3015, replay_contribution_ledger.rs:365-425` — Fresh ledger per epoch, quarantine keyed only by operator_id; equivocator earns again. Duplicate of this entry: invalid, no reward.
- **B2-H-02 Bound verifier never recomputes challenged/assigned set.** `small_operator.rs:207-265, small_operator_work_proof.rs:683-724` — Caller-supplied challenged set trusted; biased assigner gives allies easy chunks within quota. Duplicate of this entry: invalid, no reward.
- **B2-H-03 GuardedSigner bound signing lacks equivocation/slot-monotonicity protection.** `key_isolation.rs:1020,1438-1505` — No last slot/digest remembered; conflicting digests same slot or rollback sign with valid signatures. Duplicate of this entry: invalid, no reward.
- **B2-H-04 WS base58 notifications quadratic and re-encoded per target.** `ws_service.rs:182,827,897,1073-1095,2500,2695` — Naive O(n^2) base58, encoded to measure length and per fan-out target; 64KiB account stalls service. Duplicate of this entry: invalid, no reward.
- **B2-H-05 Oracle JSON parsers cap bytes/depth not node count; duplicate-key check quadratic.** `shc-oracle block_export.rs:102,506-514,752-781, census.rs:74,280,522` — 64MiB expands to >1GB tree / O(n^2) key checks from hostile RPC/file. Duplicate of this entry: invalid, no reward.
- **B2-H-06 Consensus equivocation detection rescans all votes per equivocator.** `consensus_runtime.rs:818,954-1053` — Within caps ~10^11 entry visits; quadratic tally recompute amplification. Duplicate of this entry: invalid, no reward.
- **B2-H-07 sBPF version 0-3 accepted but semantics always V3.** `sbpf.rs:1165-1167,1819,1937-1955` — call/callx/JMP32 version rules ignored; V0-V2 programs mis-execute, crafted encodings over-accepted. Duplicate of this entry: invalid, no reward.
- **B2-H-08 ALU32 add/sub/mul zero-extend instead of sign-extend.** `sbpf.rs:7766-7794` — add32/sub32/mul32 results diverge from canonical upper half; later compares/stores diverge. Duplicate of this entry: invalid, no reward.
- **B2-H-09 PDA syscalls abort on derivation failure instead of r0=1.** `sbpf.rs:3918` — On-curve/exhausted bump aborts VM; programs handling failure branch fail here, commit on chain. Duplicate of this entry: invalid, no reward.
- **B2-H-10 CPI data-write bypasses realloc growth limit and rent.** `sbpf.rs:5082-5119, exec.rs:1746-1813` — Owned account grows 0 to 10MiB in one dispatch, can land with 1 lamport; bridge netting/exemption incomplete. Duplicate of this entry: invalid, no reward.
- **B2-H-11 Rent epoch non-monotonic: rent evasion or fabricated arrears.** `bank_accounts.rs:170-177,1738-1815,2079-2085` — Rewrite with current rent_epoch defers rent forever; past epoch charges arrears/purge. Duplicate of this entry: invalid, no reward.
- **B2-H-12 Rent distributable deducted but never credited or preserved.** `bank_accounts.rs:1519,2105-2158,2285-2295` — Supply shrinks by burn+distributable; owed rent record deleted on rooting. Duplicate of this entry: invalid, no reward.
- **B2-H-13 Live state unbounded but snapshot caps 1M accounts: unpersistable state.** `state.rs:458-512, pipeline.rs:3325-3335, persist.rs:198,1062-1085` — Dust accounts grow past cap; node executes but can never save/restart. Duplicate of this entry: invalid, no reward.
- **B2-H-14 Bank retained history unbounded across forks.** `bank_accounts.rs:510-545,1493-1504,1780-1795` — Per-bank limits only; 1,024 forks retain divergent versions, memory multiple of configured bound. Duplicate of this entry: invalid, no reward.
- **B2-H-15 Bootstrap snapshot bound 256GiB/stage, 1TiB/chain vs 1GiB sync/persist caps.** `snapshot_bootstrap.rs:145-147,786, snapshot_sync.rs:109, persist.rs:221` — Oversized manifest commits bandwidth/disk to snapshot that can never load. Duplicate of this entry: invalid, no reward.
- **B2-H-16 Snapshot-sync allocation amplification and triple-copy assembly.** `snapshot_sync.rs:706-723,985-1012` — Manifest geometry allocates tens of MB pre-chunk; assembly peak >3x total_len, >3GiB at cap. Duplicate of this entry: invalid, no reward.
- **B2-H-17 Duplicate journal retry does not bind next_seq_after; can brick replay.** `persist.rs:2108-2180, persist_compact.rs:991-1002` — Retry with different claimed seq accepted, later append hash-chained then replay refuses permanently. Duplicate of this entry: invalid, no reward.
- **B2-H-18 Recovery progress floor caps pruned count at per-file cap: stale rollback.** `persist_compact.rs:1595-1600,2695-2710,3131-3243` — Lifetime pruned >1M capped, stale generation passes not-stale check and installs over newer history. Duplicate of this entry: invalid, no reward.
- **B2-H-19 Save paths materialize full encoding before size check, decode generations under lock.** `persist.rs:812-842,1062-1140,3174-3208` — Several GiB peak at cap; lock-held decodes stall appenders. Duplicate of this entry: invalid, no reward.
- **B2-H-20 Compaction hard-codes classic rent/no blockhash queue.** `persist_compact.rs:1561-1661, persist.rs:2354-2460` — Restart-configured journals cannot compact; grow to caps, appends refuse. Duplicate of this entry: invalid, no reward.
- **B2-H-21 ShredVersionGate Exact(0) silently disables gate.** `gossip_crds.rs:318-334` — Exact(0) admits all shred versions at admission/selection; wrong-cluster peers admitted. Duplicate of this entry: invalid, no reward.
- **B2-H-22 Per-IP QUIC caps key exact IpAddr: v4-mapped and IPv6 /64 evasion.** `tpu_service.rs:2702,2790, canonical_net.rs:4632,4672` — Address rotation doubles/freshens caps and churn; connection-table Sybil fill. Duplicate of this entry: invalid, no reward.
- **B2-H-23 Stake per-connection not per-peer: sibling keeps staked reserve after downgrade.** `tpu_service.rs:2862,2968-3025` — Downgraded peer spends reserve via sibling; shared bucket last-writer-wins. Duplicate of this entry: invalid, no reward.
- **B2-H-24 Expired connections not swept before cap checks.** `tpu_service.rs:2790-2967, canonical_net.rs:4672-4700` — Expired authenticated connections lock out honest newcomers, burn churn token. Duplicate of this entry: invalid, no reward.
- **B2-H-25 TPU buffered-bytes cap global-only: trickling partial streams pin pool.** `canonical_net.rs:4538-4550,4749-4880` — One IP pins ~63% of 8MiB pool, chunk refresh defeats TTL; slowloris starves ingress. Duplicate of this entry: invalid, no reward.
- **B2-H-26 RPC snapshot no freshness: getHealth/getSlot ok forever on stale state.** `rpc_service.rs:1428-1445,2335-2342,3043-3075` — No timestamp/age; stalled updater serves old slot labelled healthy. Duplicate of this entry: invalid, no reward.
- **B2-H-27 getLatestBlockhash returns processed blockhash under finalized context.** `rpc_service.rs:1497-1530,3100-3124` — Finalized context paired with processed/fork blockhash; client expiry math wrong. Duplicate of this entry: invalid, no reward.
- **B2-H-28 Notification fan-out silently truncates, no dropped counter.** `rpc_service.rs:119,1798-1825,3829-3931` — Newest subscribers starved, terminal notifications lost, monitoring blind. Duplicate of this entry: invalid, no reward.
- **B2-H-29 slot_notifications bypass snapshot/monotonicity/commitment ceilings.** `rpc_service.rs:3746-3788` — Inflated caller root delivers finalized notifications beyond actual finalized slot. Duplicate of this entry: invalid, no reward.
- **B2-H-30 state demo --force is no-op: files overwritten/deleted without it.** `shc-cli main.rs:1034-1167` — Pointing at dir with demo-named files destroys contents despite help implying force gate. Duplicate of this entry: invalid, no reward.
- **B2-H-31 Config/data-dir symlink checks final-component-only, canonical target unvalidated.** `main.rs:1578-1848, validator_runtime.rs:2885-2906` — Symlinked parent to forbidden dir passes doctor; config substitution TOCTOU. Duplicate of this entry: invalid, no reward.
- **B2-H-32 Derived Debug on ValidatorNodeConfig leaks rpc_url API key.** `validator_runtime.rs:2463-2481,2963-2967,3330-3338` — {:?} logging emits unredacted provider URL defeating redaction. Duplicate of this entry: invalid, no reward.
- **B2-H-33 WS sessions closed silently on label eviction/auth expiry.** `ws_service.rs:1553-1562,2619-2638` — Transport/model diverge, half-open sockets, clients cut without close frames. Duplicate of this entry: invalid, no reward.
- **B2-H-34 Auth lockout keyed by claimed label: victim-principal DoS.** `ws_service.rs:1510-1692` — 5 failed auths under victim label lock legitimate principal, repeatable. Duplicate of this entry: invalid, no reward.
- **B2-H-35 Readiness Healthy on frozen evidence; rates lifetime-cumulative.** `validator_runtime.rs:1940-1955,3842-4035` — Frozen tip + resource samples stays Healthy while ingest/replay dead. Duplicate of this entry: invalid, no reward.
- **B2-H-36 OperatorStatus health Healthy for zero roots/invalid snapshots, no freshness.** `operator_status.rs:646-785` — Placeholder snapshot renders healthy/valid; monitors green on invalid state. Duplicate of this entry: invalid, no reward.
- **B2-H-37 Intra-batch duplicate set poisons resubmission after non-landing attempt.** `pipeline.rs:1407-1511` — Non-consumed id later in batch classified duplicate, valid tx silently dropped. Duplicate of this entry: invalid, no reward.
- **B2-H-38 Loaded-accounts size ignores 64B/account + 8248B/ALT canonical terms.** `pipeline.rs:3119-3638, compute_budget.rs:1184-1186` — Undercount passes load locally, canonical rejects; block cost understated. Duplicate of this entry: invalid, no reward.
- **B2-H-39 Default CU classifies ALT/Stake/Vote at 200k: priority fee inflated ~34x.** `pipeline.rs:2332-2428, compute_budget.rs:663-702` — Native builtins charged sBPF default when price set without limit. Duplicate of this entry: invalid, no reward.
- **B2-H-40 Admission CU estimate 3,000 for instructions executed under 200k bound.** `pipeline.rs:1923-1937,2837-2857` — Admission admits ~66x bound-program work than priced. Duplicate of this entry: invalid, no reward.

### Acknowledged 2026-12-29 — Medium (37)
- **B2-M-01 process_batch_admitted one source/timestamp; queue/reserve/starvation dead.** `pipeline.rs:918-1005` — Aggregator charges all users one bucket; fairness properties fail at seam. Duplicate of this entry: invalid, no reward.
- **B2-M-02 Every batch scans/parses every ALT-owned account.** `pipeline.rs:1173-1215` — O(state) per batch even legacy; funded tables permanently raise batch cost. Duplicate of this entry: invalid, no reward.
- **B2-M-03 Batch compute budget ignores scheduler/block cost terms.** `pipeline.rs:2802-2805, compute_budget.rs:1852` — Signatures/locks/data/precompiles free; local block exceeds canonical packing. Duplicate of this entry: invalid, no reward.
- **B2-M-04 TPU/RPC ingress rejects all v1 transactions pipeline accepts.** `tpu_service.rs:102,247-286, rpc_service.rs:82, wire_v1.rs:64` — Majority format cannot enter via ingress queues. Duplicate of this entry: invalid, no reward.
- **B2-M-05 Two credit paths omit per-identity work burn; digests reusable across epochs.** `small_operator_work_proof.rs:2196-2285, replay_contribution_ledger.rs:211-1005` — Split identities cheaper than model; burn proof replayed epoch to epoch. Duplicate of this entry: invalid, no reward.
- **B2-M-06 max_total_weight first-come exclusion / whole-epoch liveness lever.** `small_operator_identity.rs:538-575, replay_contribution_ledger.rs:467-473` — Whale fills cap zeroing honest, or settlement rejects entire epoch. Duplicate of this entry: invalid, no reward.
- **B2-M-07 Signed equivocation evidence escapes if invalid-shaped or wrong epoch.** `small_operator_work_proof.rs:1030-1115, replay_contribution_ledger.rs:494-570` — Conflicting signed claims never signature-checked/recorded in those shapes. Duplicate of this entry: invalid, no reward.
- **B2-M-08 Duplicate signature verification and per-batch public-value enumeration amplification.** `small_operator_work_proof.rs:1025-1075,2540-3210` — No dedupe before Ed25519; up to ~6M hash derivations per tiny batch. Duplicate of this entry: invalid, no reward.
- **B2-M-09 Replication/quota ranks seedless and grindable.** `contribution.rs:811-845, replay_contribution_ledger.rs:1065-1085` — Offline grinding wins replication/quota slots before registration closes. Duplicate of this entry: invalid, no reward.
- **B2-M-10 Relayed/archived counts no rate bound; coverage does not scale score.** `contribution.rs:520-670` — 1s/1-permille receipt claims cap relay/archive score, dilutes honest. Duplicate of this entry: invalid, no reward.
- **B2-M-11 QuotaCarry not integrated: small operators floored to zero forever.** `small_operator_identity.rs:626-1380` — Bonded small operator quota zero every epoch, never earns. Duplicate of this entry: invalid, no reward.
- **B2-M-12 Credited pairs bare tuples, allocation stateless: invented/double allocation.** `small_operator_identity.rs:1356-1380, small_operator.rs:567-615` — Invented/cross-epoch/already-allocated pairs get fresh allocation. Duplicate of this entry: invalid, no reward.
- **B2-M-13 bound_work_key operator-specific defeats replication duplicate detection.** `contribution.rs:825-845,1687-1697, small_operator_work_proof.rs:362-380` — Same chunk copies by many identities each earn raw score. Duplicate of this entry: invalid, no reward.
- **B2-M-14 Commit/disclosure/response windows no maximum duration.** `small_operator_work_proof.rs:335-348,1004-1765` — Long windows prove knowledge by distant deadline, not timely execution. Duplicate of this entry: invalid, no reward.
- **B2-M-15 Salt/expected-response reuse across epochs untracked.** `small_operator_work_proof.rs:2400-3015` — Known old response freshly committed next epoch; copier earns without executing. Duplicate of this entry: invalid, no reward.
- **B2-M-16 CODEOWNERS bare org handle invalid, review routing void.** `.github/CODEOWNERS:5-20` — @Solana-HyperCore not user/team; no reviewer requested for security paths. Duplicate of this entry: invalid, no reward.
- **B2-M-17 Release docs describe nonexistent workflow and contradictory SBOM.** `docs/RELEASE.md:43-131, CHANGELOG.md:5-13` — Operator cannot dispatch, verification downloads nonexistent SBOM; fake/genuine indistinguishable. Duplicate of this entry: invalid, no reward.
- **B2-M-18 CI installs unpinned cargo-audit, audits unpinned advisory DB.** `.github/workflows/ci.yml:150-154` — Floating tool runs unreviewed in CI, results non-reproducible. Duplicate of this entry: invalid, no reward.
- **B2-M-19 Dependency audit only push/PR, no schedule.** `.github/workflows/ci.yml:8-10` — New advisory silent until next unrelated push. Duplicate of this entry: invalid, no reward.
- **B2-M-20 Licence/source checks claimed, only advisory audit exists.** `docs/SECURITY-MODEL.md, docs/RELEASE.md, ci.yml:137-154` — Relicensing/non-crates.io source passes all gates while docs claim checked. Duplicate of this entry: invalid, no reward.
- **B2-M-21 Makefile doctor/bench can execute stale binary with relocated target dir.** `Makefile:23-63` — CARGO_TARGET_DIR builds elsewhere, doctor certifies previous binary. Duplicate of this entry: invalid, no reward.
- **B2-M-22 Keyguard sequential loop monopolized ~14h per connection.** `keyguard.rs:157-159,1889-1907` — Trickle frame per 5s deadline x10,000; signer DoS, validator cannot vote. Duplicate of this entry: invalid, no reward.
- **B2-M-23 Weak-pattern seeds accepted for hot/PQ keys, screen not wired.** `keyguard.rs:1167,2317, pq_auth.rs:1474-1485, persist.rs:3679` — [1u8;32] etc accepted if pubkey matches; publicly derivable key, no warning. Duplicate of this entry: invalid, no reward.
- **B2-M-24 Twin forged self-vote permanently freezes it; future-slot cap fill.** `votor_safety_twin.rs:598,754` — Unauthenticated self-claimed vote freezes forever; 8,192 junk slots exhaust state. Duplicate of this entry: invalid, no reward.
- **B2-M-25 Twin per-slot root cap squattable by one validator.** `votor_safety_twin.rs:104,970-982` — 16 roots fill cap before equivocation handling; honest cert never forms. Duplicate of this entry: invalid, no reward.
- **B2-M-26 Certificate agreement treats NotarFallback as notarization; signing stake unbound.** `certificate_race.rs:1485-1535` — 60% union yields slow finality; one rank with total stake decides slot. Duplicate of this entry: invalid, no reward.
- **B2-M-27 Fallback engine blocks canonical safe-to-notar/skip transitions.** `certificate_race.rs:204-268,983-1158` — Two components give opposite instructions; slot stalls instead of recovering. Duplicate of this entry: invalid, no reward.
- **B2-M-28 Equivocation classifier misses round-2 mutually exclusive pairs.** `consensus_model.rs:1510-1529, consensus_runtime.rs:2201-2278` — Finalize+SkipFallback etc never equivocation in detector; no exclusion. Duplicate of this entry: invalid, no reward.
- **B2-M-29 score_fork_choice forged/stale/future vote disenfranchises validator.** `consensus_model.rs:1674-1745` — Two forged entries erase any validator fork-choice weight all slots. Duplicate of this entry: invalid, no reward.
- **B2-M-30 Vote tallies no slot/root/epoch binding: cross-epoch replay.** `consensus_model.rs:721-795,2789, consensus_runtime.rs:1920` — Tally/cert presented for other block/epoch; old votes replay indefinitely. Duplicate of this entry: invalid, no reward.
- **B2-M-31 Leader schedule provenance forgeable; duplicate validators double-counted.** `consensus_model.rs:506-510,3221,3408` — Caller mints ImportedCanonical; duplicate stake inflates leader probability. Duplicate of this entry: invalid, no reward.
- **B2-M-32 Lockout off-by-one between modules; tower no identity; threshold caller-set 1%.** `consensus_model.rs:1094-1100, vote_observe.rs:3390-3589` — Premature fork switch or switch decision with fabricated support. Duplicate of this entry: invalid, no reward.
- **B2-M-33 Proposal-cap squatting by claimed leader.** `consensus_runtime.rs:790-817` — 64 junk roots fill slot cap, honest proposal rejected, fake equivocation evidence. Duplicate of this entry: invalid, no reward.
- **B2-M-34 note_ancestors never links queried slot, hashes ignored.** `shred_ingest.rs:1946-2035` — Fabricated gaps accepted, orphan progress overstated, replay blocked. Duplicate of this entry: invalid, no reward.
- **B2-M-35 Gossip selection cursor shared mutable, empty pulls rotate it.** `gossip_crds.rs:3179,4588-4746` — Cross-peer selection manipulation/starvation within byte budget. Duplicate of this entry: invalid, no reward.
- **B2-M-36 Repair peer score concentrates requests predictably.** `repair_service.rs:2083-2108` — Rendezvous spread dwarfed; top peer wins nearly every key, DoS/withholding target. Duplicate of this entry: invalid, no reward.
- **B2-M-37 Balance-exempt accounts rewritten every epoch.** `bank_accounts.rs:1955-2031,2064-2155` — O(exempt) writes/root churn per epoch, retained history growth. Duplicate of this entry: invalid, no reward.

### Acknowledged 2026-12-29 — Low (50)
- **B2-L-01 Fork choice halts despite finalized pin; round-2-only support can win.** `consensus_runtime.rs:1320-1400` — Competing threshold root griefs choice to None; un-notarized support decides. Duplicate of this entry: invalid, no reward.
- **B2-L-02 Proof digest unbound/reusable across votes/blocks.** `consensus_runtime.rs:1596-1672` — One non-zero digest makes arbitrary forged set decision-eligible. Duplicate of this entry: invalid, no reward.
- **B2-L-03 Opposite equivocation-quarantine ordering in observation path.** `vote_observe.rs:1407-1505` — Stale/mismatched second half undetected, equivocated stake counted. Duplicate of this entry: invalid, no reward.
- **B2-L-04 Invalid stream/packet attempts refresh activity, defeat squatter preemption.** `tpu_service.rs:3054-3210` — Bogus attempts keep half-open squatter non-idle full handshake timeout. Duplicate of this entry: invalid, no reward.
- **B2-L-05 Ping cache exact SocketAddr, no v4-mapped normalization; rate_limit 0 allowed.** `gossip_ping_pong.rs:414-430,571-683` — Honest dual-stack peers never ping-verified, excluded from active set. Duplicate of this entry: invalid, no reward.
- **B2-L-06 Duplicate-shred assembler future wallclock unexpirable.** `gossip_crds.rs:1850-1968` — Future-dated chunks pin pending table/bytes effectively forever. Duplicate of this entry: invalid, no reward.
- **B2-L-07 usable_endpoint allow_private permits broadcast/0.0.0.0/8.** `canonical_net.rs:1728-1736` — Malicious contact-info steers dials to broadcast/LAN amplification. Duplicate of this entry: invalid, no reward.
- **B2-L-08 CPI bridge rejects System/sysvar callers not other native programs.** `exec.rs:1412-1426` — Seeds could derive/sign under Vote/Stake/loader IDs if frame guest-influenced. Duplicate of this entry: invalid, no reward.
- **B2-L-09 C-ABI write-back stamps merged signer flag, purged owner, duplicate buffers stale.** `sbpf.rs:6627-6720` — Guest-visible is_signer/owner/lamports divergence post-CPI. Duplicate of this entry: invalid, no reward.
- **B2-L-10 System Assign/Allocate absent accounts materializes persistent zero-lamport state.** `system_program.rs:748,780-799` — Cross-tx owner/data persistence divergence vs purge semantics. Duplicate of this entry: invalid, no reward.
- **B2-L-11 sol_get_return_data validates copied bytes not claimed capacity.** `sbpf.rs:3041-3063` — Over-capacity tail outside memory succeeds here, aborts canonically. Duplicate of this entry: invalid, no reward.
- **B2-L-12 sol_get_sysvar offset overflow aborts before graceful codes.** `sbpf.rs:4024-4033` — r0=1/2 cases abort; error ordering divergence. Duplicate of this entry: invalid, no reward.
- **B2-L-13 Memo v2 error precedence reversed.** `memo_program.rs:247-261` — Invalid UTF-8 reported before missing signature, opposite canonical. Duplicate of this entry: invalid, no reward.
- **B2-L-14 CPI gate rejects idempotent ALT create canonical accepts.** `sbpf.rs:4912-4924, alt_program.rs:668-680` — Same instruction commits top-level, rejected via CPI. Duplicate of this entry: invalid, no reward.
- **B2-L-15 Rent per-epoch ceil overcharges vs legacy prorated model.** `bank_accounts.rs:484-503,2079-2106, rent_sysvar.rs:460-485` — Small accounts purged early; two in-tree models disagree. Duplicate of this entry: invalid, no reward.
- **B2-L-16 Snapshot-sync content-mismatch wedges complete=false missing=[].** `snapshot_sync.rs:763-770,945-960,1309-1350` — Sync livelock, progress indistinguishable from stall. Duplicate of this entry: invalid, no reward.
- **B2-L-17 Checkpoint chain accepts journal records grow head unchanged.** `persist.rs:3770-3810` — Impossible pairing attested by chain verification alone. Duplicate of this entry: invalid, no reward.
- **B2-L-18 System nonce path bypasses zero/malformed checks lifetime module enforces.** `system_program.rs:404-896, blockhash_nonce.rs:616-673` — Malformed nonce laundered valid depending instruction position. Duplicate of this entry: invalid, no reward.
- **B2-L-19 Dependabot grouping exclusion misses crypto-adjacent transitives.** `.github/dependabot.yml:25-36` — subtle/zeroize/getrandom/PQ transitives grouped, diffs hide in group PR. Duplicate of this entry: invalid, no reward.
- **B2-L-20 Local make check weaker than CI, omits PQ/differential/smoke.** `Makefile:56, ci.yml:85-135, docs/RELEASE.md:43-50` — Local release gate passes PQ-linked/fixture-failing tree. Duplicate of this entry: invalid, no reward.
- **B2-L-21 PQ-free check three-name grep not allowlist/binary.** `ci.yml:116, docs/VALIDATOR-RUNBOOK.md` — Renamed/forked PQ or transitives pass operator proof. Duplicate of this entry: invalid, no reward.
- **B2-L-22 PQ config clippy/test partial.** `ci.yml:57-60,132-135` — shc-cli pq test/bench code never linted/run, rots green. Duplicate of this entry: invalid, no reward.
- **B2-L-23 .gitignore bench contradiction; key pattern gaps.** `.gitignore:27-56` — Bench evidence vanishes; wallet/seed filenames committable, no secret scan. Duplicate of this entry: invalid, no reward.
- **B2-L-24 Example config/quickstart train unsafe defaults.** `docs/validator.toml.example:24-45, README.md` — Public RPC, floor hardware, sentinel failure invites invented thresholds. Duplicate of this entry: invalid, no reward.
- **B2-L-25 No workspace lint policy for forbid(unsafe).** `Cargo.toml:1-11` — New crate/target without attribute passes while zero-unsafe claimed. Duplicate of this entry: invalid, no reward.
- **B2-L-26 CHANGELOG records deletions that did not happen.** `CHANGELOG.md:40-50` — Release record misstates tree, reviewer cannot trust contents. Duplicate of this entry: invalid, no reward.
- **B2-L-27 CI single-platform, implicit toolchain install.** `ci.yml:26,45-51,139, rust-toolchain.toml` — aarch64/non-Linux never compiled; runner change breaks uncontrolled. Duplicate of this entry: invalid, no reward.
- **B2-L-28 GroupShared socket dir may be group-writable: socket replacement.** `keyguard.rs:925,1780` — Group member unlinks/binds fake signer; availability/request disclosure. Duplicate of this entry: invalid, no reward.
- **B2-L-29 rotate_inner returns old signer bypassing guard.** `key_isolation.rs:1198` — Retained inner signs outside audit/rate/nonce tracking. Duplicate of this entry: invalid, no reward.
- **B2-L-30 Expired PQ replay records block re-authorization indefinitely.** `pq_auth.rs:2016,2045` — Legitimate re-auth refused Replay, prune unreachable. Duplicate of this entry: invalid, no reward.
- **B2-L-31 Parsed seed not wiped on keypair recheck failure.** `keyguard.rs:2263-2271` — Hot-key residue in dead stack frame on triggerable error path. Duplicate of this entry: invalid, no reward.
- **B2-L-32 Activated PQ authorization accepts MemoryOnlyTest/research keys.** `pq_hardening.rs:1876-1903,3336-3476` — Deterministic test key satisfies activated path if trial carries value. Duplicate of this entry: invalid, no reward.
- **B2-L-33 Falcon pubkey unbound to signing key; envelopes not self-verified; raw secret Vec.** `pq_auth.rs:1509-1803,1682` — Invalid envelopes build silently; secret without zeroizing wrapper. Duplicate of this entry: invalid, no reward.
- **B2-L-34 ML-DSA deterministic signing variant.** `pq_auth.rs:1646,1654` — Fault/side-channel exposure vs hedged FIPS 204 default. Duplicate of this entry: invalid, no reward.
- **B2-L-35 Edwards MSM charged canonical CU, implemented naive per point.** `sbpf.rs:509,681-684,2851-2900` — CPU per CU materially above canonical; DoS undercharge. Duplicate of this entry: invalid, no reward.
- **B2-L-36 FEC one-corrupt recovery 33 full decodes rebuilding matrix.** `canonical_net.rs:1207-1377` — ~277M GF mults one set, no early bail; library surface. Duplicate of this entry: invalid, no reward.
- **B2-L-37 FrameDecoder split_off copies remaining buffer per frame.** `net_runtime.rs:190,960-961,1951` — Quadratic memcpy amplification on pipelined small frames. Duplicate of this entry: invalid, no reward.
- **B2-L-38 Program-cache verify repeats extract/hash/clone per duplicate entry, unbounded.** `program_cache.rs:123,232, sbpf_pipeline.rs:445` — N duplicates N x scan/clone/hash offline DoS. Duplicate of this entry: invalid, no reward.
- **B2-L-39 Snapshot receiver preallocates ~80MB from tiny manifest.** `snapshot_sync.rs:103,303,363,638,715,790` — Geometry amplification before auth/chunk; missing() scans/allocates per call. Duplicate of this entry: invalid, no reward.
- **B2-L-40 Snapshot assemble reallocates/rehashes/clones/rebuilds Merkle every call.** `snapshot_sync.rs:509-565,985-1013` — Repeated full cost, peak stored+assembled+clone+levels. Duplicate of this entry: invalid, no reward.
- **B2-L-41 Replay ledger decode preallocates 100k entries from tiny input.** `replay_contribution_ledger.rs:150,265,850-865,1418-1424` — ~21MB transient per crafted decode, allocator churn. Duplicate of this entry: invalid, no reward.
- **B2-L-42 Observer high-water/exclusion unbounded, cloned every ingest.** `vote_observe.rs:4692-5820` — Cross-epoch growth forever; per-ingest CPU grows with history. Duplicate of this entry: invalid, no reward.
- **B2-L-43 Program-cache summary sums overflow-panic crafted counts.** `program_cache.rs:163-166,245-305, Cargo.toml:16` — Two MAX entries panic release too. Duplicate of this entry: invalid, no reward.
- **B2-L-44 Torn-journal backups count cap only, no byte/retention cap, doc opposite.** `persist.rs:1477-1554` — Repeated recovery fills disk with forensic tails. Duplicate of this entry: invalid, no reward.
- **B2-L-45 Compaction peak disk several x live set, no free-space precheck.** `persist_compact.rs:2729-2968, persist.rs:221,226` — ~7GiB peak compacting 2GiB; fills disk mid-operation. Duplicate of this entry: invalid, no reward.
- **B2-L-46 Runbook install not fail-fast, installs before preflight, overwrites config.** `docs/VALIDATOR-RUNBOOK.md:218-293` — Failed build installs stale binary; upgrade resets tuned config. Duplicate of this entry: invalid, no reward.
- **B2-L-47 block-replay exits 0 with zero covered transactions.** `shc-cli main.rs:1431-1437` — Automation green replay proof comparing nothing. Duplicate of this entry: invalid, no reward.
- **B2-L-48 RPC cluster check bypassable percent-encoding/affixed tokens.** `validator_runtime.rs:3130-3145,3300-3327` — Mainnet-naming URL passes devnet config at decoding providers. Duplicate of this entry: invalid, no reward.
- **B2-L-49 Bidi/zero-width spoofing raw in JSON renderers.** `main.rs:256-270,1562-1576, operator_status.rs:1334-1379, rpc_service.rs:489-510` — Log/dashboard spoofing via machine channel. Duplicate of this entry: invalid, no reward.
- **B2-L-50 Operator CLI green signals sample/declared not live/measured.** `main.rs:1333-1344,1705-1952, operator_status.rs:1461-1500` — Dashboards green on nonexistent/unprobed node; doctor JSON unactionable. Duplicate of this entry: invalid, no reward.

### Acknowledged 2026-12-29 — Info (8)
- **B2-I-01 Disk-full guidance no actionable retention/prune procedure.** `docs/VALIDATOR-RUNBOOK.md:143-147,379-381` — No policy/command/safe-deletion list/alert threshold. Duplicate of this entry: invalid, no reward.
- **B2-I-02 Runbook systemd unit no resource ceilings, contract does not require.** `docs/VALIDATOR-RUNBOOK.md:243-280, validator_runtime.rs:5141-5144` — Pathological input consumes host until timeout/OOM. Duplicate of this entry: invalid, no reward.
- **B2-I-03 RELEASE verification contradicts SBOM section, attestation repo unspecified.** `docs/RELEASE.md:66-134` — Operator cannot complete steps, may skip attestation. Duplicate of this entry: invalid, no reward.
- **B2-I-04 Documented sBPF divergences: no syscall alignment, sol_log_ UTF-8, stricter caps, dead-code opcodes, div-zero, failed-CPI recoverability, shape-only native validation.** `sbpf.rs:88,286,6489` — Labelled subset limits; reports restating them duplicate. Duplicate of this entry: invalid, no reward.
- **B2-I-05 Bench profile retains symbols/paths.** `Cargo.toml:29-32` — debug=true strip=false bench binaries leak paths. Duplicate of this entry: invalid, no reward.
- **B2-I-06 Duplicate cpufeatures/syn majors and SBOM purl scope.** `Cargo.lock, docs/RELEASE.md` — Already acknowledged supply-chain scope limits restated. Duplicate of this entry: invalid, no reward.
- **B2-I-07 Zero-entry precompiles Ok(0) base verifier, strict wrappers reject, callers guard.** `native_programs.rs:707` — Documented intentional behaviour, not reportable alone. Duplicate of this entry: invalid, no reward.
- **B2-I-08 Ed25519 zeroize feature enablement unconfirmed in final build.** `crates/shc-core/Cargo.toml:14, Cargo.lock` — Feature unification check pending; no claim either way. Duplicate of this entry: invalid, no reward.

## Reporting something genuinely new

If your finding is not on this page — or proves impact beyond what an
entry states — follow [SECURITY.md](SECURITY.md) exactly: private channel,
commitment first, full running proof of concept, attacker type stated,
and deposit rules as written there. The program is **live** (KI-013). Do not disclose a finding publicly before coordinated disclosure.

Duplicates of the entries above are known issues: **invalid, no reward**,
with deposit handling per [SECURITY.md](SECURITY.md).

---

<div align="center">

**Solana Hypercore** — deterministic execution, verified replay, measurable performance.

*Known limits are published, not hidden. Proof gates are tracked in the
[final-product checklist](docs/STATUS.md).*

</div>
