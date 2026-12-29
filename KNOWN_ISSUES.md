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

## Known-issue counts

| Severity | Known issues |
|---|---|
| Critical | 11 |
| High | 80 |
| Medium | 145 |
| Low | 115 |
| Info | 16 |
| **Total** | **367** |

Counts cover the acknowledged-findings register below. KI-001 to KI-024 above it in the index are release/process gates listed separately.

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

- **Severity / impact:** Major gap. Every acknowledged finding is registered in the unified register below. **No independent external
  audit has happened**, and self-testing is not an audit.
- **Status:** Known. Findings in the acknowledged register are publicly
  known and out of scope for the bounty: duplicate reports are invalid,
  no reward.
- **Workaround:** Search the register below before reporting; treat every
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
  `Solana-HyperCore/solana-hypercore`; security@solanahypercore.com is fallback only.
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

## Acknowledged findings — known, do not report as new

Every entry below is **already known and acknowledged**. A report duplicating an entry is a known issue: **invalid, no reward**, with deposit handling per [SECURITY.md](SECURITY.md). Proving impact materially beyond what an entry states is a new finding and reportable under the live program. No independent external audit has happened; an external audit remains a production gate (KI-012). Severity is the acknowledged potential if the component is wired as-is; several components are model/library code with no production caller yet, which does not make restating them a new finding.


### Critical (11)

- **K-C-01 Bond, operator, and work key are not custody-bound.** Duplicate of this entry: invalid, no reward.
- **K-C-02 Copied canonical root verifies as work.** Duplicate of this entry: invalid, no reward.
- **K-C-03 Validator cannot join, vote, or produce blocks.** Duplicate of this entry: invalid, no reward.
- **K-C-04 Model-finality pin revocable; conflicting root promoted via forged equivocation vote.** `consensus_runtime.rs:893,1147-1180` — Unauthenticated conflicting vote excludes pivotal validator, pin tally drops, pin removed and competing root promoted; finality non-monotonic. Duplicate of this entry: invalid, no reward.
- **K-C-05 Two Keyguard instances double-sign (no inter-process exclusion).** `keyguard.rs:896,1016,1033,1893` — No flock/single-instance check; two servers with same seeds/state both pass double-sign check, sign conflicting hashes, last writer erases evidence. Duplicate of this entry: invalid, no reward.
- **K-C-06 Keyguard has no trusted current slot; signer lockable at slot 2^32.** `keyguard.rs:1332,1385,1431` — First request may name ceiling slot, or ~9,938 requests walk slot forward; rollback refused forever, future votes pre-signed. Duplicate of this entry: invalid, no reward.
- **K-C-07 Votor twin can cast mutually exclusive round-2 votes.** `votor_safety_twin.rs:1408-1500,956` — NotarizeFallback and SkipFallback both cast same slot; >3 notar-fallback intents emitted before cap; self-equivocation if wired. Duplicate of this entry: invalid, no reward.
- **K-C-08 ALT SlotHashes from 300-entry blockhash queue closes tables ~212 slots early.** `pipeline.rs:743-756, blockhash_nonce.rs:113, alt_program.rs:127` — Canonical 512-slot set synthesized from 300 queue; deactivated tables resolvable/closable early, lamports withdrawable before cooldown. Duplicate of this entry: invalid, no reward.
- **K-C-09 Compaction/recovery install overwrites journal append after fingerprint check.** `persist_compact.rs:2742,2955-2976,3109` — Append landing after final fingerprint is overwritten by staged journal; synced acknowledged batch silently lost. Duplicate of this entry: invalid, no reward.
- **K-C-10 Small-operator verified-identity types cannot bind bond/operator/work key.** `small_operator_identity.rs:192-264, small_operator.rs:118-183` — Registration has no work pubkey, evaluated identity drops bond_id; attacker key substitution passes composition guard. Duplicate of this entry: invalid, no reward.
- **K-C-11 Turbine QUIC reassembler bricks after 4,096 shreds; forged first copy poisons identity.** `canonical_net.rs:2684,3412-3435,3499-3512` — Completed set never pruned, no leader/Merkle check; genuine shred suppressed forever, ingress stalls within one large slot. Duplicate of this entry: invalid, no reward.

### High (80)

- **K-H-01 Admission control is fail-open: plain process_batch ignores an installed controller.** Duplicate of this entry: invalid, no reward.
- **K-H-02 Advisory pin-bump PRs created with GITHUB_TOKEN will not trigger CI.** Duplicate of this entry: invalid, no reward.
- **K-H-03 Blockhash lifetime enforcement is opt-in and fail-open by default.** Duplicate of this entry: invalid, no reward.
- **K-H-04 Caller-asserted identity/stake/time is the recurring trust root.** Duplicate of this entry: invalid, no reward.
- **K-H-05 Challenge seed can be ground or withheld; assignment is not a VRF.** Duplicate of this entry: invalid, no reward.
- **K-H-06 Consensus votes/proposals are unauthenticated; no Tower/Alpenglow certificates.** Duplicate of this entry: invalid, no reward.
- **K-H-07 CPI program-account binding is presence-only; owner/executable is unverified.** Duplicate of this entry: invalid, no reward.
- **K-H-08 CRDS table: first-come Sybil fill, no eviction, byte-unbounded hard caps.** Duplicate of this entry: invalid, no reward.
- **K-H-09 Documented install/upgrade flow stages the candidate unreadable by the service user that must preflight it.** Duplicate of this entry: invalid, no reward.
- **K-H-10 First (possibly forged) vote wins; equivocator's first vote stays counted.** Duplicate of this entry: invalid, no reward.
- **K-H-11 First-writer parent/ancestor records are unauthenticated and evictable.** Duplicate of this entry: invalid, no reward.
- **K-H-12 Gossip peer quotas key on caller-asserted identity; no stake weighting.** Duplicate of this entry: invalid, no reward.
- **K-H-13 Key isolation has no real external signer; digest signing is an oracle.** Duplicate of this entry: invalid, no reward.
- **K-H-14 Live observer: first snapshot and first schedule are trusted absolutely.** Duplicate of this entry: invalid, no reward.
- **K-H-15 Live RPC curl subprocess is PATH-resolved and inherits loader/TLS environment in two of three call sites.** Duplicate of this entry: invalid, no reward.
- **K-H-16 Marked "current" test count is already drifted, so the evidence gate is red and README's drift claim is wrong.** Duplicate of this entry: invalid, no reward.
- **K-H-17 Native programs are classified/shape-validated, not executed.** Duplicate of this entry: invalid, no reward.
- **K-H-18 Net-runtime Hello identity is claimed, not authenticated.** Duplicate of this entry: invalid, no reward.
- **K-H-19 No QUIC transport; UDP ingestion is loopback/ephemeral only.** Duplicate of this entry: invalid, no reward.
- **K-H-20 Persistence hashes are unkeyed; authentication is opt-in.** Duplicate of this entry: invalid, no reward.
- **K-H-21 Plain (unauthenticated) ingest credits completeness, FEC recovery, and repair fulfilment.** Duplicate of this entry: invalid, no reward.
- **K-H-22 PQ key registry is caller-held, not consensus state.** Duplicate of this entry: invalid, no reward.
- **K-H-23 PQ libraries are unaudited / provisional; no side-channel review.** Duplicate of this entry: invalid, no reward.
- **K-H-24 PQ replay protection has no durable store.** Duplicate of this entry: invalid, no reward.
- **K-H-25 Release workflow: unpinned attestation action, tag/target mismatch, no pre-release gate.** Duplicate of this entry: invalid, no reward.
- **K-H-26 Repair peer registry: unauthenticated endpoint/stake/version, first-come fill.** Duplicate of this entry: invalid, no reward.
- **K-H-27 Repair serve gate is not bound to signed-request verification.** Duplicate of this entry: invalid, no reward.
- **K-H-28 RPC has no rate limiting; batch + simulate is an amplification path.** Duplicate of this entry: invalid, no reward.
- **K-H-29 RPC sendTransaction queues without signature verification or preflight.** Duplicate of this entry: invalid, no reward.
- **K-H-30 sBPF/CPI execution is a research subset, not consensus execution.** Duplicate of this entry: invalid, no reward.
- **K-H-31 Secret material handling is best-effort, with no HSM/KMS.** Duplicate of this entry: invalid, no reward.
- **K-H-32 Snapshot bootstrap has no consensus proof and no Agave format.** Duplicate of this entry: invalid, no reward.
- **K-H-33 TPU priority is caller-supplied and unverified, yet evicts queued transactions.** Duplicate of this entry: invalid, no reward.
- **K-H-34 TPU queue: unverified priority and source identity enable starvation/Sybil.** Duplicate of this entry: invalid, no reward.
- **K-H-35 Turbine fanout ordering is a non-canonical model; neighbour forwards missing.** Duplicate of this entry: invalid, no reward.
- **K-H-36 Equivocation quarantine does not carry across bound-credit epochs; id rotation bypasses replay quarantine.** `small_operator_work_proof.rs:1367-1415,2973-3015, replay_contribution_ledger.rs:365-425` — Fresh ledger per epoch, quarantine keyed only by operator_id; equivocator earns again. Duplicate of this entry: invalid, no reward.
- **K-H-37 Bound verifier never recomputes challenged/assigned set.** `small_operator.rs:207-265, small_operator_work_proof.rs:683-724` — Caller-supplied challenged set trusted; biased assigner gives allies easy chunks within quota. Duplicate of this entry: invalid, no reward.
- **K-H-38 GuardedSigner bound signing lacks equivocation/slot-monotonicity protection.** `key_isolation.rs:1020,1438-1505` — No last slot/digest remembered; conflicting digests same slot or rollback sign with valid signatures. Duplicate of this entry: invalid, no reward.
- **K-H-39 WS base58 notifications quadratic and re-encoded per target.** `ws_service.rs:182,827,897,1073-1095,2500,2695` — Naive O(n^2) base58, encoded to measure length and per fan-out target; 64KiB account stalls service. Duplicate of this entry: invalid, no reward.
- **K-H-40 Oracle JSON parsers cap bytes/depth not node count; duplicate-key check quadratic.** `shc-oracle block_export.rs:102,506-514,752-781, census.rs:74,280,522` — 64MiB expands to >1GB tree / O(n^2) key checks from hostile RPC/file. Duplicate of this entry: invalid, no reward.
- **K-H-41 Consensus equivocation detection rescans all votes per equivocator.** `consensus_runtime.rs:818,954-1053` — Within caps ~10^11 entry visits; quadratic tally recompute amplification. Duplicate of this entry: invalid, no reward.
- **K-H-42 sBPF version 0-3 accepted but semantics always V3.** `sbpf.rs:1165-1167,1819,1937-1955` — call/callx/JMP32 version rules ignored; V0-V2 programs mis-execute, crafted encodings over-accepted. Duplicate of this entry: invalid, no reward.
- **K-H-43 ALU32 add/sub/mul zero-extend instead of sign-extend.** `sbpf.rs:7766-7794` — add32/sub32/mul32 results diverge from canonical upper half; later compares/stores diverge. Duplicate of this entry: invalid, no reward.
- **K-H-44 PDA syscalls abort on derivation failure instead of r0=1.** `sbpf.rs:3918` — On-curve/exhausted bump aborts VM; programs handling failure branch fail here, commit on chain. Duplicate of this entry: invalid, no reward.
- **K-H-45 CPI data-write bypasses realloc growth limit and rent.** `sbpf.rs:5082-5119, exec.rs:1746-1813` — Owned account grows 0 to 10MiB in one dispatch, can land with 1 lamport; bridge netting/exemption incomplete. Duplicate of this entry: invalid, no reward.
- **K-H-46 Rent epoch non-monotonic: rent evasion or fabricated arrears.** `bank_accounts.rs:170-177,1738-1815,2079-2085` — Rewrite with current rent_epoch defers rent forever; past epoch charges arrears/purge. Duplicate of this entry: invalid, no reward.
- **K-H-47 Rent distributable deducted but never credited or preserved.** `bank_accounts.rs:1519,2105-2158,2285-2295` — Supply shrinks by burn+distributable; owed rent record deleted on rooting. Duplicate of this entry: invalid, no reward.
- **K-H-48 Live state unbounded but snapshot caps 1M accounts: unpersistable state.** `state.rs:458-512, pipeline.rs:3325-3335, persist.rs:198,1062-1085` — Dust accounts grow past cap; node executes but can never save/restart. Duplicate of this entry: invalid, no reward.
- **K-H-49 Bank retained history unbounded across forks.** `bank_accounts.rs:510-545,1493-1504,1780-1795` — Per-bank limits only; 1,024 forks retain divergent versions, memory multiple of configured bound. Duplicate of this entry: invalid, no reward.
- **K-H-50 Bootstrap snapshot bound 256GiB/stage, 1TiB/chain vs 1GiB sync/persist caps.** `snapshot_bootstrap.rs:145-147,786, snapshot_sync.rs:109, persist.rs:221` — Oversized manifest commits bandwidth/disk to snapshot that can never load. Duplicate of this entry: invalid, no reward.
- **K-H-51 Snapshot-sync allocation amplification and triple-copy assembly.** `snapshot_sync.rs:706-723,985-1012` — Manifest geometry allocates tens of MB pre-chunk; assembly peak >3x total_len, >3GiB at cap. Duplicate of this entry: invalid, no reward.
- **K-H-52 Duplicate journal retry does not bind next_seq_after; can brick replay.** `persist.rs:2108-2180, persist_compact.rs:991-1002` — Retry with different claimed seq accepted, later append hash-chained then replay refuses permanently. Duplicate of this entry: invalid, no reward.
- **K-H-53 Recovery progress floor caps pruned count at per-file cap: stale rollback.** `persist_compact.rs:1595-1600,2695-2710,3131-3243` — Lifetime pruned >1M capped, stale generation passes not-stale check and installs over newer history. Duplicate of this entry: invalid, no reward.
- **K-H-54 Save paths materialize full encoding before size check, decode generations under lock.** `persist.rs:812-842,1062-1140,3174-3208` — Several GiB peak at cap; lock-held decodes stall appenders. Duplicate of this entry: invalid, no reward.
- **K-H-55 Compaction hard-codes classic rent/no blockhash queue.** `persist_compact.rs:1561-1661, persist.rs:2354-2460` — Restart-configured journals cannot compact; grow to caps, appends refuse. Duplicate of this entry: invalid, no reward.
- **K-H-56 ShredVersionGate Exact(0) silently disables gate.** `gossip_crds.rs:318-334` — Exact(0) admits all shred versions at admission/selection; wrong-cluster peers admitted. Duplicate of this entry: invalid, no reward.
- **K-H-57 Per-IP QUIC caps key exact IpAddr: v4-mapped and IPv6 /64 evasion.** `tpu_service.rs:2702,2790, canonical_net.rs:4632,4672` — Address rotation doubles/freshens caps and churn; connection-table Sybil fill. Duplicate of this entry: invalid, no reward.
- **K-H-58 Stake per-connection not per-peer: sibling keeps staked reserve after downgrade.** `tpu_service.rs:2862,2968-3025` — Downgraded peer spends reserve via sibling; shared bucket last-writer-wins. Duplicate of this entry: invalid, no reward.
- **K-H-59 Expired connections not swept before cap checks.** `tpu_service.rs:2790-2967, canonical_net.rs:4672-4700` — Expired authenticated connections lock out honest newcomers, burn churn token. Duplicate of this entry: invalid, no reward.
- **K-H-60 TPU buffered-bytes cap global-only: trickling partial streams pin pool.** `canonical_net.rs:4538-4550,4749-4880` — One IP pins ~63% of 8MiB pool, chunk refresh defeats TTL; slowloris starves ingress. Duplicate of this entry: invalid, no reward.
- **K-H-61 RPC snapshot no freshness: getHealth/getSlot ok forever on stale state.** `rpc_service.rs:1428-1445,2335-2342,3043-3075` — No timestamp/age; stalled updater serves old slot labelled healthy. Duplicate of this entry: invalid, no reward.
- **K-H-62 getLatestBlockhash returns processed blockhash under finalized context.** `rpc_service.rs:1497-1530,3100-3124` — Finalized context paired with processed/fork blockhash; client expiry math wrong. Duplicate of this entry: invalid, no reward.
- **K-H-63 Notification fan-out silently truncates, no dropped counter.** `rpc_service.rs:119,1798-1825,3829-3931` — Newest subscribers starved, terminal notifications lost, monitoring blind. Duplicate of this entry: invalid, no reward.
- **K-H-64 slot_notifications bypass snapshot/monotonicity/commitment ceilings.** `rpc_service.rs:3746-3788` — Inflated caller root delivers finalized notifications beyond actual finalized slot. Duplicate of this entry: invalid, no reward.
- **K-H-65 state demo --force is no-op: files overwritten/deleted without it.** `shc-cli main.rs:1034-1167` — Pointing at dir with demo-named files destroys contents despite help implying force gate. Duplicate of this entry: invalid, no reward.
- **K-H-66 Config/data-dir symlink checks final-component-only, canonical target unvalidated.** `main.rs:1578-1848, validator_runtime.rs:2885-2906` — Symlinked parent to forbidden dir passes doctor; config substitution TOCTOU. Duplicate of this entry: invalid, no reward.
- **K-H-67 Derived Debug on ValidatorNodeConfig leaks rpc_url API key.** `validator_runtime.rs:2463-2481,2963-2967,3330-3338` — {:?} logging emits unredacted provider URL defeating redaction. Duplicate of this entry: invalid, no reward.
- **K-H-68 WS sessions closed silently on label eviction/auth expiry.** `ws_service.rs:1553-1562,2619-2638` — Transport/model diverge, half-open sockets, clients cut without close frames. Duplicate of this entry: invalid, no reward.
- **K-H-69 Auth lockout keyed by claimed label: victim-principal DoS.** `ws_service.rs:1510-1692` — 5 failed auths under victim label lock legitimate principal, repeatable. Duplicate of this entry: invalid, no reward.
- **K-H-70 Readiness Healthy on frozen evidence; rates lifetime-cumulative.** `validator_runtime.rs:1940-1955,3842-4035` — Frozen tip + resource samples stays Healthy while ingest/replay dead. Duplicate of this entry: invalid, no reward.
- **K-H-71 OperatorStatus health Healthy for zero roots/invalid snapshots, no freshness.** `operator_status.rs:646-785` — Placeholder snapshot renders healthy/valid; monitors green on invalid state. Duplicate of this entry: invalid, no reward.
- **K-H-72 Intra-batch duplicate set poisons resubmission after non-landing attempt.** `pipeline.rs:1407-1511` — Non-consumed id later in batch classified duplicate, valid tx silently dropped. Duplicate of this entry: invalid, no reward.
- **K-H-73 Loaded-accounts size ignores 64B/account + 8248B/ALT canonical terms.** `pipeline.rs:3119-3638, compute_budget.rs:1184-1186` — Undercount passes load locally, canonical rejects; block cost understated. Duplicate of this entry: invalid, no reward.
- **K-H-74 Default CU classifies ALT/Stake/Vote at 200k: priority fee inflated ~34x.** `pipeline.rs:2332-2428, compute_budget.rs:663-702` — Native builtins charged sBPF default when price set without limit. Duplicate of this entry: invalid, no reward.
- **K-H-75 Admission CU estimate 3,000 for instructions executed under 200k bound.** `pipeline.rs:1923-1937,2837-2857` — Admission admits ~66x bound-program work than priced. Duplicate of this entry: invalid, no reward.
- **K-H-76 Seen-ID expiry stripped on snapshot/restart restore; eviction flood replays still-valid transaction.** `persist.rs:787-803`, `exec.rs:214-228,436-443`, `pipeline.rs:1451-1455` — Snapshot persists bare seen IDs, restore re-records them evictable (no last-valid height) while blockhash queue survives restart; flood evicts a landed ID in sorted order and the original signed transfer debits again within validity. Duplicate of this entry: invalid, no reward.
- **K-H-77 Restart silently drops admission controller, explicit ALT context, and limits.** `persist.rs:2599-2612,2825-2836`, `pipeline.rs:676-694,743-756,918-935` — RestartState omits admission/ALT context/limits; rebuilt pipeline is admission-free and falls back to queue-derived SlotHashes, reopening early ALT close. Duplicate of this entry: invalid, no reward.
- **K-H-78 Votor twin self-equivocation is signable and undetectable end-to-end.** `votor_safety_twin.rs:1408-1500`, `key_isolation.rs:1198,1255-1265,1438-1505`, `consensus_model.rs:1510-1529` — Mutually exclusive votes both sign via GuardedSigner, classifier misses round-2 pairs, rotation returns old signer and misattributes audit entry. Duplicate of this entry: invalid, no reward.
- **K-H-79 Duplicate instruction metas clone full account data per meta before 64-account cap.** `shc-oracle sbpf_pipeline.rs:2379-2392`, `sbpf_devnet.rs:164,391`, `wire.rs:551-564` — ~1,030 indices to one 10 MiB account clone ~10 GiB from a 1,232-byte transaction in replay path. Duplicate of this entry: invalid, no reward.
- **K-H-80 Third oracle JSON parser has no global node cap.** `shc-oracle devnet_accounts.rs:110,246,1181-1190` — Depth/key/item caps but no total-node cap; 32 MiB hostile RPC response expands past 1 GiB tree. Duplicate of this entry: invalid, no reward.

### Medium (145)

- **K-M-01 A forged state diff can rewrite system-owned accounts and create program-owned data accounts.** Duplicate of this entry: invalid, no reward.
- **K-M-02 Account locks cover only declared accounts; lookup tables are operator-trusted and unlocked.** Duplicate of this entry: invalid, no reward.
- **K-M-03 Account version/nonce reset on delete-and-recreate defeats stale-diff guard (ABA).** Duplicate of this entry: invalid, no reward.
- **K-M-04 Account-data cloning amplification in execution.** Duplicate of this entry: invalid, no reward.
- **K-M-05 Activation authority is caller-constructed, not governance.** Duplicate of this entry: invalid, no reward.
- **K-M-06 Admission controller trusts declared class/cost inputs.** Duplicate of this entry: invalid, no reward.
- **K-M-07 Admission cost model undercharges data-heavy and Memo work.** Duplicate of this entry: invalid, no reward.
- **K-M-08 Admission fairness: one source can fill the queue; bursts reset on restart.** Duplicate of this entry: invalid, no reward.
- **K-M-09 Ancestor/orphan resolution trusts assertions and placeholders.** Duplicate of this entry: invalid, no reward.
- **K-M-10 Audit bundle seals successfully over a failed dependency audit; scope misses root build config; verify ignores bundle subdirectories remainder.** Duplicate of this entry: invalid, no reward.
- **K-M-11 Audit-package manifest records content only: modes, exec bits, and empty dirs are invisible.** Duplicate of this entry: invalid, no reward.
- **K-M-12 Bank state-root construction allocates six vectors per account; live_accounts scans the whole index and each account's history.** Duplicate of this entry: invalid, no reward.
- **K-M-13 Bench bundle can "pass" on self-reported numbers: TPS unverified, roots pinned only for smoke config, dirty tree and binary swap u remainder.** Duplicate of this entry: invalid, no reward.
- **K-M-14 bench-bundle honours an external CARGO_TARGET_DIR and runs steps against a stale binary after a failed build.** Duplicate of this entry: invalid, no reward.
- **K-M-15 Bound commitment salt entropy and early/late equivocation gaps.** Duplicate of this entry: invalid, no reward.
- **K-M-16 check.sh unsets CARGO_TARGET_DIR then reads it: the external-target opt-in is dead code.** Duplicate of this entry: invalid, no reward.
- **K-M-17 CI does not run several claimed gates; shellcheck is optional and main-branch runs can be cancelled.** Duplicate of this entry: invalid, no reward.
- **K-M-18 CI installs shellcheck unpinned via sudo apt, and the runner image floats.** Duplicate of this entry: invalid, no reward.
- **K-M-19 CLI bench budgets are per-flag only; combined maxima are a local resource-exhaustion footgun.** Duplicate of this entry: invalid, no reward.
- **K-M-20 Dependabot grouping/coverage gaps: grouped minor+patch, no cooldown, toolchain and advisory pin untracked.** Duplicate of this entry: invalid, no reward.
- **K-M-21 Diff sync declares completion from target-reported height without root verification.** Duplicate of this entry: invalid, no reward.
- **K-M-22 docs/SUPPLY-CHAIN.md quotes a stale Cargo.lock hash and a superseded run record.** Duplicate of this entry: invalid, no reward.
- **K-M-23 Duplicate, expired and unsupported transactions pay full auth/convert cost before rejection.** Duplicate of this entry: invalid, no reward.
- **K-M-24 Duplicate-shred assembler: unauthenticated conflict destroys honest assembly.** Duplicate of this entry: invalid, no reward.
- **K-M-25 Empty/malformed repair responses burn attempts without peer penalty.** Duplicate of this entry: invalid, no reward.
- **K-M-26 Fragment reassembly: first-copy squatting with self-computed digests.** Duplicate of this entry: invalid, no reward.
- **K-M-27 Future wallclock and maximal outset pin CRDS values.** Duplicate of this entry: invalid, no reward.
- **K-M-28 Gossip pull/push selection is O(table) with reparsing per request.** Duplicate of this entry: invalid, no reward.
- **K-M-29 Headline status claims contradict each other across README, CONTRACT, SECURITY, and checklist dates.** Duplicate of this entry: invalid, no reward.
- **K-M-30 Identity workflow evidence is caller-supplied and unverified.** Duplicate of this entry: invalid, no reward.
- **K-M-31 Internal Transaction encode/decode + execute_batch composition has no authorization at all.** Duplicate of this entry: invalid, no reward.
- **K-M-32 Keypair check ignores ACLs, skips owner check off Linux, and binds no content.** Duplicate of this entry: invalid, no reward.
- **K-M-33 Known-answer coverage is partial, not ACVP/Wycheproof.** Duplicate of this entry: invalid, no reward.
- **K-M-34 Live observer support exclusion resets each snapshot, accepting regressed votes.** Duplicate of this entry: invalid, no reward.
- **K-M-35 Lookup-table resolution is a stale, operator-trusted snapshot; table account can mutate mid-batch.** Duplicate of this entry: invalid, no reward.
- **K-M-36 Native strict CPI gate passes shapes whose real execution prerequisites are unchecked.** Duplicate of this entry: invalid, no reward.
- **K-M-37 No secret scanning in CI; .gitignore leaves release/upgrade artefacts committable.** Duplicate of this entry: invalid, no reward.
- **K-M-38 No signed release/provenance pipeline; upgrade hash is operator-typed from the same channel as the binary.** Duplicate of this entry: invalid, no reward.
- **K-M-39 Non-zero guest exit treated as success for rollback.** Duplicate of this entry: invalid, no reward.
- **K-M-40 Parent-link eviction removes the highest slot, not the oldest.** Duplicate of this entry: invalid, no reward.
- **K-M-41 Priority fees buy no ordering, and the fee-paying admission class is never used.** Duplicate of this entry: invalid, no reward.
- **K-M-42 Public trust-boundary APIs let callers bypass authorization and invariants.** Duplicate of this entry: invalid, no reward.
- **K-M-43 Pull filter is a CPU-amplification and eclipse lever.** Duplicate of this entry: invalid, no reward.
- **K-M-44 Purge tombstones grow unboundedly and do not survive restore.** Duplicate of this entry: invalid, no reward.
- **K-M-45 QUIC admission labels anonymous asserted stake as Staked.** Duplicate of this entry: invalid, no reward.
- **K-M-46 QUIC boundary model keys connections by address, not identity/stake.** Duplicate of this entry: invalid, no reward.
- **K-M-47 QUIC max_stream_bytes budget is configured but never enforced.** Duplicate of this entry: invalid, no reward.
- **K-M-48 Reader-thread error frames can interleave with runtime replies.** Duplicate of this entry: invalid, no reward.
- **K-M-49 Receipt/credit ledgers are in-memory and single-checker.** Duplicate of this entry: invalid, no reward.
- **K-M-50 Repair nonce replay set clears entirely at 65,536 entries.** Duplicate of this entry: invalid, no reward.
- **K-M-51 Repair nonces are deterministic, collidable, and replay window clears wholesale.** Duplicate of this entry: invalid, no reward.
- **K-M-52 Repair peer selection trusts claimed stake and is predictable.** Duplicate of this entry: invalid, no reward.
- **K-M-53 Repair replay cache fails closed under flood and purges approximately.** Duplicate of this entry: invalid, no reward.
- **K-M-54 Repair request nonces are predictable sequential counters.** Duplicate of this entry: invalid, no reward.
- **K-M-55 Repair tick/select_peer amplification: full sort and full peer scan per dispatch.** Duplicate of this entry: invalid, no reward.
- **K-M-56 Replay-guard snapshot has no rollback resistance.** Duplicate of this entry: invalid, no reward.
- **K-M-57 Runtime proposals are unauthenticated and parentless; fork choice ignores ancestry.** Duplicate of this entry: invalid, no reward.
- **K-M-58 SBOM and supply-chain check omit every non-Cargo input; workspace components get crates.io purls.** Duplicate of this entry: invalid, no reward.
- **K-M-59 Scheduler canonical-order precondition is unenforced.** Duplicate of this entry: invalid, no reward.
- **K-M-60 Scheduler materializes reader fan-in edges and allocates hash sets per transaction.** Duplicate of this entry: invalid, no reward.
- **K-M-61 Seen-id window: over-reservation, large default memory, silent restore truncation.** Duplicate of this entry: invalid, no reward.
- **K-M-62 Serve gate: Sybil identities, duplicate-window eviction, unweighted amplification.** Duplicate of this entry: invalid, no reward.
- **K-M-63 Shred-ingest repair candidate generation is unbounded relative to batch size.** Duplicate of this entry: invalid, no reward.
- **K-M-64 Signature verification runs before low-cost admission gates in authenticated ingest.** Duplicate of this entry: invalid, no reward.
- **K-M-65 Single runtime thread can be stalled by one slow peer.** Duplicate of this entry: invalid, no reward.
- **K-M-66 Slot table can be pinned by in-progress attacker slots; first slot has no horizon.** Duplicate of this entry: invalid, no reward.
- **K-M-67 Snapshot-sync manifest carries no identity; shard/partial claims can mislead.** Duplicate of this entry: invalid, no reward.
- **K-M-68 Stake workflow is a model: bare-pubkey signers and non-canonical ramp.** Duplicate of this entry: invalid, no reward.
- **K-M-69 State root is O(entire state) after any commit, with a full preimage allocation.** Duplicate of this entry: invalid, no reward.
- **K-M-70 State root recomputed over all accounts and data on every batch.** Duplicate of this entry: invalid, no reward.
- **K-M-71 systemd units and timer: timeout/env mismatch, tmpfiles mode enforcement, no alert wiring.** Duplicate of this entry: invalid, no reward.
- **K-M-72 TCP simulation node: unauthenticated state mutation and permanent stall.** Duplicate of this entry: invalid, no reward.
- **K-M-73 Thread spawning per stage/wave with inconsistent caps and static-chunk stragglers.** Duplicate of this entry: invalid, no reward.
- **K-M-74 TPU dedup eviction can forget a still-queued transaction.** Duplicate of this entry: invalid, no reward.
- **K-M-75 TPU drain is quadratic; config rates/bursts uncapped.** Duplicate of this entry: invalid, no reward.
- **K-M-76 TPU priority and expiry are caller-asserted; no fairness or eviction.** Duplicate of this entry: invalid, no reward.
- **K-M-77 Transaction id binds only the first signature, so distinct multi-signer transactions alias.** Duplicate of this entry: invalid, no reward.
- **K-M-78 Turbine retransmit budget charges per shred, not per child (up to 200× amplification).** Duplicate of this entry: invalid, no reward.
- **K-M-79 WS clock poisoning and account-update suppression across forks.** Duplicate of this entry: invalid, no reward.
- **K-M-80 process_batch_admitted one source/timestamp; queue/reserve/starvation dead.** `pipeline.rs:918-1005` — Aggregator charges all users one bucket; fairness properties fail at seam. Duplicate of this entry: invalid, no reward.
- **K-M-81 Every batch scans/parses every ALT-owned account.** `pipeline.rs:1173-1215` — O(state) per batch even legacy; funded tables permanently raise batch cost. Duplicate of this entry: invalid, no reward.
- **K-M-82 Batch compute budget ignores scheduler/block cost terms.** `pipeline.rs:2802-2805, compute_budget.rs:1852` — Signatures/locks/data/precompiles free; local block exceeds canonical packing. Duplicate of this entry: invalid, no reward.
- **K-M-83 TPU/RPC ingress rejects all v1 transactions pipeline accepts.** `tpu_service.rs:102,247-286, rpc_service.rs:82, wire_v1.rs:64` — Majority format cannot enter via ingress queues. Duplicate of this entry: invalid, no reward.
- **K-M-84 Two credit paths omit per-identity work burn; digests reusable across epochs.** `small_operator_work_proof.rs:2196-2285, replay_contribution_ledger.rs:211-1005` — Split identities cheaper than model; burn proof replayed epoch to epoch. Duplicate of this entry: invalid, no reward.
- **K-M-85 max_total_weight first-come exclusion / whole-epoch liveness lever.** `small_operator_identity.rs:538-575, replay_contribution_ledger.rs:467-473` — Whale fills cap zeroing honest, or settlement rejects entire epoch. Duplicate of this entry: invalid, no reward.
- **K-M-86 Signed equivocation evidence escapes if invalid-shaped or wrong epoch.** `small_operator_work_proof.rs:1030-1115, replay_contribution_ledger.rs:494-570` — Conflicting signed claims never signature-checked/recorded in those shapes. Duplicate of this entry: invalid, no reward.
- **K-M-87 Duplicate signature verification and per-batch public-value enumeration amplification.** `small_operator_work_proof.rs:1025-1075,2540-3210` — No dedupe before Ed25519; up to ~6M hash derivations per tiny batch. Duplicate of this entry: invalid, no reward.
- **K-M-88 Replication/quota ranks seedless and grindable.** `contribution.rs:811-845, replay_contribution_ledger.rs:1065-1085` — Offline grinding wins replication/quota slots before registration closes. Duplicate of this entry: invalid, no reward.
- **K-M-89 Relayed/archived counts no rate bound; coverage does not scale score.** `contribution.rs:520-670` — 1s/1-permille receipt claims cap relay/archive score, dilutes honest. Duplicate of this entry: invalid, no reward.
- **K-M-90 QuotaCarry not integrated: small operators floored to zero forever.** `small_operator_identity.rs:626-1380` — Bonded small operator quota zero every epoch, never earns. Duplicate of this entry: invalid, no reward.
- **K-M-91 Credited pairs bare tuples, allocation stateless: invented/double allocation.** `small_operator_identity.rs:1356-1380, small_operator.rs:567-615` — Invented/cross-epoch/already-allocated pairs get fresh allocation. Duplicate of this entry: invalid, no reward.
- **K-M-92 bound_work_key operator-specific defeats replication duplicate detection.** `contribution.rs:825-845,1687-1697, small_operator_work_proof.rs:362-380` — Same chunk copies by many identities each earn raw score. Duplicate of this entry: invalid, no reward.
- **K-M-93 Commit/disclosure/response windows no maximum duration.** `small_operator_work_proof.rs:335-348,1004-1765` — Long windows prove knowledge by distant deadline, not timely execution. Duplicate of this entry: invalid, no reward.
- **K-M-94 Salt/expected-response reuse across epochs untracked.** `small_operator_work_proof.rs:2400-3015` — Known old response freshly committed next epoch; copier earns without executing. Duplicate of this entry: invalid, no reward.
- **K-M-95 CODEOWNERS bare org handle invalid, review routing void.** `.github/CODEOWNERS:5-20` — @Solana-HyperCore not user/team; no reviewer requested for security paths. Duplicate of this entry: invalid, no reward.
- **K-M-96 Release docs describe nonexistent workflow and contradictory SBOM.** `docs/RELEASE.md:43-131, CHANGELOG.md:5-13` — Operator cannot dispatch, verification downloads nonexistent SBOM; fake/genuine indistinguishable. Duplicate of this entry: invalid, no reward.
- **K-M-97 CI installs unpinned cargo-audit, audits unpinned advisory DB.** `.github/workflows/ci.yml:150-154` — Floating tool runs unreviewed in CI, results non-reproducible. Duplicate of this entry: invalid, no reward.
- **K-M-98 Dependency audit only push/PR, no schedule.** `.github/workflows/ci.yml:8-10` — New advisory silent until next unrelated push. Duplicate of this entry: invalid, no reward.
- **K-M-99 Licence/source checks claimed, only advisory audit exists.** `docs/SECURITY-MODEL.md, docs/RELEASE.md, ci.yml:137-154` — Relicensing/non-crates.io source passes all gates while docs claim checked. Duplicate of this entry: invalid, no reward.
- **K-M-100 Makefile doctor/bench can execute stale binary with relocated target dir.** `Makefile:23-63` — CARGO_TARGET_DIR builds elsewhere, doctor certifies previous binary. Duplicate of this entry: invalid, no reward.
- **K-M-101 Keyguard sequential loop monopolized ~14h per connection.** `keyguard.rs:157-159,1889-1907` — Trickle frame per 5s deadline x10,000; signer DoS, validator cannot vote. Duplicate of this entry: invalid, no reward.
- **K-M-102 Weak-pattern seeds accepted for hot/PQ keys, screen not wired.** `keyguard.rs:1167,2317, pq_auth.rs:1474-1485, persist.rs:3679` — [1u8;32] etc accepted if pubkey matches; publicly derivable key, no warning. Duplicate of this entry: invalid, no reward.
- **K-M-103 Twin forged self-vote permanently freezes it; future-slot cap fill.** `votor_safety_twin.rs:598,754` — Unauthenticated self-claimed vote freezes forever; 8,192 junk slots exhaust state. Duplicate of this entry: invalid, no reward.
- **K-M-104 Twin per-slot root cap squattable by one validator.** `votor_safety_twin.rs:104,970-982` — 16 roots fill cap before equivocation handling; honest cert never forms. Duplicate of this entry: invalid, no reward.
- **K-M-105 Certificate agreement treats NotarFallback as notarization; signing stake unbound.** `certificate_race.rs:1485-1535` — 60% union yields slow finality; one rank with total stake decides slot. Duplicate of this entry: invalid, no reward.
- **K-M-106 Fallback engine blocks canonical safe-to-notar/skip transitions.** `certificate_race.rs:204-268,983-1158` — Two components give opposite instructions; slot stalls instead of recovering. Duplicate of this entry: invalid, no reward.
- **K-M-107 Equivocation classifier misses round-2 mutually exclusive pairs.** `consensus_model.rs:1510-1529, consensus_runtime.rs:2201-2278` — Finalize+SkipFallback etc never equivocation in detector; no exclusion. Duplicate of this entry: invalid, no reward.
- **K-M-108 score_fork_choice forged/stale/future vote disenfranchises validator.** `consensus_model.rs:1674-1745` — Two forged entries erase any validator fork-choice weight all slots. Duplicate of this entry: invalid, no reward.
- **K-M-109 Vote tallies no slot/root/epoch binding: cross-epoch replay.** `consensus_model.rs:721-795,2789, consensus_runtime.rs:1920` — Tally/cert presented for other block/epoch; old votes replay indefinitely. Duplicate of this entry: invalid, no reward.
- **K-M-110 Leader schedule provenance forgeable; duplicate validators double-counted.** `consensus_model.rs:506-510,3221,3408` — Caller mints ImportedCanonical; duplicate stake inflates leader probability. Duplicate of this entry: invalid, no reward.
- **K-M-111 Lockout off-by-one between modules; tower no identity; threshold caller-set 1%.** `consensus_model.rs:1094-1100, vote_observe.rs:3390-3589` — Premature fork switch or switch decision with fabricated support. Duplicate of this entry: invalid, no reward.
- **K-M-112 Proposal-cap squatting by claimed leader.** `consensus_runtime.rs:790-817` — 64 junk roots fill slot cap, honest proposal rejected, fake equivocation evidence. Duplicate of this entry: invalid, no reward.
- **K-M-113 note_ancestors never links queried slot, hashes ignored.** `shred_ingest.rs:1946-2035` — Fabricated gaps accepted, orphan progress overstated, replay blocked. Duplicate of this entry: invalid, no reward.
- **K-M-114 Gossip selection cursor shared mutable, empty pulls rotate it.** `gossip_crds.rs:3179,4588-4746` — Cross-peer selection manipulation/starvation within byte budget. Duplicate of this entry: invalid, no reward.
- **K-M-115 Repair peer score concentrates requests predictably.** `repair_service.rs:2083-2108` — Rendezvous spread dwarfed; top peer wins nearly every key, DoS/withholding target. Duplicate of this entry: invalid, no reward.
- **K-M-116 Balance-exempt accounts rewritten every epoch.** `bank_accounts.rs:1955-2031,2064-2155` — O(exempt) writes/root churn per epoch, retained history growth. Duplicate of this entry: invalid, no reward.
- **K-M-117 Repeat blockhash after 300-entry eviction resurrects ordinary and durable-nonce transactions.** `blockhash_nonce.rs:113,390-392,429-431,512-520`, `pipeline.rs:2916-2922,2985` — Duplicate-blockhash check scans only retained window; re-registered hash makes old transactions fresh and rotates durable nonce back to previous value. Duplicate of this entry: invalid, no reward.
- **K-M-118 Closed ALT resurrects through operator-installed snapshot after purge.** `pipeline.rs:1173-1215,3039-3041`, `alt_program.rs:854-855`, `state.rs:478` — Purged table account leaves nothing for conflict check to invalidate, so stale operator table contents resolve accounts indefinitely. Duplicate of this entry: invalid, no reward.
- **K-M-119 TPU requeue resurrects expired transactions; drained leases never invalidated.** `tpu_service.rs:1975,1985,2001,2028` — requeue takes no height and never checks last-valid height; no ack invalidates a forwarded lease, same lease requeues up to 16 times. Duplicate of this entry: invalid, no reward.
- **K-M-120 Live observer carries stale prior-epoch vote-account stake into new epoch.** `vote_observe.rs:5531,5595,6073,6156` — Omitted vote accounts leave prior epoch map installed; finality/fork-choice computed from stale stake with no epoch-match check. Duplicate of this entry: invalid, no reward.
- **K-M-121 Top-level native dispatch does not bind invoked program account.** `pipeline.rs:2292-2303,3241-3304` — Dispatch by program ID only; no existence/owner/executable check on invoked native program account. Duplicate of this entry: invalid, no reward.
- **K-M-122 CPI native gate bypasses exact account/authority shape validators.** `sbpf.rs:4845-5005,5082-5141` — validate_native_cpi_instruction adds only limited checks; wrong counts/positions, readonly state, missing authority signers reach native adapter. Duplicate of this entry: invalid, no reward.
- **K-M-123 SPL Token, ATA, Memo v1 missing from CPI native/core-program inventory.** `sbpf.rs:4678-4697,5420-5482` — Token/ATA/Memo-v1 registrable as ordinary executors bypassing native gate; cannot be routed through native gate either. Duplicate of this entry: invalid, no reward.
- **K-M-124 RPC bearer-token scan runs before rate-limit refusal.** `rpc_service.rs:102,2086,2165,2617,2726` — Full constant-time scan of up to 1,024 tokens per request before rate check; tiny invalid-token requests burn scan even when bucket exhausted. Duplicate of this entry: invalid, no reward.
- **K-M-125 WS account subscriptions retain full account state outside queue byte budgets.** `ws_service.rs:706,2755,2785` — Retained last_account_key with full data, no TTL, uncharged: 8,192 subs x 64 KiB = 512 MiB vs 64 MiB nominal budget. Duplicate of this entry: invalid, no reward.
- **K-M-126 WS publish scans all sessions for auth expiry on every publish.** `ws_service.rs:2619,2640,2695,2796` — Full session scan per publish even with zero authenticated sessions; 10k writes x 16,384 sessions per block. Duplicate of this entry: invalid, no reward.
- **K-M-127 WS coalescing enqueue linearly scans session queue per notification.** `ws_service.rs:2492,2525` — Queue find per notification; hard-cap slot publish ~537M comparisons. Duplicate of this entry: invalid, no reward.
- **K-M-128 WS expiry purge quadratic in subscriptions x queue/leases.** `ws_service.rs:1933,2157` — Purge per expired subscription rescans queue and leases; hard-cap sweep ~537M entry scans. Duplicate of this entry: invalid, no reward.
- **K-M-129 Repair FEC observation scans all wants for a 32-index FEC set.** `repair_service.rs:1771,1914,1943` — Surplus scan filters entire want set per FEC set; max slot 8.4M-67M want-key scans. Duplicate of this entry: invalid, no reward.
- **K-M-130 Shred ingest rescans all FEC sets on every accepted shred.** `shred_ingest.rs:1331,2964` — Quadratic per slot: 32,768 shreds x ~2,048 set visits for one max slot. Duplicate of this entry: invalid, no reward.
- **K-M-131 Shred expire_timeouts x record_retry min-scan quadratic.** `shred_ingest.rs:3449,3496` — Full retry-table min scan per expired repair; hard caps ~4.3B comparisons in one call. Duplicate of this entry: invalid, no reward.
- **K-M-132 Shred plan_repairs peer selection uncharged when all peers capped.** `shred_ingest.rs:1647,3611` — Token charged only on success; saturated peers make every candidate scan all peers free, repeatable per tick. Duplicate of this entry: invalid, no reward.
- **K-M-133 RPC/WS auth and rate limiting opt-in, unset by default; anonymous gets all scopes.** `rpc_service.rs:2329-2330,2431,2444`, `ws_service.rs:395-413,1372-1374,2005` — Only constructors default auth_policy/rate_limit None and require_authenticated false; send/simulate/subscribe exposed if wired directly; window advancement caller-driven. Duplicate of this entry: invalid, no reward.
- **K-M-134 Gossip selection sorts whole table per small response, no early exit.** `gossip_crds.rs:254,4550,4588,4610,4694` — Full scan + sort of up to 1,048,576 entries per 1,188-byte pull/push response, iterates past full budget. Duplicate of this entry: invalid, no reward.
- **K-M-135 TPU peek/drain/expire/evict rescan or resort whole queue.** `tpu_service.rs:1640,1964,1985,2001,2100` — Linear head scan, full sort to drain 1, expire copies whole queue even when nothing expired, eviction linear scan + memmove. Duplicate of this entry: invalid, no reward.
- **K-M-136 Bank epoch is slot/slots_per_epoch; no warmup epoch schedule.** `bank_accounts.rs:523-524,834,1365,1417,1512,1882`, `validator_runtime.rs:2003` — Canonical warmup offset absent and undisclosed; rent_epoch rejected as future, rent boundaries and manifests wrong, gate epoch allowance off. Duplicate of this entry: invalid, no reward.
- **K-M-137 Explicit ALT context silently diverges from blockhash-queue slot forever.** `pipeline.rs:724-756` — Installed AltContext always wins, never cross-checked or advanced; stale/future context judges ALT usability at unrelated slot, early close unbounded. Duplicate of this entry: invalid, no reward.
- **K-M-138 Stake reward re-dating retroactively de-effectivizes earlier rewards, can skip cooldown.** `stake_workflow.rs:181-182,746-747,1292,1322` — Aggregate reward_epoch overwritten per credit; later credit flips earlier rewards ineffective, same-epoch deactivate excludes aggregate from cooldown. Duplicate of this entry: invalid, no reward.
- **K-M-139 Config/data-dir permission enforcement only in doctor, not run commands.** `shc-cli main.rs:1657,1688,2060,2276`, `docs/VALIDATOR-RUNBOOK.md:252` — World-writable config and missing data_dir pass config check/dry-run/pipeline-local green; only doctor checks, nothing invokes it. Duplicate of this entry: invalid, no reward.
- **K-M-140 Omitted node/paths/safety config sections silently default.** `validator_runtime.rs:2492-2510,3361-3550` — No required-key tracking; truncated config silently becomes local observer with default data_dir, exit 0. Duplicate of this entry: invalid, no reward.
- **K-M-141 Doctor permission model passes group-writable/world-readable data_dir, non-root config owner, unchecked parents.** `shc-cli main.rs:1770-1900` — 0775/0755 data_dir passes, config owned by arbitrary third user passes, parent dirs and group membership unchecked. Duplicate of this entry: invalid, no reward.
- **K-M-142 Systemd unit validator certifies attacker-writable binary/config paths and broad ReadWritePaths.** `validator_runtime.rs:5256-5285,5460-5493` — Any absolute path ending /hypercore and any .toml pass; ReadWritePaths allows config/binary dirs and extra paths. Duplicate of this entry: invalid, no reward.
- **K-M-143 devnet and block-export exit 0 on incomplete/diverged evidence.** `shc-oracle devnet.rs:138-143`, `shc-cli main.rs:1393-1402,1544-1555` — complete() ignores provenance.incomplete and diverged totals; automation green on diverged evidence. Duplicate of this entry: invalid, no reward.
- **K-M-144 Release job exposes OIDC and write tokens to dependency build code.** `.github/workflows/release.yml:24-27,66-76` — contents/id-token/attestations write apply during cargo build; proc-macros/build scripts can mint OIDC token and forge provenance. Duplicate of this entry: invalid, no reward.
- **K-M-145 All workflows reference deleted scripts/ and deploy/; advisory audit never runs, release cannot complete.** `.github/workflows/ci.yml:132-256`, `pin-bump.yml:40-63`, `release.yml:86` — Scheduled pin-bump and manual release also dead; no RustSec audit path runs. Duplicate of this entry: invalid, no reward.

### Low (115)

- **K-L-01 Admission clock and prune-scan edge cases.** Duplicate of this entry: invalid, no reward.
- **K-L-02 Authorization re-parses the signed message on every transaction.** Duplicate of this entry: invalid, no reward.
- **K-L-03 Build identity in --version/doctor is forgeable and unsanitised; version is a placeholder.** Duplicate of this entry: invalid, no reward.
- **K-L-04 Checked wire builders still copy before rejecting; infallible builders panic.** Duplicate of this entry: invalid, no reward.
- **K-L-05 Contact-info socket resolution and deshred bounds.** Duplicate of this entry: invalid, no reward.
- **K-L-06 Copyright identity mismatch (NOTICE/README vs founder) — fixed 2026-12-28, copyright now Hypercore Foundation.** Duplicate of this entry: invalid, no reward.
- **K-L-07 Deterministic predictable selection/nonces throughout.** Duplicate of this entry: invalid, no reward.
- **K-L-08 Equivocation evidence caps silently drop records.** Duplicate of this entry: invalid, no reward.
- **K-L-09 Fee-payer purge loses the nonce increment; state seeding bypasses purge invariant.** Duplicate of this entry: invalid, no reward.
- **K-L-10 fully_authenticated overstates what was individually authenticated.** Duplicate of this entry: invalid, no reward.
- **K-L-11 Installed admission controller is silently bypassed by process_batch.** Duplicate of this entry: invalid, no reward.
- **K-L-12 JSON-RPC notifications are answered and execute side effects.** Duplicate of this entry: invalid, no reward.
- **K-L-13 KAT bundle provenance validation permits inflated labels.** Duplicate of this entry: invalid, no reward.
- **K-L-14 Legacy encode_partial silently truncates lengths.** Duplicate of this entry: invalid, no reward.
- **K-L-15 Memo covered-shape account helper (duplicate/writable rejection) is not used by pipeline or replay.** Duplicate of this entry: invalid, no reward.
- **K-L-16 No signed releases / SLSA provenance; duplicate-crate strictness not enforced in CI.** Duplicate of this entry: invalid, no reward.
- **K-L-17 Pipeline configuration knobs are unvalidated trust boundaries.** Duplicate of this entry: invalid, no reward.
- **K-L-18 PQ/KAT report types are forgeable; audit status and measurements can drift.** Duplicate of this entry: invalid, no reward.
- **K-L-19 QUIC close_stream resurrects idle-expired connections; admit never expires first.** Duplicate of this entry: invalid, no reward.
- **K-L-20 Raw batch verification silently diverges from single verification above 4 KiB messages.** Duplicate of this entry: invalid, no reward.
- **K-L-21 Repair config extremes and tick complexity.** Duplicate of this entry: invalid, no reward.
- **K-L-22 System program self-withdrawal and absent-account semantics are inconsistent.** Duplicate of this entry: invalid, no reward.
- **K-L-23 systemd units have no TimeoutStartSec bound.** Duplicate of this entry: invalid, no reward.
- **K-L-24 Thread spawning per stage/wave and per-transaction hash-set allocations.** Duplicate of this entry: invalid, no reward.
- **K-L-25 TPU forwarding drain is destructive with no failure recovery.** Duplicate of this entry: invalid, no reward.
- **K-L-26 Fork choice halts despite finalized pin; round-2-only support can win.** `consensus_runtime.rs:1320-1400` — Competing threshold root griefs choice to None; un-notarized support decides. Duplicate of this entry: invalid, no reward.
- **K-L-27 Proof digest unbound/reusable across votes/blocks.** `consensus_runtime.rs:1596-1672` — One non-zero digest makes arbitrary forged set decision-eligible. Duplicate of this entry: invalid, no reward.
- **K-L-28 Opposite equivocation-quarantine ordering in observation path.** `vote_observe.rs:1407-1505` — Stale/mismatched second half undetected, equivocated stake counted. Duplicate of this entry: invalid, no reward.
- **K-L-29 Invalid stream/packet attempts refresh activity, defeat squatter preemption.** `tpu_service.rs:3054-3210` — Bogus attempts keep half-open squatter non-idle full handshake timeout. Duplicate of this entry: invalid, no reward.
- **K-L-30 Ping cache exact SocketAddr, no v4-mapped normalization; rate_limit 0 allowed.** `gossip_ping_pong.rs:414-430,571-683` — Honest dual-stack peers never ping-verified, excluded from active set. Duplicate of this entry: invalid, no reward.
- **K-L-31 Duplicate-shred assembler future wallclock unexpirable.** `gossip_crds.rs:1850-1968` — Future-dated chunks pin pending table/bytes effectively forever. Duplicate of this entry: invalid, no reward.
- **K-L-32 usable_endpoint allow_private permits broadcast/0.0.0.0/8.** `canonical_net.rs:1728-1736` — Malicious contact-info steers dials to broadcast/LAN amplification. Duplicate of this entry: invalid, no reward.
- **K-L-33 CPI bridge rejects System/sysvar callers not other native programs.** `exec.rs:1412-1426` — Seeds could derive/sign under Vote/Stake/loader IDs if frame guest-influenced. Duplicate of this entry: invalid, no reward.
- **K-L-34 C-ABI write-back stamps merged signer flag, purged owner, duplicate buffers stale.** `sbpf.rs:6627-6720` — Guest-visible is_signer/owner/lamports divergence post-CPI. Duplicate of this entry: invalid, no reward.
- **K-L-35 System Assign/Allocate absent accounts materializes persistent zero-lamport state.** `system_program.rs:748,780-799` — Cross-tx owner/data persistence divergence vs purge semantics. Duplicate of this entry: invalid, no reward.
- **K-L-36 sol_get_return_data validates copied bytes not claimed capacity.** `sbpf.rs:3041-3063` — Over-capacity tail outside memory succeeds here, aborts canonically. Duplicate of this entry: invalid, no reward.
- **K-L-37 sol_get_sysvar offset overflow aborts before graceful codes.** `sbpf.rs:4024-4033` — r0=1/2 cases abort; error ordering divergence. Duplicate of this entry: invalid, no reward.
- **K-L-38 Memo v2 error precedence reversed.** `memo_program.rs:247-261` — Invalid UTF-8 reported before missing signature, opposite canonical. Duplicate of this entry: invalid, no reward.
- **K-L-39 CPI gate rejects idempotent ALT create canonical accepts.** `sbpf.rs:4912-4924, alt_program.rs:668-680` — Same instruction commits top-level, rejected via CPI. Duplicate of this entry: invalid, no reward.
- **K-L-40 Rent per-epoch ceil overcharges vs legacy prorated model.** `bank_accounts.rs:484-503,2079-2106, rent_sysvar.rs:460-485` — Small accounts purged early; two in-tree models disagree. Duplicate of this entry: invalid, no reward.
- **K-L-41 Snapshot-sync content-mismatch wedges complete=false missing=[].** `snapshot_sync.rs:763-770,945-960,1309-1350` — Sync livelock, progress indistinguishable from stall. Duplicate of this entry: invalid, no reward.
- **K-L-42 Checkpoint chain accepts journal records grow head unchanged.** `persist.rs:3770-3810` — Impossible pairing attested by chain verification alone. Duplicate of this entry: invalid, no reward.
- **K-L-43 System nonce path bypasses zero/malformed checks lifetime module enforces.** `system_program.rs:404-896, blockhash_nonce.rs:616-673` — Malformed nonce laundered valid depending instruction position. Duplicate of this entry: invalid, no reward.
- **K-L-44 Dependabot grouping exclusion misses crypto-adjacent transitives.** `.github/dependabot.yml:25-36` — subtle/zeroize/getrandom/PQ transitives grouped, diffs hide in group PR. Duplicate of this entry: invalid, no reward.
- **K-L-45 Local make check weaker than CI, omits PQ/differential/smoke.** `Makefile:56, ci.yml:85-135, docs/RELEASE.md:43-50` — Local release gate passes PQ-linked/fixture-failing tree. Duplicate of this entry: invalid, no reward.
- **K-L-46 PQ-free check three-name grep not allowlist/binary.** `ci.yml:116, docs/VALIDATOR-RUNBOOK.md` — Renamed/forked PQ or transitives pass operator proof. Duplicate of this entry: invalid, no reward.
- **K-L-47 PQ config clippy/test partial.** `ci.yml:57-60,132-135` — shc-cli pq test/bench code never linted/run, rots green. Duplicate of this entry: invalid, no reward.
- **K-L-48 .gitignore bench contradiction; key pattern gaps.** `.gitignore:27-56` — Bench evidence vanishes; wallet/seed filenames committable, no secret scan. Duplicate of this entry: invalid, no reward.
- **K-L-49 Example config/quickstart train unsafe defaults.** `docs/validator.toml.example:24-45, README.md` — Public RPC, floor hardware, sentinel failure invites invented thresholds. Duplicate of this entry: invalid, no reward.
- **K-L-50 No workspace lint policy for forbid(unsafe).** `Cargo.toml:1-11` — New crate/target without attribute passes while zero-unsafe claimed. Duplicate of this entry: invalid, no reward.
- **K-L-51 CHANGELOG records deletions that did not happen.** `CHANGELOG.md:40-50` — Release record misstates tree, reviewer cannot trust contents. Duplicate of this entry: invalid, no reward.
- **K-L-52 CI single-platform, implicit toolchain install.** `ci.yml:26,45-51,139, rust-toolchain.toml` — aarch64/non-Linux never compiled; runner change breaks uncontrolled. Duplicate of this entry: invalid, no reward.
- **K-L-53 GroupShared socket dir may be group-writable: socket replacement.** `keyguard.rs:925,1780` — Group member unlinks/binds fake signer; availability/request disclosure. Duplicate of this entry: invalid, no reward.
- **K-L-54 rotate_inner returns old signer bypassing guard.** `key_isolation.rs:1198` — Retained inner signs outside audit/rate/nonce tracking. Duplicate of this entry: invalid, no reward.
- **K-L-55 Expired PQ replay records block re-authorization indefinitely.** `pq_auth.rs:2016,2045` — Legitimate re-auth refused Replay, prune unreachable. Duplicate of this entry: invalid, no reward.
- **K-L-56 Parsed seed not wiped on keypair recheck failure.** `keyguard.rs:2263-2271` — Hot-key residue in dead stack frame on triggerable error path. Duplicate of this entry: invalid, no reward.
- **K-L-57 Activated PQ authorization accepts MemoryOnlyTest/research keys.** `pq_hardening.rs:1876-1903,3336-3476` — Deterministic test key satisfies activated path if trial carries value. Duplicate of this entry: invalid, no reward.
- **K-L-58 Falcon pubkey unbound to signing key; envelopes not self-verified; raw secret Vec.** `pq_auth.rs:1509-1803,1682` — Invalid envelopes build silently; secret without zeroizing wrapper. Duplicate of this entry: invalid, no reward.
- **K-L-59 ML-DSA deterministic signing variant.** `pq_auth.rs:1646,1654` — Fault/side-channel exposure vs hedged FIPS 204 default. Duplicate of this entry: invalid, no reward.
- **K-L-60 Edwards MSM charged canonical CU, implemented naive per point.** `sbpf.rs:509,681-684,2851-2900` — CPU per CU materially above canonical; DoS undercharge. Duplicate of this entry: invalid, no reward.
- **K-L-61 FEC one-corrupt recovery 33 full decodes rebuilding matrix.** `canonical_net.rs:1207-1377` — ~277M GF mults one set, no early bail; library surface. Duplicate of this entry: invalid, no reward.
- **K-L-62 FrameDecoder split_off copies remaining buffer per frame.** `net_runtime.rs:190,960-961,1951` — Quadratic memcpy amplification on pipelined small frames. Duplicate of this entry: invalid, no reward.
- **K-L-63 Program-cache verify repeats extract/hash/clone per duplicate entry, unbounded.** `program_cache.rs:123,232, sbpf_pipeline.rs:445` — N duplicates N x scan/clone/hash offline DoS. Duplicate of this entry: invalid, no reward.
- **K-L-64 Snapshot receiver preallocates ~80MB from tiny manifest.** `snapshot_sync.rs:103,303,363,638,715,790` — Geometry amplification before auth/chunk; missing() scans/allocates per call. Duplicate of this entry: invalid, no reward.
- **K-L-65 Snapshot assemble reallocates/rehashes/clones/rebuilds Merkle every call.** `snapshot_sync.rs:509-565,985-1013` — Repeated full cost, peak stored+assembled+clone+levels. Duplicate of this entry: invalid, no reward.
- **K-L-66 Replay ledger decode preallocates 100k entries from tiny input.** `replay_contribution_ledger.rs:150,265,850-865,1418-1424` — ~21MB transient per crafted decode, allocator churn. Duplicate of this entry: invalid, no reward.
- **K-L-67 Observer high-water/exclusion unbounded, cloned every ingest.** `vote_observe.rs:4692-5820` — Cross-epoch growth forever; per-ingest CPU grows with history. Duplicate of this entry: invalid, no reward.
- **K-L-68 Program-cache summary sums overflow-panic crafted counts.** `program_cache.rs:163-166,245-305, Cargo.toml:16` — Two MAX entries panic release too. Duplicate of this entry: invalid, no reward.
- **K-L-69 Torn-journal backups count cap only, no byte/retention cap, doc opposite.** `persist.rs:1477-1554` — Repeated recovery fills disk with forensic tails. Duplicate of this entry: invalid, no reward.
- **K-L-70 Compaction peak disk several x live set, no free-space precheck.** `persist_compact.rs:2729-2968, persist.rs:221,226` — ~7GiB peak compacting 2GiB; fills disk mid-operation. Duplicate of this entry: invalid, no reward.
- **K-L-71 Runbook install not fail-fast, installs before preflight, overwrites config.** `docs/VALIDATOR-RUNBOOK.md:218-293` — Failed build installs stale binary; upgrade resets tuned config. Duplicate of this entry: invalid, no reward.
- **K-L-72 block-replay exits 0 with zero covered transactions.** `shc-cli main.rs:1431-1437` — Automation green replay proof comparing nothing. Duplicate of this entry: invalid, no reward.
- **K-L-73 RPC cluster check bypassable percent-encoding/affixed tokens.** `validator_runtime.rs:3130-3145,3300-3327` — Mainnet-naming URL passes devnet config at decoding providers. Duplicate of this entry: invalid, no reward.
- **K-L-74 Bidi/zero-width spoofing raw in JSON renderers.** `main.rs:256-270,1562-1576, operator_status.rs:1334-1379, rpc_service.rs:489-510` — Log/dashboard spoofing via machine channel. Duplicate of this entry: invalid, no reward.
- **K-L-75 Operator CLI green signals sample/declared not live/measured.** `main.rs:1333-1344,1705-1952, operator_status.rs:1461-1500` — Dashboards green on nonexistent/unprobed node; doctor JSON unactionable. Duplicate of this entry: invalid, no reward.
- **K-L-76 Canonical PDA-search CU helper charges 256 attempts on exhaustion; canonical is 255.** `compute_budget.rs:1386-1395` — Exhausted search priced 384,000 CU vs canonical 382,500; `Some(0)` also priced though bump 0 never tried; disagrees with `sbpf.rs:2917-2947`. Duplicate of this entry: invalid, no reward.
- **K-L-77 parse_any_crds_value exact parser has no datagram cap.** `gossip_crds.rs:1336-1337,1710,1760` vs `canonical_net.rs:2298-2301` — Oversized EpochSlots values parse fully with proportional allocation; sibling parser caps at 1,232 bytes, this one does not. Duplicate of this entry: invalid, no reward.
- **K-L-78 Corpus divergence-log parser panics on declared-count overflow.** `shc-oracle differential.rs:2542,2548` — `entries=18446744073709551615` overflows `declared + 2` / `split_at` instead of clean error. Duplicate of this entry: invalid, no reward.
- **K-L-79 ALT empty extend at exactly 256 addresses in later slot fails Overflow.** `alt_program.rs:773` — u8 conversion of full table length rejects legal no-op extend in new slot. Duplicate of this entry: invalid, no reward.
- **K-L-80 Gossip prune replay cache not bound to transport peer.** `gossip_crds.rs:2527,2563` — Cache compares claimed signer, not transport peer; replay from another peer returns Applied without verification-quota charge. Duplicate of this entry: invalid, no reward.
- **K-L-81 Shred-ingest repair nonce reissued after responded-nonce eviction.** `shred_ingest.rs:3336,3378,3666` — Evicted responded nonce can collide and be reissued for a different key; old response matches new request on peer+nonce. Duplicate of this entry: invalid, no reward.
- **K-L-82 WS publish_slot commits monotonic marker before delivery; dropped slots never republish.** `ws_service.rs:2640,2677` — Marker set before fan-out, unlike account/signature paths that leave markers unmarked on drop. Duplicate of this entry: invalid, no reward.
- **K-L-83 WS coalescing replaces payload in place, breaking seq/order monotonicity.** `ws_service.rs:2513,2539` — Newer payload keeps old queue position and seq; delivered order and seq order diverge. Duplicate of this entry: invalid, no reward.
- **K-L-84 UTF-8 boundary panic in captured-at validation.** `shc-oracle agave_diff.rs:346,644,951` — Slicing seconds field without char-boundary check panics on multibyte input instead of returning false. Duplicate of this entry: invalid, no reward.
- **K-L-85 UTF-8 boundary panic in program-cache hex parser.** `shc-oracle program_cache.rs:224,247` — Length-only check then byte slicing panics on 64-byte multibyte string instead of returning None. Duplicate of this entry: invalid, no reward.
- **K-L-86 CLI atomic write swallows directory-sync failure and preserves unsafe modes.** `shc-cli main.rs:366,420` — Dir-sync errors ignored, existing mode preserved verbatim (0000 stays unreadable, 0777 stays world-writable), no post-rename identity check; weaker than persist.rs equivalent. Duplicate of this entry: invalid, no reward.
- **K-L-87 Devnet export leaves mixed evidence set on partial write failure.** `shc-cli main.rs:1494-1534` — Bundles written sequentially, report last; mid-set failure pairs new fixture with stale report, --force overwrites unconfirmed, dirs/files umask-default modes. Duplicate of this entry: invalid, no reward.
- **K-L-88 Keyguard accept loop dies permanently on transient accept error.** `keyguard.rs:1925,1935` — Any accept error (ECONNABORTED/EMFILE) ends serving forever with no error return; set_write_timeout result ignored. Duplicate of this entry: invalid, no reward.
- **K-L-89 Compaction cleanup ignores all removal/sync errors.** `persist_compact.rs:2614-2621` — remove_generation reports success though staging generations may persist; disk leak under pid-suffixed names. Duplicate of this entry: invalid, no reward.
- **K-L-90 State demo destroys prior proof before replacement is durable; demo state has no demo marker.** `shc-cli main.rs:1078,1093-1104,1101-1170`, `persist.rs:191,812-818` — Overwrites snapshots then deletes journal before appending; failure leaves mixed unverifiable set. Demo writes real-format state funded by public known key with no demo flag in format. Duplicate of this entry: invalid, no reward.
- **K-L-91 CPI caller-frame rejection omits Token, ATA, Memo v1.** `exec.rs:1410-1425` — Caller frames claiming Token/ATA/Memo-v1 IDs accepted; signer seeds derive PDAs under those program IDs. Duplicate of this entry: invalid, no reward.
- **K-L-92 Repair blockstore sync scans all wants and full slot extent per call.** `repair_service.rs:4305,4446` — Per-shred sync frequency gives ~1.34B iterations in max slot. Duplicate of this entry: invalid, no reward.
- **K-L-93 Shred slot-room eviction full-table retain scans per evicted slot.** `shred_ingest.rs:1813` — Each eviction retains outstanding+retries and recounts; 256 wanted slots ~33M scans at hard caps. Duplicate of this entry: invalid, no reward.
- **K-L-94 FragmentArchive serve_repair scans whole slot for highest_held.** `net_runtime.rs:3645,3655` — One-index request against 1M-fragment slot scans 1M entries for response capped at 1,024. Duplicate of this entry: invalid, no reward.
- **K-L-95 Reassembler recomputes missing set from scratch on every fragment insert.** `net_runtime.rs:3141,3309` — 1,024 one-byte fragments force ~1M lookups to reassemble 1 KiB. Duplicate of this entry: invalid, no reward.
- **K-L-96 UDP ingest source-table sweep bypasses throttle and rate buckets.** `udp_ingest.rs:763-769` — Full table + new source forces full retain per datagram before buckets charged. Duplicate of this entry: invalid, no reward.
- **K-L-97 Diff-compression decode expands tiny input to tens of MiB before hash verification.** `diff_compression.rs:63,67,379,497,532` — Count/RLE expansion past 64 MiB peak before final hash failure; library/test-only today. Duplicate of this entry: invalid, no reward.
- **K-L-98 Admission per-source share still allows one source 90% of queue by default.** `admission_control.rs:326,332,966,991` — Per-source cap 9,000/10,000 entries and ~93.75% bytes; fairness reserve only 10%. Duplicate of this entry: invalid, no reward.
- **K-L-99 Tower observation truncation can report all_lockouts_expired with unexamined lockouts.** `vote_observe.rs:1041-1135` — Only first 4,096 lockouts processed; truncation itself does not block all-expired verdict. Duplicate of this entry: invalid, no reward.
- **K-L-100 Blockhash queue accepts block_height greater than slot, pinning seen-ID expiry.** `blockhash_nonce.rs:320-380` — Future heights accepted; last_valid sits far ahead, seen IDs never prune, admission fails closed. Duplicate of this entry: invalid, no reward.
- **K-L-101 u64::MAX sentinel collisions in stake and ALT state machines.** `stake_workflow.rs:59,653-698`, `alt_program.rs:210,571,812` — Delegating/deactivating at sentinel epoch/slot silently wrong transitions instead of error. Duplicate of this entry: invalid, no reward.
- **K-L-102 Systemd known-but-unvalidated directives pass green.** `validator_runtime.rs:5111-5190` — UMask=0000, WorkingDirectory=/tmp, PrivateUsers=false, StateDirectoryMode=0777, arbitrary Wants/Requires pass contract. Duplicate of this entry: invalid, no reward.
- **K-L-103 Live-network commands default to or silently are mainnet.** `shc-cli main.rs:89-110,1361-1363`, `shc-oracle census.rs:65-66` — block-export defaults mainnet-beta, census --live mainnet-only, help states neither, no warning. Duplicate of this entry: invalid, no reward.
- **K-L-104 Undocumented HYPERCORE_ALLOW_ENV_PROXY silently reroutes RPC traffic.** `shc-oracle block_export.rs:1759`, `census.rs:1525`, `devnet_accounts.rs:2955` — Ambient env honoured for every curl RPC call, no warning, absent from help/docs. Duplicate of this entry: invalid, no reward.
- **K-L-105 Secret ban is key-name only; API key in rpc_url path and secrets in comments pass.** `validator_runtime.rs:2927-2970,3418-3452` — Provider key in URL path stored plaintext in group-readable config despite guidance promising parse refusal. Duplicate of this entry: invalid, no reward.
- **K-L-106 Devnet config with loopback RPC green; main_net/main-net spellings bypass cluster-token check.** `validator_runtime.rs:3130-3200,3300-3327` — Loopback accepted for devnet in validate(); tokenisation evades mainnet mismatch check. Duplicate of this entry: invalid, no reward.
- **K-L-107 Threshold bounds admit meaningless values reaching green/healthy.** `validator_runtime.rs:2828-2883` — min rates 1, slot lag 1,000,000, sample age 1h, shutdown 1ms all pass; vacuous thresholds report healthy. Duplicate of this entry: invalid, no reward.
- **K-L-108 data_dir denylist allows credential-adjacent and shared locations.** `validator_runtime.rs:2885-2922` — Solana CLI keypair dir, /home, /var, tmpfs, case-variant aliases pass; doctor probes whatever data_dir names. Duplicate of this entry: invalid, no reward.
- **K-L-109 Bare hypercore doctor exits 0 checking nothing operator-relevant.** `shc-cli main.rs:82-105,519-557` — Name collides with validator doctor; permanent green healthcheck signal. Duplicate of this entry: invalid, no reward.
- **K-L-110 Runbook install never checks systemd drop-ins/overrides or group membership; verify after start.** `docs/VALIDATOR-RUNBOOK.md:218-293` — Pre-existing drop-in can override ExecStart/User and flow executes it; systemd-analyze verify prose after start block. Duplicate of this entry: invalid, no reward.
- **K-L-111 Keypair file in sticky world-writable dir passes; seed loader accepts unbound expected key.** `identity_workflow.rs:486-492`, `keyguard.rs:2246-2271` — /tmp key at 0600 blessed; expected_public_key None loads any keypair with no identity binding. Duplicate of this entry: invalid, no reward.
- **K-L-112 pin-bump checkout persists write token, unlike every other workflow.** `.github/workflows/pin-bump.yml:17-19,31-32,48` — No persist-credentials false; write token in .git/config while cloning external repo. Duplicate of this entry: invalid, no reward.
- **K-L-113 Dependabot grouping exclusion misses most crypto-adjacent crates.** `.github/dependabot.yml:25-36` — fn-dsa subcrates, subtle, zeroize, getrandom, fiat-crypto, pkcs8 and others can hide in grouped patch PRs. Duplicate of this entry: invalid, no reward.
- **K-L-114 Test signer and volatile double-sign store public, non-cfg(test), production-wirable.** `key_isolation.rs:606-633`, `keyguard.rs:854-877`, `lib.rs` — InProcessTestSigner/InMemoryStateStore labelled insecure but not gated; constructors accept them generically. Duplicate of this entry: invalid, no reward.
- **K-L-115 gitignore misses actual devnet key filenames outside .keys-devnet/.** `.gitignore:31-41,71` — stake.json/vote.json unignored outside the directory; copied elsewhere committable. Duplicate of this entry: invalid, no reward.

### Info (16)

- **K-I-01 Disk-full guidance no actionable retention/prune procedure.** `docs/VALIDATOR-RUNBOOK.md:143-147,379-381` — No policy/command/safe-deletion list/alert threshold. Duplicate of this entry: invalid, no reward.
- **K-I-02 Runbook systemd unit no resource ceilings, contract does not require.** `docs/VALIDATOR-RUNBOOK.md:243-280, validator_runtime.rs:5141-5144` — Pathological input consumes host until timeout/OOM. Duplicate of this entry: invalid, no reward.
- **K-I-03 RELEASE verification contradicts SBOM section, attestation repo unspecified.** `docs/RELEASE.md:66-134` — Operator cannot complete steps, may skip attestation. Duplicate of this entry: invalid, no reward.
- **K-I-04 Documented sBPF divergences: no syscall alignment, sol_log_ UTF-8, stricter caps, dead-code opcodes, div-zero, failed-CPI recoverability, shape-only native validation.** `sbpf.rs:88,286,6489` — Labelled subset limits; reports restating them duplicate. Duplicate of this entry: invalid, no reward.
- **K-I-05 Bench profile retains symbols/paths.** `Cargo.toml:29-32` — debug=true strip=false bench binaries leak paths. Duplicate of this entry: invalid, no reward.
- **K-I-06 Duplicate cpufeatures/syn majors and SBOM purl scope.** `Cargo.lock, docs/RELEASE.md` — Already acknowledged supply-chain scope limits restated. Duplicate of this entry: invalid, no reward.
- **K-I-07 Zero-entry precompiles Ok(0) base verifier, strict wrappers reject, callers guard.** `native_programs.rs:707` — Documented intentional behaviour, not reportable alone. Duplicate of this entry: invalid, no reward.
- **K-I-08 Ed25519 zeroize feature enablement unconfirmed in final build.** `crates/shc-core/Cargo.toml:14, Cargo.lock` — Feature unification check pending; no claim either way. Duplicate of this entry: invalid, no reward.
- **K-I-09 decode_transaction preallocates transfers without fits-remaining check.** `encode.rs:112-113` vs `:210-213` — ~720 KB allocated from ~125-byte truncated input; module docs claim counts validated before allocation. Duplicate of this entry: invalid, no reward.
- **K-I-10 Bulk lookup-table install silently truncates.** `pipeline.rs:670-685` — Tables past 1,024 and entries past 256 dropped with no operator signal; fail-closed. Duplicate of this entry: invalid, no reward.
- **K-I-11 No per-transaction panic isolation in core pipeline/exec/auth.** `pipeline.rs:1609,2008` — Deterministic panic from attacker bytes re-panics on sequential recompute and crashes batch instead of failing one transaction; no concrete trigger found. Duplicate of this entry: invalid, no reward.
- **K-I-12 Net-runtime thread death invisible in status.** `net_runtime.rs:1598,1629-1636` — status() never checks thread liveness, shutdown ignores join results; panicked thread leaves stale live-looking snapshot and leaked capacity. Duplicate of this entry: invalid, no reward.
- **K-I-13 RPC bearer tokens plaintext, Clone, never wiped, 16-char low-entropy accepted.** `rpc_service.rs:102-106,2104-2213` — No Drop wipe, removal retains bytes, aaaaaaaaaaaaaaaa valid token. Duplicate of this entry: invalid, no reward.
- **K-I-14 Caller-supplied health_detail/core_version echoed verbatim to unauthenticated RPC clients.** `rpc_service.rs:1441-1444,2313-2317,3063-3090` — Length-truncated only, never sanitized; internal detail leakage via getHealth/getVersion. Duplicate of this entry: invalid, no reward.
- **K-I-15 Old-major transitive crates in PQ path.** `Cargo.lock` — rand_core 0.6.4, getrandom 0.2.17, wasi 0.11.1 via fn-dsa 0.4; age observation, no advisory claimed; default build links none. Duplicate of this entry: invalid, no reward.
- **K-I-16 Build-time code execution trust unvetted: no vet/deny/vendor.** `Cargo.toml`, `Cargo.lock` — Exact pins and checksums strong, but proc-macros/build scripts execute unvetted; no cargo-vet/deny/vendoring. Duplicate of this entry: invalid, no reward.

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
