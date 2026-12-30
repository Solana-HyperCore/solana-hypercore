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
| High | 99 |
| Medium | 245 |
| Low | 276 |
| Info | 61 |
| **Total** | **692** |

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

### High (99)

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

- **K-H-81 FEC-threshold recovered bytes are never bound to the leader-signed Merkle root; an invalid-codeword set at exactly 32 leaves recovers unsigned bytes.** `shred_ingest.rs:2964, canonical_net.rs:1342` — `apply_fec_recovery` credits missing data at 32 present leaves (slot reads complete / `ReadyViaFecThreshold`) and `fec_recover_shards` only re-encodes and compares the *present* shards; no API checks a recovered leaf against the signed root/proof, and recovered shard bytes cannot even be reconstituted into a datagram (signature/proof/chained-root envelope absent, `canonical_net.rs:1419`). A Byzantine leader signs a tree whose missing data leaf is X while coding leaves are parity over Y: a node holding 31 data + 1 coding recovers Y, every present shard matches the re-encoded codeword, and it deshreds/replays bytes the leader never signed at that leaf, diverging from a node that received X; detection needs a 33rd leaf or the missing recovered-leaf-vs-root check, and `note_fec_codeword_invalid` only helps if the caller invents that check itself. This is the authenticated path, beyond K-H-21's plain-ingest credit. Duplicate of this entry: invalid, no reward.
- **K-H-82 Deshredding joins data shreds across FEC sets with no chained-root, Merkle-root, leader, or variant-family continuity — fork mixing even when each set is individually validated.** `canonical_net.rs:1471, canonical_framing.rs:873` — `deshred_canonical_data_shreds` checks only kind, slot, shred version, parent_offset, consecutiveness, and padding; its own doc tells the caller to validate "the FEC set(s) and leader signature first," but per-set validation (`validate_canonical_fec_set`) does not check that set N's chained root names set N-32's root, that all sets share one leader/fork, or that chained and chained-resigned families are not mixed (different payload capacities in one run). Two leader-signed forks of one slot (same parent_offset/version) can be spliced at an FEC boundary into one entry batch neither fork produced; `deshred_with_component_ranges` inherits this. Duplicate of this entry: invalid, no reward.
- **K-H-83 One Vote (or unknown future variant) in a push/pull datagram drops every value in it, before any signature check.** `gossip_crds.rs:1710-1742,4027-4073` — Vote framing is header-checked then explicitly rejected, and batch parsing propagates the first value error for the whole datagram; a canonical peer's normal push/pull traffic carries Vote values alongside contact infos, so the whole datagram (contact infos included) is discarded, and a relayer can poison an otherwise honest bundle by adding one forged vote-shaped header (index < 32 plus 32 owner bytes; signature never reached). Impact: gossip starvation/eclipse from honest canonical peers if wired live, not merely "votes unsupported" (the missing grammar itself is documented in-module, the whole-batch + unauthenticated-framing mechanism is the finding). Duplicate of this entry: invalid, no reward.
- **K-H-84 Same-millisecond CRDS updates are recorded as equivocation and permanently blacklist the owner from the active set.** `gossip_crds.rs:3343-3349,3357-3480,6683-6686` — any two signature-valid values for one label with the same original wallclock/outset/node-instance timestamp but different payload are stored as equivocation evidence, evidence is never expired or cleared (no purge path exists), and `select_stake_weighted_peers` excludes any owner with evidence forever (table lifetime). Impact: a normal same-ms reissue (e.g. EpochSlots slot set growing, contact-info socket change at one outset+wallclock) permanently excludes an honest staked peer from this node's active set, an eclipse contribution no later honest value can undo. Duplicate of this entry: invalid, no reward.
- **K-H-85 Unpaid fee pre-check failures consume the aggregate batch CU budget, so ~240 unfunded bound-program transactions exhaust a block-sized batch for free.** `pipeline.rs:1437-1444,1516-1523,2802-2805,3062-3068` — batch budget (48M model units, `pipeline.rs:642`) is reserved from `compute_model_units` (200,000 per Memo/ALT/Stake/Token/Vote instruction, `pipeline.rs:2837-2857`) before `execute_prepared` runs the unknown-payer / insufficient-for-fee / invalid-owner pre-checks, and is never refunded when those fail with no fee charged; 240 signed one-Memo transactions from nonexistent/unfunded payers (admission estimate only ~3,000 CU each) fill the whole budget and every later transaction in the batch fails `batch compute budget exceeded` with no fee, repeatable per batch/slot at signature-generation cost only (wave path also burns seen-record slots the same way, `pipeline.rs:1521`); impact: free block/batch packing griefing, honest and high-priority transactions starved behind unpaid junk. Duplicate of this entry: invalid, no reward.
- **K-H-86 All fees are burned: no leader credit and no base/priority split anywhere in the core.** `pipeline.rs:146-147,3065-3172,3663-3682` — total fee (base + priority) is debited from the payer and the diff conservation rule (`state.rs:438`, delta must equal `-fee_charged`) makes crediting anyone impossible in this design; canonical distribution credits the leader 50% of base fee and 100% of priority fee (50% of base burned), so every landed transaction diverges in leader balance, total supply, and state root, and a leader running this earns zero fee revenue while priority fees still cost users full price; impact: consensus/state-root divergence on every block plus broken leader economics if wired as-is (analogous to K-H-47 for rent, but no KNOWN_ISSUES entry covers fees). Duplicate of this entry: invalid, no reward.

- **K-H-87 Reconstructed block can read Complete with no PoH parent linkage.** `entry_decode.rs:1105-1122,1248-1477` — BlockExpectations has no parent-hash field and reconstruct_block never verifies PoH chain or inter-component hash linkage; spliced fork components or fabricated entry hashes around valid txs read Complete and final_entry_hash becomes blockhash candidate; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-H-88 Parent identity is a slot number end-to-end; no parent hash binds shred to bank to replay.** `shred_ingest.rs:643-655, canonical_net.rs:1448-1462, bank_accounts.rs:1482-1529, pipeline.rs:816,890` — FEC set 0 chained root unverified, DeshreddedRun carries parent_offset only, bank parent is a slot number; a block on fork A of parent slot replays onto fork B; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-H-89 Ping proves gossip socket only; repair/TVU endpoints in signed contact info are never ownership-proven.** `gossip_crds.rs:346-358,1636-1665,6402-6405, canonical_net.rs:1783-1800, gossip_ping_pong.rs:858-881` — staked ping-verified peer can point serve-repair/TVU at a victim; selection drops data-plane sockets so wiring dials unverified endpoints, enabling repair reflection and Turbine fanout to a third party; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-H-90 Keyguard remembers only last vote; no lockout/ancestry, higher-slot fork vote signed.** `keyguard.rs:440-463,609-616,1419-1431` — request carries no parent/root/lockout; vote slot 100 hash A then slot 101 hash B on non-descendant fork passes and is signed, switch-rule/lockout violation; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-H-91 Fresh keyguard state never reconciled with imported snapshot vote account.** `keyguard.rs:620-632,878-890,1020` — snapshot import to new machine starts last_vote=None with no seeding from vote account/tower; conflicting hash at already-voted slot signs as first request, or rolled-back snapshot stalls voting; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-H-92 Keyguard is vote-kind-blind: skip votes unrepresentable, notarize/finalize/fallback alias.** `keyguard.rs:440-461,1353,1425, votor_safety_twin.rs:320,956,1408-1500` — no vote-kind field; Skip/SkipFallback cannot be expressed (zero hash refused) while Notarize/NotarizeFallback/Finalize same slot+root are identical requests replayable across kinds, and legitimate fallback roots are refused; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-H-93 Cross-purpose equivocation: identity and vote double-sign memories independent, identity hash arbitrary.** `keyguard.rs:609-618,1381-1382,2155` — same slot Vote hash A and Identity hash B both pass; identity signing is an arbitrary-hash attestation oracle for the leader key with no schedule/block binding; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-H-94 Authorized-voter rotation resets double-sign memory; old keyguard never revoked.** `identity_workflow.rs:1047-1095,1282-1307, keyguard.rs:623-660` — new voter key cannot reuse bound state, starts empty, no handoff of last slot/nonce; old-voter-stopped is an unattested bool and old signer stays live, concurrent conflicting votes possible; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-H-95 Replay-ledger seen-receipt history not hash-bound: wipe/forge on decode with identical head_hash.** `replay_contribution_ledger.rs:399-405,810-932,1245-1249` — seen map bound into neither entry_hash nor head_hash, trailer checksum unkeyed, decode accepts zero/fabricated seen rows; replay/equivocation amnesty or victim framing undetectable by anchor; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-H-96 Corpus post-state comparison has no comparability gate; actual_post unbound to replay.** `shc-oracle differential.rs:2371,2401,2666,2788,2857` — expected_post compared to caller-supplied actual_post with no synthetic/uncovered gate; actual=expected clone yields matched balance/owner/data even if replay diverged, extra accounts never diverged; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.

- **K-H-97 Guest owner-reassignment with non-zero crafted data commits in replay.** `sbpf_devnet.rs:570-580, sbpf_pipeline.rs:2424-2480` — Write-back accepts owner change with attacker-crafted non-empty data, forging Token/loader/sysvar-owned state that later instructions trust. Duplicate of this entry: invalid, no reward.
- **K-H-98 Pipeline state root binds local payer nonce and omits executable/rent_epoch.** `pipeline.rs:3173, state.rs:62-68,525-565` — Root is history-dependent (nonce incremented per landed tx) with opposite field set from bank root; identical canonical state roots differ. Duplicate of this entry: invalid, no reward.
- **K-H-99 Sysvar accounts not downgraded to readonly at top level; writable sysvar/program accounts credited.** `pipeline.rs:3232-3240,3237-3304, system_program.rs:752-776` — Metas copy resolved writable verbatim, no protected-account rule; System transfer to Clock/Rent sysvar commits and materializes it; CPI-layer sysvar protection does not cover top level. Duplicate of this entry: invalid, no reward.

### Medium (245)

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

- **K-M-146 Empty v0 address lookup resolves without the table account existing or being ALT-owned.** `crates/shc-core/src/wire.rs:749-753` — `resolve_accounts` skips a lookup whose writable+readonly index lists are both empty (`continue`) without requiring supplied contents, and pipeline only invalidates referenced tables that are ALT-owned state accounts (`crates/shc-core/src/pipeline.rs:1186-1213`), so a v0 transaction naming an absent account, a system-owned wallet, or any non-ALT account as an empty lookup table passes resolution and executes (fee + instruction effects commit); canonical address loading loads and validates every referenced lookup-table account (existence, ALT ownership, deactivation status) even when it loads zero addresses, so the same transaction is rejected at load with no fee. Impact: accept-what-canonical-rejects divergence in landed status, fee, and state outcome; also lets a transaction reference a not-yet-created table address in the same slot it is created/extended. Duplicate of this entry: invalid, no reward.
- **K-M-147 Writable / write-only / execute-only / no-access PT_LOAD segments are mapped with guest-chosen permissions.** `sbpf.rs:1237-1242,7352-7356` — the loader rejects only W+X and unknown flag bits, then maps each segment with permissions copied verbatim from `p_flags`; canonical sBPF has no writable sections (`.data`/`.bss` rejected) and maps program/rodata read-only, so a crafted ELF here gets a mutable data segment the guest can store into and read back (and conversely PF_X-only text faults on guest loads and PF_W-only/PF-none segments create write-only/inaccessible regions canonical never produces); execution succeeds/faults on shapes canonical rejects at load, a loader-differential divergence for any program relying on writable globals. Duplicate of this entry: invalid, no reward.
- **K-M-148 Vote UpdateCommission accepts a second-half-of-epoch increase with no epoch context.** `crates/shc-core/src/vote_program.rs:104` — the module header states no commission-update epoch window is enforced and `apply_vote_covered` checks only stored-withdrawer authorization and commission ≤ 100, with no clock/epoch input at all; against a cluster or historical block where the pre-SIMD-0249 first-half window still applies, a commission increase the chain failed commits here, so replay/execution state diverges on an economic parameter (validator commission) rather than merely refusing coverage. Duplicate of this entry: invalid, no reward.
- **K-M-149 Evicting or purging a slot erases its forwarded/dedup accounting, so replayed shreds are re-credited and re-forwarded to up to 200 children.** `shred_ingest.rs:1813,2869,2032` — complete slots are the first eviction victims and stale incomplete slots are purged, taking the exact forwarded masks with them; the surviving dedup entry is explicitly ignored for an untracked slot, so a replayed leader-signed shred is `Accepted` fresh in a new incarnation and `decide_retransmit` forwards it again (root advancement is the only stop). An attacker who can force slot-table churn (or wait out staleness) gets repeated 200x Turbine amplification per shred instead of duplicate suppression. Duplicate of this entry: invalid, no reward.
- **K-M-150 Highest-extent corroboration is two unauthenticated peer ids, first-come capped at 64 reporters, and re-inflates after authenticated correction.** `repair_service.rs:2884-2965` — `highest_known` is set from the second-highest distinct-peer report with no stake/authentication requirement on reporters, the reporter table keeps only the first 64 peers (later honest reports are dropped as no-progress), reports only ever raise a peer's extent, and an authenticated last-in-slot correction does not clear `highest_reports`, so the next corroborated report `max`-es the extent back up to the forged value. Two Sybil repair peers pin a slot's extent at 32,767, planning repair/wants for nonexistent shreds and filling the want set; honest extent evidence cannot lower it. Duplicate of this entry: invalid, no reward.
- **K-M-151 Per-shred Turbine shuffle is O(peers^2) with a full stake re-sum and Vec removal per position.** `shred_ingest.rs:4401,4438` — `turbine_shuffle_peers` recomputes total stake and `staked.remove(chosen)` for every one of up to 4,096 peers (~8M stake adds plus memmoves per shred), and `plan_fanout_shuffled` runs it per shred; at up to 65,536 shreds/slot this is billions of operations per slot, so the canonical-distribution path cannot run at slot rate and a peer-set flood turns every shred into quadratic work. Duplicate of this entry: invalid, no reward.
- **K-M-152 Shred-version gate is bypassed at selection by withholding contact info.** `gossip_crds.rs:3678-3688,4250-4289,4512-4548` — admission gates only values carrying a shred version (contact info, legacy contact info, restart values), and selection's `selection_gate` returns Ok for a non-version value whose owner has no fresh contact info unless the caller opts into `exclude_unknown_owner` (default false in both pull and push options, and in the handshake paths). Impact: a wrong-cluster/Sybil owner that never publishes contact info (or lets it go stale) still gets EpochSlots, DuplicateShred, Version, SnapshotHashes etc. admitted and relayed under an Exact gate; the gate partitions only owners who volunteer a version. Duplicate of this entry: invalid, no reward.
- **K-M-153 Receipt-time clamping makes merge winners node-dependent; nodes can permanently diverge on one label.** `gossip_crds.rs:3700-3710,2823-2853` — candidate wallclock/outset/node-instance timestamp are clamped to local receipt `now_ms` before the merge comparison, so a future-dated value V1 (wallclock T+10s) received at T competes as T and loses to V2 (T+5s) received at T+6s, while a node receiving both after T+10s picks V1; each node then holds a different winner and pull filters built from table hashes keep re-requesting the loser. Impact: CRDS divergence and gossip churn between honest nodes from ordinary clock skew within the admitted future window, until the owner issues a newer value. Duplicate of this entry: invalid, no reward.
- **K-M-154 Deprecated CRDS types are admitted, stored, and relayed on equal footing with live types.** `gossip_crds.rs:637-750,3586-3960,4610-4746` — LegacyVersion, Version, AccountsHashes, LegacySnapshotHashes, and NodeInstance are classified `DeprecatedKind::Always` but admission never checks deprecation and push/pull selection never filters them (NodeInstance is even force-pushed past prunes); the module docs state newer-epoch discard of deprecated variants was deliberately not adopted. Impact: each Sybil owner gets 5 extra labels plus legacy contact info competing for the 1,188-byte selection budget and table caps, starving contact-info/vote propagation; a canonical peer that discards deprecated values and this node also diverge on table contents. Duplicate of this entry: invalid, no reward.
- **K-M-155 Table has no self identity: peers can inject the local node's own signed values and displace its local state.** `gossip_crds.rs:3134-3183,3586-3960` — `CrdsTableModel` stores no own pubkey and admission has no self-value rejection, so a relayed/replayed newer (or future-within-window) contact-info/restart value signed by the local identity replaces the locally seeded entry and is then selected and pushed onward. Impact: a peer replaying the node's own earlier-issued statement from another incarnation/socket steers third parties to a stale endpoint and overwrites the node's view of itself; signature validity does not distinguish current local intent from replay. Duplicate of this entry: invalid, no reward.
- **K-M-156 Ping tokens are host-supplied with no entropy, uniqueness, or used-token memory; replayed pongs verify again after token reuse.** `gossip_ping_pong.rs:571-615,620-675` — `record_ping_sent` accepts any 32-byte token including all-zero, the cache remembers only the outstanding hash per (peer, socket), and re-recording the same token (rate_limit 0 is a valid config) recreates the identical pending hash and resets `verify_attempts`, so a captured pong verifies again and the per-pending verify-attempt cap can be reset by re-pinging. Impact: single-use pong freshness depends entirely on host token hygiene this module neither provides (no RNG/SipHasher in tree) nor checks; token reuse across nodes/time plus UDP source spoofing marks a peer verified without it answering this node. Duplicate of this entry: invalid, no reward.
- **K-M-157 Inbound ping has no responder-side rate limit, dedup, or destination binding: pong signing/reflection oracle.** `gossip_ping_pong.rs:303-310` — the only inbound-ping API verifies framing/signature over the raw token, which binds neither the responder identity nor the destination socket, and there is no inbound ping cache; the same captured ping can be replayed to the responder from spoofed sources indefinitely, each time eliciting a signed pong to the spoofed address. Impact: 1:1 UDP reflection plus unbounded host signing work per replayed 132-byte datagram, and pong harvesting for token-reuse replay above. Duplicate of this entry: invalid, no reward.
- **K-M-158 Slot-bearing values accept arbitrary future slots (up to 10^15-1) and self-claimed stake/hash claims with only wallclock freshness.** `canonical_net.rs:2160-2272`, `gossip_crds.rs:1323-1579,3645-3700` — SnapshotHashes, AccountsHashes, LowestSlot, EpochSlots first_slot, DuplicateShred slot, and both restart values sanitize slot < 10^15 but admission checks no slot against current/known slot; RestartHeaviestFork additionally carries arbitrary `observed_stake` and a zero `last_slot_hash` is accepted (unlike SnapshotHashes, where zero hashes are rejected), and RestartLastVotedForkSlots accepts a zero `last_voted_hash`. Impact: fresh-wallclock values claiming far-future snapshots/forks/stake are stored and relayed as peer evidence; any future consumer (snapshot bootstrap, restart fork choice) that trusts them is poisoned by construction, and zero-hash restart values deviate from the pinned sanitize the module docs cite (wallclock + hash). Duplicate of this entry: invalid, no reward.
- **K-M-159 EpochSlots entries are not checked for overlap, duplication, or Flate2 size consistency, and one Flate2 entry poisons expansion of the whole value.** `gossip_crds.rs:1073-1144,1323-1403` — entries may repeat/overlap first_slot ranges with conflicting bits, `uncompressed_slots` returns duplicate slots, a Flate2 entry may claim num=16,383 with empty compressed bytes (or vice versa), an empty entries vec is admitted, and `uncompressed_slots` fails entirely if any entry is Flate2 even when other entries are uncompressed. Impact: slot-presence evidence from one signed value is self-contradictory or unusable, and canonical Flate2-carrying EpochSlots (the normal form) yield no slot information at all while still occupying labels and relay budget. Duplicate of this entry: invalid, no reward.
- **K-M-160 Duplicate-shred assembler conflates proofs by (from, slot) ignoring the CRDS index, merging chunks across distinct proofs.** `gossip_crds.rs:1876-1957` — the pending key is `(from, slot)` only, so two distinct duplicate-shred proofs from one owner for one slot (different CRDS indexes) with equal wallclock/num_chunks/shred_type/unused merge chunk-wise into a Frankenstein `Complete` proof, or conflict-destroy each other when chunk indexes collide; `add` also takes no `now_ms`, so expired pending entries are never self-purged and a table full of expired assemblies rejects fresh chunks until the caller remembers `purge_expired`. Impact: assembled duplicate-shred evidence can be invalid/misattributed despite every chunk being owner-signed, and assembly liveness depends on caller purge discipline. Duplicate of this entry: invalid, no reward.
- **K-M-161 Fabric staged import trusts resource caps declared inside the file.** `state_fabric.rs:1573` — `SnapshotReceiver::import_staged(bytes)` takes no operator-supplied config; it reads `max_accounts`/`max_total_data_bytes`/`max_manifest_bytes` from the staged encoding itself, `ReceiverConfig::validate` (`state_fabric.rs:1190`) imposes no upper bound on them (only non-zero byte caps and frame-payload range), and the total-size cap is computed from those self-declared caps with saturating arithmetic, so a forged staged blob with recomputed unkeyed integrity can raise the receiver's caps to near `u64::MAX` and subsequent `accept` calls then stage far more accounts/data/manifest bytes than the operator configured, despite the documented invariant that staging is "capped by configuration, never by peer behaviour"; impact is memory/bandwidth exhaustion bounded only by what the sender then transmits. Duplicate of this entry: invalid, no reward.
- **K-M-162 Plain snapshot account `version` and `next_seq` are uncapped and not bound by the state root.** `persist.rs:844` — `decode_snapshot` accepts any `version`/`next_seq` (inserting via unchecked `state.insert` at `persist.rs:909`), while the state-root preimage (`state.rs:525`) binds id/lamports/owner/nonce/data-hash but not `version`, `seen`, or `next_seq`; tampering `version` to `u64::MAX` (or `next_seq` to `u64::MAX`) and recomputing the unkeyed trailer therefore preserves a root-pinned snapshot's root, unlike the bank-manifest path which explicitly caps row versions at `MAX_RESTORABLE_VERSION = u64::MAX/2` (`bank_accounts.rs:131,2645`) precisely because versions are not hash-bound; impact is a root-valid import whose accounts can never be written again (`state.rs:417` rejects any diff touching a `u64::MAX`-version account) or a pipeline that can never assign another sequence number. Duplicate of this entry: invalid, no reward.
- **K-M-163 Fabric receiver stages impossible or unrestartable streams to full size before rejecting them.** `state_fabric.rs:683` — `StreamHeader::validate` checks account count, total data, and manifest length only against receiver caps, never cross-field geometry (`manifest_len` must equal the fixed 237-byte manifest header plus 129 bytes/account; `total_data_bytes <= account_count * 10 MiB`), and `verify_manifest_against_header` (`state_fabric.rs:1792`) does not reject manifest row versions above `MAX_RESTORABLE_VERSION`, which only fails at restart restore (`bank_accounts.rs:2645`); a peer can therefore make the receiver buffer a full-cap manifest (256 MiB default, cloned again at `state_fabric.rs:1343` for final-chunk verification, then decoded twice) that geometry alone proves impossible, or stage a complete stream (up to the 1 GiB default data cap) that can never restart. Duplicate of this entry: invalid, no reward.
- **K-M-164 Derived stake snapshot epoch window is inverted at both ends vs in-tree stake semantics.** `consensus_model.rs:1268-1270,1321-1327` — `is_active_in_epoch` is `[activation_epoch, deactivation_epoch)`, so a delegation counts at full weight in its activation epoch (canonical/`stake_workflow.rs:172-182`: effective zero that epoch, warmup after) and counts zero in its deactivation epoch (canonical: still fully effective that epoch, cooldown after); a validator delegating just before a snapshot gains full leader/vote weight an epoch early, and one deactivating loses all weight an epoch early, so leader schedule and tallies for the boundary epoch are wrong in the attacker's favour at activation. The no-ramp label discloses missing ramp, not the endpoint inversion. Duplicate of this entry: invalid, no reward.
- **K-M-165 Strict commission-increase cap is per-change, not per-epoch, so it is bypassed by repetition.** `vote_observe.rs:7958-7977` — `UpdateCommission` checks only `increase > max_commission_increase_points` (strict: +5) against the immediately preceding commission and records no commission-change epoch/rate state (`last_admin_epoch` is only a regression check); repeated same-epoch/same-block +5 updates walk 0% to the 10% ceiling — or under a higher ceiling to 100% — in one epoch, defeating the stated strict-policy purpose of preventing a one-step commission grab before epoch rewards. Duplicate of this entry: invalid, no reward.
- **K-M-166 Stake lockup custodian may be the withdrawer/staker at initialize and set-lockup.** `stake_workflow.rs:549-568,1182-1200` — mutating `initialize`/`set_lockup` reject only a zero custodian or custodian == stake account, never custodian == withdrawer (or staker), although the audit path flags exactly this (`stake_workflow.rs:2004-2010`); with custodian == withdrawer the same key satisfies both `signer` and `custodian_signer` in `withdraw` (`stake_workflow.rs:792-796`), so the lockup restrains nobody and locked stake is withdrawable at any epoch. Duplicate of this entry: invalid, no reward.
- **K-M-167 Withdrawer rotation lockup guard checks only the epoch bound, not the timestamp bound.** `stake_workflow.rs:1132-1137` — `authorize(Withdrawer)` fails closed only when `epoch < lockup.epoch` and takes no `now_unix`; once the epoch bound passes but `lockup.unix_timestamp` is still in the future, the withdrawer can rotate itself onto the lockup custodian key and then withdraw under the custodian bypass, or rotate away entirely, while the lockup is still in force by the either-bound rule (`stake_workflow.rs:116-118`). Duplicate of this entry: invalid, no reward.
- **K-M-168 No cross-epoch leader-schedule continuity check: gap or overlap at epoch transition.** `vote_observe.rs:5614-5680,5302-5310` — `ingest_schedule` validates each epoch's schedule in isolation and never checks `next.first_slot == prev.first_slot + prev.slots_per_epoch`; a next-epoch schedule starting late leaves a slot gap where `scheduled_leader_at` returns `None` and wrong-leader checks silently pass (fail-open), and one starting early overlaps the current epoch where `schedule_covering` picks the first covering schedule in epoch-map order, so leader validity for the overlap is decided by map order, not epoch. Duplicate of this entry: invalid, no reward.
- **K-M-169 Observed/raw leader schedule has no epoch-length bound, bypassing the consensus-model cap.** `vote_observe.rs:3074-3138`, `consensus_runtime.rs:1790-1800` — `validate_observed_leader_schedule` (and therefore `validate_raw_leader_schedule`/`account_leader_schedule_stake`) accepts any `slots_per_epoch` that does not overflow, e.g. one window of ~10^18 slots, while `LeaderSchedule::new`/`import_leader_schedule`/reference plan cap at `REFERENCE_SLOTS_PER_EPOCH * 10` (`consensus_model.rs:516,1358,3418`); an absurd-epoch schedule validates, pins in the live observer, and makes one leader the gate for effectively every future slot, with slot accounting saturating instead of rejecting. Duplicate of this entry: invalid, no reward.
- **K-M-170 Config parse errors echo file content: a Solana keypair JSON passed as `--config` prints the full seed array to stderr/logs.** `crates/shc-core/src/validator_runtime.rs:3399,3462,3472,3483,3526` — unknown-section error interpolates the bracket contents verbatim, so the canonical keypair shape `[b0,b1,...,b63]` is reported as `unknown section [b0,b1,...]`; unknown mode/cluster/hardware_profile values and unknown keys are likewise echoed with `{value:?}`/`{qualified}`. Verified with a synthetic array file against the built CLI (exit 1, array echoed). One operator/script mistake (`validator doctor/config check/dry-run/pipeline-local --config <keypair>`, or a secret pasted as a mode value) puts complete secret material into terminal scrollback, CI logs, and monitoring capture, defeating the parser's own secret-key ban (K-L-105 covers secrets stored in config, not secrets echoed by errors). Duplicate of this entry: invalid, no reward.

- **K-M-171 Repair layer fork-blind for honestly verified leaves.** `repair_service.rs:624-629,734-783,1914-2001,3009-3104` — evidence carries predecessor chained root shared by equivocating forks, no Merkle root/leader/digest; mask count cancels wants and declares Recoverable across forks; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-172 Ingest provenance private; exported accounting mixes plain+authenticated, no conflict bit.** `shred_ingest.rs:517-519,732-761,1074-1088,3118-3254` — integrator cannot build truthful repair observation or select adjudicating leaves; recoverable() true for conflicted slot; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-173 Single-fork-per-slot state plus irreversible conflict bricks slot replay after equivocation.** `shred_ingest.rs:1091-1175, repair_service.rs:4069-4076, bank_accounts.rs:1324-1485, pipeline.rs:647-664` — second leader-signed FEC set makes slot never deshred-ready even after consensus certifies first fork; losing bank unrepresentable, seen IDs poison canonical fork; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-174 bank_hash is not a block identity: PoH final hash, leader, tx identity excluded.** `bank_accounts.rs:743-776,1910-1951` — two different blocks same slot/parent netting same state/count freeze to identical bank_hash; cannot distinguish forks for fork-choice or snapshot pinning; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-175 ALT execution recheck verifies usability not resolved contents; close+recreate TOCTOU.** `pipeline.rs:1172-1215,3041-3056` — v0 resolves at batch start, execution recheck only is_some(); table closed and recreated empty same batch passes while tx executes against stale resolved accounts; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-176 Ping-verified set erases socket/expiry/outset binding before selection.** `gossip_ping_pong.rs:858-881, gossip_crds.rs:6687-6692` — exported owner set drops socket and verified-at; stale verification admits owner at new never-pinged socket; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-177 Freshness/epoch provenance dropped at repair and stake boundaries; stale contact info refreshes liveness.** `repair_service.rs:827-832,1596-1671,2043-2073, gossip_crds.rs:6372-6653` — PeerInfo has no wallclock/outset/epoch/ping state; replayed old signed contact info or prior-epoch stake keeps peer repair-eligible indefinitely; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-178 One repair endpoint under many identities multiplies buckets, caps, cooldown evasion.** `repair_service.rs:317-324,1303-1311,1596-1658,2043-2081` — N Sybil identities same endpoint each get full token bucket/outstanding/score; victim driven at global rate, identity rotation launders cooldown; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-179 Ping cache first-come stake-blind gates active-set eligibility.** `gossip_ping_pong.rs:413-430,571-603, gossip_crds.rs:6638-6692` — Sybil contacts fill bounded ping cache for TTL; honest staked peers cannot record ping and are excluded from active set; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-180 Gossip batch sender not bound to transport source; prune stake/ingress gate disconnected.** `gossip_crds.rs:2527-2589,4332-4356,6456-6473` — quota charged to transport source but claimed sender unchecked; zero-stake signed prune suppresses push without canonical ingress/stake test; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-181 VerifiedShredEvidence carries no leader identity; repair credit cannot check scheduled leader.** `repair_service.rs:734-784,3009-3110, vote_observe.rs:3136-3151` — shred tree signed by any key satisfies evidence type; wrong-leader shreds cancel wants and poison extent; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-182 Splitting inactive stake during cooldown retroactively shrinks effective stake.** `stake_workflow.rs:966-978,1266-1335` — split rewrites delegation down then activation_status recomputes ramp on reduced stake; effective stake drops again and more lamports become withdrawable same epoch; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-183 Bootstrap high-water advances on transient bytes no component durably stores; crash wedges restart.** `snapshot_bootstrap.rs:1073,1498,1729-1782,2765-2768, snapshot_sync.rs:289-298,1636-1647` — bytes hashed and discarded, high-water uncoupled from byte persistence, sync scheme incompatible; crash leaves floor advanced with no verified snapshot; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-184 Fabric/bank-snapshot restart drops seen-set, next_seq, blockhash queue.** `state_fabric.rs:1477, persist.rs:773-778,2599-2612,4109-4114` — pinned restart path carries accounts only; landed txs with valid blockhash replay after restart; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-185 StateFabric govern roots by slot only, no root/bank-hash pin.** `state_fabric.rs:1964,2000,2046` — local bank at rooted slot with different hash still roots and prunes pre-root history irreversibly; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-186 Bank-snapshot monotonic guard accepts fork claiming parent after stored root.** `persist.rs:4343-4380` — parent hash checked only when parent_slot equals existing slot; parent gap launders fork snapshot over rooted snapshot; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-187 ValidatorRuntime reset erases genesis/slot/root/tip/finalized with no high-water.** `validator_runtime.rs:1362-1390,2118-2180` — halt then reset then complete_bootstrap with older slot/different genesis accepted same process; observer-ready re-earned on regressed state; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-188 ConsensusRuntime no restart continuity: slot, pins, seen-votes, exclusions reset.** `consensus_runtime.rs:561-612` — restart replays epoch from first slot; conflicting root can be model-finalized, equivocators amnestied; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-189 Twin and SingleVoteGuard Clone+volatile: fork/restart conflicting intents.** `votor_safety_twin.rs:485-486, validator_runtime.rs:7062-7072` — cloning before recording vote yields two guards accepting conflicting votes; skip family has no durable check anywhere; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-190 Same slot+hash re-signing allows expiry extension, multiple valid signatures per vote.** `keyguard.rs:585-594,1356-1357,1425,1437-1444` — fresh nonce re-request extends expiry to slot+432000 repeatedly; expiry not a real bound against socket holder; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-191 No rate limit on valid keyguard requests; fsync-per-request sequential loop vote starvation.** `keyguard.rs:1033-1102,1457-1466,1642,1893-1940` — always-valid same-hash requests each cost two fsyncs on single-threaded loop; honest votes queue behind flood; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-192 Late equivocation evidence gated on current bond snapshot; key rotation escapes quarantine.** `replay_contribution_ledger.rs:211-228,494-520,941-1027` — no historical pubkey adjudication; rotating work key or omission next epoch makes well-formed evidence unverifiable forever; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-193 No shared nullifier across three credit paths; same bond+chunk claims in each.** `small_operator.rs:187-265, replay_contribution_ledger.rs:433-760, contribution.rs:1692-1697,1986-2113` — caps/rate limits per path only, bound_work_key unenforced; one bond backs full cap in each path, chunk paid multiple times if wired in parallel; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-194 Seed lifecycle stateless: revealed seed re-committed next epoch passes.** `small_operator_work_proof.rs:182-189,271-313` — no registry of revealed seeds; public seed committed next epoch makes challenge assignment grindable in advance; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-195 Wrong-reason failure counts as Matched across replay surfaces.** `shc-oracle block_bundle.rs:234, block_replay.rs, agave_diff.rs, sbpf_devnet.rs:1174, sbpf_pipeline.rs:1477` — no error kind/instruction index/logs/return data compared; absent-account failure matches canonical failure for different reason when fee coincides; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-196 compare_block_replay fully_compared=true with no pinned root, status-only, even empty bundle.** `shc-oracle block_bundle.rs:1719,1824` — NotPinned accepted, absent fee/CU not counted not-compared, empty bundle fully_compared true; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-197 Synthetic funding produces Matched verdicts flowing into aggregates.** `shc-oracle block_replay.rs:340,4922,5000, must_match.rs:1220` — every payer funded 10 SOL, loader buffers invented; matched counts feed ledger/corpus without synthetic qualifier as gate; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-198 fully_covered balance check can be one irrelevant account; root provenance unbound.** `shc-oracle block_replay.rs:4654,6155,6230, state.rs:525, block_bundle.rs:691` — expected balances need not be touched accounts; root excludes version/tombstones, expected_root self-pinned circular; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-199 Ladder rungs 3-5 pass without fee/CU/owner/data; snapshots not bound to root preimage.** `shc-oracle replay_ladder.rs:1378,1548,1660` — unmodelled CU warning only, balances-only reaches FinalStateMatched/BankHashMatched, actual owner/data can copy expected; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-200 Must-match ledger duplicate/empty inflation; all-reject receipt conforms zero outputs.** `shc-oracle must_match.rs:714,979,1220` — no dedupe by cluster/slot, repeating bundle multiplies matched, 0-tx and all-reject bundles fully classified/conform; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-201 Certificate coverage counts skipped as replayed; outcomes not bound per-tx; contradictions unchecked.** `replay_certificate.rs:883,1042-1055,1064,1142,1214-1279` — aggregate counts no per-tx binding, all-skipped is full coverage, overlapping contradictory certs unioned, hand-built challenge never recomputed from seed/epoch; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-202 Cost comparison and ranking gates disagree; parity proven on any compared subset.** `cost_per_cu.rs:802,1072,1392,1515` — compare ignores CU denominator/failed mix, rank groups without offered/committed/root, parity true with 1 matched + 999 missing; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-M-203 Differential verdict matches with root/CU/owner/data un-compared.** `shc-oracle differential.rs:918,1587` — no CU category, final balances only, recorded reference root always NotComparable yet MatchedComparedFields reachable; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.

- **K-M-204 PoH verification default budget lets a 56-byte tick entry burn ~33s CPU.** `entry_decode.rs:118, shc-oracle block_reconstruct.rs:145,789` — Tick claiming 64M hashes with wrong final hash forces full recomputation before mismatch; repeatable, no fee/stake/signature. Duplicate of this entry: invalid, no reward.
- **K-M-205 RPC subscription table first-come fill with no TTL/expiry.** `rpc_service.rs:1751,1846,3609,2531` — 16 client ids x 64 subscribes fill all 1,024 slots; honest subscribe rejected indefinitely, cleanup only caller-driven disconnect. Duplicate of this entry: invalid, no reward.
- **K-M-206 Contribution replication-rank sort recomputes SHA-256 inside sort_by_key.** `contribution.rs:813,173,982,1042, hash.rs:168` — Up to 1M eligible receipts hashed repeatedly during sort comparisons instead of once per receipt. Duplicate of this entry: invalid, no reward.
- **K-M-207 Programdata address never PDA-derived; cache replacement trusts deploy slot.** `sbpf_pipeline.rs:499-514,820-922` — Substituted programdata account accepted if slot newer; loader PDA binding unchecked. Duplicate of this entry: invalid, no reward.
- **K-M-208 Strict CPI binding executable mark stale-able; loader state never decoded.** `sbpf.rs:5330-5382,5769` — No unmark path and insert_account does not clear mark; replaced/closed program stays executable-trusted. Duplicate of this entry: invalid, no reward.
- **K-M-209 Caller-frame rejection and ELF binding only in exec bridge, absent in engine/guest syscall layer.** `sbpf.rs:6862,5983` — PDA seeds derive under any frame id including native/system/token when engine used directly. Duplicate of this entry: invalid, no reward.
- **K-M-210 GuardedSigner pins validator but not genesis; fake contexts squat bound-context cap.** `key_isolation.rs:937-953,1418-1458` — 1,024 caller-chosen genesis contexts permanently lock out first legitimate context; same key signable for any cluster. Duplicate of this entry: invalid, no reward.
- **K-M-211 GuardStateSnapshot restore not bound to GuardConfig.** `key_isolation.rs:996-1020,1119-1175` — Snapshot under validator A restores under B with empty nonce memory; replay/conflicting signing again; purposes/validator unchecked. Duplicate of this entry: invalid, no reward.
- **K-M-212 Small-operator receipt/commitment/reveal signed bytes bind no genesis/cluster/fork.** `small_operator_work_proof.rs:608,1812,1840` — Same signed claim replays across chains/forks sharing epoch/seed/registry/root; double credit and quarantine escape. Duplicate of this entry: invalid, no reward.
- **K-M-213 Checkpoint signer has no double-sign memory or evidence.** `persist.rs:3692,3742-3845` — Two conflicting signed chains (same genesis/slot, different root) both pass pinned verification; fork check only within one presented chain. Duplicate of this entry: invalid, no reward.
- **K-M-214 No sysvar maintenance at bank/slot transition.** `bank_accounts.rs new_bank/freeze_bank/register_block` — Clock/SlotHashes/RecentBlockhashes accounts never written; stale sysvars committed in root forever. Duplicate of this entry: invalid, no reward.
- **K-M-215 Replay never sources SlotHashes/StakeHistory/Fees sysvars.** `sbpf_pipeline.rs:2226-2290, sbpf_devnet.rs:1092-1100` — Handler setters exist but replay never calls them; guests always get unsupported in replay. Duplicate of this entry: invalid, no reward.
- **K-M-216 Rent params default classic, never sourced from Rent sysvar in pipeline/replay.** `pipeline.rs:687` — No set_rent_params call in oracle/cli; SIMD-0437 step divergence on create/rent checks. Duplicate of this entry: invalid, no reward.
- **K-M-217 Base fee hard-coded 5,000 lamports per signature.** `wire.rs:43, pipeline.rs:2362,2410` — Genesis/Fees fee calculator never read, no config knob; fee divergence if cluster parameter differs. Duplicate of this entry: invalid, no reward.
- **K-M-218 Bank tx_count reset per bank and caller-asserted, bound into bank hash unchecked.** `bank_accounts.rs:1513,1821-1835,1932` — Not canonical cumulative signature_count; arbitrary count changes bank hash. Duplicate of this entry: invalid, no reward.
- **K-M-219 Blockhash queue is one linear global, not per-bank/fork.** `blockhash_nonce.rs:404-430, pipeline.rs:816-825` — Orphaned-fork hashes stay valid after rollback; same-slot fork block can never register; nonce derivation fork-blind. Duplicate of this entry: invalid, no reward.
- **K-M-220 Repair tick strict priority with no aging or reserved share.** `repair_service.rs:2519` — Orphan/highest churn starves Normal shred repair and tip ancestry indefinitely. Duplicate of this entry: invalid, no reward.
- **K-M-221 Shred repair candidates orphan-first up to scan cap 4096.** `shred_ingest.rs:3535` — Full orphan queue yields zero window/highest candidates even when orphans are outstanding or in backoff. Duplicate of this entry: invalid, no reward.
- **K-M-222 One repair success resets cooldown episodes to zero.** `repair_service.rs:1282` — Withholder timing out 3, serving 1, repeats at base cooldown forever with score above fresh peers. Duplicate of this entry: invalid, no reward.
- **K-M-223 Shred-ingest peer table has no last-seen/TTL/eviction.** `shred_ingest.rs:1584` — First-come fill is permanent; honest peers locked out (distinct registry from repair peers). Duplicate of this entry: invalid, no reward.
- **K-M-224 UDP ingest charges single global bucket before classification, no class reserve.** `udp_ingest.rs:722-830` — Malformed/gossip flood starves shreds; 5 sources saturate the global bucket. Duplicate of this entry: invalid, no reward.
- **K-M-225 BootstrapMachine reaches SnapshotVerified/ObserverReady without decoding snapshot bytes or recomputing state root.** `snapshot_bootstrap.rs:1658,1729-1785,1809-1855` — High-water advances on manifest-claimed root; signer-attested bytes decoding to a different root still verify and poison high-water. Duplicate of this entry: invalid, no reward.
- **K-M-226 save_restart_state launders same-next_seq config/queue swap and foreign journal re-pairing.** `persist.rs:3174,3213-3280,1034` — Checkpoint chain forbids same-next_seq config swap but save path allows it, including blockhash queue Some-to-None disabling lifetime enforcement on restart. Duplicate of this entry: invalid, no reward.
- **K-M-227 Ineligible/conflicting collider rows zero the victim operator.** `replay_contribution_ledger.rs:941-1010, contribution.rs:2005-2055` — Bond/key owner sets built regardless of collider eligibility; copying victim bond_id/work_pubkey with zero bond zeroes the honest operator. Duplicate of this entry: invalid, no reward.
- **K-M-228 Replication-cap slot needs no minimum assigned work.** `contribution.rs:1963-1975,800-840` — BoundAssignment has only maxima; a 1-tx tiny-score receipt takes a cap slot by rank and excludes an honest full-chunk receipt. Duplicate of this entry: invalid, no reward.

- **K-M-229 ALT resolution at regressed slot exposes addresses extended after that slot.** `alt_program.rs:233` — usable_addresses resolves prefix below last_extended_slot_start_index including intermediate extensions after ctx.slot; extend/deactivate reject regression, resolution does not; forked context resolves v0 addresses that did not exist then. Duplicate of this entry: invalid, no reward.
- **K-M-230 Zero blockhash registrable and valid as recent blockhash.** `blockhash_nonce.rs:404` — register_block never rejects [0;32]; validate_recent then accepts default/unset zero recent-blockhash, bypassing lifetime validation if zero hash enters queue. Duplicate of this entry: invalid, no reward.
- **K-M-231 Certificate classify quadratic in votes per validator.** `certificate_race.rs:225` — Equivocation detection is nested any/any with no per-validator vote cap; ~8192 distinct-root votes force ~67M pair checks per classification, CPU DoS from one equivocating validator. Duplicate of this entry: invalid, no reward.
- **K-M-232 Contribution aggregate overflow rejects whole epoch.** `contribution.rs:858-909` — Per-operator totals use checked_add()? propagating; ~19 receipts at 1e18 cap overflow u64 bytes total and fail entire epoch aggregation despite skip-invalid design; one operator griefs all credit. Duplicate of this entry: invalid, no reward.
- **K-M-233 compute_budget resolve trusts DefaultInstructionCounts unchecked.** `compute_budget.rs:755-809` — default_counts never reconciled with requested instruction totals; caller claiming many non-builtin instructions obtains up to 1.4M default CU limit, or zero to force zero limit. Duplicate of this entry: invalid, no reward.
- **K-M-234 CPI bridge verification requires no signer for system-owned debits.** `exec.rs:1893` — Program-owned debit requires owner dispatch, but writable non-signer system-owned account can be debited by buggy/hostile executor if lamports conserved; drain through bridge verification layer. Duplicate of this entry: invalid, no reward.
- **K-M-235 Saturating CU packing bypasses per-wave CU limit.** `scheduler.rs:728,837-839` — plan_packed_cu and validate_plan_with_limits sum saturating; limit u64::MAX with two txs CU u64::MAX/2+1 each pack into one wave exceeding true limit, validation passes. Duplicate of this entry: invalid, no reward.
- **K-M-236 Stake/Vote seed-derived authority accepts seeds over 32-byte cap on apply path.** `stake_program.rs:851,866,939, vote_program.rs:912,921,528` — Strict decoders enforce MAX_AUTHORITY_SEED_BYTES=32 but apply_*_covered derive SHA256(base||seed||owner) for any seed length; long-seed authority rotatable here where canonical rejects; unbounded seed copy. Duplicate of this entry: invalid, no reward.
- **K-M-237 Prefetch candidate cap is not a cap: per-account floor of 8.** `prefetch.rs:385-398` — per_account_cap=max(128/accesses,8) so A-account tx scores up to 8A candidates/step, contradicting documented MAX_CANDIDATES_PER_STEP=128; wide-access batch makes greedy walk quadratic-plus. Duplicate of this entry: invalid, no reward.
- **K-M-238 locality_order_within_waves quadratic in waves x accounts.** `prefetch.rs:330,486-505` — Each wave allocates postings/visited/cursors sized by whole batch; 10k singleton waves over 10k accounts = 100M Vec constructions, planning stall if wired. Duplicate of this entry: invalid, no reward.
- **K-M-239 Autopilot zero retention/egress silently disables disk and bandwidth budgets.** `operator_autopilot.rs:439-488,537,560-583` — validate rejects zero byte sizes but not retention_days=0 or egress_copies=0; zero retention yields full 1000 permille ceiling so tiny-disk machine can be recommended FullValidator. Duplicate of this entry: invalid, no reward.
- **K-M-240 operator_cost estimate accepts wire_copies=0, reports zero bandwidth.** `operator_cost.rs:381-396,585-625` — bandwidth validates only target_tps; zero copies/bytes-per-tx return 0 B/s and estimate passes it through, unlike assess_hardware ZeroWireCopies; report can show 100k TPS needing no bandwidth. Duplicate of this entry: invalid, no reward.
- **K-M-241 assess_hardware signed-pipeline ceiling ignores signatures_per_tx.** `operator_cost.rs:986-988` — Authorize/verify ceilings divide by signatures, pipeline ceiling does not; multi-signature traffic TPS overstated when pipeline ceiling binds. Duplicate of this entry: invalid, no reward.
- **K-M-242 Historical ELF binding ignores fetch time, trusts unbound metadata.** `shc-oracle prestate_cache.rs:265-284` — program_elf_historically_bound never checks context_slot>=block_slot, derives no programdata PDA, checks no loader ownership, binds neither deployment slot nor ELF hash to cached bytes; pre-block fetch or edited metadata manufactures historical ELF proof. Duplicate of this entry: invalid, no reward.
- **K-M-243 Same-slot deployment counted as proven/live ELF.** `shc-oracle sbpf_pipeline.rs:201-224` — slot_proof returns Proven when deploy_slot==slot; canonically program deployed/upgraded in slot d invocable only d+1 with no old-byte fallback during d; upgrade-slot replay/coverage evidence manufactured. Duplicate of this entry: invalid, no reward.
- **K-M-244 Bank-snapshot anti-fork check passes candidate whose parent slot merely past stored root.** `persist.rs:4370-4380,4454` — Parent-hash equality checked only when parent==existing.slot; parent>existing.slot returns Ok with no ancestry proof; forked higher-slot candidate installs over rooted snapshot and .prev. Duplicate of this entry: invalid, no reward.
- **K-M-245 Contribution signed work receipts bind no genesis/cluster/fork.** `contribution.rs:1284,1907,1986` — Work key from epoch+chunk only; signing bytes bind receipt fields but no genesis/cluster/fork/assignment context; signed receipt replays across deployments/forks sharing epoch, chunk root, operator, work pubkey. Duplicate of this entry: invalid, no reward.

### Low (276)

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

- **K-L-116 Durable-nonce base fee ignores the nonce account's stored lamports-per-signature.** `crates/shc-core/src/pipeline.rs:2362-2363,2410-2411,2980` — fee is always `5,000 * signature_count + priority`, and rotation rewrites the stored rate to the current base fee; canonical durable-nonce transactions are priced at the fee rate stored in the nonce account when the nonce was advanced/initialized, so a nonce account carrying a historical rate different from 5,000 is over- or under-charged here and the payer balance outcome diverges. Duplicate of this entry: invalid, no reward.
- **K-L-117 Vote account writes preserve version/tail instead of canonical target-version conversion.** `crates/shc-core/src/vote_program.rs:85-90` — covered withdrawer/node/commission writes patch prefix bytes of a V1_14_11/V3 account in place; the canonical handler may re-serialize to the feature-gated target version on write, so post-state bytes (and therefore state root) diverge from canonical for the same committed instruction. Duplicate of this entry: invalid, no reward.
- **K-L-118 Zero-data dust balances persist below rent exemption.** `crates/shc-core/src/pipeline.rs:277-278,3324-3328` — the transaction-end rent check skips empty-data accounts, so a transfer can leave/create a 1-lamport zero-data account indefinitely; the code itself labels this a divergence from canonical zero-or-exempt, bounding bloat to per-account overhead but still diverging in account existence/root and enabling cheap dust-account creation. Duplicate of this entry: invalid, no reward.
- **K-L-119 PT_LOAD virtual addresses are arbitrary, including a segment mapped at address 0.** `sbpf.rs:1270-1318` — segments are only checked disjoint from each other and from the stack/heap/input reserved ranges, with no canonical program-base binding, so an ELF can map readable/writable memory at vaddr 0 (or any non-canonical base) and null-pointer guest loads/stores and syscall buffers then succeed where canonical faults, and rodata/text pointers live at attacker-chosen addresses instead of the fixed program region; over-accepted ELF shape with divergent guest-visible memory map. Duplicate of this entry: invalid, no reward.
- **K-L-120 sol_get_return_data with empty/absent return data skips destination pointer validation.** `sbpf.rs:3041-3056` — when the slot is empty the handler returns 0 after only the capacity cap, never validating the data or program-id destination pointers, so a call with wild/read-only destinations succeeds here where canonical buffer translation faults; distinct from K-L-36 (over-capacity tail with data present), this is the empty-slot ordering. Duplicate of this entry: invalid, no reward.
- **K-L-121 sol_get_processed_sibling_instruction rejects overlapping output buffers canonical writes sequentially.** `sbpf.rs:4082-4106` — exact-match phase pairwise-overlap-checks meta/program-id/data/accounts ranges and aborts the whole call on any alias, where canonical translates and writes each output in order (last-write-wins on aliased buffers) and returns 1; a program aliasing outputs (e.g. data buffer over the meta struct) fails here and commits canonically. Duplicate of this entry: invalid, no reward.
- **K-L-122 sol_try_find_program_address worst-case quote fails near-limit searches that would succeed on the first bump.** `sbpf.rs:3563-3598,7635-7650` — the interpreter charges the full 255-attempt quote before dispatch and refunds after, so a compute limit sufficient for the actual 1–2 attempts but below 255 attempts rejects the call with `ComputeLimitExceeded` and no dispatch, where canonical per-attempt charging succeeds; tight-budget programs using PDA search diverge on success/failure, not just on the CU number. Duplicate of this entry: invalid, no reward.
- **K-L-123 Memory region lookup is a linear scan over up to ~67 regions per guest access.** `sbpf.rs:2158-2197` — `locate`/`locate_bytes`/`read_bytes` walk every region from the lowest base, and an ELF may declare up to 64 PT_LOAD segments, so stack/heap/input accesses (highest bases) scan all segment regions first at 1 model unit per instruction; ~13M region checks per 200k-instruction run from a crafted many-segment ELF, host CPU amplification proportional to segment count with no metering term. Duplicate of this entry: invalid, no reward.
- **K-L-124 sol_get_processed_sibling_instruction clones the whole sibling before the length-discovery phase check.** `sbpf.rs:4052-4068` — dispatch clones the sibling (up to 10 KiB data + 64 account metas) before reading meta, so the discovery call that writes only 16 length bytes and is quoted at the 100-unit base still copies ~12 KiB of host data per call; repeatable discovery calls amplify host memcpy ~100x the charged model cost. Duplicate of this entry: invalid, no reward.
- **K-L-125 CPI invoke is parsed twice (quote + dispatch) and write-back overlap checks are quadratic, undercharged.** `sbpf.rs:7006-7038,7114-7122,6724-6790` — `CpiSyscalls::syscall_compute_cost` fully parses the invoke (cloning data/metas/seeds, O(accounts×infos) key checks) and dispatch parses it again, and write-back then runs O(writes² + writes×protected-ranges + writes×buffers) range checks (~10^5 comparisons at 64 writable accounts) against a 1000-unit base quote; repeated max-shape invokes amplify host CPU well beyond the model charge, including invokes that then fail privilege checks. Duplicate of this entry: invalid, no reward.
- **K-L-126 write_back_account_infos outcome token is forgeable and bound only by program id.** `sbpf.rs:4583-4604,6564-6578` — `CpiOutcome` fields are public and write-back checks only `outcome.program_id == instruction.program_id`, despite the comment claiming binding to "this exact instruction", so a host (or a stale outcome from a different invoke of the same program) can stamp engine account state — or purged-zero lamports/data/owner for absent accounts — into guest buffers with no successful invoke of that instruction ever occurring; guest-visible account state can be forged through the write-back API. Duplicate of this entry: invalid, no reward.
- **K-L-127 Verifier is stricter than canonical on reserved instruction fields and dead call encodings.** `sbpf.rs:1839-1842,1944-1955` — a non-zero dst/src/offset in the lddw second slot, a call with src_reg outside {0,1}, an out-of-range internal-call target, and non-zero reserved fields on ALU/load/store/exit encodings all reject at load here, where canonical solana-sbpf checks only the lddw second-slot opcode and resolves call targets at run time, so dead-code shapes that deploy and run canonically are refused here; load-time divergence in the strict direction. Duplicate of this entry: invalid, no reward.
- **K-L-128 Immediate divide-by-zero and out-of-range shift immediates load here and are masked at run time.** `sbpf.rs:1819-2079,7740-7794` — decode accepts div/mod with imm 0 (runtime `DivisionByZero` only if executed, dead code loads) and shift immediates ≥64/≥32, which execution silently masks (`b & 63` / `b & 31`), where the canonical verifier rejects both shapes at load; crafted programs deploy/execute here with masked shift semantics canonical never admits. Duplicate of this entry: invalid, no reward.
- **K-L-129 Vote accounts have no exact-size check, so Withdraw's rent reserve scales with crafted data length.** `crates/shc-core/src/vote_program.rs:684` — `parse_vote_account` accepts any structurally valid V1_14_11/V3 state from the serialized minimum (~1,694 bytes) up to the 10 MiB cap, unlike Stake (exact 200), Token (exact 82/165/355) and ALT (exact meta+entries), and Withdraw computes the reserve from the account's actual `vote_data_len` at `vote_program.rs:1010` instead of the canonical fixed vote-account size (3,762 bytes, `VoteState::size_of()`); a seeded/replayed short vote-owned account can therefore withdraw down to a reserve roughly 14.4M lamports below the canonical floor at the classic rate, and an oversized one is wrongly blocked. Duplicate of this entry: invalid, no reward.
- **K-L-130 Token execution never validates caller rent parameters, unlike every sibling native handler.** `crates/shc-core/src/token_program.rs:952` — `require_rent_exempt` and the `SyncNative` reserve recomputation at `token_program.rs:854` call `rent.minimum_balance(...)` without the `rent.validate()` that System, Vote, Stake and ALT all perform, so a direct `apply_token` caller passing zero-component `RentParams` makes initialize-time rent-exemption vacuous and sets a native account's recorded reserve to zero (inflating its amount by the full reserve); pipeline execution is mitigated because `Pipeline::set_rent_params` validates, so this is a direct-library trust-boundary divergence. Duplicate of this entry: invalid, no reward.
- **K-L-131 ATA create model requires an initialized mint account even for the native mint.** `crates/shc-core/src/native_programs.rs:6154` — `apply_associated_token_create_strict` unconditionally requires the mint account to be SPL-Token-owned, parse as a mint and be initialized before the wrapped-SOL branch at `native_programs.rs:6165`, whereas the Token program's own InitializeAccount path explicitly skips mint validation for the native mint (`token_program.rs:1050`) and canonical ATA create reaches that same InitializeAccount3 CPI; a wrapped-SOL ATA create presented without a materialized initialized native-mint account is therefore classified as failing where the chain succeeds (model/replay misclassification; ATA is not wired into pipeline execution). Duplicate of this entry: invalid, no reward.
- **K-L-132 `memo_canonical_shape` imposes covered-subset bounds while claiming to separate canonical shapes.** `crates/shc-core/src/memo_program.rs:368` — the function documented as distinguishing "canonical shape the covered bound excludes" from "shape no Memo program executes" itself rejects data over 566 bytes and more than 4 accounts, which are covered-subset metering bounds, not canonical Memo limits; `validate_core_program_strict` in `native_programs.rs` consumes it as the Memo canonical-shape check, so canonical long/multi-signer memos are misclassified as outside strict shape rather than as valid-but-uncovered. Duplicate of this entry: invalid, no reward.
- **K-L-133 Resigned-shred retransmitter trailer is never verified and is excluded from the dedup digest.** `net_runtime.rs:4736, shred_ingest.rs:2457,2707` — no code verifies the 64-byte trailer signature or binds it to a retransmitter identity, and both the fast-duplicate path and credited digest hash only up to the trailer, so anyone can mutate/replace the trailer on a leader-signed resigned shred and still get `Verified`, while the genuine retransmitter's copy is then duplicate-suppressed; forwarder attribution/credit is forgeable even though shred content is leader-bound. Duplicate of this entry: invalid, no reward.
- **K-L-134 Block reconstruction capacity bound exceeds real shred payload and ignores data-complete placement.** `entry_decode.rs:1313,1248` — component bytes are allowed 1,024/shred although a chained data shred carries at most 963 ledger bytes (899 resigned), and `data_complete_end`/`last_in_slot` are caller-asserted with no check that a data-complete component ends at an FEC-set end (index % 32 == 31); a fabricated component up to ~6% oversize with invented flags can still read `Complete`. Duplicate of this entry: invalid, no reward.
- **K-L-135 Local blockstore accepts a last-in-slot extent at a non-FEC-end index and rejects parent gaps over 4,096.** `repair_service.rs:4213,4247` — `record_shred` fixes extent from any `last_in_slot` index, although canonical data-complete/last shreds sit at index % 32 == 31, so a bogus extent (e.g. 5) makes `is_complete` true and cancels highest/window repair; conversely `note_slot`/orphan/ancestor validation rejects parent gaps > 4,096 although parent_offset is a u16, so ground truth after a long skip is refused. Duplicate of this entry: invalid, no reward.
- **K-L-136 Contact-info duplicate-IP sanitize is bypassed by IPv4-mapped IPv6 forms of the same host.** `canonical_net.rs:2042-2158` — duplicate addresses are detected by `addr.to_string()`, so `1.2.3.4` and `::ffff:1.2.3.4` pass as unique IPs and can back different socket tags for one host, defeating the unique-IP entry rule and any per-IP accounting keyed on the advertised form (subnet selection normalizes mapped forms, contact-info sanitize does not). Duplicate of this entry: invalid, no reward.
- **K-L-137 Socketless contact info still supplies the owner's shred version and appears in contact_infos as a peer.** `gossip_crds.rs:4445-4475,4550-4585,1630-1665` — a modern contact info with zero addrs/sockets passes sanitize vacuously, is admitted, is returned by `contact_infos` (gate-filtered only, socket not required), and its shred version decides `selection_gate` for the owner's other values, while `peer_eligible` correctly requires a socket; legacy views also hardcode `socket_count: 10` regardless of usable sockets. Impact: inconsistent peer views between APIs and gate decisions sourced from a non-dialable statement. Duplicate of this entry: invalid, no reward.
- **K-L-138 Cross-label version/shred claims are never cross-checked for one owner.** `gossip_crds.rs:1517-1579,1620-1645`, `canonical_net.rs:2042-2060` — Version/LegacyVersion values, contact-info version fields, and restart shred_versions are each self-claimed with no consistency check against the same owner's other labels, and selection gates a restart value on its own claimed version even when the owner's contact info claims a different (gate-failing) version. Impact: an owner presents different client/shred identities to different consumers; version-based peer decisions are only as honest as the least-checked label. Duplicate of this entry: invalid, no reward.
- **K-L-139 NodeInstance timestamp/token and contact-info outset are unsanitized at parse; merge profiles diverge.** `canonical_net.rs:2045-2047,2235-2248`, `gossip_crds.rs:2792-2853` — outset and node-instance timestamp accept any u64 at parse (admission future-bounds them only on the table path; direct `overrides`/`merge_candidate` consumers get unbounded merge times), token tie-breaking prefers larger tokens at equal timestamp, and the default Agave22 profile special-cases NodeInstance while Agave31 ignores it, so mixed-profile nodes pick different winners for the same pair. Duplicate of this entry: invalid, no reward.
- **K-L-140 Restart offsets grammar admits non-canonical encodings and ignores the pinned 824-byte budget.** `gossip_crds.rs:273,1171-1223,1455-1515` — `RESTART_OFFSETS_MAX_BYTES` is defined but never enforced, RLE runs may be zero-length (flipping selected/unselected parity, multiple encodings of one offset set), raw offsets are capped at 8,192 bits while RLE may denote 65,535 slots, and RLE-vs-raw forms of the same set produce different identity hashes (same-wallclock pairs feed the equivocation record above). Duplicate of this entry: invalid, no reward.
- **K-L-141 Zero-sender push/pull datagrams are accepted by the gossip_crds batch parser.** `gossip_crds.rs:4027-4073` vs `canonical_net.rs:2424-2430` — the subset parser rejects a zero gossip sender and the encoder refuses to produce one, but `parse_gossip_values_message`/`admit_gossip_message` accept sender `[0;32]` (the legacy admission path also charges quota to that shared zero bucket, so all legacy-path senders share one quota an attacker can exhaust for everyone). Duplicate of this entry: invalid, no reward.
- **K-L-142 Raising max_value_bytes admits values that can never be relayed and that block their label.** `gossip_crds.rs:3015,3586-3600,4610-4746` — config may raise the value cap to 65,536, but push/pull selection budgets clamp to 1,188 bytes, so an oversized winning value occupies its label, defeats smaller relayable updates in the merge, and is never selected or encodable into a datagram. Duplicate of this entry: invalid, no reward.
- **K-L-143 Duplicate and failed-hash replays burn verification quota although no verification occurs, and failed-hash replays are double-charged.** `gossip_crds.rs:3600-3650` — verify quota is charged before the exact-duplicate and retained-failed-hash shortcuts, and the failed-hash path additionally charges admission quota; replaying one stored contact info 8,192 times exhausts a peer's per-window verify budget and blocks its honest new values. Duplicate of this entry: invalid, no reward.
- **K-L-144 Handshake pull filters saturate and truncate deterministically by hash order.** `gossip_crds.rs:4863-4907,4993-5015,5203-5217` — pull requests always use fixed keys [1,2], a 1,024-bit full-partition filter, and identity hashes sorted then truncated at the filter-hash cap, so at ~1,024 known hashes most bits are set (false-positive suppression of values the requester lacks) and hashes above the truncation point are resent every pull while smaller hashes are always suppressed. Impact: simulation/handshake convergence relies on push and wastes pull budget; a live version of this filter construction would systematically miss values. Duplicate of this entry: invalid, no reward.
- **K-L-145 Zero-valued config knobs silently disable protections the table otherwise floors.** `gossip_crds.rs:1841-1848,3183-3255,4142-4157` — `failed_hash_capacity = 0` disables losing-hash tombstones entirely (replay of a loser re-verifies and can re-enter after winner purge), DuplicateShredAssembler `max_chunks = 0`/`max_pending = 0` rejects everything, and BatchLimits `max_distinct_owners = 0` rejects every batch value, while neighbouring TableConfig fields are floored to at least 1. Duplicate of this entry: invalid, no reward.
- **K-L-146 Bank genesis/config validation accepts insane rent, epoch, and bound parameters.** `bank_accounts.rs:451` — `RentConfig::validate` rejects zero exemption years/epochs-per-year and burn >100% but accepts `lamports_per_byte_year == 0` (every account rent-exempt, rent due zero) and rate/exemption values so large that `rent_exempt_minimum` always overflows, making `collect_rent` fail for every non-marker account; `BankConfig::validate` (`bank_accounts.rs:542`) accepts `slots_per_epoch` of 1 or `u64::MAX` (bootstrap manifests cap it at 10,000,000 and restart rent parameters are range-bounded, this path is not), zero `max_accounts`/`max_total_data_bytes`/`max_root_distance_slots`, and `BankForks::genesis` (`bank_accounts.rs:1337`) accepts uncapped total capitalization, executable accounts owned by any non-system owner with arbitrary data, and the `rent_epoch == u64::MAX` exempt marker below the exempt minimum (documented legacy preservation, which lowers severity); impact is a genesis/config that silently disables rent, freezes epoch progression, or bricks rent collection, mitigated by parameters being operator-supplied and rent/slots-per-epoch being bound into the config digest. Duplicate of this entry: invalid, no reward.
- **K-L-147 Epoch-credits chain is not validated and the entry cap is non-canonical.** `consensus_model.rs:1160-1162,1200-1213`, `vote_program.rs:814-842` — validation checks only strictly increasing epochs and `credits >= prev_credits` per entry, never `entry[i].prev_credits == entry[i-1].credits`, and allows 100,000 entries vs the canonical 64 enforced in `vote_program` parsing; a fabricated jump such as `(1, 100, 0), (2, 1_000_000, 999_999)` passes `VoteAccount::validate`, so any downstream vote-credit/reward computation trusting this shape over-credits the validator. Duplicate of this entry: invalid, no reward.
- **K-L-148 Zero identity can hold stake and be scheduled leader.** `consensus_model.rs:380-402,1154-1215`, `vote_observe.rs:5657-5675` — `StakeSnapshot::new`, `VoteAccount::validate`, `derive_stake_snapshot`, and live vote-account ingest never reject the all-zero validator/node/vote pubkey (unlike `stake_workflow` and delegation preflight, which reject zero keys); stake keyed to the zero/system identity enters totals, leader draws, and fork support attribution as a real validator. Duplicate of this entry: invalid, no reward.
- **K-L-149 Delinquency flag is caller-asserted and unbound to vote lag, and accounting paths disagree on it.** `vote_observe.rs:4760-4774,6073-6155,6316-6335` — `delinquent: bool` is never checked against `last_vote_slot` distance from processed slot (no threshold derivation); finality accounting counts a delinquent account's stake in the rooted/last-vote numerators while fork choice excludes delinquent support entirely, so the same inconsistent record (delinquent but freshly rooted, or non-delinquent but long silent within the 512-slot age window) inflates one report and is excluded from the other. Duplicate of this entry: invalid, no reward.
- **K-L-150 Rewards cannot be credited to a deactivating delegation.** `stake_workflow.rs:730-736` — `credit_rewards` rejects any deactivating/inactive delegation, but canonical epoch-boundary rewards for stake that was effective before/during the deactivation epoch are paid after deactivation is requested; in this model those rewards can never be credited, understating balance/delegated stake and the amount that cools down. Duplicate of this entry: invalid, no reward.
- **K-L-151 Delegation preflight accepts backdated epochs and unvalidated policy.** `stake_workflow.rs:1775-1805` — `validate_delegation_preflight` never checks `current_epoch >= account.last_epoch` (only `status_at`, which succeeds pre-activation/no-delegation) and never validates `policy` bounds (e.g. `max_commission_percent > 100`); a preflight dated before the account's last transition can pass, and only the later `delegate` call's epoch-regression check catches it, so a "passed" report is not evidence the delegation is currently executable. Duplicate of this entry: invalid, no reward.
- **K-L-152 Seed-pinned schedules have no epoch-range limit and can block the current epoch's pin.** `vote_observe.rs:6737-6770,5657-5675` — `seed_pinned_schedule` accepts schedules for any past/future epoch up to the 4-epoch cap; seeding four past-epoch schedules fills capacity so the current epoch's schedule cannot pin during that ingest (eviction only removes a farther-future epoch, and past-epoch pruning runs after schedule ingest), leaving leader checks unavailable for that snapshot. Duplicate of this entry: invalid, no reward.
- **K-L-153 Empty separate-arg `--out-dir ""` silently writes devnet evidence into the current directory.** `crates/shc-cli/src/main.rs:202-235,1496-1500,427-440` — `Args::validate` rejects inline `--out-dir=` as empty but accepts a separate empty-string value; `ensure_safe_dir("")` resolves `cwd.join("")` to the cwd itself, so `hypercore devnet --out-dir "$UNSET_VAR"` writes bundle/report files into whatever directory the process was launched from (repo root, data dir, home) instead of failing. Fixed filenames and no-overwrite-without-`--force` bound the damage, but evidence lands in an unintended, possibly tracked or shared directory. Duplicate of this entry: invalid, no reward.
- **K-L-154 `write_atomic_bytes` no-force overwrite race: existence check, then unconditional rename.** `crates/shc-cli/src/main.rs:345-410` — without `--force` the function checks `symlink_metadata` once, then `rename`s over the target unconditionally; a file created at the target between check and rename (concurrent devnet run into the same `--out-dir`, another operator process) is silently replaced despite the documented refuse-if-exists contract. No no-replace rename/linkat step binds the check to the install. Duplicate of this entry: invalid, no reward.
- **K-L-155 Stale keyguard socket file permanently blocks restart; failed chmod leaves a default-mode socket behind.** `crates/shc-core/src/keyguard.rs:1769,1804-1823` — `bind_keyguard_unix` refuses any existing path and nothing in the crate ever unlinks the socket on shutdown or on the `set_permissions` error path (listener dropped, socket file remains, mode whatever umask gave it). Every restart therefore fails until an operator manually `rm`s the socket path — training exactly the unlink-the-signer-socket habit the bind check exists to prevent, and a chmod failure leaves a broader-mode socket file squatting the path. Duplicate of this entry: invalid, no reward.
- **K-L-156 `read_bounded` hardcodes the Linux `O_NONBLOCK` value under `cfg(unix)`.** `crates/shc-cli/src/main.rs:304-312` — `custom_flags(0o4000)` is `O_NONBLOCK` only on Linux; on macOS/BSD `O_NONBLOCK` is `0x0004` and `0o4000` is `O_EXCL`, whose effect without `O_CREAT` is undefined. The FIFO/device anti-blocking guarantee the comment claims therefore does not hold on non-Linux unix: `census --offline <fifo>` / `validator --config <fifo>` can block on open there instead of failing cleanly (Linux behaviour verified fine). Duplicate of this entry: invalid, no reward.
- **K-L-157 Doctor data-dir probe uses a predictable squattable name.** `crates/shc-cli/src/main.rs:1785-1795` — probe file is `.hypercore-doctor-probe-<pid>` created `create_new` with umask-default mode; a pre-planted file/symlink at that name makes `probe_ok` false, so a data_dir writable only via ACL (mode model says no) is reported not-writable — a false-negative healthcheck an unprivileged local user who can write the data_dir's parent listing can trigger by squatting a small pid range. Duplicate of this entry: invalid, no reward.
- **K-L-158 RepairService derived Debug prints the repair nonce secret in plaintext.** `crates/shc-core/src/repair_service.rs:1418,1449,1516-1520,2182-2200` — `#[derive(Debug)]` on the whole service includes `nonce_secret: Option<[u8; 32]>`, the secret `set_nonce_secret` mixes into nonce derivation so issued nonces are "not sequential/guessable"; any `{:?}` diagnostic/log of the service (the pattern every sibling secret holder explicitly redacts: keyguard, test signer, PQ material, RPC auth policy) discloses it and makes future nonces predictable to a log reader, defeating the secret's stated purpose (nonce is correlation, not authentication, hence Low). Duplicate of this entry: invalid, no reward.
- **K-L-159 Endpoint validation echoes the rejected credentialed URL verbatim into the error.** `crates/shc-oracle/src/block_export.rs:336-373` — all four refusal branches format `got '{endpoint}'` with the full caller string, so an operator/library caller who passes a provider URL carrying userinfo or an `?api-key=` query (exactly the shape being refused for containing credentials/query) gets that secret copied into stderr, terminal scrollback, CI/journal logs; CLI `clean()` strips control/bidi chars but does not redact, unlike validator_runtime's rpc_url redaction. Duplicate of this entry: invalid, no reward.
- **K-L-160 Anonymous WS connect is a principal-state oracle (revoked / live-authenticated / locked-out).** `crates/shc-core/src/ws_service.rs:1474-1503,1577-1588` — with the default `require_authenticated=false`, `connect(label)` returns distinct `AuthenticationRevoked`, `AuthenticationRequired` (label has a live authenticated session), or `AuthenticationLockedOut{retry_after_ms}` before opening a session, so an unauthenticated prober can enumerate which principal labels exist/are revoked, which are currently online as authenticated, and exact lockout expiry, without any credential. Duplicate of this entry: invalid, no reward.
- **K-L-161 Upstream RPC error message is unbounded passthrough into errors, provenance notes, and persisted summaries.** `crates/shc-oracle/src/block_export.rs:1296-1305,1905-1925`, `crates/shc-oracle/src/census.rs:1615-1622`, `crates/shc-oracle/src/devnet_accounts.rs:1533-1540` — the server-supplied `error.message` string is copied verbatim with no length cap (only the whole response is capped, 64 MiB / 32 MiB), then printed by the CLI and, on the -32015 retry path, embedded in provenance `notes` that persist into bundle/summary files (summary JSON escapes controls but not bidi, and does not truncate); a hostile/compromised allowlisted endpoint or crafted offline response can flood operator logs/files with tens of MiB of attacker text per call. Duplicate of this entry: invalid, no reward.

- **K-L-162 Fee-only failure commit bypasses transaction-end rent check.** `pipeline.rs:3093-3107,3317-3360,3435-3455` — failing tx debits fee payer below rent exemption with data intact, contradicting stated rule; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-163 Commit owner-write authorization blanket per instruction meta; readonly mutation unchecked.** `pipeline.rs:3264-3300,3564-3622, state.rs:352-380` — all metas of native instruction pre-authorized owner-write; handler mutating readonly account commits in sequential mode; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-164 UDP ingest charges per-source bucket before global; rate-limited sources reset as idle.** `udp_ingest.rs:778-802` — flood fills source table honest sources locked out; continuously attempting source swept idle and returns fresh burst; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-165 Repair response gate no source-endpoint binding.** `repair_service.rs:894-925,2692-2745` — nonce plus caller-asserted peer id credits peer; spoofed/relayed response cancels hedges and records extent; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-166 Lagged warmup batches counted as timed work inflating harness TPS.** `cluster.rs:2037-2115,2489-2564,2703-2710` — snapshot-delta timed committed includes delayed warmup delivered in timed phase; can exceed timed offered; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-167 Decision engines recommend votes with no signer-state input; refusals no feedback.** `certificate_race.rs:903, consensus_runtime.rs:893, keyguard.rs:1419-1444` — fallback below last signed slot refused as rollback with no re-plan path; liveness stall in recovery; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-168 Commitment equivocation pair-only; early/late conflicting commitments not evidence.** `small_operator_work_proof.rs:3004-3011,3180-3255` — conflicting commitments zero only that pair, no quarantine; early/late conflicts ignored entirely; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-169 check_bound_registry whole-epoch fail-closed; one stale entry halts all bound credit.** `small_operator.rs:118-183` — exact coverage required; registry retaining ineligible operator blocks every honest operator; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-170 Status proof not bound to operator or epoch.** `operator_status.rs:464-491,606-680` — proof from another operator/old epoch validates; counts unrelated to coverage; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-171 QuotaCarry not bound to operator, freely constructible.** `small_operator_identity.rs:652-755` — multiple carries same operator each pay share; remainder transferable across operators; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-172 Agave CU model label free text.** `shc-oracle agave_diff.rs:2231,2613,2729` — any token with actual_cu compares; allocation bound equalling expected CU matches, no provenance binding; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-173 Diff compression drops owner/nonce/executable/rent_epoch.** `diff_compression.rs:77-101,410` — owner change unrepresentable and invisible; wrong prev owner/nonce decodes exact; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-174 Parallel/sequential and scheduler compare blind to version/tombstones.** `invariants.rs:424,461,651,716, sched_compare.rs:112,189` — root excludes version/tombstones; divergence invisible, timing min-over-repeats mixes runs; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-175 Reference/cheaper-claim checks accept asserted booleans and impossible inputs.** `replay_cost.rs:624,1056,1162` — committed counts uncompared, caller booleans for workload/hardware/root, zero time yields Cheaper, coverage over 10000bps full; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-176 Observer keeping-up verdict ignores unknown roots and shred completeness.** `shc-oracle devnet_observer.rs:870,941` — 1 matched plus arbitrarily many unknown passes; root counters caller-asserted unbound; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-177 pipeline-local exit 0 ignores probed cores, scales synthetic evidence to config.** `shc-cli main.rs:2299-2327, validator_runtime.rs:6851-7385` — declared 64 cores/500k rates on 4-core machine exits healthy while doctor/dry-run fail; evidence manufactured from thresholds; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-178 Gate validators library-only; no CLI/config surface can run them.** `shc-cli main.rs:2503-2688, validator_runtime.rs:4491,5192,6677, devnet_join_gate.rs:222` — devnet/join/systemd/deploy/RPC/WS validators zero non-test callers; deployed combination checked by nothing shipped; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-179 RPC and WS independent auth/revocation/cap stacks.** `rpc_service.rs:2329-2432, ws_service.rs:1372-1702` — revoking principal on RPC leaves WS sessions live and vice versa; combined caps sum; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-180 RpcService with_sink silently clamps config; tx_queue_capacity disconnected from sink.** `rpc_service.rs:1773-1800,2296-2333` — infallible constructor rewrites invalid config silently; recorded queue capacity differs from running sink; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-181 Failed generation install partially overwrites destination while error claims untouched.** `persist_compact.rs:2581-2612,2896-2953` — sequential copy failure mixes .next/.prev generation; error text misleads recovery; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-182 atomic_write_bytes and journal append report failure after new data installed.** `persist.rs:735-760,2285-2307, persist_compact.rs:1125-1416` — rename/write durable then sync/proof error indistinguishable from not saved; caller may retry fork or skip journaling; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-183 sBPF end_run panic swallowed on guest failure; begin_run error no rollback.** `sbpf.rs:7441-7479` — rollback panic discarded when guest already failed; partial CPI effects remain while caller sees ordinary failure; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-L-184 Panic-reuse inconsistency: rent totals and state-root cache updated after mutations.** `bank_accounts.rs:2149-2159, state.rs:166-170,467-511` — mid-loop failure leaves charged accounts stale totals passing verify; partial commit leaves stale cached root; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.

- **K-L-185 ByteBudgetGate peer-table Sybil fill.** `canonical_framing.rs:340,472,512,566` — 512 ids x 1-byte charge refreshed periodically; prune never fires, honest peer denied capacity. Model-only today. Duplicate of this entry: invalid, no reward.
- **K-L-186 Prestate-cache data_b64 fully decoded before length checked against 64 KiB cap.** `shc-oracle prestate_cache.rs:122,178-187, block_export.rs:844,867` — Oversized base64 allocates full decode before rejection. Duplicate of this entry: invalid, no reward.
- **K-L-187 RPC getMinimumBalanceForRentExemption hard-codes classic rent rate.** `rpc_service.rs:224-252,3121-3175` — No cluster Rent-sysvar rate can reach it; overstates minimum up to 10x once SIMD-0437 steps activate. Duplicate of this entry: invalid, no reward.
- **K-L-188 Exec bridge hands unknown executable program account writable/signer.** `exec.rs:1278-1350` — No executable flag in model; unknown program treated as writable signer. Duplicate of this entry: invalid, no reward.
- **K-L-189 Legacy loader v1/v2 CPI gate has no account/authority shape checks.** `sbpf.rs:4845-5005, native_programs.rs:3419-3472` — Including Finalize; no shape-only opt-in needed. Duplicate of this entry: invalid, no reward.
- **K-L-190 Write-back stamps executable=1 for any present account at known-native id regardless of owner.** `sbpf.rs:5333-5337,6708-6720` — Forged native-id account becomes executable-trusted. Duplicate of this entry: invalid, no reward.
- **K-L-191 Exec bridge authorizes owner-writes/return-data for registered executors that never dispatched.** `exec.rs:1742-1743,1885-1990` — Verification-layer flaw; unreachable via current helpers. Duplicate of this entry: invalid, no reward.
- **K-L-192 Native-adapter CPI collapses duplicate metas, shifting positional roles vs canonical.** `sbpf.rs:6065-6075` — Duplicate account metas deduplicated where canonical keeps positions. Duplicate of this entry: invalid, no reward.
- **K-L-193 Callee program account need not be in frame/metas/account-infos at engine/parser level.** `sbpf.rs:6281-6300,5919-6000` — CPI target binding presence-only below bridge layer. Duplicate of this entry: invalid, no reward.
- **K-L-194 verify_keyguard_signature does not mirror server subject/key-relation policy.** `keyguard.rs:546-583` — Arbitrary subject or vote-key-signed identity request verifies. Duplicate of this entry: invalid, no reward.
- **K-L-195 Keyguard withheld pending record made durable by unrelated purpose's successful sign.** `keyguard.rs:1281-1298,1395-1467` — Never-signed identity request permanently locks its slot (fail-closed liveness). Duplicate of this entry: invalid, no reward.
- **K-L-196 Leader double-proposal is passive evidence only.** `consensus_runtime.rs:840-868` — Both roots remain votable/finalizable; leader stake never excluded unlike vote equivocation. Duplicate of this entry: invalid, no reward.
- **K-L-197 Host Clock/EpochSchedule sysvars served with no consistency validation.** `sbpf.rs:3167-3219,3386-3420` — Impossible epoch/schedule combinations reach guests; only rent validated. Duplicate of this entry: invalid, no reward.
- **K-L-198 Gossip active set has no per-endpoint dedup; push_fanout is unfiltered prefix.** `gossip_crds.rs:6430,6723` — One host/subnet with stake-split identities can hold 3 of 9 fanout slots. Duplicate of this entry: invalid, no reward.
- **K-L-199 Turbine zero-stake Sybils take interior positions when staked view below layer width.** `shred_ingest.rs:4401` — No endpoint diversity; Sybils displace honest forwarders. Duplicate of this entry: invalid, no reward.
- **K-L-200 TPU forwarding single next leader, no fallback.** `tpu_service.rs:1037` — Unknown endpoint holds whole queue; bad leader drains whole batch. Duplicate of this entry: invalid, no reward.
- **K-L-201 Net-runtime claimed NodeId squatting plus shared inbound queue.** `net_runtime.rs:2017,2077` — Flooder fills queue; honest peer gets QUEUE_FULL and is disconnected. Sim/loopback only. Duplicate of this entry: invalid, no reward.
- **K-L-202 Stake QoS stops at ingress rate; queue share/eviction/drain stake-blind.** `tpu_service.rs:1488-1650` — Sybil sources displace staked queue residency. Duplicate of this entry: invalid, no reward.
- **K-L-203 Fabric staged import never recomputes or binds chain_hash; restart ignores it.** `state_fabric.rs:1573,1699,1477` — Arbitrary non-zero chain hash imports; resume poisoning/liveness. Duplicate of this entry: invalid, no reward.
- **K-L-204 Bank manifest accepts parent_slot with zero parent_bank_hash.** `bank_accounts.rs:815-833` — Parent-linkage ambiguity when pin derived from manifest. Duplicate of this entry: invalid, no reward.
- **K-L-205 Genesis pin accepts shred version zero.** `snapshot_bootstrap.rs:360-380,409-430` — Some(0) validates; zero-version observation passes. Duplicate of this entry: invalid, no reward.
- **K-L-206 BoundCreditLedger binding omits bond/claim identity.** `small_operator_work_proof.rs:3093-3165` — Only derived quotas bound; bond substitution/reuse across batches at equal quota invisible. Duplicate of this entry: invalid, no reward.
- **K-L-207 Cherry-picking easiest challenged chunks.** `small_operator_work_proof.rs:2853-2905, small_operator_identity.rs:1356-1380` — No completion requirement, pairs valued equally; operator answers cheapest quota-many. Duplicate of this entry: invalid, no reward.
- **K-L-208 Global receipt-id namespace squatting.** `contribution.rs:1052-1088,1510-1530` — Ingest/simulator dedupe ids globally; attacker squats victim receipt id and victim is rejected. Duplicate of this entry: invalid, no reward.
- **K-L-209 Credit-cap floor permanently zeroes small operators.** `small_operator_identity.rs:612-621,957-1010` — floor(pool*weight/total)=0 every epoch below threshold, no carry-over for credit. Duplicate of this entry: invalid, no reward.
- **K-L-210 Largest-remainder allocation not subadditive.** `contribution.rs:731-765` — Splitting score across k identities gains up to ~k-1 leftover units; ties favour low ids. Duplicate of this entry: invalid, no reward.
- **K-L-211 Validator CLI unknown-flag error echoes full flag=value including secret value.** `shc-cli main.rs:2495-2497,241-244` — Secret persists to stderr/journal/CI; sibling parser strips value, this one does not. Duplicate of this entry: invalid, no reward.
- **K-L-212 Systemd parser/validator echo raw lines and refused ExecStart verbatim.** `validator_runtime.rs:4993,5019,5029,5282, cost_per_cu.rs:505` — Keypair JSON supplied as ledger echoes full seed array in error. Library-only today. Duplicate of this entry: invalid, no reward.
- **K-L-213 parse_keypair_bytes in-loop error returns leave parsed seed bytes unwiped.** `keyguard.rs:2274-2319` — Damaged key file leaves up to full 32-byte hot seed in dead stack frame; sibling paths wipe. Duplicate of this entry: invalid, no reward.
- **K-L-214 No core-dump disablement anywhere; systemd contract rejects LimitCORE=0.** `validator_runtime.rs:5111-5190,5197-5212` — Observer holds rpc_url API-key path in memory; dumps would capture it. Duplicate of this entry: invalid, no reward.
- **K-L-215 fetched_at_label/name_prefix validation echoes full caller value unbounded and persists token-shaped labels.** `shc-oracle block_export.rs:249-257,314-328,1525-1594` — Valid-charset secret-shaped label written verbatim into bundle files mode 0644. Duplicate of this entry: invalid, no reward.

- **K-L-216 Deshred component-range arithmetic overflows at u32::MAX shred index.** `canonical_framing.rs:890,927` — last-first+1 and index+1 panic debug/wrap release at u32::MAX, bogus extra incomplete range. Duplicate of this entry: invalid, no reward.
- **K-L-217 Durable-nonce initialize trusts caller-supplied initial nonce.** `blockhash_nonce.rs:685` — Never derived/checked against latest blockhash; recreated nonce account with old value can resurrect previously signed durable transaction. Duplicate of this entry: invalid, no reward.
- **K-L-218 Covered memo shape permits newline/carriage-return.** `memo_program.rs:155` — Rejects ASCII controls except tab/LF/CR despite log-safety purpose; covered memo can embed forged log lines. Duplicate of this entry: invalid, no reward.
- **K-L-219 Seen-window restore first duplicate wins, expiry never extended.** `exec.rs:327,411` — restore ignores later entries for present id, record_seen_until Duplicate without extending; expired first record leaves id evictable early, replay after eviction flood. Duplicate of this entry: invalid, no reward.
- **K-L-220 Diff RLE encoding malleable, many segmentations accepted.** `diff_compression.rs:341-405,497` — Decoder accepts any segmentation covering new_len: literals with zeros/repeats, split runs, repeat length 1-2; unkeyed payload hash does not canonicalize; dedup keyed on encoded bytes bypassable. Duplicate of this entry: invalid, no reward.
- **K-L-221 verify_reproduction never validates either entry.** `cost_per_cu.rs:884` — Two identical internally invalid ledger entries return Reproduced; benchmark-evidence forgery by copying invalid entry. Duplicate of this entry: invalid, no reward.
- **K-L-222 Entry decode accepts duplicate transactions/signatures within entry.** `entry_decode.rs:682` — No dedup in decode_entry_batch; duplicates flow into PoH mixin and tx counts, inflated accounting. Duplicate of this entry: invalid, no reward.
- **K-L-223 ALT encode does not validate.** `alt_program.rs:257` — Hand-built table >256 addresses or inconsistent metadata encodes to data decode/validate reject; unchecked capacity arithmetic. Duplicate of this entry: invalid, no reward.
- **K-L-224 check_replay_never_double_commits quadratic on nonce staircases.** `invariants.rs:986` — Re-presentation up to distinct-id passes each cloning state and re-executing batch: O(n^2) checker CPU DoS. Duplicate of this entry: invalid, no reward.
- **K-L-225 verify_partial_codeword hashes shard set ~3x.** `erasure.rs:843` — Hashes all shards, reconstruct hashes again, re-encode hashes shards+content; ~3x CPU amplification on up to 16MiB objects. Duplicate of this entry: invalid, no reward.
- **K-L-226 plan_join no below-minimum fallback unlike recommend.** `operator_autopilot.rs:698-770` — Roles at 1..minimum-1 permille recommended by recommend but plan_join returns error with no role when light watcher 0; inconsistent joining. Duplicate of this entry: invalid, no reward.
- **K-L-227 Challenge-schedule timing operator-grindable.** `operator_autopilot.rs:1324-1326` — First offset splitmix64(operator_seed^epoch*const)%range with operator-chosen seed; grind seeds offline to maximise response preparation every epoch. Duplicate of this entry: invalid, no reward.
- **K-L-228 Zero-memory model reports RAM fits on zero-RAM machine.** `operator_cost.rs:488-519,1047-1081` — memory_model accepts all-zero inputs, assess_hardware validates no ram/NVMe/link non-zero; ram_fits=true with 0 GiB RAM. Duplicate of this entry: invalid, no reward.
- **K-L-229 Prefetch synthetic-shape generators unbounded allocation and overflow.** `prefetch.rs:924-1045` — Vec::with_capacity(clusters*per_cluster) capacity-overflow panic; position*stride and slot*2 unchecked overflow corrupting permutation; no size cap. Duplicate of this entry: invalid, no reward.
- **K-L-230 prefetch_window allocates O(all accounts) even for empty window.** `prefetch.rs:506-592` — facts vec built regardless lookahead/max_prefetch zero; rolling loader per position pays O(n*accounts). Duplicate of this entry: invalid, no reward.
- **K-L-231 Scheduler fallback truncates dep indices to u32.** `scheduler.rs:271-330` — Hash-map fallback for too-large inputs casts writer as u32 truncating >u32::MAX; fail-safe-rather-than-truncating claim false, practically unreachable. Duplicate of this entry: invalid, no reward.
- **K-L-232 cu_makespan/packing_metrics panic or lie on invalid plans.** `scheduler_adaptive.rs:434-510` — Out-of-range wave indices panic; duplicate/missing/over-cap waves accepted, total_cu counts all txs, idle share fabricable for plan scheduling nothing. Duplicate of this entry: invalid, no reward.
- **K-L-233 Adaptive workload generators overflow and alias at scale.** `scheduler_adaptive.rs:1455-1596` — with_capacity(blocks*10/pairs*2) overflow-panic; account-id ranges overlap past ~1M txs silently changing benchmarked shape. Duplicate of this entry: invalid, no reward.
- **K-L-234 Hot-threshold config silently clamped.** `scheduler_adaptive.rs:640-645` — hot_write_threshold Some(0)/Some(1) clamped to 2 no signal; caller asking maximal hot detection gets different lanes. Duplicate of this entry: invalid, no reward.
- **K-L-235 simulate_outcomes bypasses map-capacity cap.** `scheduler_adaptive.rs:1320` — Pre-sizes chain map with uncapped total_accesses, exact allocation map_capacity caps at 1024 elsewhere. Duplicate of this entry: invalid, no reward.
- **K-L-236 Flag-consistency check quadratic before account-count rejection.** `stake_program.rs:351-415,747, vote_program.rs:414-463` — O(n^2) pairwise duplicate-flag scan over unbounded metas before exact-count check; 100k metas ~5B comparisons before refusal. Duplicate of this entry: invalid, no reward.
- **K-L-237 InitializeMultisig rejects duplicate/self signer keys canonical accepts.** `token_program.rs:341,1121-1125` — Canonical SPL Token registers duplicate/self signers; valid on-chain multisigs uninitializable/unreplayable here, error canonical_code None. Duplicate of this entry: invalid, no reward.
- **K-L-238 CloseAccount materializes absent destination under any id.** `token_program.rs:788-820` — Closing into absent account inserts system-owned credited account even at sysvar/program/native-mint id absent from synthetic map; protected-address account created in local state. Duplicate of this entry: invalid, no reward.
- **K-L-239 System program sysvar positions check id only, extra metas ignored.** `system_program.rs:432-440,671-679` — require_sysvar ignores signer/writable flags, meta() never rejects trailing extras; flag-smuggling diverges from exact-shape modules. Duplicate of this entry: invalid, no reward.
- **K-L-240 Nonce state writes unvalidated lamports_per_signature.** `system_program.rs:200,427,681-700` — apply_inner validates rent but never ctx.lamports_per_signature; zero/huge value written into durable-nonce state corrupting fee derivation. Duplicate of this entry: invalid, no reward.
- **K-L-241 Rent validation accepts zero rate; Other-era threshold lossy f64.** `rent_sysvar.rs:320-360,408-428` — validate accepts lamports_per_byte=0 making every account rent-exempt at zero balance; f64 threshold truncates above 2^53. Duplicate of this entry: invalid, no reward.
- **K-L-242 Clock sysvar parse no sanity checks.** `rent_sysvar.rs:238-258` — from_bytes accepts epoch_start>unix_timestamp, leader_schedule_epoch<epoch, negative timestamps; downstream epoch logic inherits nonsense. Duplicate of this entry: invalid, no reward.
- **K-L-243 Fee-payer local nonce increment can overflow.** `pipeline.rs:3172-3173` — nonce+=1 and lamports-=fee unchecked; payer seeded nonce=u64::MAX panics debug/wraps release resetting replay guard. Duplicate of this entry: invalid, no reward.
- **K-L-244 coverage_permille clamps over-coverage to full; certs accept zero roots.** `replay_certificate.rs:344-352,451-520` — count>total reports 1000 permille; validate accepts all-zero input/pre/post roots, cert can claim replay against no state. Duplicate of this entry: invalid, no reward.
- **K-L-245 compare_schedulers repeats/workers unbounded.** `sched_compare.rs:112-130` — Only clamped >=1; each repeat clones state and re-executes, workers flows to parallel execution; huge repeat count unbounded CPU burn. Duplicate of this entry: invalid, no reward.
- **K-L-246 Archive/light roles recommendable full coverage with unknown RAM/CPU.** `operator_autopilot.rs:529-696` — Archive RAM and relay/archive/light CPU None never block; 1GiB machine recommendable archive at 1000 permille, verdict conditional only. Duplicate of this entry: invalid, no reward.
- **K-L-247 Prestate-cache parser first-occurrence substring scan, not JSON.** `shc-oracle prestate_cache.rs:58-218` — Duplicate keys first-wins, nested/unknown fields match/ignored, field_num truncates 123abc/1.9, field_bool containment, data_omitted substring presence; cache judged differently from real JSON parser, feeding pre-state verdicts. Duplicate of this entry: invalid, no reward.
- **K-L-248 Census parser duplicate keys/invalid numbers/control bytes, f64 truncation, hostile-count panic.** `shc-oracle census.rs:291,319-330,422,443,542,733-789` — Duplicate keys first-wins unlike sibling parsers, accepts 01/1./raw controls, as_u64 f64 truncates 1.9 and saturates >u64::MAX; header counts cast unbounded and overflow-checks panic on hostile RPC/offline input. Duplicate of this entry: invalid, no reward.
- **K-L-249 Duplicate program-cache manifest entries inflate verified summary.** `shc-oracle program_cache.rs:123-190,234-305` — Parser never rejects duplicate program_id_hex; verify re-verifies each copy incrementing programs/elf_fetched/proven counts per copy; one program duplicated N times reads as N proven. Duplicate of this entry: invalid, no reward.
- **K-L-250 Block-bundle integrity hash not injective for hand-built labels.** `shc-oracle block_bundle.rs:825-880` — serialize_bundle_prefix interpolates name/cluster/provenance/status raw unescaped; newline-crafted distinct bundles serialize identically sharing integrity hash bound into must-match ledger. Duplicate of this entry: invalid, no reward.
- **K-L-251 Agave agreement verdict/blocker gate ignores uncompared outputs.** `shc-oracle agave_diff.rs:1959-1982,2900-2909` — Accept/accept unpinned outputs increment output_not_compared but no divergence; verdict AgreedComparedVectors and is_blocker false even if every accepted output never compared. Duplicate of this entry: invalid, no reward.
- **K-L-252 Corpus duplicate-block dedup bypassed by cluster alias.** `shc-oracle differential.rs:1932-1965,2666-2690` — Dedupe exact (cluster,slot) only; same block relabelled mainnet vs mainnet-beta different name counted twice, no content dedup; corpus totals inflate. Duplicate of this entry: invalid, no reward.
- **K-L-253 replay-cost --txs over 16384 guaranteed ingress rejection, offered-rate TPS inflation.** `shc-cli main.rs:1258, replay_cost.rs:206-208,253` — Allows 500k txs but default Pipeline ingress cap 16384; most rejected pre-sanitize yet printed rate is offered txs/secs up to ~30x committed. Duplicate of this entry: invalid, no reward.
- **K-L-254 Signed bench silently raises ingress limits, disables batch CU budget undisclosed.** `shc-cli bench.rs:800-804,1459-1463` — set_ingress_limits + set_batch_compute_budget(None); default 100k bench exceeds ingress cap, 2M exceeds CU budget ~6x; output labels never disclose bound removals. Duplicate of this entry: invalid, no reward.
- **K-L-255 devnet --json stdout is not JSON.** `shc-cli main.rs:1536-1543` — Prints JSON then appends fixture:/report: lines to stdout; jq/parser consumers fail. Duplicate of this entry: invalid, no reward.
- **K-L-256 Orphaned atomic-write temp permanently bricks state-demo dir.** `shc-cli main.rs:345-425,1046,1063-1065` — Kill/panic mid-write leaves .hypercore-tmp-*; next state demo rejects own dir as non-demo file until manual deletion. Duplicate of this entry: invalid, no reward.
- **K-L-257 fetch_devnet_prestate example overwrites through symlinks, partial evidence set.** `shc-oracle examples/fetch_devnet_prestate.rs:103-115` — create_dir_all + sequential truncating symlink-following writes, no force gate/atomicity; planted symlink redirects write, mid-failure leaves mixed new/stale evidence. Duplicate of this entry: invalid, no reward.
- **K-L-258 gen_wire_fixtures symlink guard check-then-write TOCTOU.** `shc-oracle examples/gen_wire_fixtures.rs:279-289,331-338` — symlink_metadata checks then plain fs::write; swapping fixture/parent for symlink between check and write redirects overwrite. Duplicate of this entry: invalid, no reward.
- **K-L-259 assign_sample_challenge accepts zero predictable seed.** `replay_certificate.rs:1064-1090` — Validates counts never seed, unlike sibling paths refusing [0u8;32]; canonical known seed yields sample anyone reproduces offline despite doc requiring unknowable seed. Duplicate of this entry: invalid, no reward.
- **K-L-260 pq feature compiles whole research-auth surface into measurement binary.** `shc-oracle lib.rs:28-37, shc-cli Cargo.toml, main.rs:849-918` — One feature gates pq measurement with pq_auth/pq_envelope/pq_hardening/pq_kat; documented measurement binary links unaudited PQ deps and activated-authorization path, no finer feature; oracle dev-dep enables pq for all-targets builds. Duplicate of this entry: invalid, no reward.
- **K-L-261 ExpectedReplay::default makes verify_against vacuous.** `replay_certificate.rs:137,545-580` — All fields None, every check is_none_or; any self-consistent fabricated certificate verifies Ok indistinguishable from fully pinned verification, no not-compared marker. Duplicate of this entry: invalid, no reward.
- **K-L-262 RetentionPolicy::default compaction no-op reports success.** `persist_compact.rs:177-180,221-240,2729` — Both limits None retain everything; compact_files runs full protocol returns Ok report pruning zero; operator believes journal compacted while it grows to caps. Duplicate of this entry: invalid, no reward.
- **K-L-263 Epoch-free legacy credit APIs remain callable, credit_caps not deprecated.** `small_operator_identity.rs:1236-1255,1307` — Epoch-checked wrappers exist so stale set cannot grant later-epoch caps, yet epoch-free credit_caps plain pub no warning and deprecated allocate_bound_credit still allocates stale-epoch. Duplicate of this entry: invalid, no reward.
- **K-L-264 SyscallHandler trait defaults free syscalls, no rollback.** `sbpf.rs:2383-2390,2412-2414,2430` — Host implementing only syscall() inherits Ok(0) compute cost every syscall and no-op begin/end_run; CU undercharge and guest-mutated state survives failed run in that integration. Duplicate of this entry: invalid, no reward.
- **K-L-265 Non-Unix persistence silently drops owner-only tightening, dir sync, file identity.** `persist.rs:291-298,340-368` — file_identity (0,0), tighten/sync Ok no-ops; saves report success no 0600/hard-link refusal/fsync, identity checks always match, no operator signal. Duplicate of this entry: invalid, no reward.
- **K-L-266 Legacy gossip admission charges one shared all-zero quota bucket.** `gossip_crds.rs:4318-4330,4374` — admit_gossip_message has no transport identity, all callers share [0;32] bucket; one sender exhausts quota for everyone, attribution meaningless. Duplicate of this entry: invalid, no reward.
- **K-L-267 Cluster-identity gates off in every config default.** `gossip_crds.rs:3043, repair_service.rs:333-334, udp_ingest.rs:259` — TableConfig/RepairConfig/UDP defaults disable shred-version gate, accept-any version, require_stake false; default construction admits wrong-cluster/zero-stake peers, nothing in-tree sets gate. Duplicate of this entry: invalid, no reward.
- **K-L-268 Program-cache manifest parser substring/split extraction.** `shc-oracle program_cache.rs:95-202` — Format string matched anywhere, endpoint/fetched_at first substring document-wide, entries split on program_id_hex, field_u64 leading digits, program_id unchecked vs hex, unknown status accepted. Duplicate of this entry: invalid, no reward.
- **K-L-269 CRDS BitVec padding/extra blocks and DuplicateShred unused non-canonical.** `gossip_crds.rs:969-1005,1359,1437,1483` — read_bitvec_u8 accepts tag0 bit_len0, extra blocks, set padding bits; DuplicateShred unused any value; multiple owner-signed encodings same set/proof different CRDS identity hashes. Duplicate of this entry: invalid, no reward.
- **K-L-270 PQ registration owner authorization binds no domain/genesis/expiry, nonce unchecked.** `shc-oracle pq_hardening.rs:2533,2807,2873` — Message binds account/scheme/fingerprint/metadata/caller nonce only; registry_nonce never checked vs state; owner signature replayable cross-domain/cluster with fresh PoP, no expiry. Duplicate of this entry: invalid, no reward.
- **K-L-271 Restart config encoding/hash omits next_block_height, empty queue height resets.** `persist.rs:2646,2660,2784, blockhash_nonce.rs:310-323` — encode_restart_config slot+entries only; config_hash cannot distinguish next height; empty queue restores height 0 silently corrupting last_valid_block_height/nonce expiry. Duplicate of this entry: invalid, no reward.
- **K-L-272 Devnet pre-state hashes omit rent_epoch/nonce/version.** `shc-oracle devnet_accounts.rs:3738,4152, replay_ladder.rs:1197` — pre_state hash omits rent_epoch/provenance, fetched hash omits nonce/version affecting root/write behaviour; substituted input differing only there passes fetched-state gate. Duplicate of this entry: invalid, no reward.
- **K-L-273 Two different canonical repos named for deposit/reporting/clone.** `SECURITY.md, README.md, KNOWN_ISSUES.md KI-015` — Policy/README and register name different repository owners for reporting/clone/CI; hunter can file in wrong repo losing priority/deposit matching or build stale copy; look-alike warning undermined. Duplicate of this entry: invalid, no reward.
- **K-L-274 Valid-duplicate refund vs known-issue duplicate forfeit contradiction.** `SECURITY.md deposit/invalid/known-issues sections, README.md` — Deposit table refunds valid duplicate including already-known internal issue; invalid list forfeits publicly-known duplicates and register duplicates invalid; same report claimed by both outcomes, no tie-break. Duplicate of this entry: invalid, no reward.
- **K-L-275 Commitment scheme underspecified, deposit at risk on hash mismatch.** `SECURITY.md commitment/reporting sections` — SHA-256(report||salt) no salt length/encoding, no file canonicalisation, no report-ID issuance deadline/mechanism yet memo must carry ID; honest reveal can fail verification or deposit unmatched. Duplicate of this entry: invalid, no reward.
- **K-L-276 No warning against depositing from exchange/custodial/multisig sender.** `SECURITY.md deposit section` — Refund/reward only to sender no address changes, memo required, but no explicit CEX/custodial/smart-account warning; sender is exchange hot wallet or memo unsupported, refund/reward unrecoverable. Duplicate of this entry: invalid, no reward.

### Info (61)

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

- **K-I-17 sol_sha512 cap errors are mislabelled sol_sha256.** `sbpf.rs:2639-2654,3528-3534,3793-3796` — both hash syscalls share `sha256_descriptors`, which hard-codes the `"sol_sha256"` name into `slice_descriptors`, so slice-count/total-cap rejections from sol_sha512 report the wrong syscall name in `SyscallArgumentTooLarge`; diagnostics/coverage tooling keyed on the name misattributes the failure. Duplicate of this entry: invalid, no reward.
- **K-I-18 Fabric checkpoint decode accepts cross-field-impossible totals.** `state_fabric.rs:316` — `Checkpoint::decode` rejects zero hashes and trailing bytes but accepts e.g. `account_count = u64::MAX` with `total_data_bytes`/`total_lamports` values no account set could produce (data above count × 10 MiB, lamports above count × `u64::MAX`); two identically forged checkpoints compare identical and `pins()` derives pins from one, though restart still requires operator pins to match, so impact is misleading differential comparison only. Duplicate of this entry: invalid, no reward.
- **K-I-19 Atomic-write temp name can exceed filename limits for valid destinations.** `persist.rs:678` — `atomic_write_bytes` builds the temp name as `.{file_name}.tmp-{pid}-{nanos}-{counter}` beside the destination, so a destination filename near the 255-byte component limit (itself valid and loadable) makes every save fail with `ENAMETOOLONG`; the `.prev` generation suffix has the same property; impact is save unavailability for long operator-chosen paths, with no data loss. Duplicate of this entry: invalid, no reward.
- **K-I-20 Domain-separated leader seed silently truncates the domain to 24 bytes.** `consensus_model.rs:3194-3200` — `reference_domain_separated_seed` copies only `domain[..24]`, so two role domains sharing a 24-byte prefix produce identical seeds and therefore identical draw streams/schedules for different roles; no length error is returned. Duplicate of this entry: invalid, no reward.
- **K-I-21 `validator` subcommand rejects the `--` separator every other command honours.** `crates/shc-cli/src/main.rs:2464-2500` — its hand-rolled flag loop treats `--` as an unknown flag (verified: `validator -- doctor` exits 2), so a dash-prefixed config path cannot be passed to validator commands the documented way (`--config=-x.toml` is the only route), unlike snapshot/differential/state where `--` works. Consistency/operator-confusion only. Duplicate of this entry: invalid, no reward.
- **K-I-22 Assignment-seed configs derive Debug over a seed that must stay unpredictable.** `crates/shc-core/src/contribution.rs:1142-1147`, `crates/shc-core/src/small_operator_identity.rs:773-778`, `crates/shc-core/src/replay_certificate.rs:1041-1046` — `ReceiptNetworkConfig`, `WeightedAssignmentConfig`, and `SampleChallenge` all `#[derive(Debug)]` with a pub `seed: [u8; 32]` whose own doc says it "must be unpredictable before assignment/registration closes" in a real network; logging a config/challenge before close (routine diagnostics) discloses the seed and lets operators grind ids/assignments, unlike the redacted-Debug treatment of every actual key holder. Duplicate of this entry: invalid, no reward.
- **K-I-23 Global sequential session/subscription IDs leak other clients' activity volume.** `crates/shc-core/src/rpc_service.rs:3618-3620`, `crates/shc-core/src/ws_service.rs:1605-1607,2082-2084` — subscription/session IDs are a single global counter starting at 1, so any client subscribing twice can read the gap between its IDs and infer exactly how many subscriptions/sessions all other clients created in between (and total since start); no per-client or randomized ID space. Duplicate of this entry: invalid, no reward.
- **K-I-24 BlockReplayReport text rendering trusts pub label/name fields unsanitized (log-line forgery surface).** `crates/shc-oracle/src/block_replay.rs:3328,3345-3355,6723-6730` — `PreState.label` is an unbounded pub String interpolated raw via `ReplayStateSource::label()` into the Display report, as are pub `bundle_name`/`cluster`/`provenance`/`warnings`; the bundle parser constrains labels to `[A-Za-z0-9_-]{1,128}` but hand-built/library-supplied values bypass it, so a label containing newlines/ANSI forges extra report/log lines (JSON rendering escapes controls, text rendering does not sanitize at all). Duplicate of this entry: invalid, no reward.
- **K-I-25 Private expected-response and seed-commitment checks use early-exit byte equality.** `crates/shc-core/src/small_operator_work_proof.rs:296,2769` — `seed_commitment_digest(...) != commitment.commitment` and `reveal.response_root != expected[&pair]` are plain `[u8;32]` `!=` (memcmp-style early exit) over values whose secrecy is the anti-copy mechanism, and the commitment-opening check is a `BTreeSet::contains` at `:2786`; in a networked verifier with many measurable attempts this is the textbook prefix-timing shape, though signature verification in the same path and commit-before-disclosure scheduling make practical extraction doubtful today — constant-time compare is cheap hardening. Duplicate of this entry: invalid, no reward.

- **K-I-26 Fairness metrics scope proxies only.** `fairness_metrics.rs:83` — declared fee, fee-payer sender proxy, arrival asserted; no CU/priority/contention/inclusion, dropped txs invisible; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-I-27 Fixture compare success+fee+optional root, self-referential pinning.** `shc-oracle compare.rs:37` — no error kind/CU/balances; tests pin observed root then re-run matched; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-I-28 Credential/session lifetimes default never-expire; WS timeouts no upper bound.** `rpc_service.rs:2105-2165, ws_service.rs:249-360` — bearer tokens no expiry, identity expires None default, u64::MAX timeout passes validation disabling expiry; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.
- **K-I-29 CPI checked-write helpers materialize zero accounts and bump versions on no-op.** `sbpf.rs:5082-5173` — zero credit inserts persistent zero account in engine map, no-op writes bump version; engine view diverges from committed state; impact as stated, severity is potential if wired as-is where no production caller exists yet. Duplicate of this entry: invalid, no reward.

- **K-I-30 Tiny ELF can materialize and retain full 16 MiB BSS/segment template, cloned per run.** `sbpf.rs:323-332,1246-1254,7346,7531` — Memory amplification from small program account. Duplicate of this entry: invalid, no reward.
- **K-I-31 Replay presents all non-invoked program/sysvar accounts as non-executable.** `sbpf_pipeline.rs:2391` — Guest-visible executable flags diverge from canonical account state. Duplicate of this entry: invalid, no reward.
- **K-I-32 Repair nonce secret never wiped on rotation/drop.** `repair_service.rs:1449,1516-1522` — No Drop impl; secret residue in freed memory. Duplicate of this entry: invalid, no reward.
- **K-I-33 keypair_check_log_line basename strips control chars only; bidi/zero-width spoofing passes.** `identity_workflow.rs:603-615` — Log-line visual spoofing via Unicode format characters. Duplicate of this entry: invalid, no reward.

- **K-I-34 plan_metrics trusts supplied ExecutionPlan.** `greedy.rs:133` — Duplicate/out-of-range wave indices inflate placed/avg_batch, critical_path taken as given; forged scheduler metrics across trust boundary. Duplicate of this entry: invalid, no reward.
- **K-I-35 Snapshot manifest encode no consistency validation.** `bank_accounts.rs:958` — Hand-built manifest mismatched account_count/totals encodes to bytes decoding but failing verification; confusing un-restorable manifests. Duplicate of this entry: invalid, no reward.
- **K-I-36 Keypair-file check passes arbitrarily large files.** `identity_workflow.rs:430` — Metadata checked no size cap (8KiB cap only keyguard loader); multi-GB file passes as checked keypair file. Duplicate of this entry: invalid, no reward.
- **K-I-37 v1 fee_payer fabricates zero address.** `wire_v1.rs:225-227` — Manually constructed empty message returns [0;32] not absence; is_writable_index saturates inconsistent headers into plausible answers. Duplicate of this entry: invalid, no reward.
- **K-I-38 types.rs invariants unenforced.** `types.rs:60-145` — TxOutcome success+error and fee/compute inconsistencies constructible; AccountAccess Ord read-before-write dedup footgun. Duplicate of this entry: invalid, no reward.
- **K-I-39 plan_join trusts caller-reported existing coverage unbounded.** `operator_autopilot.rs:1111-1180` — Inflated existing_replicated_coverage_permille yields standby/no-join, deflated over-replicates; documented caller input. Duplicate of this entry: invalid, no reward.
- **K-I-40 CLI output panics on EPIPE/full-disk stdout exit 101 after mutation.** `shc-cli main.rs println sites` — No SIGPIPE handling; piped demo/devnet panics after files written, scripts see failure retry into exists-without-force. Duplicate of this entry: invalid, no reward.
- **K-I-41 Non-UTF8 file paths unusable everywhere in CLI.** `shc-cli main.rs:2538-2550` — Rejects any non-UTF8 argv; Unix snapshot/journal/bundle/config paths with non-UTF8 names cannot be passed despite Path APIs. Duplicate of this entry: invalid, no reward.
- **K-I-42 Derived Debug IdentityWorkflow/CheckedKeyFile leaks full keypair paths.** `identity_workflow.rs:518,1332` — canonical_path prints full via Debug defeating basename-only audit-log design; path disclosure only. Duplicate of this entry: invalid, no reward.
- **K-I-43 Unsigned bench/compare/replay-cost outputs lack reproducibility context.** `shc-cli bench.rs:450-520, main.rs:1242` — Omit machine/build/seed/accounts and min-of-3 repeats; output alone cannot satisfy BENCHMARKS quoting rules. Duplicate of this entry: invalid, no reward.
- **K-I-44 shc-core featureless all-pub, sim/harness/sample surface cannot be excluded.** `shc-core Cargo.toml, lib.rs:15-86` — 72 pub mod no features; sim_*/harness_*/honest_submissions/synthetic generators always compiled/exported, only naming distinguishes from production APIs. Duplicate of this entry: invalid, no reward.
- **K-I-45 EpochConfig::new silently installs illustrative credit weights.** `contribution.rs:314-319` — Plain constructor sets WorkWeights::illustrative placeholder economics no marker; simulation consumes directly, invented payout weights indistinguishable from policy. Duplicate of this entry: invalid, no reward.
- **K-I-46 permissive() policy constructors unbounded staleness/commission.** `stake_workflow.rs:1647-1657, vote_observe.rs:7335-7345` — Pub ungated next to strict(): commission 100, u64::MAX age/lag, no authority separation, hot-key rotation; fallback wiring mistake drops every bound. Duplicate of this entry: invalid, no reward.
- **K-I-47 XOR-parity placeholder FEC remains pub API.** `net_runtime.rs:2918-2925` — fragment_message single XOR parity self-labelled placeholder for Reed-Solomon, no caller; integrator may mistake for canonical FEC. Duplicate of this entry: invalid, no reward.
- **K-I-48 Stale not-wired comments on now-wired modules.** `entry_decode.rs:57, shc-oracle block_export.rs:81, block_reconstruct.rs:55` — Claim standalone/not in lib.rs; all declared in lib.rs, misleads auditors about reachability. Duplicate of this entry: invalid, no reward.
- **K-I-49 JsonValue serializer emits duplicate keys, invalid numbers become null.** `rpc_service.rs:275,381,430-482` — Hand-built Object duplicates emitted verbatim first-read vs external last-read, own parser rejects; invalid Number serializes null silently. Duplicate of this entry: invalid, no reward.
- **K-I-50 Net-runtime Error encode silently truncates message.** `net_runtime.rs:578-590,876` — Encode truncates to 256 bytes char boundary no error, decode rejects >256; decode(encode(x))!=x silent loss. Duplicate of this entry: invalid, no reward.
- **K-I-51 Sentinel/optional aliasing in evidence fingerprints.** `small_operator_work_proof.rs:1352, shc-oracle must_match.rs:692, devnet_accounts.rs:5355` — revoked None vs u64::MAX, output None vs Some empty, manifest optionals unwrap_or defaults alias unknown with known zero/false/empty; completeness claims can share hash. Duplicate of this entry: invalid, no reward.
- **K-I-52 UDP ingest dedup fingerprint family ambiguity, port omitted, mapped bypass.** `udp_ingest.rs:801` — sha256(ip_bytes||datagram) no family/length/domain/port; IPv4-mapped IPv6 bypasses dedup, same datagram different ports one source. Duplicate of this entry: invalid, no reward.
- **K-I-53 Cost-ledger text fingerprint aliases hand-built field boundaries.** `cost_per_cu.rs:451,487` — Digest commits text rendering unsanitized client/hardware labels no length-prefix; newline/key= hand-built value aliases different assignment. Duplicate of this entry: invalid, no reward.
- **K-I-54 Scope commit/tag never named; Info excluded from report format, doc findings invited and out of scope.** `SECURITY.md scope/report-format/severity sections` — Scope commit/tag published at launch but none published; template severity omits Info despite Info band/definition, documentation defects invited then not rewarded. Duplicate of this entry: invalid, no reward.
- **K-I-55 Bounty headline fiat figure underived vs own reward table ATH reference.** `SECURITY.md title/rewards, CONTRIBUTING.md, docs/STATUS.md` — Headline maximum fiat figure has no derivation and differs from Critical max at file own ATH reference; misleading expectation both directions. Duplicate of this entry: invalid, no reward.
- **K-I-56 Vesting/deposit custody unspecified, no escrow/proof-of-funds/lock mechanism.** `SECURITY.md rewards/deposit/disclosure sections` — 75% locked 12 months and deposit held triage+appeal with no custodian/escrow/on-chain lock/proof reserves/appeal deadline/disclosure cap if fix never ships. Duplicate of this entry: invalid, no reward.
- **K-I-57 README small-operator earn credit no no-payout disclaimer in section.** `README.md small-operator section` — Earn credit/coverage economics stated without no-token/no-payer/no-payout disclaimer present only in architecture/register; operator may buy hardware expecting income. Duplicate of this entry: invalid, no reward.
- **K-I-58 Quickstart builds unpinned HEAD bypassing release verification, config cp overwrites.** `README.md quickstart, docs/RELEASE.md, docs/VALIDATOR-RUNBOOK.md` — Clone+cargo build moving main no pin/tag/checksum/attestation; cp validator.toml.example silently overwrites tuned config default umask repo root. Duplicate of this entry: invalid, no reward.
- **K-I-59 Runbook verify ritual compares binary against nothing.** `docs/VALIDATOR-RUNBOOK.md verify/upgrade sections` — sha256sum printed never compared/recorded, version unchecked, sudo tee overwrites unit no backup, rollback binary overwritten each upgrade no integrity/rollback command. Duplicate of this entry: invalid, no reward.
- **K-I-60 Incident guidance no evidence-preservation or backup procedure.** `docs/VALIDATOR-RUNBOOK.md incident section` — Preserve logs/NTP/previous binary with no forensic copy/permissions, journal-rotation warning, backup/restore, NTP check; evidence can rotate away. Duplicate of this entry: invalid, no reward.
- **K-I-61 Triage PoC execution no sandboxing guidance; KYC data handling unspecified.** `SECURITY.md PoC/eligibility sections` — Triage builds/runs hunter run-poc.sh with no VM/container/no-keys requirement; identity/tax info may be required no channel/retention/privacy terms. Duplicate of this entry: invalid, no reward.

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
