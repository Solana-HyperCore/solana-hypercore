<div align="center">

<img src="../assets/brand/logo-mark.svg" alt="Solana Hypercore mark" width="72">

</div>

# Architecture

*How a signed transaction is checked, scheduled, executed, and committed — in that fixed order.*

> [!IMPORTANT]
> **Scope of this document.** This describes the deterministic core
> pipeline — admission, scheduling, execution, persistence — and the
> exact subset it implements. It is not a live validator: not
> mainnet, no real funds, Devnet join/vote/block production not
> proven. Wider modules (networking and consensus models, sBPF
> replay, operator tooling) are covered by their own documents;
> current status for all of them consolidates on the
> [status page](STATUS.md), with the detailed ledger in the
> [final-product checklist](STATUS.md) and concrete
> defects in [known issues](../KNOWN_ISSUES.md). Post-quantum code is
> opt-in evaluation only and never authorizes admission.

**Related:** [Status](STATUS.md) · [README](../README.md) · [Docs index](README.md) · [Contract](../CONTRACT.md) · [Security model](SECURITY-MODEL.md) · [Security](SECURITY-MODEL.md) · [Final-product checklist](STATUS.md)

---

## Contents

- [In simple words](#in-simple-words)
- [Crates](#crates)
- [Wire subset](#wire-subset)
- [Authorization](#authorization)
- [Admission pipeline](#admission-pipeline)
- [Execution model](#execution-model)
- [Scheduler](#scheduler)
- [State diffs and parallel execution](#state-diffs-and-parallel-execution)
- [Persistence: snapshot and journal](#persistence-snapshot-and-journal)
- [Subset limits](#subset-limits)

---

## In simple words

A transaction arrives as raw signed bytes, the same shape Solana uses.
Hypercore checks it in a fixed order: shape first, signature second,
accounts third, then it executes the instruction kinds the core
subset supports (system-program transfers in the admission pipeline;
an sBPF subset in the replay path) and commits the result. Every step can
reject the transaction, and a rejection before execution charges no fee
and changes no state.

Example: a transfer signed by the wrong key fails the signature step. It
never reaches execution, the fee payer is not charged, and no balance
moves. A correctly signed transfer from an account with too little money
passes admission, then fails at execution; that failure does charge the
fee, because the transaction was authorized and admitted.

Hypercore is an own validator design, built from its own specification.
It is not a fork or clone of Agave or Firedancer. Those clients appear
only as external references: differential fixture expectations and census
observations are compared against them from the outside, and no code,
consensus, or account-locking implementation is taken from them. The
greedy scheduler in `shc-core` is a simulation of account-lock batching
for comparison, not a copy of any client's code.

This is a local execution core and measurement harness. Networking
and consensus exist elsewhere in the tree as local models and
compatibility maps; they do not join a cluster, vote, or produce
blocks, and there is no mainnet operation. Nothing in this document
is a claim about a live network — see [Status](STATUS.md).

## Crates

| Crate | Role | Boundary |
| --- | --- | --- |
| `shc-core` | Deterministic core: wire subset, authorization, scheduling, state, execution, persistence | Exactly one external dependency: an established Ed25519 library, pinned exactly, used only for signature verification |
| `shc-oracle` | Fixture bundles and differential comparison, census sampling, post-quantum research-mode cost evidence | Expected values labelled by origin; a locally filled-in root is not independent evidence; no PQ scheme is accepted for admission |
| `shc-cli` | Command-line entry point (`doctor`, `bench`, `census`, `differential`, `pq-study`, state/snapshot/journal commands) | Benchmark workloads are synthetic, seeded, and labelled synthetic in every report |

### `shc-core`

Deterministic core. Its only external dependency is an established
Ed25519 library, pinned exactly and used only for signature verification
in `auth`. No custom cryptography is introduced; the one hash function
is the standard SHA-256 construction, implemented from its specification
for state commitment and file integrity only. Modules:

- `types` — account and transaction identifiers, the internal
  `Transaction`, `Transfer`, `TxMetadata`, `TxOutcome`, and the
  `TxError` set.
- `hash` — SHA-256 from the FIPS 180-4 specification with published test
  vectors, plus domain-separated hashing and hex helpers. Hashing here
  is for state commitment and integrity only. It is not authorization
  cryptography.
- `encode` — canonical, versioned encoding of the internal transaction
  form with strict decoding: trailing, truncated, and oversize inputs
  are rejected.
- `wire` — the canonical Solana wire subset: parsing and sanitizing
  legacy and v0 transactions, and address lookup table (ALT) data and
  resolution. See "Wire subset" below.
- `auth` — Ed25519 authorization: strict signature verification
  (`verify_strict`), fee-payer signer checks, and parallel verification
  of a batch.
- `access` / `metadata` — derives each transaction's read and write
  account sets. For wire transactions the sets come from the resolved
  account list and instruction account metas; for internal transactions
  from the fee payer, transfers, and declared read/write accounts.
  Writable wins over read-only; output is deduplicated and sorted.
- `scheduler` — the implicit conflict-graph scheduler described below.
- `greedy` — a greedy account-lock batching simulation and plan metrics,
  used only to compare scheduling strategies on identical metadata.
- `state` — versioned account state, state diffs, diff validation and
  atomic commit, and a deterministic state root over sorted accounts.
- `exec` — the sequential reference executor, the parallel executor, and
  single-transaction execution producing a state diff plus an outcome.
- `pipeline` — the admission pipeline that runs sanitize, authorize,
  resolve, convert, schedule, execute, and commit in that order.
- `persist` — local snapshot and journal files: writing, reading,
  hash-chain verification, replay verification, and corruption
  detection.

### `shc-oracle`

- Fixture bundles: text formats carrying accounts, transactions, and
  hand-computed expected outcomes, replayed against `shc-core` with a
  mismatch report. Simplified bundles carry internal transactions; wire
  bundles carry raw signed wire transactions plus caller-supplied ALT
  data and expected admission outcomes. Expected values are labelled by
  origin; a state root filled in from a local run is marked as such and
  is not independent evidence.
- Census: bounded, read-only sampling of public mainnet data, or offline
  analysis of a saved sample. Reports label their source and include
  transaction-shape fields (see `docs/ARCHITECTURE.md`). Sampling is sequential
  and bounded; the census never submits transactions.
- Post-quantum (implemented, opt-in evaluation): scheme sizes and verification cost figures for
  candidate signature schemes. Every figure is labelled measured or
  model. A model figure is never reported as a measurement, no
  quantum-safety claim is made anywhere in the project, and no
  post-quantum scheme is accepted for admission.

### `shc-cli`

Command-line entry point with subcommands `doctor`, `bench` (including
`bench --signed`), `census`, `differential`, `pq-study`,
`state demo <dir>`, `snapshot verify <file>`, `snapshot root <file>`, and
`journal verify <snapshot-file> <journal-file>`. Benchmark
workloads are synthetic, generated from a recorded seed, and labelled
synthetic in every report.

## Wire subset

The wire subset is the canonical Solana transaction format, restricted
and tightened as listed here. Anything outside this subset is rejected,
never guessed at.

Accepted message forms:

- **Legacy** messages: header, static account keys, recent blockhash,
  instructions.
- **v0** messages: the `0x80` version prefix, the same body, plus address
  table lookups. No other version is accepted; in particular there is no
  v1 support.

Hard caps, checked before any expensive work:

- **1,232 bytes** maximum total wire size per transaction. Larger input
  is rejected on length alone, before decoding allocates against it.
- **64 account locks** maximum per transaction, counting static keys and
  ALT-loaded addresses together, after resolution.

Sanitize checks the message structure: header counts are consistent with
the account list (required signatures, read-only signed, read-only
unsigned), the signature count equals the number of required signatures,
every instruction's program index and account indexes are in range,
compact-u16 lengths are canonically (shortest-form) encoded, and there
are no trailing bytes after the message.

### Stricter than canonical

Where canonical Solana rules would accept a transaction, this subset
rejects some of them on purpose. Each rule below is a deliberate
tightening, and a transaction rejected by one of them is not claimed to
be invalid on Solana — only outside this subset:

- Duplicate account keys are rejected: no account may appear twice
  across the static keys and the ALT-loaded writable and read-only lists
  combined. (Canonical rules tolerate some duplication and merge the
  locks; here ambiguity about signer/writable status is refused.)
- The fee payer must be the first account key, a required signer, and
  writable. A read-only or non-signer fee payer is rejected.
- An instruction's program index must reference a static account key.
  A program cannot be loaded through an address lookup table.
- At least one signature, one account key, and one instruction are
  required. A transaction with zero instructions is outside the subset.
- The same lookup-table account may not appear in two lookups of one
  transaction.
- Lookup indexes must be unique within a lookup across its writable and
  read-only lists combined; a repeated index is rejected instead of
  loading the same address twice or as both writable and read-only.
- Signature bytes must pass strict Ed25519 verification
  (`verify_strict`): non-canonical encodings and small-order public keys
  that a lax verifier might accept are rejected. This is part of
  authorization, listed here because it also tightens what counts as a
  well-formed transaction in this subset.

### Address lookup tables

An ALT is handled as data plus resolution, nothing more:

- The caller supplies the table contents (the ordered address list for
  each lookup-table account) as input data.
- Resolution maps each lookup's writable and read-only indexes into that
  list, producing the full resolved account list in canonical order:
  static keys, then loaded writable addresses, then loaded read-only
  addresses. Signer and writable status for loaded addresses comes from
  which index list named them; loaded addresses are never signers.
- An index outside the supplied table is a resolution failure and the
  transaction is rejected before execution, with no fee and no state
  change.

Limit, stated plainly: ALT contents are **trusted caller-supplied data**.
Hypercore does not fetch tables from a chain, does not check that a table
exists, is active, or holds those addresses, and does not model table
creation, extension, freezing, or deactivation. A caller that supplies
wrong table contents gets a faithfully resolved wrong account list.

## Authorization

Authorization is Ed25519 only, verified with `verify_strict` from an
established library. No custom signature code exists in this project.

- Every required signature is verified against the message bytes and the
  corresponding signer account key.
- The fee payer must be among the required signers (and, per the
  stricter rules above, the first, writable signer). A transaction whose
  fee payer did not sign is unauthorized.
- Batch verification runs in parallel across the batch. Parallelism
  changes only speed: each signature's verdict is the same as verifying
  it alone, and one bad signature rejects its own transaction, not its
  neighbours.
- Post-quantum schemes are implemented in opt-in evaluation mode only (`docs/SECURITY-MODEL.md`). A
  post-quantum signature is not an admission credential and authorizes
  nothing here.

An unauthorized transaction — bad signature, missing signature, fee payer
not a signer — is rejected before execution. It charges **no fee** and
changes **no state**, including no nonce movement and no duplicate-id
consumption beyond what the pipeline contract states in `CONTRACT.md`.

## Admission pipeline

Wire transactions enter through one pipeline, in exactly this order:

```text
sanitize -> authorize -> resolve -> convert -> schedule -> execute -> commit
```

```mermaid
flowchart LR
    A[Raw signed bytes] --> B[Sanitize]
    B --> C[Authorize<br/>strict Ed25519]
    C --> D[Resolve<br/>ALT data]
    D --> E[Convert]
    E --> F[Schedule<br/>conflict-free waves]
    F --> G[Execute]
    G --> H[Commit<br/>state diff + root]
    B -. reject .-> R[No fee, no state change]
    C -. reject .-> R
    D -. reject .-> R
    E -. reject .-> R
```

1. **Sanitize** — wire size cap, message form (legacy/v0), header and
   index consistency, canonical encodings, stricter-than-canonical
   rules that do not need resolved accounts.
2. **Authorize** — strict Ed25519 verification of every required
   signature; fee payer must be a signer. Batch checks run in parallel.
3. **Resolve** — ALT lookups resolved against caller-supplied table
   data; 64-account-lock cap enforced on the resolved list; remaining
   stricter rules that need resolved accounts are checked here.
4. **Convert** — instructions are converted to the internal transaction
   form. Only system-program transfers convert: exactly the transfer
   discriminant plus a lamport amount, exactly two accounts, the source
   a signer, and both source and destination writable. Any other
   program, or a system instruction that is not a well-formed transfer
   in that exact shape, is rejected here. The converted fee is the base
   fee per signature times the signature count; there are no priority
   fees. Conversion also derives the read/write access sets used for
   scheduling.
5. **Schedule** — the implicit conflict-graph scheduler groups admitted
   transactions into conflict-free waves in canonical order.
6. **Execute** — each transaction executes against a state snapshot and
   produces a state diff plus an outcome, in parallel within a wave.
7. **Commit** — diffs are validated and committed in canonical order;
   committed results are appended to the journal when persistence is in
   use.

Rejection at sanitize, authorize, resolve, or convert means the
transaction was never admitted: no fee, no state change, no execution
outcome. It is counted as rejected, not failed (see the five-number
definitions in `docs/BENCHMARKS.md`). Failure at execute — for example
insufficient funds in an authorized, admitted transfer — charges the fee
and consumes the nonce, exactly as the execution semantics below state.

Access derivation feeds the scheduler. Every resolved account is
locked, even one no instruction references: the resolved set is the
transaction's declared account-lock set. Writability comes from the
resolved layout, with two adjustments: the fee payer is always writable
(it is debited the fee), and a program account is downgraded to a read
lock — executing a program's code does not mutate the program account —
unless that account also earns a write through another role (fee payer,
writable signer, or writable instruction account), in which case write
wins. A readonly signer stays a read; loaded accounts keep the
writable/read-only split they were loaded with and are never signers.
Sets are deduplicated, disjoint, and sorted, and scheduling metadata is
derived from these sets only — never from undeclared accounts.

## Execution model

Transactions carry a canonical sequence number (`seq`) inside the
engine. Canonical order is `seq` order, regardless of the order
transactions are presented in. Outcomes are reported in canonical order.

Single-transaction semantics, in check order:

1. A transaction id already seen is rejected as a duplicate: no fee, no
   state diff.
2. An unknown fee payer is rejected: no fee.
3. A nonce that does not equal the fee payer's current nonce is rejected:
   no fee, nonce not consumed. (For wire transactions admitted through
   the pipeline, signature authorization plus duplicate rejection is the
   replay guard; see `CONTRACT.md` for which mode checks what.)
4. A fee payer whose balance is below the fee is rejected: no fee, no
   transfer.
5. Otherwise the fee is charged and the nonce is incremented, even if the
   transfers then fail.
6. Transfers are atomic. All transfers are validated before any is
   applied: sender accounts must exist; a recipient account that does
   not exist is created with the system owner; zero amounts and self
   transfers are rejected; insufficient funds and recipient overflow are
   checked with checked arithmetic, including cumulative amounts across
   the transfers of one transaction. On any transfer failure, no transfer
   is applied and the diff carries only the fee and nonce change.

Lamports are conserved except for charged fees. Balances never wrap:
overflow is an error, never a wraparound.

Fields carried but not enforced in this subset: `recent_blockhash` is
carried in the transaction and its encoding, and **no blockhash age
validation** is performed — an old or unknown blockhash is not rejected
by this code. Compute-budget instructions do not convert (only system
transfers do), so there are **no compute-budget semantics and no priority
fees**; any compute-unit figure carried internally is metadata, not an
enforced budget. There is **no durable-nonce** support: a durable nonce
account in a transaction does not get durable-nonce treatment.

## Scheduler

The implicit scheduler builds a conflict graph from transaction metadata.
Two transactions conflict when one writes an account the other reads or
writes, respecting canonical order: the earlier transaction must complete
first. Read-read pairs do not conflict. Each transaction's level is one
more than the highest level of its dependencies; transactions are grouped
into waves by level, ordered by `seq` inside a wave. Every transaction
appears exactly once, and no wave contains a conflicting pair, so a wave
is safe to execute in parallel against the same starting state.

The greedy simulation scans canonical order and admits a transaction to
the current batch only when it has no lock conflict with the batch and
the batch is below the worker count. Plan metrics (batches, critical
path, batch sizes, lock conflicts) compare the two strategies on identical
input. Metrics describe the plan, not a network.

Scheduling is deterministic: identical metadata produces an identical
plan on every run. No hash-map iteration order reaches any output; outputs
that could vary are sorted.

## State diffs and parallel execution

Executing one transaction against a state snapshot produces a state diff:
the versions of the accounts it read, the new state of the accounts it
writes, the fee charged, and whether it succeeded. Execution never
mutates the snapshot.

Committing a diff first validates it: every recorded read version must
still match the current version of that account. A diff computed against
an older state is stale and is rejected without changing anything. A
valid commit applies all writes atomically and bumps the version of each
written account by exactly one relative to its pre-commit version; a
newly created account starts at version 1.

The parallel executor runs scheduler waves: within a wave, diffs are
computed in parallel against the same starting state, then committed in
canonical `seq` order. Because wave members do not conflict, their diffs
validate against the evolving state. The contract requirement is exact:
parallel outcomes and the final state root must equal the sequential
reference executor on the same input, including adversarial inputs with
duplicates, nonce failures, overflow attempts, and hot-account
contention. Adversarial tests check this equality directly.

The state root is a deterministic hash commitment over accounts in sorted
order, covering identifier, lamports, owner, nonce, version, and a hash
of account data. Equal roots are evidence of equal committed state under
this scheme. The root is an integrity commitment, not proof of
authorization and not a consensus artifact.

## Persistence: snapshot and journal

Persistence is local files only. It exists so a local run can be saved,
checked, and replayed. It is **not a production database and not a
validator store**: no compaction, no concurrent writers, no crash-recovery
guarantees beyond detecting the damage described below, and no claim that
these files could serve a live validator.

- A **snapshot** file records the full account state at one point, the
  set of already-seen transaction ids (so duplicate rejection survives a
  restart), and the state root of that state.
- A **journal** file records committed results in order. Each entry
  carries a hash that chains to the previous entry's hash, so editing,
  deleting, inserting, or reordering entries breaks the chain at the
  first touched point.
- **Replay verification** re-executes or re-applies the journal against
  its starting snapshot and checks that the resulting state root matches
  the recorded root. A mismatch means the files do not describe the run
  they claim to describe.
- **Corruption detection**: truncated files, malformed records, broken
  hash chains, root mismatches, and inconsistent counts are reported as
  errors with the location of the first problem. Verification never
  silently repairs, skips, or guesses.

Integrity limit, stated plainly: the hash chain is **tamper-evidence, not
authentication**. There is no MAC and no signature on snapshot or journal
files. Anyone who can rewrite a whole file can recompute its hashes and
produce a self-consistent fake. The chain proves a file was not changed
*since its hashes were computed by someone you trust*; it does not prove
who wrote it. See `docs/SECURITY-MODEL.md`.

CLI surface: `state demo <dir>` runs three signed transfers, writes
`genesis-snapshot.bin`, `snapshot.bin`, and `journal.bin` into `<dir>`,
and replays them as a self-check; `snapshot verify <file>` checks a
snapshot and prints its counts and root; `snapshot root <file>` prints
only the root; `journal verify <snapshot-file> <journal-file>` checks
the chain and replays the journal on top of the starting snapshot,
requiring every recorded root to reproduce exactly.

## Subset limits

Explicitly outside this phase:

- Program execution is a subset. The admission pipeline converts
  system-program transfers; an sBPF subset (including CPI/PDA within
  the implemented subset) runs in the replay path. Full syscall
  coverage, compute-unit parity, and canonical program semantics
  remain partial or gated — see [Status](STATUS.md).
- No live consensus or networking participation: no cluster join,
  voting, fork choice against a live network, or block production.
  Local models of gossip, shreds, votes, and certificates exist for
  compatibility work and are labelled as models. BLS certificate
  verification is fail-closed pending a dependency decision, and the
  exact ChaCha leader-schedule draw is gated the same way. In the
  core engine, `seq` is assigned by the caller.
- No rent, sysvars, or durable nonce accounts. The nonce here is a
  per-account counter in the internal model, and wire transactions get
  no durable-nonce semantics.
- No compute-budget semantics and no priority fees. Compute-budget
  instructions do not convert; fees follow the internal fee rule only.
- No blockhash age validation. The recent blockhash is carried, never
  checked for freshness or existence.
- ALT contents are trusted caller-supplied data, not fetched or verified
  on chain.
- Snapshot/journal integrity is tamper-evidence only: no MAC, no
  signature, no authentication of the writer.
- Post-quantum signatures are implemented in opt-in evaluation mode only, never admission.
- No equivalence with Agave or any other client beyond the shipped
  differential fixtures. Matching a fixture proves matching that fixture.
- Census results are bounded samples; see `docs/ARCHITECTURE.md` for the
  sample limits.
- No mainnet operation and no handling of real funds.
- No custom cryptography, consensus, or token is introduced.

Correctness statements in this project cover exactly the subset above,
as checked by the test suite. Anything outside the subset is unknown,
not safe by default.

## Protocol subsets and compatibility notes

This section is the consolidated home for the protocol-subset notes
that previously lived in separate documents. It does not upgrade any
claim: local models and compatibility maps are not live participation.

- **Consensus model.** Leader schedules, votes, certificates, and
  finality thresholds are modelled locally against canonical Solana
  rules; Hypercore introduces no custom consensus. Certificate-race
  and fallback decisions are fail-closed local models. BLS aggregate
  verification is not integrated and stays fail-closed until an
  audited, exact-pinned library decision lands (see
  [Security model](SECURITY-MODEL.md) and
  [Status](STATUS.md)); threshold arithmetic is never finality
  evidence. The exact ChaCha leader-schedule draw stream likewise
  needs a dependency decision plus a reference schedule to
  differential-test against; hand-rolling it would break the
  no-custom-crypto rule.
- **Canonical networking.** Gossip, Turbine, shreds, repair, and TPU
  ingress exist as compatibility maps and local state machines only:
  No canonical networking peer is contacted by the test suite, and
  no peer contacted means no Devnet join, vote, or block claim.
  Pinned local facts the differential test checks here: contact-info
  socket tags 0-13 with no invented fixed ports (endpoints are
  contact-info-advertised), gossip discriminants 0=PullRequest
  through 5, Turbine DATA_PLANE_FANOUT = 200, the 1,232-byte packet
  ceiling, MAX_SHREDS_PER_SLOT = 32,768, and FEC 32 data + 32 coding
  shreds. Live blockers remain: UDP egress,
  QUIC TPU stake-weighted QoS, and real peer behaviour are gated, not proven.
- **Transaction v1 wire.** The v1 layout and sanitization rules are
  implemented stricter-than-canonical where the reference is
  ambiguous (for example unknown config-mask bits are refused, never
  guessed). Open questions stay open in [Status](STATUS.md) rather
  than being filled by assumption.
- **Differential replay.** Fixture bundles, real-block bundles, and
  the bounded read-only census are the comparison inputs. Covered,
  matched, diverged, and uncovered are counted separately and never
  collapsed; covered-but-not-compared is not matched. The must-match
  rule is per-transaction accounting against the recorded outcome,
  with historical pre-state limits stated in [Status](STATUS.md).
  Devnet read/replay is read-only RPC (`getSlot`/`getBlock`): no
  keys, no funds, no transactions sent, no validator join.
- **Keyguard.** The isolated-signer model keeps secret keys out of
  the validator process: structured, policy-shaped signing requests
  only, fail-closed on anything outside policy. It is a local model,
  not a live signing service.
- **Small operators.** Small-machine roles (observer, replay
  verifier, contribution accounting) are exact-boundary local
  models. Contribution receipts and work-proof custody are
  design/local accounting only; there is no payout promise and no
  payer, and custody is not implemented.
- **Post-quantum study.** PQ signatures are opt-in evaluation only
  (envelope format, KAT status, measured verify rates in
  [Benchmarks](BENCHMARKS.md)). PQ code never authorizes admission
  and no quantum-safety claim is made; any PQ admission change is a
  Solana governance (SIMD) matter, not a Hypercore switch.
