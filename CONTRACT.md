<div align="center">

<img src="assets/brand/logo-mark.svg" alt="Solana Hypercore mark" width="72">

</div>

# Hypercore interface contract

*The interface promise the code must keep — if code and contract disagree, that is a bug to report, not hide.*

> [!IMPORTANT]
> **Status — production engineering, Devnet activation gates.** Hypercore is not on mainnet, not
> production-ready, handles no real funds, and has not joined a network
> as a validator. Repository `Solana-HyperCore/solana-Hypercore` is Apache-2.0;
> public release is gated, and no git head is pinned in prose because
> pinned heads go stale.
> PQ cost research is opt-in (`--features pq`; not linked in the
> default build) with unaudited libraries and is never admission authorization. Current real-block coverage:
> mainnet covered 6/276 (matched 6, diverged 0, uncovered 270);
> nine saved Devnet bundles covered 30/289 (19/127 + 8/35 + 3/127;
> uncovered 259, compared 2, matched 2, diverged 0, read-only RPC replay,
> synthetic labelled pre-state,
> status+fee only). Anything unverified is **gated**.

> [!WARNING]
> **Superseded sections.** Parts of the next-phase contract below
> (wire subset, convert, compute-budget) describe an earlier phase
> and are superseded by the addendum at the end of this file and by
> the implemented behaviour summarised in [README.md](README.md):
> v1 dispatch, compute-budget handling, and an sBPF syscall subset
> exist locally. Where this contract and the addendum/README
> disagree, the addendum/README describe current behaviour and the
> older text is retained as phase history, not as a current claim.

**Related:** [README](README.md) · [Docs index](docs/README.md) · [Architecture](docs/ARCHITECTURE.md) · [Security](docs/SECURITY-MODEL.md) · [Evidence gate](docs/STATUS.md) · [Final-product checklist](docs/STATUS.md)

---

## Contents

- [In simple words](#in-simple-words)
- [Next-phase behaviour contract](#next-phase-behaviour-contract)
  - [Wire subset (`wire`)](#wire-subset-wire)
  - [Authorization (`auth`)](#authorization-auth)
  - [Access derivation and scheduler (`access`, `metadata`, `scheduler`)](#access-derivation-and-scheduler-access-metadata-scheduler)
  - [Admission pipeline (`pipeline`)](#admission-pipeline-pipeline)
  - [Persistence (`persist`)](#persistence-persist)
  - [CLI surface (`shc-cli`)](#cli-surface-shc-cli)
  - [Remaining gaps (contract-level non-goals)](#remaining-gaps-contract-level-non-goals)
- [shc-core modules and exact public APIs](#shc-core-modules-and-exact-public-apis)
  - [types.rs (track 2)](#typesrs-track-2)
  - [hash.rs + encode.rs (track 2)](#hashrs--encoders-track-2)
  - [metadata.rs (track 3)](#metadatars-track-3)
  - [scheduler.rs (track 4)](#schedulerrs-track-4)
  - [greedy.rs (track 5)](#greedyrs-track-5)
  - [state.rs (track 6)](#staters-track-6)
  - [exec.rs (track 7)](#execrs-track-7)
- [shc-oracle modules](#shc-oracle-modules)
  - [fixture.rs + compare.rs (track 8)](#fixturers--comparers-track-8)
  - [census.rs (track 9)](#censusrs-track-9)
  - [pq.rs (track 11)](#pqrs-track-11)
- [shc-cli (track 10 bench.rs; coordinator owns main.rs integration)](#shc-cli-track-10-benchrs-coordinator-owns-mainrs-integration)
  - [bench.rs](#benchrs)
- [Track 1 (workspace/CI), Track 12 (security/docs)](#track-1-workspaceci-track-12-securitydocs)
- [Rules for all tracks](#rules-for-all-tracks)
- [Addendum 2026-12-16](#addendum-2026-12-16)

---

## In simple words

This file is the promise the code must keep. Example promise: a
transaction with a bad signature is turned away, charges no fee, and
changes no balance. If code and this file disagree, that is a bug in one
of them, and it must be reported, not hidden.

Own Solana validator implementation, implemented validator scope — not a
network validator. Not Agave/Firedancer fork or clone; external
oracles only. No timelines anywhere. repository
(`Solana-HyperCore/solana-Hypercore`; release gates tracked, no head pinned
in prose), Apache-2.0; not public, not devnet/mainnet. No custom
crypto/consensus/token.
3 crates: shc-core, shc-oracle, shc-cli. `shc-core` has exactly one
external dependency: an established Ed25519 library, pinned exactly,
used for signature verification in admission, and for signing only
with public deterministic test seeds in the state demo / pq-study
baseline (never real keys). `shc-oracle` carries the pinned
post-quantum study libraries. Rust at ~/.cargo/bin (1.100.1). RAM is
tight: build with `CARGO_BUILD_JOBS=2`, test your module only if
possible; coordinator runs full gates.

## Next-phase behaviour contract

This section is the contract for the wire/admission/persistence phase.
The Phase 1 module APIs below remain in force except where this section
states a different rule for wire transactions.

### Wire subset (`wire`)

- Canonical Solana wire format, legacy and v0 (`0x80` prefix) messages
  only. Any other version is rejected. There is no v1 support.
- Hard caps: 1,232 bytes maximum per transaction, enforced on length
  before decoding; 64 account locks maximum (static plus ALT-loaded),
  enforced after resolution.
- Sanitize is structural only: header counts consistent with the account
  list, signature count equal to required signatures, instruction
  program/account indexes in range, compact-u16 (shortvec) lengths in
  canonical shortest form, exact consumption of input (no truncation, no
  trailing bytes). Sanitize does not verify signatures, blockhash age,
  or account existence.
- Stricter than canonical, by design (rejection here does not claim the
  transaction is invalid on Solana):
  - duplicate account keys rejected across static and ALT-loaded lists;
  - fee payer must be the first account key, a required signer, and
    writable;
  - an instruction's program index must reference a static account key
    (programs cannot be loaded through a lookup table);
  - at least one signature, one account key, and one instruction;
  - the same lookup-table account may not appear in two lookups;
  - lookup indexes unique within a lookup across writable and read-only
    lists combined;
  - signature bytes must pass strict Ed25519 verification (see `auth`).
- ALT handling is data plus resolution only. The caller supplies table
  contents (table account -> ordered addresses). Resolution produces
  static keys, then loaded writable, then loaded read-only, in canonical
  order; loaded accounts are never signers. Missing table contents or an
  out-of-range index is a rejection. ALT contents are trusted
  caller-supplied data: never fetched from, or verified against, a
  chain, and table lifecycle (create/extend/freeze/deactivate) is not
  modelled.

### Authorization (`auth`)

- Ed25519 only, `verify_strict` from the established library, over the
  exact serialized message bytes, for every required signer. Strict
  verification rejects small-order public keys and malleable/non-canonical
  signature encodings; there is no lax verification path.
- The fee payer must be the first required signer. Duplicate signer keys
  are rejected. All-zero signatures are rejected.
- Batch authorization verifies in parallel; verdicts must equal
  one-by-one verification, and one unauthorized transaction must not
  affect its neighbours' verdicts.
- PQ cost research is opt-in (not linked by default), uses unaudited libraries, and is
  never admission authorization. No PQ proof substitutes for the Ed25519 signatures.

### Access derivation and scheduler (`access`, `metadata`, `scheduler`)

- Access sets for a wire transaction derive from the resolved account
  list: every resolved account is locked, even one no instruction
  references. Writability comes from the resolved layout; the fee payer
  is always a write; a program account is downgraded to read unless it
  also earns a write as fee payer, writable signer, or writable
  instruction account (write wins); readonly signers stay reads; loaded
  accounts keep their loaded writable/read-only split and are never
  signers. Output reads/writes are deduplicated, disjoint, and sorted.
  Scheduling metadata comes from these sets only.
- The scheduler contract is unchanged from Phase 1: conflict-graph waves
  in canonical order, no conflicting pair in one wave, deterministic
  plan, every accepted transaction exactly once. Parallel execution
  outcomes and final root must equal the sequential reference exactly.

### Admission pipeline (`pipeline`)

Order is fixed: sanitize -> authorize -> resolve -> convert -> schedule
-> execute -> commit.

- Rejection at sanitize, authorize, resolve, or convert: never executed,
  **no fee charged, no state change**, no `seq` consumed. In particular
  an unauthorized transaction charges no fee and changes no state; there
  is no authenticated payer to charge.
- Convert accepts system-program transfers only: exact transfer
  discriminant plus lamports, exactly two accounts, source is a signer,
  source and destination writable. Any other program or instruction
  shape is rejected as unsupported, with no fee and no state change. No
  sBPF and no other program execution exists.
- Converted fee is the base fee per signature times the signature count.
  No priority fees and no compute-budget semantics: compute-budget
  instructions do not convert.
- Accepted transactions are assigned `seq` in input order; rejected
  transactions leave no gaps. Outcomes are reported in input order, one
  per offered transaction, with the stage that decided each rejection.
- Wire execution runs in authorized mode: signature authorization plus
  duplicate-id rejection is the replay guard, so the internal
  account-nonce check is skipped for wire transactions; the fee is still
  charged and the payer nonce still incremented past the remaining
  pre-checks. Phase 1 internal execution keeps checking the nonce.
- No blockhash age validation and no durable-nonce semantics: the recent
  blockhash is carried and signed over, never checked for freshness.
- Five-number metrics for a batch: `offered` = wire transactions handed
  in; `accepted` = passed sanitize + authorize + resolve + convert;
  `executed` = handed to the engine (equal to `accepted` while every
  accepted transaction executes; reported separately because admission
  and execution are different stages); `committed` = executed
  successfully; `finalized` = `committed` (**committed (local-final)**
  only — the label must travel with the number; never a
  cluster-finality or network-finality claim). Rejection/failure counters reconcile exactly:
  `offered == committed + failed_execution + rejected_sanitize +
  rejected_auth + rejected_unsupported`.

### Persistence (`persist`)

- Local files only. Not a production database, not a validator store,
  no concurrent writers, no network.
- A snapshot records full account state, the seen transaction-id set (so
  duplicates stay duplicates across a restart), the next `seq`, and the
  state root, in one canonical encoding: one logical snapshot has
  exactly one valid byte form. Decoding verifies bounds, exact
  consumption, the integrity hash, and that the recomputed root equals
  the recorded root. Corruption, truncation, trailing bytes, and
  non-canonical ordering are errors, never silently repaired.
- A journal is an append-only sequence of batch records (raw wire
  transactions, starting `seq`, resulting state root), each record
  hash-chained to the previous record, with a fixed genesis hash for
  the first. Reading verifies lengths, bounds, every record hash, and
  the chain: editing, deleting, inserting, reordering, splicing, or
  truncating is an error at the first touched point.
- Replay verification replays a journal on top of its starting snapshot
  through the pipeline and requires every recorded root to reproduce
  exactly. A mismatch is an error, not a warning.
- Integrity is tamper-evidence, not authentication: hashes only, no MAC,
  no signature. A whole-file rewrite can recompute a self-consistent
  fake; the files do not prove who wrote them.
- Snapshot saving must not leave a half-written destination (write temp,
  sync, rename). A torn final journal record after a crash is reported
  as an error; truncating it is an operator decision, never automatic.

### CLI surface (`shc-cli`)

```text
hypercore --version
hypercore --help
hypercore doctor
hypercore bench [--profile independent|hot-account|mixed] [--txs N] [--accounts N] [--workers N] [--seed N] [--json]
hypercore bench --signed [--txs N] [--accounts N] [--workers N] [--seed N] [--json]
hypercore bench --signed-cluster [--nodes N] [--txs N] [--accounts N] [--workers N] [--seed N] [--json]
hypercore census --offline <file.json> | hypercore census --live [--blocks N]
hypercore differential <bundle-file> [more-bundle-files...]
hypercore pq-study [--iterations N]
hypercore snapshot verify <file>
hypercore snapshot root <file>
hypercore journal verify <snapshot-file> <journal-file>
hypercore state demo <dir> [--force]
hypercore compare-schedulers [--txs N] [--accounts N] [--workers N] [--seed N]
hypercore replay-cost [--txs N] [--workers N] [--seed N]
hypercore operator-status [--json]
hypercore block-export --slot N --fetched-at LABEL [--cluster mainnet-beta|devnet|testnet] [--skip-oversized] [--summary N]
hypercore block-replay <bundle-file> [--json]
hypercore devnet [--blocks N] [--slot N] [--fetched-at LABEL] [--out-dir DIR] [--skip-oversized] [--force] [--json]
hypercore validator config check --config PATH [--json]
hypercore validator doctor [--config PATH] [--json]
hypercore validator dry-run observer --config PATH [--json]
```

- `bench --signed` runs real signed wire transactions through the full
  pipeline. Workload generation and signing are excluded from timing.
  Sanitize, authorize, and end-to-end times are reported separately.
  Every bench report is labelled synthetic and local, with the
  five-number counts reconciling as defined in `docs/BENCHMARKS.md`.
- `differential` accepts simplified bundles and signed wire bundles
  (`fixtures/wire-*.bundle`, including
  `fixtures/wire-authorized-transfers.bundle`) in one invocation and
  reports matched/mismatches/root per bundle.
- `state demo <dir>` writes `genesis-snapshot.bin`, `snapshot.bin`, and
  `journal.bin` into `<dir>` from three signed system transfers, then
  reloads and replays them and checks the replayed root equals the
  final root. Its evaluation key is public test material and must never hold
  real funds.
- `snapshot verify` / `snapshot root` load and fully verify a snapshot
  before printing anything about it. `journal verify` verifies the chain
  and replays against the given starting snapshot.
- `census` reports include the transaction-shape fields defined in
  `docs/ARCHITECTURE.md`, with source and sample limits labelled.
- `pq-study` output states that no scheme is authorized for admission.
- `devnet` is read-only RPC read/replay (not devnet participation and
  validator): at most 3 finalized blocks via
  `getSlot`/`getBlock` on `https://api.devnet.solana.com`, cached as
  bundle fixtures with exact covered/matched/diverged/uncovered replay
  counts (`docs/ARCHITECTURE.md`; nine saved bundles covered 30/289
  (19/127 + 8/35 + 3/127; uncovered 259, compared 2, matched 2,
  diverged 0), synthetic labelled pre-state,
  status+fee only). No keys, funds, transaction submission, or
  validator join; `--cluster` on `block-export` pins endpoint and
  cluster label together for mainnet-beta/devnet/testnet.

### Remaining gaps (contract-level non-goals)

sBPF is a subset only (not full programs/CPI/syscalls); no canonical consensus or networking compatibility;
no rent or sysvars; no compute-budget semantics or priority fees; no
blockhash age validation; no durable nonce; ALT contents trusted
caller-supplied, not fetched or verified on chain; snapshot/journal
integrity is tamper-evidence, not authentication (no MAC/signature);
PQ cost research opt-in (not linked by default) with unaudited libraries, not admission; no Agave equivalence beyond the
shipped fixtures; census results are bounded samples only. Anything
outside the documented subset is unknown, not safe.

## shc-core modules and exact public APIs

### types.rs (track 2)
```rust
pub type AccountId = [u8; 32];
pub type TxId = [u8; 32];
pub struct AccountAccess { pub account: AccountId, pub writable: bool }
pub struct Transfer { pub from: AccountId, pub to: AccountId, pub lamports: u64 }
pub struct Transaction {
    pub id: TxId, pub seq: u64, pub fee_payer: AccountId, pub fee: u64,
    pub nonce: u64, pub recent_blockhash: [u8; 32],
    pub transfers: Vec<Transfer>,
    pub read_accounts: Vec<AccountId>, pub write_accounts: Vec<AccountId>,
    pub compute_units: u64,
}
pub struct TxMetadata {
    pub tx_index: usize, pub id: TxId, pub seq: u64,
    pub reads: Vec<AccountId>, pub writes: Vec<AccountId>,
    pub compute_units: u64,
}
pub enum TxError { Duplicate, UnknownFeePayer, InvalidNonce { expected: u64, got: u64 },
    InsufficientForFee, InsufficientFunds, Overflow, UnknownAccount, ZeroAmount, SelfTransfer }
impl Display + std::error::Error for TxError; derive Debug Clone PartialEq Eq where sensible.
pub struct TxOutcome { pub id: TxId, pub seq: u64, pub success: bool,
    pub error: Option<TxError>, pub fee_charged: u64, pub compute_units: u64 }
pub fn account_id(seed: u64) -> AccountId  // deterministic test/helper id derivation (domain-separated, documented non-crypto for ids in tests only)
pub fn tx_id(seed: u64) -> TxId
```

### hash.rs + encode.rs (track 2)
```rust
// hash.rs: SHA-256 implemented from FIPS 180-4 spec, own code, with NIST test vectors.
// Label: state commitment / integrity only, NOT authorization crypto.
pub fn sha256(data: &[u8]) -> [u8; 32]
pub fn hash_domain(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] // length-prefixed parts
pub fn to_hex(bytes: &[u8]) -> String
pub fn from_hex(s: &str) -> Result<Vec<u8>, String>
// encode.rs: canonical versioned encoding, strict decode (reject trailing/truncated/oversize)
pub fn encode_transaction(tx: &Transaction) -> Vec<u8>
pub fn decode_transaction(bytes: &[u8]) -> Result<Transaction, String>
```

### metadata.rs (track 3)
```rust
pub fn derive_accesses(tx: &Transaction) -> Vec<AccountAccess>
  // fee_payer writable; transfer from/to writable; write_accounts writable; read_accounts read-only
  // unless also writable; dedup, writable wins; deterministic sorted output.
pub fn derive_metadata(txs: &[Transaction]) -> Vec<TxMetadata>
  // reads/writes sorted dedup, write wins over read; tx_index = position; seq preserved.
```

### scheduler.rs (track 4)
```rust
pub struct ExecutionPlan { pub order: Vec<usize>, pub waves: Vec<Vec<usize>>,
    pub critical_path: usize, pub total_compute: u64 }
pub fn dependencies(meta: &[TxMetadata]) -> Vec<Vec<usize>>
  // deps[i] = indices that must complete before i. Conflict = write-write, write-read, read-write
  // on same account, respecting canonical seq order (earlier seq first). No dep for read-read.
  // Input assumed canonical order = slice order; seq must match slice order for deps semantics (document).
pub fn plan_implicit(meta: &[TxMetadata]) -> ExecutionPlan
  // level = 1 + max(dep levels); waves grouped by level, indices sorted by seq inside wave;
  // order = waves flattened. Every tx exactly once. Deterministic.
```

### greedy.rs (track 5)
```rust
pub fn plan_greedy(meta: &[TxMetadata], workers: usize) -> ExecutionPlan
  // Agave-style greedy account-lock batching simulation: scan canonical order, admit tx to current
  // batch if no lock conflict with batch and batch size < workers; else close batch. Deterministic.
pub struct PlanMetrics { pub batches: usize, pub critical_path: usize,
    pub max_batch: usize, pub avg_batch: f64, pub lock_conflicts: usize }
pub fn plan_metrics(meta: &[TxMetadata], plan: &ExecutionPlan) -> PlanMetrics
pub fn compare_plans(meta: &[TxMetadata], workers: usize) -> (PlanMetrics, PlanMetrics)
  // (implicit, greedy)
```

### state.rs (track 6)
```rust
pub struct AccountState { pub lamports: u64, pub owner: AccountId,
    pub data: Vec<u8>, pub nonce: u64, pub version: u64 }
pub struct StateDiff { pub tx_id: TxId, pub seq: u64,
    pub read_versions: Vec<(AccountId, u64)>,
    pub writes: Vec<(AccountId, AccountState)>, pub fee_charged: u64, pub success: bool }
pub struct State { /* private */ }
impl State {
  pub fn new() -> Self;
  pub fn insert(&mut self, id: AccountId, account: AccountState);
  pub fn get(&self, id: &AccountId) -> Option<&AccountState>;
  pub fn contains(&self, id: &AccountId) -> bool;
  pub fn len(&self) -> usize; pub fn is_empty(&self) -> bool;
  pub fn version_of(&self, id: &AccountId) -> Option<u64>;
  pub fn validate_diff(&self, diff: &StateDiff) -> Result<(), String>;
    // every read_version must match current version (stale -> Err); writes well-formed
  pub fn commit_diff(&mut self, diff: StateDiff) -> Result<(), String>;
    // validate then apply atomically; bump version of each written account by exactly 1
    // relative to its pre-commit version (new accounts start version 1). Document.
  pub fn state_root(&self) -> [u8; 32];
    // deterministic over sorted accounts: id, lamports, owner, nonce, version, data hash.
  pub fn total_lamports(&self) -> u128;
}
impl Clone for State, AccountState, StateDiff.
```

### exec.rs (track 7)
```rust
pub struct Engine { pub state: State, /* seen set private */ }
impl Engine {
  pub fn new(state: State) -> Self;
  pub fn execute_batch(&mut self, txs: &[Transaction]) -> Vec<TxOutcome>;
    // canonical seq order (sort copy of indices by seq), sequential reference semantics.
  pub fn execute_parallel(&mut self, txs: &[Transaction], workers: usize) -> Vec<TxOutcome>;
    // scheduler waves; execute diffs in parallel within wave via std::thread::scope,
    // commit diffs in canonical seq order; result MUST equal execute_batch outcomes+root.
  pub fn seen_count(&self) -> usize;
}
pub fn execute_one(tx: &Transaction, state: &State, already_seen: bool)
    -> (Option<StateDiff>, TxOutcome);
  // Semantics: duplicate -> fail Duplicate, no fee, no diff.
  // Unknown fee payer -> fail, no fee. Nonce mismatch -> fail InvalidNonce, no fee.
  // Payer lamports < fee -> fail InsufficientForFee, no fee.
  // Else fee charged + nonce incremented even if transfers fail (diff carries fee/nonce only).
  // Transfers atomic: validate all (accounts exist or to-account may be created with zero
  // owner=system [0;32] if absent; from must exist; zero amount -> ZeroAmount;
  // self transfer -> SelfTransfer; insufficient -> InsufficientFunds; overflow checked).
  // On transfer failure: success=false, error set, fee_charged=fee, diff = fee/nonce only.
  // On success: all transfers applied in diff.
  // read_versions in diff = versions of all accessed accounts present in state.
```

## shc-oracle modules

### fixture.rs + compare.rs (track 8)
```rust
// fixture.rs: text bundle format v1 (document in docs/ARCHITECTURE.md), parse + serialize round-trip.
pub struct FixtureAccount { pub id: AccountId, pub lamports: u64, pub nonce: u64 }
pub struct FixtureBundle { pub name: String, pub accounts: Vec<FixtureAccount>,
    pub transactions: Vec<Transaction>,
    pub expected_success: Vec<bool>, pub expected_fees: Vec<u64>,
    pub expected_root_hex: Option<String> }
pub fn parse_bundle(text: &str) -> Result<FixtureBundle, String>
pub fn serialize_bundle(bundle: &FixtureBundle) -> String
pub fn bundle_state(bundle: &FixtureBundle) -> State
// compare.rs
pub struct DiffReport { pub matched: bool, pub mismatches: Vec<String>,
    pub actual_root_hex: String, pub outcomes: Vec<TxOutcome> }
pub fn run_and_compare(bundle: &FixtureBundle) -> DiffReport
pub fn compare_outcomes(expected_success: &[bool], expected_fees: &[u64],
    actual: &[TxOutcome]) -> Vec<String>
```
Ship fixtures/*.bundle with hand-computed expectations; root hex filled by coordinator run if needed (mark clearly).

### census.rs (track 9)
Bounded read-only mainnet census. Public RPC via `curl` subprocess (std only) OR offline fixture analysis.
API: `pub struct CensusReport { pub source: String, pub blocks_sampled: usize, pub txs_sampled: usize,
  pub legacy_txs: usize, pub v0_txs: usize, pub other_version_txs: usize,
  pub avg_signers_per_tx: f64, pub avg_instructions_per_tx: f64,
  pub lookup_txs: usize, pub avg_loaded_accounts_per_tx: f64, pub max_accounts_per_tx: usize,
  pub avg_cu_per_tx: f64, pub median_cu_per_tx: f64, pub p95_cu_per_tx: f64,
  pub hot_accounts: Vec<(String, usize)>, pub avg_accounts_per_tx: f64, pub notes: Vec<String> }`
Shape-field definitions and missing-data rules are in `docs/ARCHITECTURE.md`;
`legacy_txs + v0_txs + other_version_txs == txs_sampled` always. Sample
limits are part of the report, never a network claim.
`pub fn census_offline(json_text: &str) -> Result<CensusReport, String>` (parse getBlock JSON subset)
`pub fn census_live(blocks: usize) -> Result<CensusReport, String>` bounded (blocks<=20, sequential, timeout),
exact blocker string on failure. Save raw sample to fixtures/ if obtained. No hammering.

### pq.rs (track 11)
Established libraries only. Investigate maintained Rust crates for ML-DSA-44 and Falcon-512.
If adding deps: only in shc-oracle/Cargo.toml, pinned exact versions, KAT/valid-invalid tests,
bench verify throughput. If not viable: documented blocker + verified byte sizes + CPU model
with sources in docs/SECURITY-MODEL.md, API returns model numbers labelled as model, never measured.
Opt-in evaluation only: no PQ scheme is admission authorization, and PQ results never substitute for Ed25519 `verify_strict` in the pipeline.
API: `pub struct PqSchemeReport { pub scheme: String, pub public_key_bytes: usize,
  pub signature_bytes: usize, pub measured_verify_per_sec: Option<f64>, pub notes: Vec<String> }`
`pub fn pq_reports() -> Vec<PqSchemeReport>`
`pub fn wire_bytes_per_tx(scheme: &str, base_tx_bytes: usize) -> Option<usize>`

## shc-cli (track 10 bench.rs; coordinator owns main.rs integration)
### bench.rs
```rust
pub struct BenchConfig { pub profile: String, pub txs: usize, pub accounts: usize,
    pub workers: usize, pub seed: u64 }
pub struct BenchResult { pub profile: String, pub offered: usize, pub accepted: usize,
    pub executed: usize, pub committed: usize, pub finalized: usize,
    pub failed: usize, pub elapsed_secs: f64, pub committed_tps: f64,
    pub p50_us: f64, pub p95_us: f64, pub p99_us: f64, pub state_root_hex: String,
    pub workers: usize, pub accounts: usize, pub seed: u64 }
pub fn generate_workload(cfg: &BenchConfig) -> (State, Vec<Transaction>)
  // profiles: "independent", "hot-account", "mixed". Deterministic PRNG (own xorshift, documented).
  // Fund accounts generously; correct nonces (per-payer sequential); unique ids.
pub fn run_bench(cfg: &BenchConfig) -> BenchResult
  // offered=txs generated; accepted=non-duplicate admitted; executed=outcomes produced;
  // committed=success; finalized=committed (committed (local-final) only, labelled; not network finality);
  // per-tx latency measured on sequential path sample or batch timing documented honestly.
pub fn result_json(r: &BenchResult) -> String
pub fn result_human(r: &BenchResult) -> String
```
Signed bench (`bench --signed`): real signed wire transactions through
the admission pipeline; generation and signing excluded from timing;
sanitize, authorize, and end-to-end reported separately; five-number
counts per the pipeline definitions above; labelled synthetic local.
See `docs/BENCHMARKS.md`.

## Track 1 (workspace/CI), Track 12 (security/docs)
Track1: rust-toolchain.toml (channel = installed stable version), .github/workflows/ci.yml
(fmt/clippy/test/build --locked), scripts/check.sh, deny.toml if sensible, .gitignore.
Do NOT edit crate source. Verify scaffold builds only if module files exist; report blockers.
Track12: crates/shc-core/tests/adversarial.rs (public API only), docs/ARCHITECTURE.md,
docs/SECURITY-MODEL.md, docs/BENCHMARKS.md, README.md. No timelines. Exact limits.

## Rules for all tracks
- Edit ONLY your owned files. Report exact files + test counts + blockers.
- No timelines/dates/durations/estimates in code comments, docs, or reports.
  (Sustained-run parameters like tx counts are fine; do not promise durations.)
- No fake data/claims. Synthetic labelled synthetic. Unknown = unknown.
- Deterministic: no HashMap iteration into output; sort where needed.
- cargo: export PATH="$HOME/.cargo/bin:$PATH"; CARGO_BUILD_JOBS=2.

## Addendum 2026-12-16

Pipeline contract superseded where module docs in `pipeline.rs` state the
integrated behaviour: v1 dispatch, compute-budget, opt-in
blockhash/durable-nonce, system program 8 instructions, fee semantics and
local-model labels. Evidence gate: `docs/STATUS.md`. Advanced
ideas + kill gates: `docs/STATUS.md`. Unverified = gated.
