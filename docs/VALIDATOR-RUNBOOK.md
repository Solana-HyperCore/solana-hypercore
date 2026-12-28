<div align="center">

<img src="../assets/brand/logo-mark.svg" alt="Solana Hypercore" width="72">

</div>

# Validator Operations Runbook

**Operator reference for configuring, validating, and exercising the
Hypercore Solana validator runtime, with exact release gates for Devnet
activation, voting, and leader production.**

| Operating stage | Available now | Release gate |
| --- | --- | --- |
| Configuration and diagnostics | `validator config check`, `validator doctor` | — |
| Observer runtime | Synthetic observer dry-run and one-command `validator pipeline-local` through the full local pipeline, with readiness and graceful-shutdown verification | Continuous Devnet peer observation (Level A) |
| Validator participation | Refused by name with exact blockers: `mode = "validator"`, `cluster = "mainnet-beta"`, and the join/voting/leader switches | Canonical networking, consensus, stake, key-custody, participation, and operations proof (Level B) |

A green config check certifies a safe observer dry-run configuration on
a machine meeting the declared hardware floors. Validator activation
additionally requires proof that networking, consensus, stake, and key
custody match canonical Solana protocol behaviour; until that evidence
exists, validator mode stops and enumerates the missing proof. No
procedure in this runbook waives a gate — only the evidence specified in
[Release gates](#release-gates) advances a stage.

**Related:** [Status](STATUS.md) · [Known issues](../KNOWN_ISSUES.md) ·
[Release process](RELEASE.md) ·
[Devnet activation gates](STATUS.md) ·
[Hardware profiles](BENCHMARKS.md) ·
[Canonical networking](ARCHITECTURE.md) ·
[Consensus model](ARCHITECTURE.md) ·
[Example config](validator.toml.example)

---

## Before you start

- Read [Status](STATUS.md): the only operating stage available today
  is the observer dry-run. Devnet join, voting, and block production
  are not proven, validator mode is refused in code, and no procedure
  in this runbook changes that.
- Obtain the binary deliberately: build it fresh from a known tree,
  or download a release and verify it as described in
  [Release](RELEASE.md) (checksums, provenance attestation,
  `--version`). Never install a stale `target/` artifact of unknown
  provenance.
- No keys, stake, or funds belong on this machine's config or
  environment. If a step ever appears to require them, stop — that
  step is not part of the observer stage.

## Operator command surface

```sh
# 1. Validate config: mode/cluster/safety switches, hardware floors,
#    limits, data dir, RPC URL. Exit 0 only if observer-dry-run ready.
#    WARNING: the shipped example unchanged exits 1 by design —
#    min_shreds_per_sec/min_replay_tps are 0 (sentinel = unknown =
#    refused). Copy it, declare your real hardware, and set non-zero
#    thresholds first; never copy declared numbers from the example.
hypercore validator config check --config docs/validator.toml.example
hypercore validator config check --config /etc/hypercore/validator.toml --json

# 2. Doctor: probed OS/arch/cores, config checks, data-dir presence
#    and permissions, missing-operations inventory. RAM/NVMe/bandwidth
#    are reported unknown — declared values are never called measured.
hypercore validator doctor --config /etc/hypercore/validator.toml

# 3. Dry-run observer: synthetic local evidence through the runtime
#    pipeline (bootstrap → gossip-observe → shred-ingest → reconstruct
#    → replay → vote-observe → observer-ready), readiness checks, then
#    the graceful-shutdown model. No network, keys, or cluster join.
hypercore validator dry-run observer --config /etc/hypercore/validator.toml

# 4. One-command honest status (preferred): config validation, the
#    synthetic observer pipeline, the single-vote guard (duplicate
#    slot refused; no vote signed or sent), and the graceful-
#    shutdown model, with every status line classified
#    [live]/[model]/[blocked]. UDP egress, validator hardware,
#    replay coverage, BLS consensus, Devnet join, voting, and
#    leader production are always [blocked]; overall is at best
#    "model", never "live". Exit 0 = local model pipeline passed
#    only. validator_ready/joined_cluster/casts_votes always false.
#    No sockets, keys, stake, or cluster contact.
hypercore validator pipeline-local --config /etc/hypercore/validator.toml
hypercore validator pipeline-local --config /etc/hypercore/validator.toml --json

# Refused by name (exit 1, blockers printed):
hypercore validator run        # also: start, join, vote, leader, dry-run validator
```

Exit codes: `0` = the named observer gate passed; `1` = refused or
not ready (failed/blocked/unknown checks are printed). Unknown never
passes: undeclared hardware, a missing RPC endpoint off-local,
stale health samples, and zero root checks all fail readiness.
`validator doctor` without `--config`, with unprobed cores, declared
cores above probed cores, a missing/world-writable data dir, or a
group/world-writable config exits `1` in both text and `--json`
(JSON carries the same `doctor_checks`). Unknown/duplicate flags
and `--config` without a value are refused, never ignored.

## Config reference

Strict TOML subset (`crates/shc-core/src/validator_runtime.rs`,
`parse_validator_config`): sections `[node] [hardware] [limits]
[paths] [safety]`, quoted strings, decimal integers, booleans,
`#` comments. Unknown sections/keys, duplicate keys, and duplicate sections are
refusals. Any secret-shaped key — `identity`, `keypair`, `key`,
`api_key`, `credential`, `wallet`, `auth`, `private`, `secret`,
`seed`, `mnemonic`, `password`, `token`, `vote_account`, `stake` —
is a parse refusal. **Never put key material in config or chat.**

| Key | Rule |
| --- | --- |
| `node.mode` | `observer` passes; `validator` blocked with proof blockers |
| `node.cluster` | `local`/`devnet`/`testnet` observer targets; `mainnet-beta` always refused |
| `node.hardware_profile` | `small`/`full`/`validator`; must cover the mode floor (validator mode ⇒ validator profile) |
| `node.rpc_url` | Required off-local; `https://` with a real DNS host and optional valid port, or `http://` only to exact loopback `127.0.0.1`/`localhost`/`[::1]` (lookalikes like `127.0.0.1.evil.example` refused); no userinfo/query/fragment. Config check never connects |
| `hardware.*` | Declared machine shape; `0` = unknown = fail; below tier floor = fail; above plausibility caps (4096 cores, 16384 GiB RAM, 1,000,000 GB NVMe, 100,000 MB/s write, 1,000,000 Mbit/s) = fail; free disk above declared NVMe capacity = fail |
| `limits.observer_ready_max_slot_lag` | ≤ 1,000,000 slots |
| `limits.min_shreds_per_sec` / `min_replay_tps` | `0` = sentinel/not measured = **unknown = config check fails** (never "no threshold"); non-zero values are enforced by readiness. In `pipeline-local` the synthetic evidence is generated to meet the configured minimums, so passing proves the model pipeline, **not** that the machine sustains those rates |
| `limits.max_health_sample_age_ms` | 1..=3,600,000; stale samples fail readiness |
| `limits.shutdown_deadline_ms` | 1..=600,000; shutdown budget once requested |
| `paths.data_dir` | Bounded absolute path, not `/`, no `.`/`..`/empty components, not inside `/etc`, `/usr`, `/bin`, `/sbin`, `/boot`, `/proc`, `/sys`, `/dev`, `/root` |
| `safety.join_cluster` / `enable_voting` / `enable_leader_production` | Must stay `false`; `true` refused by name |

## Hardware profile requirements

Tier floors from [BENCHMARKS.md](BENCHMARKS.md) —
planning models, not measurements of a specific machine and not a
procurement recommendation. Declared hardware must meet **every**
floor of the stricter of (claimed profile, mode minimum), plus the
free-disk floor. `validator doctor` additionally fails when probed
cores are below the profile floor and flags declared cores above
probed cores as unproven.

| Tier | Cores | RAM | NVMe capacity | NVMe sustained write | Bandwidth | Free disk |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `small` (observer dry-run/replay class) | 4 | 8 GiB | 1,000 GB | 500 MB/s | 100 Mbit/s | 100 GB |
| `full` (full-stream replay class) | 32 | 128 GiB | 4,000 GB | 3,000 MB/s | 10,000 Mbit/s | 500 GB |
| `validator` (headroom for unmeasured leader/vote/network costs) | 64 | 256 GiB | 8,000 GB | 6,000 MB/s | 25,000 Mbit/s | 1,000 GB |

Retention warning from the hardware model: at high TPS, retained
data fills even validator-tier disks in days without pruning.
Pruning/compaction policy and measured retained bytes/tx are
verification gate before any sustained run; watch free disk, not just
capacity, and alert well before the floor.

## Health and readiness semantics

`evaluate_readiness` / `ValidatorRuntime::readiness` produce:

- **Liveness** (`live`): false only when halted. A halted node must
  fail liveness probes; reset is an operator decision, never automatic.
- **Config safety**: validator mode, mainnet, participation
  switches on, or out-of-bound thresholds can never be
  observer-ready, however good the metrics look.
- **Observer readiness** (`observer_ready`): state is
  `observer-ready` (or gate-evidence-present), every root check
  matched (zero checks = unknown = not ready), slot lag within
  `observer_ready_max_slot_lag`, configured rate minimums met, and
  the newest resource sample is within `max_health_sample_age_ms`.
  Note the synthetic **dry-run** evidence is fixed (effective
  990 shreds/s after duplicate exclusion, 5,000 replay TPS):
  configuring higher minimums makes the dry-run fail readiness —
  the gate operating as specified. `pipeline-local` differs: its
  synthetic batch sizes scale to the configured minimums (refusing
  by name above internal batch caps), so its shreds/replay figures
  are model inputs, never measured rates.
- **Health**: `healthy` = observer-ready + RAM ≤ 900‰ + CPU within
  declared capacity; `degraded` = observer-ready under resource
  pressure, or any root mismatch; `not-ready` = pipeline incomplete
  or stale/unknown evidence; `halted` = halted.
- **`validator_ready` is always `false`** in this runtime, in every
  report, JSON included. `joined_cluster`/`casts_votes` are always
  `false`.

Page on: root mismatch (do not trust the node; capture evidence
before any reset), lag above bound sustained, stale samples,
RAM > 900‰, free disk approaching the floor, repeated forced stops.

## Graceful shutdown

Model: `ShutdownCoordinator` (deterministic, caller timestamps).
Requesting shutdown moves `running → draining` and immediately
refuses new work; a second request is idempotent and keeps the
original deadline. Steps must complete in order, inside
`limits.shutdown_deadline_ms`:

1. `stop-ingest` — stop accepting shreds/transactions.
2. `finish-in-flight-replay` — finish or cleanly abandon the current
   replay cycle (→ `checkpointing`).
3. `flush-journal` — flush the journal to disk.
4. `write-checkpoint` — write snapshot/checkpoint + root.
5. `release-resources` — close files/sockets, exit (→ `stopped`, graceful).

Missing the deadline is a **forced stop**, reported as such with
incomplete steps named — never relabelled graceful. A repeat
shutdown request after the deadline also forces the stop, and a
request after `stopped`/`forced-stop` is refused. There is no
vote-withdrawal step: this runtime never casts votes. For systemd,
`TimeoutStopSec` must exceed `shutdown_deadline_ms` (the unit below
uses 130 s vs the 120 s example deadline).

## systemd deployment — observer dry-run service

There is no shipped `deploy/` directory, unit file, healthcheck, or
upgrade script. The example config is
[`validator.toml.example`](validator.toml.example) in this directory,
and the systemd unit text is kept inline in the validator-runtime
tests against the `validate_systemd_unit` contract in
`crates/shc-core/src/validator_runtime.rs`. The unit you install is
`Type=oneshot` by design: it executes one synthetic dry-run and
exits. Conversion to a long-running validator service is gated on
every validator release gate below passing with evidence. Upgrades
are manual: build and verify the new binary, run config check +
doctor + dry-run on it, keep the previous binary for rollback, and
only then replace `/usr/local/bin/hypercore` — never upgrade config
and binary in the same step without a dry-run between them.

```sh
sudo useradd --system --home /var/lib/hypercore --shell /usr/sbin/nologin hypercore
sudo install -d -o hypercore -g hypercore -m 0750 /var/lib/hypercore
sudo install -d -o root -g hypercore -m 0750 /etc/hypercore
# Build the observer binary fresh and verify it before installing
# (the default build is PQ-free, E4-06; never install a stale
# target/ artifact of unknown provenance):
cargo build -p shc-cli --release --locked
if cargo tree -p shc-cli --locked | grep -E 'ml-dsa|fn-dsa|rand_core'; then
  echo "error: PQ crates linked into observer build" >&2; exit 1
fi
./target/release/hypercore --version
sha256sum ./target/release/hypercore
# Keep the previous binary for rollback, then install the verified one:
sudo cp -a /usr/local/bin/hypercore /usr/local/bin/hypercore.previous 2>/dev/null || true
sudo install -m 0755 ./target/release/hypercore /usr/local/bin/hypercore
sudo install -o root -g hypercore -m 0640 docs/validator.toml.example /etc/hypercore/validator.toml
# Edit /etc/hypercore/validator.toml: real declared hardware, data_dir,
# real thresholds. TimeoutStopSec in the unit must exceed
# shutdown_deadline_ms (example 120 s -> unit 130 s).
# Write the unit inline (contract: validate_systemd_unit; no
# [Install]/[Timer], no Environment, exactly one ExecStart):
sudo tee /etc/systemd/system/hypercore-validator.service >/dev/null <<'UNIT'
[Unit]
Description=Solana Hypercore observer dry-run (synthetic, no cluster join)
Documentation=file:///usr/share/doc/hypercore/VALIDATOR-RUNBOOK.md

[Service]
Type=oneshot
User=hypercore
Group=hypercore
ExecStart=/usr/local/bin/hypercore validator dry-run observer --config /etc/hypercore/validator.toml
TimeoutStartSec=180
TimeoutStopSec=130
KillSignal=SIGTERM
Restart=no
StateDirectory=hypercore
StateDirectoryMode=0750
ReadWritePaths=/var/lib/hypercore
SystemCallFilter=@system-service
UMask=0077
NoNewPrivileges=true
CapabilityBoundingSet=
PrivateDevices=true
PrivateTmp=true
PrivateNetwork=true
IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX
ProtectHostname=true
ProtectClock=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectKernelTunables=true
ProtectControlGroups=true
ProtectSystem=strict
ProtectHome=true
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
UNIT
sudo install -D -m 0644 docs/VALIDATOR-RUNBOOK.md /usr/share/doc/hypercore/VALIDATOR-RUNBOOK.md
sudo systemctl daemon-reload
# Config is 0640 root:hypercore and data dir 0750 hypercore, so run
# checks AS the service user, not as your operator account:
sudo -u hypercore hypercore validator config check --config /etc/hypercore/validator.toml
sudo -u hypercore hypercore validator doctor --config /etc/hypercore/validator.toml
# Deliberately NOT `systemctl enable`: the unit has no [Install]
# section and must not run the synthetic dry-run at every boot.
sudo systemctl start hypercore-validator
systemctl status hypercore-validator
journalctl -u hypercore-validator --no-pager
```

Verify the written unit before first start with
`systemd-analyze verify /etc/systemd/system/hypercore-validator.service`
(the binary must already be installed at `/usr/local/bin/hypercore`,
or verify fails with "Command … is not executable" — that failure
mode is [KI-010](../KNOWN_ISSUES.md#ki-010--ci-systemd-verify-step-has-no-install-step)).
The unit runs unprivileged with `NoNewPrivileges`, `ProtectSystem=strict`,
`PrivateTmp`, `PrivateDevices`, empty `CapabilityBoundingSet`, and
state directory, `PrivateNetwork=true` + `IPAddressDeny=any` +
`RestrictAddressFamilies=AF_UNIX` (the dry-run needs no network and
the binary RPC paths are unreachable from the unit). `paths.data_dir` must stay
`/var/lib/hypercore` (the unit's `StateDirectory`) or you must add
your data dir to `ReadWritePaths=` — under `ProtectSystem=strict`
any other path is read-only to the service. No keys, stake, or funds may
ever be placed in its config or environment.

## Release gates

### Observer dry-run gate — all criteria required, enforced in code

1. `mode = "observer"`, cluster `local`/`devnet`/`testnet`.
2. `join_cluster`, `enable_voting`, `enable_leader_production` all `false`.
3. Declared hardware meets every floor above; nothing unknown.
4. Limits within bounds; hardware declarations plausible and
   consistent; `data_dir` absolute, sane, outside system dirs;
   credential-free RPC URL with a real host present off-local.
5. Dry-run pipeline reaches `observer-ready` with all root checks
   matched, lag/rate/sample-freshness gates green, and shutdown
   completes gracefully inside its deadline.

### Validator activation gate — all criteria required, each with named evidence

1. **Canonical networking proof** — gossip/Turbine/QUIC wire behaviour
   vs a pinned Agave reference (observing gossip is not joining).
2. **Canonical consensus proof** — TowerBFT/Alpenglow fork choice,
   lockouts, timeouts, certificates vs a pinned reference
   (observing votes is not voting).
3. **Agave differential proof** — pinned vectors for replay, root,
   and vote/certificate grammar end to end.
4. **Stake proof** — vote-account layout, authorized-voter windows,
   warmup/cooldown effective stake, epoch snapshot derivation.
5. **Key-custody proof** — identity/vote key generation, storage,
   rotation, HSM/remote-signer story. Keys never in config or chat.
6. **Participation implementation** — canonical join/vote/leader code
   that passes 1–5 on Devnet first (join, vote, produce accepted
   blocks when leader, survive delinquency checks), then testnet,
   with independent audit before any mainnet discussion.
7. **Operations proof** — snapshot bootstrap from trusted sources,
   accounts/ledger storage at scale with pruning and crash recovery,
   RPC/metrics/alerting, failover/hot-spare, upgrade/rollback drills,
   firewall/NTP, and sustained validator-class hardware evidence.

Until criteria 1–7 hold with evidence, the operating stage remains
**observer dry-run**.

## Validator capability inventory

Also printed by `hypercore validator doctor`
(`MISSING_VALIDATOR_OPERATIONS` in `validator_runtime.rs`). Every row is
an activation blocker until its proof column is satisfied.

| Area | Required capability | Release evidence |
| --- | --- | --- |
| Identity & keys | Key generation/custody, HSM/remote signer, authorized-voter rotation | Custody design + rotation drill + audit; no keys in config/chat |
| Stake & vote account | Vote-account layout, delegation, warmup/cooldown, commission, epoch snapshot | Stake derivation proof vs pinned reference |
| Gossip | Entrypoints, CRDS push/pull, contact-info advertisement | Canonical networking proof vs pinned Agave |
| Turbine/repair | Shred broadcast/retransmit tree, repair protocol | Propagation evidence under real network conditions |
| QUIC/TPU | Canonical QUIC ingress, stake-weighted QoS | Interop + load evidence |
| Consensus | Fork choice, lockouts, timeouts, vote signing, certificates, delinquency | Canonical consensus proof + Devnet voting evidence |
| Leader | Leader schedule, PoH, block production, shred signing | Devnet leader blocks accepted by the cluster |
| Storage | Accounts DB, blockstore, full/incremental snapshots, pruning, crash recovery | Validator-scale storage + recovery drills |
| Bootstrap trust | Genesis/snapshot hash verification vs known validators | Verified bootstrap transcript |
| RPC/metrics | JSON-RPC, Prometheus/health endpoints, log rotation, alerting | Running endpoints + alert drills |
| Operations | Failover/hot-spare, upgrade/rollback, firewall/ports, NTP enforcement | Timed drills with evidence |
| Network identity | Public IP/port advertisement, NAT, eclipse/DoS resistance | Adversarial peer simulation + live evidence |
| Economics | Vote fees, leader rewards, rent accounting | Accounting vs real cluster rules |
| Interop | Pinned Agave differential vectors; Devnet join/vote/leader | Differential suite green; Devnet evidence |

## Incident response and upgrades

- **Root mismatch**: stop trusting the node, preserve logs/evidence
  (slots, roots, config, binary version), compare against a trusted
  reference, only then reset. Never reset first and investigate later.
- **Lag growing**: check bandwidth/disk/CPU headroom and sample
  freshness; a stale sample is a monitoring failure, not health.
- **Disk filling**: prune per the retention policy once its
  verification gate passes;
  do not let free disk cross the tier floor.
- **Forced stop**: treat as unclean; verify journal/checkpoint
  integrity on next start and record incomplete shutdown steps.
- **Upgrade**: config check + doctor + dry-run on the new binary
  before replacing the old one; keep the previous binary for
  rollback; never upgrade config and binary in the same step
  without a dry-run between them.
- **Clock**: keep NTP synced; readiness/shutdown timestamps are
  caller-supplied monotonic inputs, and clock steps must not be
  allowed to fake freshness.

## Related documents

- [STATUS.md](STATUS.md) — proven vs not proven, on one page
- [KNOWN_ISSUES.md](../KNOWN_ISSUES.md) — concrete defects and limitations
- [RELEASE.md](RELEASE.md) — obtaining and verifying a binary
- [BENCHMARKS.md](BENCHMARKS.md) — tier model and floors
- [STATUS.md](STATUS.md) — Devnet levels and blockers
- [ARCHITECTURE.md](ARCHITECTURE.md) — canonical networking gaps
- [ARCHITECTURE.md](ARCHITECTURE.md) — consensus model vs canonical proof
- [validator.toml.example](validator.toml.example) — example observer config; copy, declare real hardware, set non-zero thresholds

## Hardware and operator-cost notes

Hardware tiers (small / full / validator) and operator-cost figures
are models built from measured local inputs, not measurements of
validator-class machines. Declare your real hardware in the config;
declared numbers are never reported as measured, and the shipped
example config refuses to run unchanged by design. Small-operator
roles are observer/replay/contribution models with no payout
promise; see [Architecture](ARCHITECTURE.md) and
[Status](STATUS.md).
