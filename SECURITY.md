# Security Policy — Up to $1.4 Million Bug Bounty

## Up to 25,000 SOL in rewards for critical findings

**Solana Hypercore** is a Solana validator engineered for deterministic
execution, verified replay, and measurable performance. Security is not a
feature of Hypercore; it is a precondition for running it. Validator keys,
stake, votes, and state correctness are at risk in any validator bug, so we
pay serious rewards for serious, reproducible findings — and we require a
refundable triage deposit so that serious researchers are reviewed first and
spam, guesswork, and AI-generated non-findings do not consume triage time.

> **Program status: LIVE.**
> The Hypercore bug bounty program is live. Reports are filed through
> GitHub Security (Private Vulnerability Reporting), each report requires
> an exact 1 SOL triage deposit to the published address below, and the
> deposit transaction hash must be included in the report. Reward and
> refund are paid only to the address that sent the deposit.


> ## Deposit address
>
> **Send exactly 1 SOL (Solana mainnet-beta) to:**
>
> ```
> Apjhv7BLNppYc78tUiXhJqRbJwUMG2WxkMve2KjwEMww
> ```
>
> One bug, one report, one deposit. Include the deposit transaction hash
> and report ID memo in your report. **No deposit, no triage.**

**Contents:** [Rewards](#rewards) ·
[The 1 SOL triage deposit](#the-1-sol-triage-deposit) ·
[How to report](#how-to-report) ·
[Full running proof of concept](#full-running-proof-of-concept--mandatory) ·
[Attacker types](#attacker-types--permissionless-pays-most) ·
[Scope](#scope) · [Testing rules and safe harbor](#testing-rules-and-safe-harbor) ·
[Eligibility and payout conditions](#eligibility-and-payout-conditions) ·
[Known issues](KNOWN_ISSUES.md) ·
[Program terms](#program-terms)

Reports are accepted in English.

---

## Rewards

Rewards are paid in SOL on Solana mainnet-beta, per unique root cause, to
the first valid reporter of that root cause.

| Severity | Reward (SOL) | Approx. USD at ATH |
|---|---:|---:|
| **Critical** | **2,500 – 25,000** | ≈ $736k – $7.36M |
| **High** | **1,000 – 2,500** | ≈ $294k – $736k |
| **Medium** | **100 – 1,000** | ≈ $29k – $294k |
| **Low** | **50 – 100** | ≈ $14.7k – $29.4k |
| **Info** | **Up to 50** | ≈ up to $14.7k |

USD values are shown at the SOL all-time high of $294.33 (January 2025)
only, as a historical reference; the SOL price fluctuates, so no
current-price USD figure is published.
**SOL amounts are authoritative**; rewards and refunds are paid in SOL.

**Rewards are not guaranteed.** The Hypercore team reviews the demonstrated impact of each valid finding and decides its severity classification, reward type, and final amount, which may be within or below the published band for that severity. The deposit refund rules for valid findings and valid duplicates are unchanged.

**Reward vesting:** 25% of any reward is unlocked and paid immediately. The remaining 75% is locked for 12 months from the reward date and released after that lock period. The triage deposit is not subject to vesting: valid findings and valid duplicates receive the full 1 SOL deposit refund immediately after the final decision.

**Response and payout timelines:** Due to the massive volume of AI-slop reports, please allow up to **14 days for a first response** and up to **45 days for triage**. Critical and High severity reports are escalated and reviewed first. Reward distribution may take up to **90 days (3 months)** after the final decision.

Where a finding lands inside its band depends on demonstrated impact:
whether it is remotely triggerable, whether it needs stake, keys, leader
position, or special configuration, how many validators or how much stake it
affects, whether funds or votes can be lost or forged, and the quality and
completeness of the proof of concept and suggested fix.

Severity is determined by Hypercore triage based on demonstrated impact, not
by the reporter's claimed severity. A report that proves a lower impact than
claimed is rewarded at the proven level. Chained bugs are rewarded on their
combined demonstrated impact; the same root cause reported through several
symptoms is one reward.

### What the severities mean here

Severity is decided by demonstrated impact on Hypercore, its operators,
their stake and funds, and the Solana network — not by the label in the
report. The examples below are illustrative, not exhaustive. A chained
finding is classified by its combined demonstrated impact.

#### Critical — breaks validator or network safety

Findings that can steal funds, break consensus safety, or compromise
honest validators at scale, for example:

- **Fund and stake theft:** theft, freezing, burning, or unauthorized
  movement of SOL, stake, vote-account funds, rewards, or fees; unauthorized
  stake delegation, deactivation, withdrawal, or authority change; reward
  theft or redirection of inflation, fee, or priority-fee income.
- **Consensus safety violation:** conflicting finality, two conflicting
  blocks or certificates accepted as final, fork-choice manipulation that
  makes honest validators finalize different histories, or equivocation
  that Hypercore fails to detect or prevent where it claims to.
- **Vote and leader forgery:** double-signing, vote forgery, vote replay
  across slots or forks, leader impersonation, forged block production,
  or signing authority exercised by anyone other than the legitimate
  validator identity.
- **Signature and authorization bypass:** transaction signature
  verification bypass, account-owner or signer-check bypass, authority
  checks skipped on any instruction path, or admission of transactions
  that canonical Solana rules would reject.
- **State divergence and forgery:** state divergence from canonical Solana
  semantics that honest validators would accept; bank-hash forgery or
  collision acceptance; account data, lamport, rent, or owner corruption;
  creation or destruction of lamports outside canonical rules; incorrect
  program-account or programdata binding.
- **Program execution escape:** sBPF sandbox escape, arbitrary memory
  read/write from a program, CPI or PDA privilege escalation (signing for
  accounts the program does not own), sysvar manipulation, loader or
  upgrade-authority bypass, or execution of unverified or substituted
  program code.
- **Key compromise:** extraction of identity, vote, stake, or withdrawal
  key material from the validator or its isolated signer (Keyguard);
  Keyguard bypass that lets a compromised host obtain arbitrary signatures;
  seed, mnemonic, or key-file disclosure through any Hypercore surface.
- **Small-operator theft:** theft or freezing of small-operator bonds,
  work rewards, or contribution payouts; forged work receipts accepted
  for payment; Sybil or replay attacks that drain a reward pool.
- **Network-scale halt:** remote crash, hang, or resource exhaustion that
  halts or partitions honest validators at network scale, or a single
  crafted message, block, shred, or transaction that reliably crashes
  many validators.
- **Post-quantum downgrade with authority impact:** any path where
  research-mode post-quantum verification authorizes admission, voting, or
  signing, or where a PQ downgrade silently weakens classical
  authorization.
- **Snapshot and state poisoning at scale:** crafted snapshots, genesis,
  or state imports that honest validators accept and then vote or finalize
  on, corrupting the ledger they serve.

#### High — serious harm to a validator, its stake, or its income

Findings that seriously harm one honest validator or a bounded set of
validators, for example:

- **Remote validator denial of service:** remote crash, hang, panic,
  deadlock, or CPU, memory, disk, or bandwidth exhaustion of a single
  honest validator from network input, transactions, shreds, gossip,
  repair, or RPC requests, where the attack is inexpensive to initiate
  and costly to absorb.
- **Vote and block-production failure:** bugs that prevent timely voting
  or leader block production, cause delinquency, lost vote credits, lost
  rewards, or missed leader slots, or expose the validator to slashing or
  stake loss under applicable rules.
- **Replay divergence:** execution, fee, compute-unit, or account-state
  divergence from canonical semantics under realistic traffic, even if
  finality is not directly broken; incorrect bank-hash computation that
  isolates the validator from the cluster.
- **Eclipse and isolation:** Turbine, gossip, repair, QUIC/TPU, or
  peer-management abuse that eclipses, partitions, or starves an honest
  validator of blocks, votes, or repair data; peer-table poisoning or
  Sybil flooding that displaces honest peers.
- **Fee, compute, and admission bypass:** fee evasion, priority-fee
  manipulation, compute-unit under-metering, or admission-control bypass
  with material economic impact, including spam that crowds out paying
  transactions at low cost.
- **Account and program integrity flaws with bounded blast radius:**
  CPI/PDA privilege confusion, sysvar or clock manipulation, or program
  execution errors that corrupt specific accounts or programs without
  full sandbox escape.
- **Snapshot, restart, and recovery attacks:** snapshot poisoning,
  rollback acceptance, or restart flaws that cause a validator to vote on
  stale or attacker-chosen state, lose liveness for an extended period,
  or require manual recovery.
- **RPC deception with fund-loss potential:** RPC, subscription, or
  status responses that misreport balances, finality, transaction
  success, or account state in a way users or operators would reasonably
  act on to their financial loss.
- **Key-handling weaknesses:** key material written to logs, world-readable
  key files created by Hypercore, insecure key generation, or signer
  interfaces that allow unauthorized signing requests from local or
  network attackers short of full key extraction.
- **Small-operator harm:** bond, work, or reward accounting flaws that
  steal, freeze, or misdirect a bounded amount of operator funds, or
  challenge/receipt forgery that extracts payment for work not performed.

#### Medium — bounded or conditional harm

Findings with real but bounded, conditional, or recoverable impact, for
example:

- Degradation, delay, or partial denial of service requiring unusual
  configuration, significant stake, leader position, precise timing, or
  sustained attacker resources.
- Incorrect accounting, metrics, dashboards, logs, or RPC answers that
  operators or users would reasonably act on, without direct fund loss.
- Snapshot, restart, upgrade, rollback, or recovery flaws that lose
  liveness or require operator intervention, but do not break safety or
  lose funds.
- Fee, rent, or compute-unit accounting errors with small or conditional
  economic impact; admission or rate-limit weaknesses that permit limited
  spam.
- Gossip, repair, or Turbine inefficiencies or abuse paths that degrade
  propagation without isolating the validator.
- Privilege, file-permission, or local-access issues confined to the
  operator's own machine, where exploitation requires existing local
  access.
- Information disclosure of non-key operational data that materially aids
  a further attack, such as internal topology, peer, or timing details
  not intended to be public.
- Small-operator accounting, receipt, or challenge flaws with limited,
  recoverable, or conditional financial impact.
- Post-quantum research-mode flaws that misreport verification results
  without authorizing admission, voting, or signing.

#### Low — real but limited security defects

Findings with narrow, demonstrated security impact, for example:

- Minor information leakage with a concrete, limited consequence.
- Hardening gaps with a concrete attack path but low impact or high
  attacker cost, such as missing bounds checks reachable only in narrow
  conditions.
- Correctness defects with narrow demonstrated security impact, including
  edge-case accounting, display, or status errors that could mislead in
  limited circumstances.
- Rate-limiting, timeout, or resource-bound weaknesses on non-critical
  surfaces that permit limited abuse.
- Error-handling or logging flaws that expose limited internal detail or
  complicate incident response without enabling direct compromise.

#### Info — useful security information, limited or indirect impact

Findings worth acting on, with limited or indirect impact, for example:

- A hardening weakness or unsafe default that should be changed before it
  combines with another flaw.
- A correctness issue with a plausible but unproven security consequence,
  demonstrated clearly enough for the team to act on.
- Defense-in-depth gaps, missing validation on trusted inputs, or
  inconsistent checks that are currently unreachable or fully mitigated
  elsewhere.
- Documentation, configuration guidance, or operator-runbook errors that
  could lead operators into an insecure setup if followed.

Style issues, gas/CU micro-optimizations, and "best practice" suggestions
without a demonstrated security impact are not rewarded. They are welcome as
normal contributions, not as bounty reports.

---

## The 1 SOL triage deposit

**One bug, one report, one deposit.** Every bounty report requires a
**refundable triage deposit of exactly 1 SOL on Solana mainnet-beta**
(SOL amount authoritative). Each report
covers a single bug and carries its own exactly-1-SOL mainnet deposit.
This is an anti-spam bond, not a fee for valid research:

### Why exactly 1 SOL?

We build on Solana because we believe in it. Hypercore exists to make Solana faster, stronger, and more secure — and that mission depends on hearing from serious security researchers, not on wading through noise.

The deposit exists for one reason: to stop AI slop, spam, and low-effort reports before they consume triage time. Automated scanners and unverified AI-generated findings can be produced in unlimited volume at zero cost to the sender, but every one of them costs a human reviewer real time. A refundable deposit restores that balance, so our engineers spend their hours on genuine findings that make Solana safer.

Exactly 1 SOL is deliberate. It is meaningful enough to deter slop and mass-produced reports, accessible enough that a genuine researcher is not priced out, denominated in the asset this program exists to protect, and simple to verify on-chain — one exact amount, one transaction hash, no ambiguity.

For serious researchers, the deposit is not a fee. Valid findings and valid duplicates are refunded in full. Only invalid reports forfeit the deposit.


| Outcome | Deposit | Reward |
|---|---|---|
| **Valid** finding | **Fully refunded** | Paid per severity table |
| **Valid duplicate** (same root cause as an earlier valid report, or an already-known internal issue) | **Fully refunded** | No reward — the first valid reporter is rewarded |
| **Invalid** finding | **Forfeited** | None |

In short: **valid report — deposit refunded. Valid duplicate — deposit
refunded. Spam, AI slop, invalid, or out-of-scope report — deposit
forfeited.**

A finding is invalid when, for example: it is spam or unverified
AI-generated slop; it is out of scope; it is not
reproducible after reasonable triage assistance; it describes intended,
documented behavior; it has no demonstrated security impact; it duplicates an
invalid or publicly known report; it targets code, versions, or deployments
outside the scope below; or it is submitted without the required proof of
concept and the reporter does not supply one when asked.

Forfeited deposits fund future rewards and security work. **Reward and
refund are paid ONLY to the same address that sent the 1 SOL deposit**,
in full; Hypercore covers the refund transaction fee. **No payout-address
change requests are accepted, for any reason** — this is an anti-theft
rule, so deposit from an address you control and can receive at. The
deposit is held until the final triage decision and the appeal window
below have both closed.

### Deposit rules — read carefully

- **Amount:** exactly `1.000000000` SOL. Not more, not less. One deposit
  covers exactly one report.
- **Network:** Solana **mainnet-beta** only. Devnet/testnet SOL, wrapped SOL,
  other tokens, and other chains do not count and may be unrecoverable.
- **Address:** `Apjhv7BLNppYc78tUiXhJqRbJwUMG2WxkMve2KjwEMww`
  (Solana mainnet-beta) — the only deposit address. Never trust an
  address sent by DM, email, social media, or a look-alike repository.
- **Before triage:** the deposit must be sent before triage begins, and
  the report must include the deposit transaction hash/link. **A report
  without a valid deposit transaction hash is not triaged.**
- **Payout address = deposit sender.** Reward and refund go only to the
  address that sent the deposit. Address-change requests are never
  accepted.
- **Memo:** include the report ID issued by the submission process (see
  below) as the transaction memo, so the deposit can be matched to your
  report. A deposit we cannot match to a report cannot be triaged or
  refunded promptly.
- Wrong amount, wrong network, wrong address, or a missing/incorrect memo
  can delay or prevent matching and refund. Double-check before sending.
  Blockchain transfers are irreversible.

---

## How to report

Do **not** open a public issue for a security problem, and do not disclose a
finding publicly before the disclosure process below completes.

1. **Commit first (protects your priority).** Write your full report as a
   file. Compute `SHA-256(report file || random salt)` and submit only the
   hash and a one-line impact summary through the private reporting
   channel below. You receive a report ID. This proves you had the
   finding before anyone could copy it.
2. **Send the deposit.** Send exactly 1 SOL (mainnet-beta) to
   `Apjhv7BLNppYc78tUiXhJqRbJwUMG2WxkMve2KjwEMww` with the report ID as the memo, from the address that
   must receive any reward/refund. No deposit, no triage.
3. **Reveal the report.** Send the full report, the salt, and the
   **deposit transaction hash/link** through the private channel.
   Triage verifies the hash matches your commitment and the deposit
   transaction is exactly 1 SOL to the published address, so priority
   is yours from the commitment, not from who writes fastest. A report
   without a valid deposit transaction hash is not triaged.
4. **Triage.** We reproduce the finding, determine severity and validity,
   and communicate the decision and reasoning. If we cannot reproduce it, we
   will tell you exactly what is missing and give you a chance to supply it
   before any invalid decision.
5. **Appeal.** If you disagree with an invalid or severity decision, you may
   appeal once with new evidence or a corrected proof of concept. The
   deposit stays held until the appeal is decided.
6. **Payout and refund.** Valid findings: reward and full deposit refund are
   paid **only to the address that sent the deposit** after triage
   confirms validity and severity; address-change requests are never
   accepted;
   payment is not held hostage to the fix shipping. Reward vesting applies: 25% is paid immediately and 75% is locked for 12 months from the reward date; the deposit refund is paid in full immediately after the final decision and is not locked. Valid duplicates: full
   deposit refund. Invalid findings after appeal: deposit forfeited to
   the security fund. Every payout and refund transaction signature is
   shared with the reporter.
7. **Disclosure.** After a fix is released, we coordinate public disclosure
   and credit you (by name, handle, or anonymously — your choice), unless
   you ask to remain uncredited.

### Private reporting channel

**Primary channel: GitHub Security.** File the report through the
**Security tab → Private vulnerability reporting** (security advisory
draft) of `Solana-HyperCore/solana-Hypercore`. Do not open a public issue.

**Fallback only:** if the Security tab / private vulnerability reporting
is unavailable to you, email
**[security@solanahypercore.com](mailto:security@solanahypercore.com)** with subject
`[Hypercore Bounty] <commitment / reveal / appeal> - <claimed severity> - <one-line impact>`.

The program is live. File through GitHub Security first; use the fallback mailbox only if the Security tab is unavailable to you.

Use this title format in the advisory draft (or email subject):

```text
[Hypercore Bounty] <commitment / reveal / appeal> - <claimed severity> - <one-line impact>
```

Example:

```text
[Hypercore Bounty] commitment - Critical - vote forgery via isolated signer
```

Copy this format into the report body and fill in every field:

```text
Report type:            commitment / reveal / appeal
Report ID:              (issued after your commitment; leave blank first time)
Commitment hash:        SHA-256(report file || salt), hex
Salt:                   (reveal only — never in the commitment)
Claimed severity:       Critical / High / Medium / Low
Attacker type:          permissionless / permissionless-with-funds /
                        staked validator / leader / operator-local
PoC run command:        (one command that builds and runs the full PoC)
One-line impact:
Affected commit:
Affected component:     crate / module / file / function
Deposit transaction:    MANDATORY — hash/link of the exact 1 SOL
                        mainnet-beta deposit to Apjhv7BLNppYc78tUiXhJqRbJwUMG2WxkMve2KjwEMww
                        (report without a valid deposit tx hash is
                        not triaged)
Deposit sending address: (reward/refund are paid ONLY to this address;
                        no address changes accepted)
Credit name:            name / handle / anonymous

Root cause:
<what is wrong, and why it is exploitable>

Proof of concept:
<step-by-step reproduction against a local or devnet node,
or attach the runnable PoC; expected vs. actual behavior>

Demonstrated impact:
<what an attacker gains; who is affected; funds, votes, or liveness at risk>

Preconditions:
<stake, keys, leader position, configuration, timing — or "none">

Suggested fix:
<optional>
```

**Never** attach or include real key material, seed phrases, or real funds.
A report that does not follow this format, or leaves required fields
empty — including the deposit transaction hash — will not be triaged.

### What a complete report contains

- Affected commit hash and component (crate/module/file, function if known).
- Root-cause explanation: what is wrong, and why it is exploitable.
- Step-by-step reproduction or a runnable proof of concept against a local
  or devnet Hypercore node, with expected vs. actual behavior.
- Demonstrated impact, mapped to the severity definitions above.
- Preconditions: stake, keys, leader position, configuration, timing.
- Suggested fix, if you have one (appreciated, not required).
- Your deposit transaction hash/link and deposit sending address
  (reward/refund are paid only to that sending address). **Never** include real key material, seeds,
  or real funds in a report — this project must never hold them, and neither
  should a proof of concept.

Reports without reproduction steps or impact demonstration will be returned
for completion; if they remain incomplete, they are invalid and the deposit
is forfeited.

### Full running proof of concept — mandatory

A theory, a code-reading argument, a screenshot, or a video is **not** a
proof of concept. Every bounty report must include a **full, running PoC**
that Hypercore triage can execute and watch succeed:

- **Runnable code, not description.** A script, test, or small program
  (Rust, Python, TypeScript, or shell) that triggers the bug end to end.
  Source code only — no opaque binaries, no "trust me" executables.
- **One documented command** that builds and runs it, for example
  `cargo test --test poc_<name>` or `./run-poc.sh`, with every dependency
  pinned and every setup step written down. If triage needs to guess a step,
  the PoC is incomplete.
- **Pinned target.** The exact Hypercore commit the PoC was run against, the
  build profile, operating system, and relevant configuration. A PoC against
  an old, already-fixed commit is invalid unless it also reproduces on the
  scope commit.
- **Deterministic result.** The PoC must succeed reliably on repeated runs,
  not once in a hundred attempts. If the bug is timing- or race-dependent,
  the PoC must include the loop, instrumentation, or statistics that prove
  it, with the observed success rate reported exactly.
- **Before / after evidence.** Expected behavior vs. actual behavior, with
  logs, state diffs, vote/block evidence, or balance changes captured by the
  PoC itself — not edited by hand.
- **Impact, not just a crash.** The PoC must demonstrate the claimed impact:
  if you claim vote forgery, show the forged vote accepted; if you claim
  state divergence, show the two different roots; if you claim fund loss,
  show the balance change on a local/devnet node. A panic with no proven
  security consequence is rewarded, if at all, at the proven level.
- **Safe to run.** Local node, private cluster, or devnet only. The PoC must
  not attack mainnet, other validators, or third parties, must not contain
  real keys or funds, and must clean up after itself or state what it leaves
  behind.
- **No hidden prerequisites.** Every account, stake, key, leader position,
  configuration change, or prior state the PoC needs must be created by the
  PoC itself or listed explicitly. Undisclosed prerequisites discovered in
  triage lower the severity to the real precondition level.

If triage cannot build and run the PoC by following your instructions, you
will be told exactly where it fails and given a chance to fix it. A report
that still has no full running PoC after that is **invalid and the 1 SOL
deposit is forfeited** — no exceptions for claimed severity.

### Attacker types — permissionless pays most

State your attacker type in the report. The less an attacker needs, the more
the finding is worth, and permissionless findings are triaged first:

| Attacker type | What the attacker needs | Reward positioning |
|---|---|---|
| **Permissionless** | Nothing — anyone on the internet, no account, no stake, no keys, no validator | Top of the severity band |
| **Permissionless with funds** | A funded wallet / transaction fees only | Upper part of the band |
| **Staked validator** | Stake and a vote account, but not leader position | Middle of the band |
| **Leader** | Leader slot / block-production position | Lower-middle of the band |
| **Operator-local** | Access to the operator's machine, files, or local network | Bottom of the band, if in scope at all |

Claiming "permissionless" while the PoC quietly requires stake, keys, leader
position, or operator access is a misrepresentation: severity and reward are
recalculated at the true attacker type, and deliberate misrepresentation
makes the report invalid.

### More rules that decide validity

- **One bug, one report, one deposit.** Bundling unrelated bugs into one
  report, or splitting one root cause into many reports to farm rewards,
  makes the extra reports invalid duplicates.
- **Root cause, not symptom.** Ten crashes from one root cause are one
  finding. A fix for the root cause that also kills your variant means your
  variant was a duplicate.
- **Known issues are not findings.** Anything in published audit reports,
  public issues, changelogs, code comments marked as known limitations, or
  this file's scope notes is publicly known. The public register is
  [KNOWN_ISSUES.md](KNOWN_ISSUES.md): read it before researching, because a
  duplicate of an entry there is a known issue — invalid, no reward, with
  deposit handling per this file. Unpublished internal issues
  reported independently are valid duplicates (deposit refunded, no reward).
- **AI-generated reports** must be verified by the human reporter with a
  full running PoC, exactly like any other report. Unverified AI output,
  hallucinated functions, and scanner dumps are invalid, and repeat
  submission of them forfeits each deposit.
- **No extortion, no threats, no sale of the bug.** Offering to sell a
  finding, threatening disclosure for payment beyond this program, or
  exploiting a finding against real validators or funds before reporting it
  disqualifies the report, the reward, and the deposit refund.
- **No public disclosure before the fix** is released and disclosure is
  coordinated, except by written agreement. Early disclosure that puts
  validators at risk disqualifies the reward.
- **Original work only.** Reports copied from other researchers, leaked
  reports, or audit findings you did not produce are invalid; the original
  reporter keeps priority.
- **Honest severity.** Inflating impact, hiding preconditions, or editing
  PoC output to look worse than it is will be treated as misrepresentation
  under the attacker-type rule above.

---

## Scope

**In scope:** the Hypercore validator codebase in this repository at the
scope commit/tag published at launch — execution and scheduling, sBPF
runtime, state and snapshot handling, networking (gossip, Turbine, QUIC/TPU,
repair), consensus and voting, key handling and the isolated signer,
admission and authorization, RPC surfaces shipped with the validator, and
build/release integrity of official artifacts.

**In-scope paths in this repository:**

| Path | What is in scope |
| --- | --- |
| `crates/shc-core/src/` | Validator core: execution, scheduling, sBPF runtime, state, snapshots, networking, consensus, voting, key handling, admission |
| `crates/shc-cli/src/` | `hypercore` command-line interface and operator commands |
| `crates/shc-oracle/src/` | Differential-testing oracle and replay comparison |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `Makefile`, `.github/workflows/` | Build, dependency, toolchain, and release integrity |
| `docs/validator.toml.example` | Operator configuration defaults that affect security |

Tests (`crates/*/tests/`), fixtures (`fixtures/`), documentation (`docs/`, `README.md`, `KNOWN_ISSUES.md`), and brand assets (`assets/`) are in scope only where a flaw there directly causes a security impact in the validator or operator funds/keys above; defects in tests, fixtures, or documentation alone are not rewarded.

**Out of scope:**

The following are out of scope for this program. Reports in these
categories are invalid, earn no reward, and forfeit the deposit, unless
the report demonstrates a Hypercore-specific impact beyond the category
as written.

- **Known issues:** anything already registered in `KNOWN_ISSUES.md`,
  including the acknowledged audit findings in its appendix, previously
  disclosed or publicly known issues, already-fixed issues, and issues in
  versions outside the published scope. Proving impact materially beyond
  what a register entry states is a new finding; restating an entry is not.
- **Other clients and the protocol itself:** bugs in Agave, Firedancer, or
  other Solana clients, and Solana protocol design itself. Report those to
  their teams. A Hypercore-specific divergence from canonical Solana
  semantics, or an unsafe Hypercore implementation of the protocol, is in
  scope.
- **Third-party dependencies and services:** vulnerabilities in
  third-party libraries, crates, operating systems, cloud or hosting
  providers, RPC providers, wallets, explorers, or other external services
  without Hypercore-specific impact. If Hypercore's use of a dependency
  creates the flaw, or the flaw is only exploitable through Hypercore, it
  is in scope; dependency bugs should also be reported upstream.
- **Social engineering and physical attacks:** phishing, impersonation,
  pretexting, bribery, coercion, theft of devices, physical access to
  operator premises or hardware, and attacks on team members, operators,
  infrastructure providers, or other validators as people or organizations.
- **Operator error and self-compromise:** operator misconfiguration,
  running with unsafe flags against documented guidance, leaked, shared,
  or poorly stored keys by the operator, compromised operator machines,
  malicious operator configuration, and findings that require already
  having the validator's keys or host access — unless Hypercore claims to
  defend against exactly that and the report breaks that claim.
- **Volumetric and resource-flooding denial of service:** denial of
  service by sheer traffic volume, bandwidth saturation, connection
  flooding of public endpoints, and any denial of service that requires
  attacker resources comparable to the target's. Protocol-level denial of
  service that is inexpensive to initiate and costly to absorb is in
  scope and classified by impact.
- **Spam and abuse without security impact:** spam, content abuse,
  account or report flooding, and rate-limiting observations on
  non-critical surfaces where no security boundary is crossed.
- **Marketing-site and web-surface trivia:** missing security headers on
  the marketing website, clickjacking on pages with no sensitive action,
  self-XSS, XSS requiring outdated or unsupported browsers, cookie-flag
  observations on non-authenticated pages, TLS configuration preferences
  without a demonstrated attack, and similar scanner findings with no
  demonstrated impact on validator, operator, or user funds or keys.
- **UI, style, and best-practice reports:** user-interface and visual
  defects, typographical errors, style issues, gas/CU micro-optimizations,
  refactoring suggestions, and "best practice" recommendations without a
  demonstrated security impact.
- **Theoretical findings:** theoretical attacks without a working proof
  of concept, automated scanner output, unverified AI-generated reports,
  and reports without human verification of impact. A full running proof
  of concept is mandatory for every report.
- **Mainnet and third-party testing:** any testing against, or attack on,
  mainnet validators, RPC providers, programs, or users you do not own;
  moving, freezing, or endangering real funds to prove impact; and
  persistence, data access, or disruption beyond the minimum needed to
  prove impact on your own systems. Such conduct is outside safe harbor.
- **Already-privileged attackers:** findings whose attacker already holds
  the authority the finding claims to gain — for example, a program
  upgrade authority "attacking" its own program, or an operator with
  withdrawal authority moving their own stake — unless the report shows
  privilege escalation beyond the authority held.
- **Market and economic conditions:** SOL price movement, reward-rate
  changes, stake concentration, validator commission decisions, and other
  market or governance outcomes that are not caused by a Hypercore code
  flaw.

**Supported versions:** the current `main` branch and the scope commit/tag
published at launch. Security fixes land on `main` and are recorded in
`CHANGELOG.md`.

## Testing rules and safe harbor

Test only against nodes, keys, and funds you own: local builds, private
clusters, and devnet. Do not attack, degrade, or extract data from mainnet
validators, RPC providers, or users. Do not access other people's data, do
not persist access, and stop and report as soon as you have proven impact.

Good-faith security research conducted under this policy — in scope, against
your own systems, without harming others or taking funds — is authorized by
the project, and we will not pursue legal action against researchers who
follow these rules and disclose responsibly through the process above. This
safe harbor does not cover attacks on third parties, theft of funds, or
violations of applicable law.

## Eligibility and payout conditions

- You must be legally able to receive the reward; sanctions, export-control,
  and tax obligations are yours, and we may require identity/tax information
  where the law requires it for large payouts.
- Team members, and anyone who had prior internal knowledge of the specific
  finding, are not eligible for a reward for that finding.
- Rewards are discretionary in amount within the published bands, based on
  demonstrated impact as described above; the severity decision, after
  appeal, is final.
- One reward per root cause. If two valid reports of the same root cause
  arrive, the earlier commitment wins; the later is a valid duplicate
  (deposit refunded, no reward).
- The program may be paused or its terms updated by publishing a new version
  of this file; reports committed before a change are judged under the terms
  in force at their commitment.

## Scope notes for researchers

- Workspace crates forbid `unsafe`; dependencies contain their own `unsafe`
  by nature and are exact-pinned (see `docs/SECURITY-MODEL.md`).
- The one custom-crypto exception is the SHA-256 in
  `crates/shc-core/src/hash.rs` (FIPS 180-4, vector-tested, externally
  unaudited). No custom signature cryptography.
- Post-quantum code is measurement and controlled study and never authorizes
  transaction admission.
- Internal audit lots were run in December 2026; the report files have
  been removed from this repository and every Acknowledged finding is
  registered in `KNOWN_ISSUES.md`. An independent external audit remains a production gate. A finding already registered in
  `KNOWN_ISSUES.md` is publicly known and out of scope (invalid, no
  reward); an unpublished internal issue reported independently is a
  valid duplicate (deposit refunded).
- Mainnet operation follows the production gates in
  `docs/STATUS.md`. Repository security settings (private
  vulnerability reporting, branch protection requiring CODEOWNERS review) are
  owner-managed; CODEOWNERS is defined in `.github/CODEOWNERS`.

---

## Program terms

- **Status:** LIVE.
- **Deposit address** (mainnet-beta, exact 1 SOL per report):
  `Apjhv7BLNppYc78tUiXhJqRbJwUMG2WxkMve2KjwEMww`
- **Reporting:** GitHub Security tab → Private Vulnerability Reporting
  is the primary channel; security@solanahypercore.com is fallback only.
- **Deposit transaction hash/link is mandatory** in every report; a
  report without a valid deposit transaction hash is not triaged.
- **Reward and refund are paid only to the address that sent the
  deposit.** Address-change requests are never accepted.
- **Rewards:** Info up to 50 SOL (ATH ≈ up to $14.7k), Low 50–100 SOL (ATH ≈ $14.7k–$29.4k), Medium 100–1,000 SOL (ATH ≈ $29k–$294k), High 1,000–2,500 SOL (ATH ≈ $294k–$736k), Critical 2,500–25,000 SOL (ATH ≈ $736k–$7.36M). Rewards are not guaranteed; the Hypercore team decides severity, reward type, and final amount.
  USD values at ATH only ($294.33, January 2025); SOL amounts are authoritative.
- Known issues in [KNOWN_ISSUES.md](KNOWN_ISSUES.md) are duplicates:
  invalid, no reward, deposit handled per the rules above.
