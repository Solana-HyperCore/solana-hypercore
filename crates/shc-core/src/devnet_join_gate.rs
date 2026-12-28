//! Integrated devnet join-review gate (redo).
//!
//! In simple words: four separate checklists existed — the devnet
//! observer gate ([`crate::validator_runtime`]), the identity /
//! vote-account / stake workflow ([`crate::identity_workflow`]),
//! signer key isolation ([`crate::key_isolation`]), and the stake
//! lifecycle model ([`crate::stake_workflow`]) — but nothing checked
//! that they were talking about the *same* keys, the *same* stake
//! account, and the *same* delegation. Example of the hole: the
//! identity workflow could reach `ready-for-devnet-join-review`
//! for planned keys A/B/C while the signer metadata presented keys
//! X/Y/Z, the stake account delegated to a different vote account,
//! and the observer evidence was for another genesis — every
//! module green, the combination meaningless.
//!
//! [`evaluate_devnet_join_gate`] is that combination check. It is
//! a deterministic, offline report over caller-supplied state: it
//! opens no sockets, holds no keys (signer input is public
//! [`KeyMetadata`] only), signs nothing, sends no transaction, and
//! contacts no cluster. Passing means exactly
//! `ready_for_devnet_join_review`: a human may now review joining
//! devnet. It never means joined, voting, producing blocks,
//! validator-ready, or mainnet-ready; those flags are `false` in
//! every report and participation requests still refuse.
//!
//! Fail-closed rules worth knowing:
//!
//! * The signer set must be *exactly* the five planned signing
//!   keys (identity, authorized voter, vote withdraw authority,
//!   stake staker, stake withdrawer), each bound to its purpose
//!   and declared [`IsolationLevel::IsolatedExternal`]. The vote
//!   and stake *account* addresses are not signers and must not
//!   appear. In-process test keys and the non-functional stub
//!   fail. Declared isolation is metadata, not proof; deployment
//!   review must still establish the signer really is isolated.
//! * The identity workflow permits authorized voter == identity
//!   with explicit acknowledgement (the reference-client
//!   default). This gate does not: one key serving two purposes
//!   is exactly what purpose separation refuses, so that plan
//!   fails here by name even though the workflow accepted it.
//! * Stake facts must match the plan exactly: same stake account,
//!   same authorities, reserve equal to the planned stake rent,
//!   delegation to the planned vote account in the recorded
//!   delegation epoch, not deactivating, and model effective
//!   stake at `current_epoch` at least the effective stake the
//!   identity workflow recorded from cluster evidence (the ramp
//!   is non-decreasing while not deactivating, so a model number
//!   below the recorded claim is an inconsistency, not a detail).
//!   Missing stake history is `Unknown`, never assumed effective.
//! * Passing review is not permission to join. Every report also
//!   carries `join_blockers`: the exact, categorised reasons an
//!   actual join is still refused — validator-tier hardware (an
//!   observer config passes on the small tier; joining does not),
//!   key custody (declared isolation is metadata, not an
//!   HSM/remote-signer attestation), live stake (a caller-supplied
//!   model, not a fetched devnet account), live proof (each
//!   unsatisfied gate proof kind by name, epoch binding, and no
//!   live gossip/Turbine/QUIC/repair/vote evidence bound to the
//!   planned identity, with UDP egress, real-cluster replay
//!   coverage, and BLS consensus each named unproven), and
//!   unimplemented canonical participation.
//!   `join_ready` is therefore `false` in every report today, even
//!   when `ready_for_devnet_join_review` is `true`.

use crate::identity_workflow::{Cluster, IdentityWorkflow, Phase as IdentityPhase};
use crate::key_isolation::{
    IsolationLevel, KeyMetadata, KeyPurpose, is_valid_public_key, validate_production_key_set,
};
use crate::stake_workflow::{Phase as StakePhase, StakeAccount, StakeHistory};
use crate::validator_runtime::{
    CheckStatus, DevnetObserverGateReport, Hash32, MAX_EPOCH, ProofKind, VALIDATOR_GATE_BLOCKERS,
    ValidationCheck, ValidatorNodeConfig, ValidatorRuntime, evaluate_devnet_observer_gate,
};

/// Label attached to every report this module produces.
pub const DEVNET_JOIN_GATE_LABEL: &str = "devnet join-review gate only: observer, \
    identity workflow, signer key isolation, and stake model cross-checked over \
    caller-supplied state; no keys held, nothing signed or sent, not joined, not \
    voting, not a validator, no mainnet claim";

/// Inputs to [`evaluate_devnet_join_gate`]. All state is
/// caller-supplied; `signer_keys` is public metadata only and must
/// never contain secret material (the type cannot hold any).
pub struct DevnetJoinGateInputs<'a> {
    pub runtime: &'a ValidatorRuntime,
    pub config: &'a ValidatorNodeConfig,
    /// Operator-pinned devnet genesis hash (non-zero; correctness
    /// of the pin is the operator's proof, not this module's).
    pub expected_genesis_hash: Hash32,
    /// Logical evaluation time for observer-evidence freshness.
    pub now_ms: u64,
    pub identity: &'a IdentityWorkflow,
    pub signer_keys: &'a [KeyMetadata],
    pub stake: &'a StakeAccount,
    pub stake_history: &'a StakeHistory,
    /// Epoch the stake status is evaluated at; must not precede
    /// the identity workflow's recorded effective-stake epoch.
    pub current_epoch: u64,
    /// Unix time for stake lockup evaluation.
    pub now_unix: i64,
}

/// Category of one exact join blocker. Review blockers
/// ([`DevnetJoinGateReport::blockers`]) say why a human may not
/// yet review joining; join blockers say why joining itself is
/// refused even after a passing review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JoinBlockerCategory {
    Hardware,
    Key,
    Stake,
    LiveProof,
    Participation,
}

impl JoinBlockerCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Key => "key",
            Self::Stake => "stake",
            Self::LiveProof => "live-proof",
            Self::Participation => "participation",
        }
    }
}

impl std::fmt::Display for JoinBlockerCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One exact reason an actual devnet join is refused. `code` is a
/// stable machine name (e.g. `hardware.cores_below_validator_floor`,
/// `live_proof.canonical_networking_unsatisfied`); `detail` names
/// the declared/recorded value and what it missed. The list is
/// never empty today: custody, live-account, live-cluster, and
/// participation proof do not exist yet, so no combination of
/// caller-supplied inputs can empty it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinBlocker {
    pub category: JoinBlockerCategory,
    pub code: &'static str,
    pub detail: String,
}

/// Exact integrated gate report. `ready_for_devnet_join_review` is
/// true only when every check passes; `join_ready`,
/// `validator_ready`, `joined_cluster`, and `casts_votes` are
/// always `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevnetJoinGateReport {
    pub checks: Vec<ValidationCheck>,
    pub observer: DevnetObserverGateReport,
    pub ready_for_devnet_join_review: bool,
    pub devnet_observer_ready: bool,
    /// Always `false`: passing review never authorises a join.
    pub join_ready: bool,
    pub validator_ready: bool,
    pub joined_cluster: bool,
    pub casts_votes: bool,
    /// One entry per non-passing check, `name: detail`, in order.
    pub blockers: Vec<String>,
    /// Exact categorised reasons joining itself is refused
    /// (hardware/key/stake/live-proof/participation). Never empty
    /// today, including when review passes.
    pub join_blockers: Vec<JoinBlocker>,
    /// Why participation is still refused even when ready.
    pub participation_blockers: Vec<String>,
    pub label: &'static str,
}

impl DevnetJoinGateReport {
    /// Names of checks that did not pass, in evaluation order.
    pub fn failed_checks(&self) -> Vec<&'static str> {
        self.checks
            .iter()
            .filter(|check| check.status != CheckStatus::Pass)
            .map(|check| check.name)
            .collect()
    }

    /// Exact join blockers in one category, in evaluation order.
    pub fn join_blockers_in(&self, category: JoinBlockerCategory) -> Vec<&JoinBlocker> {
        self.join_blockers
            .iter()
            .filter(|blocker| blocker.category == category)
            .collect()
    }

    /// Whether an exact join blocker code is present.
    pub fn has_join_blocker(&self, code: &str) -> bool {
        self.join_blockers
            .iter()
            .any(|blocker| blocker.code == code)
    }
}

/// Stable exact code for one unsatisfied gate proof kind.
fn proof_blocker_code(kind: ProofKind) -> &'static str {
    match kind {
        ProofKind::CanonicalNetworking => "live_proof.canonical_networking_unsatisfied",
        ProofKind::CanonicalConsensus => "live_proof.canonical_consensus_unsatisfied",
        ProofKind::AgaveDifferential => "live_proof.agave_differential_unsatisfied",
        ProofKind::Stake => "live_proof.stake_unsatisfied",
        ProofKind::KeyCustody => "live_proof.key_custody_unsatisfied",
    }
}

fn pass_fail(ok: bool) -> CheckStatus {
    if ok {
        CheckStatus::Pass
    } else {
        CheckStatus::Fail
    }
}

/// Evaluate the integrated devnet join-review gate. See the module
/// docs for the exact rules; every check is always evaluated (no
/// short-circuit) so one report names every problem.
pub fn evaluate_devnet_join_gate(inputs: &DevnetJoinGateInputs<'_>) -> DevnetJoinGateReport {
    let observer = evaluate_devnet_observer_gate(
        inputs.runtime,
        inputs.config,
        &inputs.expected_genesis_hash,
        inputs.now_ms,
    );
    let identity = inputs.identity;
    let keys = identity.keys();
    let economics = identity.economics();
    let mut checks: Vec<ValidationCheck> = Vec::new();
    let mut push = |name: &'static str, status: CheckStatus, detail: String| {
        checks.push(ValidationCheck {
            name,
            status,
            detail,
        });
    };

    push(
        "devnet_observer_gate",
        pass_fail(observer.devnet_observer_ready),
        if observer.devnet_observer_ready {
            "devnet observer gate passed (config, pinned genesis, fresh healthy evidence)"
                .to_string()
        } else {
            format!(
                "devnet observer gate not passing: {}",
                observer.blockers.join("; ")
            )
        },
    );

    let terminal = identity.cluster() == Cluster::Devnet
        && identity.phase() == IdentityPhase::ReadyForDevnetJoinReview;
    push(
        "identity_workflow_terminal",
        pass_fail(terminal),
        format!(
            "identity workflow cluster={} phase={} (requires devnet + ready-for-devnet-join-review)",
            identity.cluster(),
            identity.phase()
        ),
    );

    let checklist_ok = identity.checklist().is_complete() && identity.owner_approval_recorded();
    push(
        "identity_checklist_complete",
        pass_fail(checklist_ok),
        if checklist_ok {
            "membership checklist complete and owner approval recorded".to_string()
        } else {
            format!(
                "checklist missing [{}], owner_approval_recorded={}",
                identity
                    .checklist()
                    .missing()
                    .iter()
                    .map(|item| item.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                identity.owner_approval_recorded()
            )
        },
    );

    // Signer set: exactly the five planned signing keys, each in
    // its purpose, production-isolated. Account addresses are not
    // signers; voter == identity is refused here (see module docs).
    let planned: [(KeyPurpose, [u8; 32], &'static str); 5] = [
        (KeyPurpose::Identity, keys.identity, "identity"),
        (KeyPurpose::Vote, keys.authorized_voter, "authorized voter"),
        (
            KeyPurpose::Withdraw,
            keys.withdraw_authority,
            "vote withdraw authority",
        ),
        (KeyPurpose::StakeStaker, keys.stake_staker, "stake staker"),
        (
            KeyPurpose::StakeWithdrawer,
            keys.stake_withdrawer,
            "stake withdrawer",
        ),
    ];
    let mut signer_problems: Vec<String> = Vec::new();
    if keys.authorized_voter == keys.identity {
        signer_problems.push(
            "authorized voter == identity: acknowledged in the identity workflow, \
             refused here because one key must not serve two purposes"
                .to_string(),
        );
    }
    if inputs.signer_keys.len() != planned.len() {
        signer_problems.push(format!(
            "signer set has {} keys, exactly {} planned signing keys required",
            inputs.signer_keys.len(),
            planned.len()
        ));
    }
    for (purpose, planned_key, role) in planned {
        let presented = inputs
            .signer_keys
            .iter()
            .filter(|key| key.purpose == purpose)
            .count();
        if presented > 1 {
            signer_problems.push(format!(
                "{presented} signers presented for {role} ({purpose}); exactly one required"
            ));
        }
        match inputs.signer_keys.iter().find(|key| key.purpose == purpose) {
            None => signer_problems.push(format!("missing signer for {role} ({purpose})")),
            Some(key) if !is_valid_public_key(&key.public_key) => {
                signer_problems.push(format!(
                    "signer for {role} ({purpose}) is not a valid non-weak Ed25519 public key"
                ));
            }
            Some(key) if key.public_key != planned_key => {
                signer_problems.push(format!(
                    "signer for {role} ({purpose}) is not the planned key"
                ));
            }
            Some(key) if key.isolation != IsolationLevel::IsolatedExternal => {
                signer_problems.push(format!(
                    "signer for {role} ({purpose}) is not isolated externally \
                     (in-process test keys and the stub fail closed)"
                ));
            }
            Some(_) => {}
        }
    }
    for key in inputs.signer_keys {
        if key.public_key == keys.vote_account || key.public_key == keys.stake_account {
            signer_problems.push(format!(
                "account address presented as signer for purpose {}; vote/stake \
                 account keys are not signing keys in this plan",
                key.purpose
            ));
        }
    }
    if let Err(error) = validate_production_key_set(inputs.signer_keys) {
        signer_problems.push(format!("production key-set policy refused: {error}"));
    }
    push(
        "signer_key_set_exact",
        pass_fail(signer_problems.is_empty()),
        if signer_problems.is_empty() {
            "exactly the five planned signing keys, purpose-separated, declared \
             isolated externally (declaration is metadata, not custody proof)"
                .to_string()
        } else {
            signer_problems.join("; ")
        },
    );

    // Stake account identity/authorities/reserve/balance vs plan.
    let mut stake_problems: Vec<String> = Vec::new();
    if inputs.stake.stake_pubkey() != keys.stake_account {
        stake_problems.push("stake account is not the planned stake account".to_string());
    }
    match inputs.stake.authorized() {
        None => stake_problems.push("stake account is not initialized".to_string()),
        Some(authorized) => {
            if authorized.staker != keys.stake_staker {
                stake_problems.push("stake staker authority is not the planned key".to_string());
            }
            if authorized.withdrawer != keys.stake_withdrawer {
                stake_problems
                    .push("stake withdrawer authority is not the planned cold key".to_string());
            }
        }
    }
    // A lockup custodian that is any planned key defeats the
    // lockup: hot keys (identity/voter/staker) could bypass it
    // online, and the withdrawer bypassing its own lockup protects
    // against nobody. Custodian must be an unplanned third party.
    if let Some(custodian) = inputs.stake.lockup().custodian {
        for (role, planned_key) in [
            ("identity", keys.identity),
            ("authorized voter", keys.authorized_voter),
            ("vote withdraw authority", keys.withdraw_authority),
            ("stake staker", keys.stake_staker),
            ("stake withdrawer", keys.stake_withdrawer),
            ("vote account", keys.vote_account),
            ("stake account", keys.stake_account),
        ] {
            if custodian == planned_key {
                stake_problems.push(format!(
                    "stake lockup custodian is the planned {role} key; a custodian \
                     inside the plan can bypass the lockup it is meant to enforce"
                ));
            }
        }
        if !is_valid_public_key(&custodian) {
            stake_problems
                .push("stake lockup custodian is not a valid non-weak Ed25519 public key".into());
        }
    }
    let required_balance = economics.stake_account_total_lamports();
    if inputs.stake.balance_lamports() < required_balance {
        stake_problems.push(format!(
            "stake balance {} below planned rent + delegation {}",
            inputs.stake.balance_lamports(),
            required_balance
        ));
    }
    push(
        "stake_account_matches_plan",
        pass_fail(stake_problems.is_empty()),
        if stake_problems.is_empty() {
            "stake account, authorities, and balance match the identity plan".to_string()
        } else {
            stake_problems.join("; ")
        },
    );

    // Delegation target/epoch/amount vs plan.
    let mut delegation_problems: Vec<String> = Vec::new();
    match inputs.stake.delegation() {
        None => delegation_problems.push("stake account has no delegation".to_string()),
        Some(delegation) => {
            if delegation.voter_pubkey != keys.vote_account {
                delegation_problems
                    .push("delegation target is not the planned vote account".to_string());
            }
            match identity.delegation_epoch() {
                None => delegation_problems
                    .push("identity workflow recorded no delegation epoch".to_string()),
                Some(epoch) if delegation.activation_epoch != epoch => {
                    delegation_problems.push(format!(
                        "delegation activation epoch {} != identity workflow delegation epoch {epoch}",
                        delegation.activation_epoch
                    ));
                }
                Some(_) => {}
            }
            if delegation.stake_lamports < economics.delegation_lamports {
                delegation_problems.push(format!(
                    "delegated {} below planned delegation {}",
                    delegation.stake_lamports, economics.delegation_lamports
                ));
            }
            if delegation.is_deactivating() {
                delegation_problems.push(
                    "delegation is deactivating; join review requires live stake".to_string(),
                );
            }
            if delegation.activation_epoch > inputs.current_epoch {
                delegation_problems.push(format!(
                    "delegation activation epoch {} is in the future at current epoch {}; \
                     future stake is not live stake",
                    delegation.activation_epoch, inputs.current_epoch
                ));
            }
            if delegation.reward_lamports > delegation.stake_lamports {
                delegation_problems.push(format!(
                    "delegation reward lamports {} exceed delegated stake {}; \
                     inconsistent delegation record",
                    delegation.reward_lamports, delegation.stake_lamports
                ));
            }
        }
    }
    push(
        "stake_delegation_matches_plan",
        pass_fail(delegation_problems.is_empty()),
        if delegation_problems.is_empty() {
            "delegation target, epoch, and amount match the identity plan; not deactivating"
                .to_string()
        } else {
            delegation_problems.join("; ")
        },
    );

    // Effective stake: model status at current_epoch must support
    // the identity workflow's recorded cluster-evidence claim.
    // Problems are retained for the exact join blockers below.
    let mut effective_problems: Vec<String> = Vec::new();
    let mut effective_unknown = false;
    if inputs.current_epoch > MAX_EPOCH {
        effective_problems.push(format!(
            "current epoch {} exceeds bound {MAX_EPOCH}; epoch is not credible evidence",
            inputs.current_epoch
        ));
    }
    if inputs.now_unix < 0 {
        effective_problems.push(format!(
            "now_unix {} is before the unix epoch; lockup evaluation time is not credible",
            inputs.now_unix
        ));
    }
    let (effective_status, effective_detail) =
        match inputs
            .stake
            .status_at(inputs.current_epoch, inputs.now_unix, inputs.stake_history)
        {
            Err(error) => {
                effective_unknown = true;
                let detail = format!(
                    "stake status at epoch {} unknown: {error}; missing history never \
                     counts as effective",
                    inputs.current_epoch
                );
                effective_problems.push(detail.clone());
                (CheckStatus::Unknown, detail)
            }
            Ok(status) => {
                let mut problems: Vec<String> = Vec::new();
                if !matches!(status.phase, StakePhase::Active | StakePhase::Activating) {
                    problems.push(format!(
                        "stake phase {:?} at epoch {} (requires activating or active)",
                        status.phase, inputs.current_epoch
                    ));
                }
                if status.activation.effective_lamports == 0 {
                    problems.push("model effective stake is zero".to_string());
                }
                if status.rent_exempt_reserve_lamports != economics.stake_account_rent_lamports {
                    problems.push(format!(
                        "stake reserve {} != planned stake rent {}",
                        status.rent_exempt_reserve_lamports, economics.stake_account_rent_lamports
                    ));
                }
                match (
                    identity.effective_epoch(),
                    identity.effective_stake_lamports(),
                ) {
                    (Some(epoch), Some(claimed)) => {
                        if inputs.current_epoch < epoch {
                            problems.push(format!(
                                "current epoch {} precedes recorded effective-stake epoch {epoch}",
                                inputs.current_epoch
                            ));
                        } else if status.activation.effective_lamports < claimed {
                            problems.push(format!(
                                "model effective stake {} below recorded cluster-evidence \
                                 claim {claimed} from epoch {epoch}; ramp is non-decreasing \
                                 while not deactivating, so the records disagree",
                                status.activation.effective_lamports
                            ));
                        }
                    }
                    _ => problems
                        .push("identity workflow recorded no effective-stake claim".to_string()),
                }
                effective_problems.extend(problems);
                (
                    pass_fail(effective_problems.is_empty()),
                    if effective_problems.is_empty() {
                        format!(
                            "stake {:?} at epoch {}, model effective {} supports recorded claim",
                            status.phase,
                            inputs.current_epoch,
                            status.activation.effective_lamports
                        )
                    } else {
                        effective_problems.join("; ")
                    },
                )
            }
        };
    push(
        "stake_effective_consistent",
        effective_status,
        effective_detail,
    );

    let participation_refused = !inputs.runtime.joined_cluster()
        && !inputs.runtime.casts_votes()
        && inputs.runtime.request_join_cluster().is_err()
        && inputs.runtime.request_voting().is_err()
        && inputs.runtime.request_leader_production().is_err();
    push(
        "participation_refused",
        pass_fail(participation_refused),
        "joined_cluster=false casts_votes=false; join/vote/leader requests refuse \
         even when this gate passes"
            .to_string(),
    );

    // Exact join blockers: why joining itself is refused, even
    // when every review check above passes. Fail-closed by
    // construction — custody/live-account/live-cluster proof and
    // canonical participation do not exist yet, so this list can
    // never be emptied by caller-supplied inputs.
    let mut join_blockers: Vec<JoinBlocker> = Vec::new();
    let mut join_push = |category: JoinBlockerCategory, code: &'static str, detail: String| {
        join_blockers.push(JoinBlocker {
            category,
            code,
            detail,
        });
    };
    // Hardware: validator tier, per field. Observer review passes
    // on the small tier; a join claim on that declaration refuses
    // here with each missed floor named.
    for blocker in inputs.config.validator_hardware_blockers() {
        join_push(JoinBlockerCategory::Hardware, blocker.code, blocker.detail);
    }
    join_push(
        JoinBlockerCategory::Hardware,
        "hardware.declared_not_measured",
        "declared hardware is operator-supplied and was not probed or load-tested \
         by this gate; no measured sustained validator-load proof exists"
            .to_string(),
    );
    // Key: exact signer problems, plus custody proof that declared
    // isolation metadata can never provide.
    for problem in &signer_problems {
        join_push(
            JoinBlockerCategory::Key,
            "key.signer_set_not_exact",
            problem.clone(),
        );
    }
    for check in &checks {
        if check.status == CheckStatus::Pass {
            continue;
        }
        let code = match check.name {
            "identity_workflow_terminal" => Some("key.identity_workflow_not_terminal"),
            "identity_checklist_complete" => Some("key.identity_checklist_incomplete"),
            _ => None,
        };
        if let Some(code) = code {
            join_push(JoinBlockerCategory::Key, code, check.detail.clone());
        }
    }
    join_push(
        JoinBlockerCategory::Key,
        "key.custody_unproven",
        "signer isolation is declared metadata only; no HSM/remote-signer \
         attestation or custody proof bound to the five planned keys exists"
            .to_string(),
    );
    // Stake: exact plan/effective problems, plus live-account proof.
    for problem in &stake_problems {
        join_push(
            JoinBlockerCategory::Stake,
            "stake.account_not_matching_plan",
            problem.clone(),
        );
    }
    for problem in &delegation_problems {
        join_push(
            JoinBlockerCategory::Stake,
            "stake.delegation_not_matching_plan",
            problem.clone(),
        );
    }
    for problem in &effective_problems {
        join_push(
            JoinBlockerCategory::Stake,
            if effective_unknown {
                "stake.effective_unknown"
            } else {
                "stake.effective_not_consistent"
            },
            problem.clone(),
        );
    }
    join_push(
        JoinBlockerCategory::Stake,
        "stake.live_account_unproven",
        "stake state is a caller-supplied model; no live devnet stake/vote account \
         fetch (owner, layout, balance, delegation, epoch snapshot) bound to the \
         pinned genesis and current epoch exists"
            .to_string(),
    );
    // Live proof: each unsatisfied gate proof kind by name, gate
    // expiry, epoch binding between observer evidence and stake,
    // and live cluster participation evidence.
    for kind in inputs.runtime.unsatisfied_gate_proofs() {
        join_push(
            JoinBlockerCategory::LiveProof,
            proof_blocker_code(kind),
            format!(
                "gate proof {kind} is missing or invalid; no verified {kind} proof \
                 bound to the current epoch and slot window exists"
            ),
        );
    }
    if let Some(record) = inputs.runtime.gate_pass_record() {
        join_push(
            JoinBlockerCategory::LiveProof,
            "live_proof.gate_records_unverified",
            format!(
                "gate proof records for epoch {} at slot {} are complete/fresh as \
                 records only; this gate does not verify the underlying proofs",
                record.epoch, record.slot
            ),
        );
        let furthest_known = inputs
            .runtime
            .metrics()
            .observed_tip_slot
            .unwrap_or(0)
            .max(inputs.runtime.metrics().local_slot.unwrap_or(0));
        if let Some(until) = inputs.runtime.gate_valid_until_slot()
            && furthest_known > until
        {
            join_push(
                JoinBlockerCategory::LiveProof,
                "live_proof.gate_expired",
                format!(
                    "gate proof validity ended at slot {until}, behind furthest \
                     known slot {furthest_known}; expired evidence never supports a join"
                ),
            );
        }
    }
    match inputs.runtime.bootstrap_epoch() {
        Some(epoch) if epoch == inputs.current_epoch => {}
        Some(epoch) => join_push(
            JoinBlockerCategory::LiveProof,
            "live_proof.epoch_binding_unproven",
            format!(
                "observer evidence bootstrap epoch {epoch} != stake current epoch {}; \
                 no proof binds observer, identity, and stake evidence to one epoch",
                inputs.current_epoch
            ),
        ),
        None => join_push(
            JoinBlockerCategory::LiveProof,
            "live_proof.epoch_binding_unproven",
            "no bootstrap epoch recorded; observer/identity/stake epoch binding unknown"
                .to_string(),
        ),
    }
    if !observer.devnet_observer_ready {
        join_push(
            JoinBlockerCategory::LiveProof,
            "live_proof.observer_gate_not_passing",
            format!(
                "devnet observer gate not passing: {}",
                observer.blockers.join("; ")
            ),
        );
    }
    join_push(
        JoinBlockerCategory::LiveProof,
        "live_proof.no_live_cluster_evidence",
        "no live devnet gossip/Turbine/QUIC/repair/vote evidence bound to the \
         planned identity exists, and specifically: UDP egress is unproven \
         (no socket opened, no peer reached), real-cluster replay coverage \
         is unproven (uncovered programs remain uncovered), and BLS \
         consensus is unproven (no BLS12-381 certificate verified, no BLS \
         aggregation); caller-supplied observer evidence is not joining"
            .to_string(),
    );
    join_push(
        JoinBlockerCategory::Participation,
        "participation.canonical_not_implemented",
        "canonical join/vote/leader participation is not implemented in this \
         runtime; join/vote/leader requests always refuse"
            .to_string(),
    );

    let ready = checks.iter().all(|check| check.status == CheckStatus::Pass);
    let blockers = checks
        .iter()
        .filter(|check| check.status != CheckStatus::Pass)
        .map(|check| format!("{}: {}", check.name, check.detail))
        .collect();
    DevnetJoinGateReport {
        devnet_observer_ready: observer.devnet_observer_ready,
        checks,
        observer,
        ready_for_devnet_join_review: ready,
        join_ready: false,
        validator_ready: false,
        joined_cluster: false,
        casts_votes: false,
        blockers,
        join_blockers,
        participation_blockers: VALIDATOR_GATE_BLOCKERS
            .iter()
            .map(|blocker| (*blocker).to_string())
            .collect(),
        label: DEVNET_JOIN_GATE_LABEL,
    }
}
