#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Devnet stake-account lifecycle tests.
//!
//! The module under test is not wired into `lib.rs` yet (that file is
//! owned elsewhere), so it is included by path, mirroring
//! `devnet_identity.rs`. Nothing here generates or stores keys,
//! touches funds, or contacts a cluster: pubkeys are dummy patterns
//! and all cluster facts (reserve, minimum delegation, stake
//! history) are synthetic evidence values.

// Public API surface is exercised selectively here; dead-code
// warnings would disappear once wired as a public module in lib.rs.
#[allow(dead_code)]
#[path = "../src/stake_workflow.rs"]
mod stake_workflow;

use stake_workflow::*;

const SOL: u64 = 1_000_000_000;
/// Stake-account rent-exempt reserve used as synthetic evidence
/// (200-byte account at the reference rent rate).
const RESERVE: u64 = 2_282_880;

fn key(n: u8) -> Pubkey {
    [n; 32]
}

fn config() -> StakeConfig {
    StakeConfig {
        min_delegation_lamports: SOL,
        warmup_cooldown_rate_bps: REFERENCE_WARMUP_COOLDOWN_RATE_BPS,
    }
}

/// Initialized account: stake=1, staker=2, withdrawer=3, funded with
/// reserve + `stake_sol` SOL at epoch 10.
fn account(stake_sol: u64) -> StakeAccount {
    account_with_lockup(stake_sol, Lockup::NONE)
}

fn account_with_lockup(stake_sol: u64, lockup: Lockup) -> StakeAccount {
    let mut a = StakeAccount::new(key(1), config()).unwrap();
    a.initialize(
        10,
        Authorized {
            staker: key(2),
            withdrawer: key(3),
        },
        lockup,
        RESERVE,
        RESERVE + stake_sol * SOL,
    )
    .unwrap();
    a
}

/// Cluster so large relative to this account that warmup/cooldown
/// completes in a single epoch step.
fn roomy_history(from: u64, to: u64) -> StakeHistory {
    (from..=to)
        .map(|e| {
            (
                e,
                ClusterStakeHistory {
                    effective_lamports: 400_000_000 * SOL,
                    activating_lamports: 4 * SOL,
                    deactivating_lamports: 4 * SOL,
                },
            )
        })
        .collect()
}

/// Cluster where effective == activating == deactivating, so the
/// 25% rate moves exactly 25% of the remaining ramp each epoch.
fn quarter_history(from: u64, to: u64) -> StakeHistory {
    (from..=to)
        .map(|e| {
            (
                e,
                ClusterStakeHistory {
                    effective_lamports: 100 * SOL,
                    activating_lamports: 100 * SOL,
                    deactivating_lamports: 100 * SOL,
                },
            )
        })
        .collect()
}

#[test]
fn partial_warmup_moves_quarter_of_remaining_each_epoch() {
    let mut a = account(4);
    let history = quarter_history(10, 30);
    a.delegate(10, &key(2), key(9), &history).unwrap();
    // Epoch 10: delegated, nothing effective.
    let s = a.status_at(10, 0, &history).unwrap();
    assert_eq!(s.phase, Phase::Activating);
    assert_eq!(s.activation.effective_lamports, 0);
    // 11: 25% of 4 SOL. 12: +25% of remaining 3. 13: +25% of 2.25.
    assert_eq!(
        a.status_at(11, 0, &history)
            .unwrap()
            .activation
            .effective_lamports,
        SOL
    );
    assert_eq!(
        a.status_at(12, 0, &history)
            .unwrap()
            .activation
            .effective_lamports,
        SOL + 750_000_000
    );
    let s = a.status_at(13, 0, &history).unwrap();
    assert_eq!(s.activation.effective_lamports, 2_312_500_000);
    assert_eq!(s.activation.activating_lamports, 4 * SOL - 2_312_500_000);
    assert_eq!(s.phase, Phase::Activating);
    // Nothing withdrawable while any of it is effective/activating.
    assert_eq!(s.withdrawable_lamports, 0);
}

#[test]
fn partial_cooldown_releases_withdrawable_gradually() {
    let mut a = account(4);
    // Warmup step into epoch 11 reads epoch-10 history (roomy: full
    // activation); cooldown step into epoch 12 reads epoch-11
    // history (quarter: slow cooldown).
    let mut history = roomy_history(10, 10);
    history.extend(quarter_history(11, 30));
    a.delegate(10, &key(2), key(9), &history).unwrap();
    assert_eq!(a.status_at(11, 0, &history).unwrap().phase, Phase::Active);
    a.deactivate(11, &key(2)).unwrap();
    // Deactivation epoch: still fully effective.
    let s = a.status_at(11, 0, &history).unwrap();
    assert_eq!(s.activation.effective_lamports, 4 * SOL);
    // 12: 25% cooled -> 3 SOL effective, 1 SOL withdrawable.
    let s = a.status_at(12, 0, &history).unwrap();
    assert_eq!(s.phase, Phase::Deactivating);
    assert_eq!(s.activation.effective_lamports, 3 * SOL);
    assert_eq!(s.activation.deactivating_lamports, 3 * SOL);
    assert_eq!(s.activation.inactive_lamports, SOL);
    assert_eq!(s.withdrawable_lamports, SOL);
    // Withdraw the cooled part mid-cooldown; the rest stays locked.
    a.withdraw(12, 0, &key(3), None, key(7), SOL, &history)
        .unwrap();
    assert_eq!(a.balance_lamports(), RESERVE + 3 * SOL);
    assert!(matches!(
        a.withdraw(12, 0, &key(3), None, key(7), 1, &history),
        Err(StakeError::InsufficientWithdrawable { .. })
    ));
    // 13: another 25% of remaining 3 SOL cools.
    let s = a.status_at(13, 0, &history).unwrap();
    assert_eq!(s.activation.effective_lamports, 2_250_000_000);
}

#[test]
fn activation_partition_invariant_holds_across_epochs() {
    let mut a = account(4);
    let history = quarter_history(10, 140);
    a.delegate(10, &key(2), key(9), &history).unwrap();
    a.deactivate(20, &key(2)).unwrap();
    for epoch in 10..=140 {
        let s = a.status_at(epoch, 0, &history).unwrap();
        let act = s.activation;
        assert_eq!(
            act.effective_lamports + act.activating_lamports + act.inactive_lamports,
            4 * SOL,
            "partition broken at epoch {epoch}"
        );
        assert!(act.deactivating_lamports <= act.effective_lamports);
    }
    // Eventually fully inactive despite asymptotic ramp (dust rule).
    let s = a.status_at(140, 0, &history).unwrap();
    assert_eq!(s.phase, Phase::Inactive);
    assert_eq!(s.activation.inactive_lamports, 4 * SOL);
}

#[test]
fn missing_history_fails_closed_not_instant_activation() {
    let mut a = account(4);
    let empty = StakeHistory::new();
    a.delegate(10, &key(2), key(9), &empty).unwrap();
    assert_eq!(
        a.status_at(11, 0, &empty),
        Err(StakeError::UnknownStakeHistory { epoch: 10 })
    );
    // Activation epoch itself needs no history.
    assert!(a.status_at(10, 0, &empty).is_ok());
}

#[test]
fn zero_cluster_effective_stalls_ramp_and_no_queue_completes_it() {
    let mut a = account(4);
    let stalled: StakeHistory = (10..=20)
        .map(|e| {
            (
                e,
                ClusterStakeHistory {
                    effective_lamports: 0,
                    activating_lamports: 100 * SOL,
                    deactivating_lamports: 0,
                },
            )
        })
        .collect();
    a.delegate(10, &key(2), key(9), &stalled).unwrap();
    let s = a.status_at(15, 0, &stalled).unwrap();
    assert_eq!(s.activation.effective_lamports, 0);
    assert_eq!(s.phase, Phase::Activating);

    let mut b = account(4);
    let no_queue: StakeHistory = (10..=20)
        .map(|e| {
            (
                e,
                ClusterStakeHistory {
                    effective_lamports: 100 * SOL,
                    activating_lamports: 0,
                    deactivating_lamports: 0,
                },
            )
        })
        .collect();
    b.delegate(10, &key(2), key(9), &no_queue).unwrap();
    assert_eq!(b.status_at(11, 0, &no_queue).unwrap().phase, Phase::Active);
}

#[test]
fn delegate_guards_minimum_authority_and_double_delegation() {
    let history = roomy_history(10, 30);
    // Below minimum delegation (0 SOL above reserve).
    let mut poor = account(0);
    assert!(matches!(
        poor.delegate(10, &key(2), key(9), &history),
        Err(StakeError::BelowMinimumDelegation { .. })
    ));
    let mut a = account(4);
    // Withdrawer cannot delegate; only the staker can.
    assert_eq!(
        a.delegate(10, &key(3), key(9), &history),
        Err(StakeError::Unauthorized {
            role: AuthorityRole::Staker
        })
    );
    // Zero vote pubkey and self-delegation refused.
    assert!(matches!(
        a.delegate(10, &key(2), ZERO_PUBKEY, &history),
        Err(StakeError::ZeroPubkey(_))
    ));
    assert!(matches!(
        a.delegate(10, &key(2), key(1), &history),
        Err(StakeError::InvalidConfig(_))
    ));
    a.delegate(10, &key(2), key(9), &history).unwrap();
    // Second delegation over a live one refused; double deactivate too.
    assert!(matches!(
        a.delegate(11, &key(2), key(8), &history),
        Err(StakeError::WrongPhase { .. })
    ));
    a.deactivate(11, &key(2)).unwrap();
    assert!(matches!(
        a.deactivate(11, &key(2)),
        Err(StakeError::WrongPhase { .. })
    ));
    // Staker cannot withdraw; only the withdrawer can.
    assert_eq!(
        a.withdraw(12, 0, &key(2), None, key(7), SOL, &history),
        Err(StakeError::Unauthorized {
            role: AuthorityRole::Withdrawer
        })
    );
}

#[test]
fn redelegate_after_full_cooldown_to_new_vote_account() {
    let mut a = account(4);
    let history = roomy_history(10, 30);
    a.delegate(10, &key(2), key(9), &history).unwrap();
    a.deactivate(11, &key(2)).unwrap();
    assert_eq!(a.status_at(12, 0, &history).unwrap().phase, Phase::Inactive);
    let d = a.delegate(12, &key(2), key(8), &history).unwrap();
    assert_eq!(d.voter_pubkey, key(8));
    assert_eq!(d.activation_epoch, 12);
    assert_eq!(d.deactivation_epoch, NO_DEACTIVATION_EPOCH);
    assert_eq!(a.status_at(13, 0, &history).unwrap().phase, Phase::Active);
}

#[test]
fn excess_balance_withdrawable_while_active_and_reserve_not_stranded() {
    let mut a = account(4);
    let history = roomy_history(10, 30);
    a.delegate(10, &key(2), key(9), &history).unwrap();
    // Plain transfer in does not auto-delegate.
    a.fund(11, SOL).unwrap();
    let s = a.status_at(11, 0, &history).unwrap();
    assert_eq!(s.phase, Phase::Active);
    assert_eq!(s.delegated_lamports, 4 * SOL);
    assert_eq!(s.withdrawable_lamports, SOL);
    a.withdraw(11, 0, &key(3), None, key(7), SOL, &history)
        .unwrap();
    assert_eq!(a.balance_lamports(), RESERVE + 4 * SOL);

    // Inactive account: partial withdrawal may not strand the
    // account below its reserve; only a full close releases it.
    let mut b = account(4);
    let almost_all = RESERVE + 4 * SOL - 1;
    assert!(matches!(
        b.withdraw(10, 0, &key(3), None, key(7), almost_all, &history),
        Err(StakeError::InsufficientWithdrawable { .. })
    ));
    let phase = b
        .withdraw(10, 0, &key(3), None, key(7), RESERVE + 4 * SOL, &history)
        .unwrap();
    assert_eq!(phase, Phase::Closed);
    // Closed is terminal.
    assert!(matches!(
        b.fund(11, SOL),
        Err(StakeError::WrongPhase { .. })
    ));
    assert!(b.next_actions(11, 0, &history).unwrap().is_empty());
}

#[test]
fn lockup_blocks_withdrawal_until_expiry_or_custodian() {
    let lockup = Lockup {
        unix_timestamp: 2_000_000_000,
        epoch: 20,
        custodian: Some(key(5)),
    };
    let history = roomy_history(10, 30);
    let mut a = account_with_lockup(4, lockup);
    // Both bounds unmet at epoch 10 / ts 1_700_000_000.
    assert!(matches!(
        a.withdraw(10, 1_700_000_000, &key(3), None, key(7), SOL, &history),
        Err(StakeError::LockupInForce { .. })
    ));
    // Epoch bound met but timestamp bound still locks (either-bound rule).
    assert!(matches!(
        a.withdraw(20, 1_700_000_000, &key(3), None, key(7), SOL, &history),
        Err(StakeError::LockupInForce { .. })
    ));
    // Wrong custodian does not bypass; right custodian does.
    assert!(matches!(
        a.withdraw(10, 0, &key(3), Some(&key(6)), key(7), SOL, &history),
        Err(StakeError::LockupInForce { .. })
    ));
    a.withdraw(10, 0, &key(3), Some(&key(5)), key(7), SOL, &history)
        .unwrap();
    // After both bounds pass, no custodian needed.
    a.withdraw(20, 2_000_000_000, &key(3), None, key(7), SOL, &history)
        .unwrap();

    // In-force lockup cannot be shortened by the withdrawer alone.
    let mut b = account_with_lockup(4, lockup);
    assert!(matches!(
        b.set_lockup(10, 0, &key(3), None, Lockup::NONE),
        Err(StakeError::LockupInForce { .. })
    ));
    b.set_lockup(10, 0, &key(3), Some(&key(5)), Lockup::NONE)
        .unwrap();
    assert_eq!(b.lockup(), Lockup::NONE);
}

#[test]
fn authority_rotation_asymmetry() {
    let mut a = account(4);
    // Staker can rotate the staker; withdrawer can too.
    a.authorize(10, &key(2), AuthorityRole::Staker, key(12))
        .unwrap();
    a.authorize(10, &key(3), AuthorityRole::Staker, key(2))
        .unwrap();
    // Staker cannot rotate the withdrawer (cold key controls itself).
    assert_eq!(
        a.authorize(10, &key(2), AuthorityRole::Withdrawer, key(13)),
        Err(StakeError::Unauthorized {
            role: AuthorityRole::Withdrawer
        })
    );
    a.authorize(10, &key(3), AuthorityRole::Withdrawer, key(13))
        .unwrap();
    assert_eq!(a.authorized().unwrap().withdrawer, key(13));
    // Stranger can rotate nothing; zero authority refused.
    assert!(
        a.authorize(10, &key(99), AuthorityRole::Staker, key(14))
            .is_err()
    );
    assert!(matches!(
        a.authorize(10, &key(13), AuthorityRole::Withdrawer, ZERO_PUBKEY),
        Err(StakeError::ZeroPubkey(_))
    ));
}

#[test]
fn split_inactive_balance_into_fresh_account() {
    let history = roomy_history(10, 30);
    let mut a = account(10);
    let mut dest = StakeAccount::new(key(21), config()).unwrap();
    // Split 4 SOL (incl. its own reserve) before delegating either.
    a.split(
        10,
        0,
        &key(2),
        RESERVE + 4 * SOL,
        &mut dest,
        RESERVE,
        &history,
    )
    .unwrap();
    assert_eq!(a.balance_lamports(), 6 * SOL);
    assert_eq!(dest.balance_lamports(), RESERVE + 4 * SOL);
    assert_eq!(dest.authorized(), a.authorized());
    dest.delegate(10, &key(2), key(9), &history).unwrap();
    assert_eq!(
        dest.status_at(11, 0, &history).unwrap().phase,
        Phase::Active
    );

    // Cannot split effective stake, nor into a non-fresh account.
    let mut fresh = StakeAccount::new(key(22), config()).unwrap();
    assert!(matches!(
        dest.split(11, 0, &key(2), SOL, &mut fresh, RESERVE, &history),
        Err(StakeError::InsufficientWithdrawable { .. })
    ));
    assert!(matches!(
        a.split(11, 0, &key(2), SOL, &mut dest, RESERVE, &history),
        Err(StakeError::IncompatibleMerge(_))
    ));
}

#[test]
fn merge_compatible_accounts_and_refuse_incompatible() {
    let history = roomy_history(10, 30);
    // Both delegated to the same vote account in the same epoch.
    let mut a = account(4);
    let mut b = StakeAccount::new(key(21), config()).unwrap();
    b.initialize(
        10,
        Authorized {
            staker: key(2),
            withdrawer: key(3),
        },
        Lockup::NONE,
        RESERVE,
        RESERVE + 2 * SOL,
    )
    .unwrap();
    a.delegate(10, &key(2), key(9), &history).unwrap();
    b.delegate(10, &key(2), key(9), &history).unwrap();
    a.merge(11, 0, &key(2), &mut b, &history).unwrap();
    assert_eq!(a.delegation().unwrap().stake_lamports, 6 * SOL);
    assert_eq!(a.balance_lamports(), 2 * RESERVE + 6 * SOL);
    assert_eq!(b.status_at(11, 0, &history).unwrap().phase, Phase::Closed);
    assert_eq!(a.status_at(11, 0, &history).unwrap().phase, Phase::Active);

    // Different vote accounts: refused, nothing moves.
    let mut c = account(4);
    let mut d = StakeAccount::new(key(23), config()).unwrap();
    d.initialize(
        10,
        Authorized {
            staker: key(2),
            withdrawer: key(3),
        },
        Lockup::NONE,
        RESERVE,
        RESERVE + 2 * SOL,
    )
    .unwrap();
    c.delegate(10, &key(2), key(9), &history).unwrap();
    d.delegate(10, &key(2), key(8), &history).unwrap();
    assert!(matches!(
        c.merge(11, 0, &key(2), &mut d, &history),
        Err(StakeError::IncompatibleMerge(_))
    ));
    assert_eq!(c.balance_lamports(), RESERVE + 4 * SOL);
    assert_eq!(d.balance_lamports(), RESERVE + 2 * SOL);
}

#[test]
fn rewards_join_delegation_and_require_one() {
    let history = roomy_history(10, 30);
    let mut a = account(4);
    assert!(matches!(
        a.credit_rewards(10, &key(3), SOL / 10),
        Err(StakeError::WrongPhase { .. })
    ));
    a.delegate(10, &key(2), key(9), &history).unwrap();
    a.credit_rewards(11, &key(3), SOL / 10).unwrap();
    assert_eq!(a.delegation().unwrap().stake_lamports, 4 * SOL + SOL / 10);
    assert_eq!(a.balance_lamports(), RESERVE + 4 * SOL + SOL / 10);
    let s = a.status_at(11, 0, &history).unwrap();
    // Rewards effective only from next epoch, not retroactively.
    assert_eq!(s.activation.effective_lamports, 4 * SOL);
    assert_eq!(
        a.status_at(12, 0, &history)
            .unwrap()
            .activation
            .effective_lamports,
        4 * SOL + SOL / 10
    );
}

#[test]
fn epoch_regression_and_bad_config_rejected() {
    let history = roomy_history(10, 30);
    let mut a = account(4);
    a.delegate(12, &key(2), key(9), &history).unwrap();
    assert_eq!(
        a.deactivate(11, &key(2)),
        Err(StakeError::EpochRegression {
            last_epoch: 12,
            epoch: 11
        })
    );
    assert!(
        StakeAccount::new(
            key(1),
            StakeConfig {
                min_delegation_lamports: 0,
                warmup_cooldown_rate_bps: 2_500
            }
        )
        .is_err()
    );
    assert!(
        StakeAccount::new(
            key(1),
            StakeConfig {
                min_delegation_lamports: SOL,
                warmup_cooldown_rate_bps: 0
            }
        )
        .is_err()
    );
    assert!(StakeAccount::new(ZERO_PUBKEY, config()).is_err());
    // Absurd ramp span is bad evidence, not an infinite loop.
    assert!(matches!(
        a.status_at(12 + MAX_RAMP_EPOCHS + 1, 0, &history),
        Err(StakeError::RampSpanTooLarge { .. })
    ));
}

#[test]
fn next_actions_and_event_log_track_lifecycle() {
    let history = roomy_history(10, 30);
    let mut a = StakeAccount::new(key(1), config()).unwrap();
    assert_eq!(
        a.next_actions(10, 0, &history).unwrap(),
        vec![NextAction::Initialize]
    );
    a.initialize(
        10,
        Authorized {
            staker: key(2),
            withdrawer: key(3),
        },
        Lockup::NONE,
        RESERVE,
        RESERVE + 4 * SOL,
    )
    .unwrap();
    let actions = a.next_actions(10, 0, &history).unwrap();
    assert!(actions.contains(&NextAction::Delegate));
    assert!(actions.contains(&NextAction::Close));
    a.delegate(10, &key(2), key(9), &history).unwrap();
    let actions = a.next_actions(11, 0, &history).unwrap();
    assert!(actions.contains(&NextAction::Deactivate));
    assert!(!actions.contains(&NextAction::Delegate));
    a.deactivate(11, &key(2)).unwrap();
    let actions = a.next_actions(11, 0, &history).unwrap();
    assert!(!actions.contains(&NextAction::Deactivate));

    let kinds: Vec<StakeEventKind> = a.events().iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            StakeEventKind::Initialized,
            StakeEventKind::Delegated,
            StakeEventKind::DeactivationRequested,
        ]
    );
    assert_eq!(a.events()[1].counterparty, Some(key(9)));
    assert_eq!(a.events()[1].amount_lamports, 4 * SOL);
}
