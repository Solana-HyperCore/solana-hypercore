//! Core regression tests.
use shc_core::key_isolation::*;
use shc_core::small_operator::identity::*;
use shc_core::small_operator::{BudgetInputs, Role, budget};
use shc_core::stake_workflow::*;

const SOL: u64 = 1_000_000_000;
const RESERVE: u64 = 2_282_880;
fn key(n: u8) -> Pubkey {
    [n; 32]
}
fn history() -> StakeHistory {
    (10..=30)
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
fn account(stake_sol: u64) -> StakeAccount {
    let mut a = StakeAccount::new(
        key(1),
        StakeConfig {
            min_delegation_lamports: SOL,
            warmup_cooldown_rate_bps: REFERENCE_WARMUP_COOLDOWN_RATE_BPS,
        },
    )
    .unwrap();
    a.initialize(
        10,
        Authorized {
            staker: key(2),
            withdrawer: key(3),
        },
        Lockup::NONE,
        RESERVE,
        RESERVE + stake_sol * SOL,
    )
    .unwrap();
    a
}

#[test]
fn d4_06_split_reduces_inactive_delegation() {
    let h = history();
    let mut a = account(4);
    a.delegate(10, &key(2), key(9), &h).unwrap();
    a.deactivate(11, &key(2)).unwrap();
    // Fully cooled by epoch 20; split 3 SOL out.
    let mut dest = StakeAccount::new(
        key(7),
        StakeConfig {
            min_delegation_lamports: SOL,
            warmup_cooldown_rate_bps: REFERENCE_WARMUP_COOLDOWN_RATE_BPS,
        },
    )
    .unwrap();
    a.split(20, 0, &key(2), 3 * SOL, &mut dest, RESERVE, &h)
        .unwrap();
    let s = a.status_at(20, 0, &h).unwrap();
    assert!(
        s.delegated_lamports <= SOL,
        "delegation {} exceeds remaining balance-reserve",
        s.delegated_lamports
    );
}

#[test]
fn d4_07_fund_flood_does_not_brick_withdraw() {
    let h = history();
    let mut a = account(4);
    for _ in 0..5_000 {
        a.fund(10, 1).unwrap();
    }
    assert!(a.events_dropped() > 0);
    // Withdraw still works (ring buffer, not bricked).
    a.withdraw(10, 0, &key(3), None, key(8), SOL, &h).unwrap();
}

#[test]
fn d4_35_unbound_signing_refused_by_default() {
    let cfg = GuardConfig {
        max_signatures_per_window: 3,
        window_ms: 1_000,
        max_total_signatures: None,
        audit_capacity: 16,
        allow_unbound_signing: false,
        authorized_validator: None,
    };
    let mut g =
        GuardedSigner::new(InProcessTestSigner::new([7u8; 32], KeyPurpose::Vote), cfg).unwrap();
    assert_eq!(
        g.sign_digest_at(KeyPurpose::Vote, &[1u8; 32], 0),
        Err(SignError::UnboundSigningRefused)
    );
}

#[test]
fn d4_34_bound_validator_must_match() {
    let cfg = GuardConfig {
        max_signatures_per_window: 3,
        window_ms: 1_000,
        max_total_signatures: None,
        audit_capacity: 16,
        allow_unbound_signing: false,
        authorized_validator: None,
    };
    let mut g =
        GuardedSigner::new(InProcessTestSigner::new([7u8; 32], KeyPurpose::Vote), cfg).unwrap();
    let ctx = BoundContext {
        genesis_hash: [3u8; 32],
        validator: [4u8; 32],
        slot: 100,
        expiry_slot: 110,
        nonce: 1,
    };
    assert_eq!(
        g.sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx, 0),
        Err(SignError::InvalidBoundContext)
    );
    let zero_genesis = BoundContext {
        genesis_hash: [0u8; 32],
        validator: g.metadata().public_key,
        ..ctx
    };
    assert_eq!(
        g.sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &zero_genesis, 0),
        Err(SignError::InvalidBoundContext)
    );
}

#[test]
fn d4_60_production_key_set_requires_full_purposes() {
    assert!(validate_production_key_set(&[]).is_err());
}

fn reg(op: u64, bond_id: u64, digest: u8) -> IdentityRegistration {
    IdentityRegistration {
        operator_id: op,
        bond_id,
        bond_units: 10_000,
        work_proof_units: 50,
        work_proof_digest: [digest; 32],
        registered_epoch: 1,
        lock_until_epoch: 10,
    }
}

#[test]
fn d4_39_duplicate_claim_burns_neither_identifier() {
    let params = IdentityCostParams::illustrative();
    // op2 duplicates op1 bond (rejected); op3 uses op2's digest with
    // fresh bond: digest must not have been burned by op2.
    let regs = vec![reg(1, 100, 1), reg(2, 100, 2), reg(3, 300, 2)];
    let out = evaluate_registrations(&params, &regs, 5).unwrap();
    let w = |op: u64| out.iter().find(|e| e.operator_id == op).unwrap().weight;
    assert!(w(1) > 0);
    assert_eq!(w(2), 0);
    assert!(w(3) > 0, "op3 digest burned by duplicate-bond op2");
}

#[test]
fn d4_63_quota_carry_epoch_not_consumed_by_invalid_call() {
    let mut carry = QuotaCarry::new();
    assert_eq!(carry.advance_for_epoch(5, 100, 0, 100), 0);
    assert!(carry.advance_for_epoch(5, 100, 50, 100) > 0);
    assert_eq!(carry.advance_for_epoch(5, 100, 50, 100), 0);
}

#[test]
fn d4_49_zero_cost_budget_inputs_refused() {
    let mut inputs = BudgetInputs::illustrative(1_000);
    inputs.diff_bytes_per_tx = 0;
    assert!(budget(Role::StateDiffRelay, &inputs).is_err());
    let mut inputs = BudgetInputs::illustrative(1_000);
    inputs.state_accounts = 0;
    assert!(budget(Role::FullValidator, &inputs).is_err());
}
