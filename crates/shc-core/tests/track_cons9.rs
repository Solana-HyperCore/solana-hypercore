//! Track vote-account workflow safety
//! hardening in `vote_observe`.
//!
//! Covers the gaps where a *future* or *corrupt* authority could
//! slip past preflight even though today's keys looked separated:
//! pending-voter separation collapse, zero/self authorities in a
//! caller-supplied state snapshot, checked-rotation payload/account
//! ambiguity, and sysvar-position account aliasing. Synthetic keys
//! only; no signatures, keys, funds, or network.

use shc_core::vote_observe::{
    AccountShape, Hash32, PendingVoter, VoteAccountWorkflowState, VoteAdminAction,
    VoteAuthorityRole, VoteWorkflowContext, VoteWorkflowError, VoteWorkflowPolicy,
    VoteWorkflowWarning, validate_vote_admin_transition,
};

const VOTE: u8 = 1;
const NODE: u8 = 2;
const VOTER: u8 = 3;
const WITHDRAWER: u8 = 4;
const NEW_VOTER: u8 = 5;
const NEW_WITHDRAWER: u8 = 6;
const NEW_NODE: u8 = 7;
const RECIPIENT: u8 = 8;
const RENT_SYSVAR: u8 = 50;
const CLOCK_SYSVAR: u8 = 51;

fn key(n: u8) -> Hash32 {
    [n; 32]
}

fn acct(n: u8, signer: bool, writable: bool) -> AccountShape {
    AccountShape {
        key: key(n),
        is_signer: signer,
        is_writable: writable,
    }
}

const RENT: u64 = 2_282_880;
const BALANCE: u64 = RENT + 5_000_000_000;

fn ctx(epoch: u64) -> VoteWorkflowContext {
    VoteWorkflowContext {
        epoch,
        balance_lamports: BALANCE,
        rent_exempt_minimum_lamports: RENT,
    }
}

fn state() -> VoteAccountWorkflowState {
    VoteAccountWorkflowState {
        vote_account: key(VOTE),
        node_identity: key(NODE),
        authorized_voter: key(VOTER),
        pending_voter: None,
        authorized_withdrawer: key(WITHDRAWER),
        commission_percent: 5,
        balance_lamports: BALANCE,
        rent_exempt_minimum_lamports: RENT,
        initialized_epoch: 10,
        last_admin_epoch: 10,
    }
}

/// State with NEW_VOTER pending from epoch 11 (rotated at epoch 10).
fn state_with_pending() -> VoteAccountWorkflowState {
    let mut s = state();
    s.pending_voter = Some(PendingVoter {
        key: key(NEW_VOTER),
        effective_epoch: 11,
    });
    s
}

fn authorize_accounts(signer: u8) -> Vec<AccountShape> {
    vec![
        acct(VOTE, false, true),
        acct(CLOCK_SYSVAR, false, false),
        acct(signer, true, false),
    ]
}

fn checked_withdrawer_action() -> VoteAdminAction {
    VoteAdminAction::Authorize {
        role: VoteAuthorityRole::Withdrawer,
        new_authority: [0u8; 32],
        checked: true,
    }
}

#[test]
fn withdrawer_rotation_onto_pending_voter_collapses_next_epoch() {
    let strict = VoteWorkflowPolicy::strict();
    let s = state_with_pending();
    // New withdrawer = pending voter. Today's voter (VOTER) differs,
    // so a current-keys-only separation check would pass this.
    let mut accounts = authorize_accounts(WITHDRAWER);
    accounts.push(acct(NEW_VOTER, true, false));
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&s),
            key(VOTE),
            &checked_withdrawer_action(),
            &accounts,
            ctx(10),
            &strict,
        ),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));
    // Permissive: allowed, but the next-epoch collapse is warned.
    let transition = validate_vote_admin_transition(
        Some(&s),
        key(VOTE),
        &checked_withdrawer_action(),
        &accounts,
        ctx(10),
        &VoteWorkflowPolicy::permissive(),
    )
    .unwrap();
    assert!(
        transition
            .warnings
            .contains(&VoteWorkflowWarning::VoterEqualsWithdrawer)
    );
    // Rotating to a genuinely separate key still works with a
    // pending voter present.
    let mut accounts = authorize_accounts(WITHDRAWER);
    accounts.push(acct(NEW_WITHDRAWER, true, false));
    let transition = validate_vote_admin_transition(
        Some(&s),
        key(VOTE),
        &checked_withdrawer_action(),
        &accounts,
        ctx(10),
        &strict,
    )
    .unwrap();
    assert_eq!(
        transition.next_state.authorized_withdrawer,
        key(NEW_WITHDRAWER)
    );
    assert_eq!(
        transition.next_state.authorized_voter_at(11),
        key(NEW_VOTER)
    );
}

#[test]
fn voter_rerotation_to_pending_voter_is_noop_not_epoch_delay() {
    let strict = VoteWorkflowPolicy::strict();
    let s = state_with_pending();
    let action = VoteAdminAction::Authorize {
        role: VoteAuthorityRole::Voter,
        new_authority: key(NEW_VOTER),
        checked: false,
    };
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&s),
            key(VOTE),
            &action,
            &authorize_accounts(WITHDRAWER),
            ctx(10),
            &strict,
        ),
        Err(VoteWorkflowError::NoOp(_))
    ));
}

#[test]
fn identity_rotation_onto_pending_voter_warns() {
    let strict = VoteWorkflowPolicy::strict();
    let s = state_with_pending();
    let accounts = vec![
        acct(VOTE, false, true),
        acct(NEW_VOTER, true, false), // new identity == pending voter
        acct(WITHDRAWER, true, false),
    ];
    let transition = validate_vote_admin_transition(
        Some(&s),
        key(VOTE),
        &VoteAdminAction::UpdateValidatorIdentity,
        &accounts,
        ctx(10),
        &strict,
    )
    .unwrap();
    assert!(
        transition
            .warnings
            .contains(&VoteWorkflowWarning::VoterEqualsNodeIdentity)
    );
}

#[test]
fn corrupt_current_state_fails_closed_before_authorization() {
    let strict = VoteWorkflowPolicy::strict();
    let commission = VoteAdminAction::UpdateCommission {
        commission_percent: 6,
    };
    let accounts = vec![acct(VOTE, false, true), acct(WITHDRAWER, true, false)];

    // Zero withdrawer: a zero-key signer account must not "match" it.
    let mut s = state();
    s.authorized_withdrawer = [0u8; 32];
    let zero_signer = [
        acct(VOTE, false, true),
        AccountShape {
            key: [0u8; 32],
            is_signer: true,
            is_writable: false,
        },
    ];
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&s),
            key(VOTE),
            &VoteAdminAction::Withdraw { lamports: 1 },
            &[
                acct(VOTE, false, true),
                acct(RECIPIENT, false, true),
                zero_signer[1],
            ],
            ctx(10),
            &strict,
        ),
        Err(VoteWorkflowError::ZeroKey(_))
    ));

    // Zero / self pending voter, self authority, impossible
    // commission, backwards epoch bookkeeping, under-rent balance.
    let mut s = state();
    s.pending_voter = Some(PendingVoter {
        key: [0u8; 32],
        effective_epoch: 11,
    });
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&s),
            key(VOTE),
            &commission,
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::ZeroKey(_))
    ));
    let mut s = state();
    s.pending_voter = Some(PendingVoter {
        key: key(VOTE),
        effective_epoch: 11,
    });
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&s),
            key(VOTE),
            &commission,
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::KeyReuse(_))
    ));
    let mut s = state();
    s.authorized_voter = key(VOTE);
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&s),
            key(VOTE),
            &commission,
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::KeyReuse(_))
    ));
    let mut s = state();
    s.commission_percent = 101;
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&s),
            key(VOTE),
            &commission,
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::CommissionTooHigh { .. })
    ));
    let mut s = state();
    s.last_admin_epoch = 9; // before initialized_epoch 10
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&s),
            key(VOTE),
            &commission,
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::EpochRegression { .. })
    ));
    let mut s = state();
    s.balance_lamports = RENT - 1;
    let poor_ctx = VoteWorkflowContext {
        balance_lamports: RENT - 1,
        ..ctx(10)
    };
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&s),
            key(VOTE),
            &commission,
            &accounts,
            poor_ctx,
            &strict
        ),
        Err(VoteWorkflowError::BelowRentExemptFloor { .. })
    ));
    // Context epoch before initialization also fails closed even if
    // last_admin_epoch was (corruptly) not ahead of it.
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state()),
            key(VOTE),
            &commission,
            &accounts,
            ctx(9),
            &strict
        ),
        Err(VoteWorkflowError::EpochRegression { .. })
    ));

    // But a merely *collapsed* (policy-bad, structurally real) state
    // can still rotate away from the collapse under strict policy:
    // structural validation must not strand the operator.
    let mut s = state();
    s.authorized_withdrawer = key(VOTER);
    let mut accounts = authorize_accounts(VOTER);
    accounts.push(acct(NEW_WITHDRAWER, true, false));
    let transition = validate_vote_admin_transition(
        Some(&s),
        key(VOTE),
        &checked_withdrawer_action(),
        &accounts,
        ctx(10),
        &strict,
    )
    .unwrap();
    assert_eq!(
        transition.next_state.authorized_withdrawer,
        key(NEW_WITHDRAWER)
    );
}

#[test]
fn checked_authorize_payload_key_mismatch_fails_closed() {
    let strict = VoteWorkflowPolicy::strict();
    let s = state();
    // Payload names NEW_WITHDRAWER, signing account is a different
    // key: ambiguous which key the operator intended.
    let action = VoteAdminAction::Authorize {
        role: VoteAuthorityRole::Withdrawer,
        new_authority: key(NEW_WITHDRAWER),
        checked: true,
    };
    let mut accounts = authorize_accounts(WITHDRAWER);
    accounts.push(acct(NEW_NODE, true, false));
    assert!(matches!(
        validate_vote_admin_transition(Some(&s), key(VOTE), &action, &accounts, ctx(10), &strict),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));
}

#[test]
fn sysvar_position_aliasing_and_signer_flags_rejected() {
    let strict = VoteWorkflowPolicy::strict();
    let init = VoteAdminAction::InitializeAccount {
        node_identity: key(NODE),
        authorized_voter: key(VOTER),
        authorized_withdrawer: key(WITHDRAWER),
        commission_percent: 5,
    };
    let good = vec![
        acct(VOTE, false, true),
        acct(RENT_SYSVAR, false, false),
        acct(CLOCK_SYSVAR, false, false),
        acct(NODE, true, false),
    ];
    assert!(
        validate_vote_admin_transition(None, key(VOTE), &init, &good, ctx(10), &strict).is_ok()
    );
    // Rent position aliases the vote account; clock position is a
    // signer; rent == clock (same key twice).
    for bad in [
        vec![
            acct(VOTE, false, true),
            acct(VOTE, false, true),
            acct(CLOCK_SYSVAR, false, false),
            acct(NODE, true, false),
        ],
        vec![
            acct(VOTE, false, true),
            acct(RENT_SYSVAR, false, false),
            acct(CLOCK_SYSVAR, true, false),
            acct(NODE, true, false),
        ],
        vec![
            acct(VOTE, false, true),
            acct(RENT_SYSVAR, false, false),
            acct(RENT_SYSVAR, false, false),
            acct(NODE, true, false),
        ],
        vec![
            acct(VOTE, false, true),
            acct(WITHDRAWER, false, false),
            acct(CLOCK_SYSVAR, false, false),
            acct(NODE, true, false),
        ],
    ] {
        assert!(
            validate_vote_admin_transition(None, key(VOTE), &init, &bad, ctx(10), &strict).is_err(),
            "aliased initialize accounts must reject: {bad:?}"
        );
    }

    // Authorize clock position aliasing the signer or vote account.
    let s = state();
    let action = VoteAdminAction::Authorize {
        role: VoteAuthorityRole::Voter,
        new_authority: key(NEW_VOTER),
        checked: false,
    };
    for clock in [VOTE, WITHDRAWER, NEW_VOTER] {
        let accounts = vec![
            acct(VOTE, false, true),
            acct(clock, false, false),
            acct(WITHDRAWER, true, false),
        ];
        assert!(
            validate_vote_admin_transition(
                Some(&s),
                key(VOTE),
                &action,
                &accounts,
                ctx(10),
                &strict
            )
            .is_err(),
            "clock alias {clock} must reject"
        );
    }
}

#[test]
fn audit_safety_pending_voter_hard_checks_and_deduped_warnings() {
    let strict = VoteWorkflowPolicy::strict();

    let mut s = state_with_pending();
    s.pending_voter = Some(PendingVoter {
        key: [0u8; 32],
        effective_epoch: 11,
    });
    assert!(matches!(
        s.audit_safety(&strict, 10),
        Err(VoteWorkflowError::ZeroKey(_))
    ));

    let mut s = state_with_pending();
    s.pending_voter = Some(PendingVoter {
        key: key(VOTE),
        effective_epoch: 11,
    });
    assert!(matches!(
        s.audit_safety(&strict, 10),
        Err(VoteWorkflowError::KeyReuse(_))
    ));

    // Pending voter == node identity is surfaced.
    let mut s = state_with_pending();
    s.pending_voter = Some(PendingVoter {
        key: key(NODE),
        effective_epoch: 11,
    });
    let warnings = s.audit_safety(&strict, 10).unwrap();
    assert!(warnings.contains(&VoteWorkflowWarning::VoterEqualsNodeIdentity));

    // Current and pending voter both equal the withdrawer: one
    // distinct VoterEqualsWithdrawer warning, not two.
    let mut s = state();
    s.authorized_withdrawer = key(VOTER);
    s.pending_voter = Some(PendingVoter {
        key: key(VOTER),
        effective_epoch: 11,
    });
    let warnings = s.audit_safety(&strict, 10).unwrap();
    assert_eq!(
        warnings
            .iter()
            .filter(|w| **w == VoteWorkflowWarning::VoterEqualsWithdrawer)
            .count(),
        1
    );
}
