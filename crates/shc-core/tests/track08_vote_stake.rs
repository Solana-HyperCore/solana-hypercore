//! Vote-account admin workflow + stake delegation
//! preflight validation. All keys are synthetic `[n; 32]` patterns;
//! no real keys, no signatures, no network.

use shc_core::stake_workflow::{
    AuthorityRole, Authorized, ClusterStakeHistory, DelegationPreflightFinding,
    DelegationPreflightPolicy, DelegationTargetSnapshot, Lockup, Phase, Pubkey, StakeAccount,
    StakeAuthorityFinding, StakeConfig, StakeError, StakeHistory, StakeRotationError,
    StakeRotationWarning, audit_stake_withdraw_authority, validate_delegation_preflight,
    validate_stake_authority_rotation,
};
use shc_core::vote_observe::{
    AccountShape, Hash32, VoteAdminAction, VoteAuthorityRole, VoteObserveError,
    VoteWorkflowContext, VoteWorkflowError, VoteWorkflowPolicy, VoteWorkflowWarning,
    parse_vote_admin_instruction_data, validate_vote_admin_transition,
};

// Vote-account keys.
const VOTE: u8 = 1;
const NODE: u8 = 2;
const VOTER: u8 = 3;
const WITHDRAWER: u8 = 4;
const NEW_VOTER: u8 = 5;
const NEW_WITHDRAWER: u8 = 6;
const NEW_NODE: u8 = 7;
const RECIPIENT: u8 = 8;
const STRANGER: u8 = 9;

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

fn init_action(commission: u8) -> VoteAdminAction {
    VoteAdminAction::InitializeAccount {
        node_identity: key(NODE),
        authorized_voter: key(VOTER),
        authorized_withdrawer: key(WITHDRAWER),
        commission_percent: commission,
    }
}

fn init_accounts() -> Vec<AccountShape> {
    vec![
        acct(VOTE, false, true),
        acct(50, false, false), // rent sysvar placeholder
        acct(51, false, false), // clock sysvar placeholder
        acct(NODE, true, false),
    ]
}

fn initialized(policy: &VoteWorkflowPolicy) -> shc_core::vote_observe::VoteAccountWorkflowState {
    validate_vote_admin_transition(
        None,
        key(VOTE),
        &init_action(5),
        &init_accounts(),
        ctx(10),
        policy,
    )
    .unwrap()
    .next_state
}

fn encode(discriminant: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = discriminant.to_le_bytes().to_vec();
    data.extend_from_slice(payload);
    data
}

// ---------------------------------------------------------------------
// Admin instruction parsing
// ---------------------------------------------------------------------

#[test]
fn parse_admin_instructions_exact_shapes() {
    // InitializeAccount: 3 pubkeys + commission.
    let mut payload = Vec::new();
    payload.extend_from_slice(&key(NODE));
    payload.extend_from_slice(&key(VOTER));
    payload.extend_from_slice(&key(WITHDRAWER));
    payload.push(5);
    assert_eq!(
        parse_vote_admin_instruction_data(&encode(0, &payload)).unwrap(),
        Some(init_action(5))
    );

    // Authorize withdrawer (nested type 1).
    let mut payload = key(NEW_WITHDRAWER).to_vec();
    payload.extend_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        parse_vote_admin_instruction_data(&encode(1, &payload)).unwrap(),
        Some(VoteAdminAction::Authorize {
            role: VoteAuthorityRole::Withdrawer,
            new_authority: key(NEW_WITHDRAWER),
            checked: false,
        })
    );

    // Withdraw, UpdateCommission, UpdateValidatorIdentity, checked.
    assert_eq!(
        parse_vote_admin_instruction_data(&encode(3, &123u64.to_le_bytes())).unwrap(),
        Some(VoteAdminAction::Withdraw { lamports: 123 })
    );
    assert_eq!(
        parse_vote_admin_instruction_data(&encode(5, &[7])).unwrap(),
        Some(VoteAdminAction::UpdateCommission {
            commission_percent: 7
        })
    );
    assert_eq!(
        parse_vote_admin_instruction_data(&encode(4, &[])).unwrap(),
        Some(VoteAdminAction::UpdateValidatorIdentity)
    );
    let checked = parse_vote_admin_instruction_data(&encode(7, &0u32.to_le_bytes()))
        .unwrap()
        .unwrap();
    assert!(matches!(
        checked,
        VoteAdminAction::Authorize {
            role: VoteAuthorityRole::Voter,
            checked: true,
            ..
        }
    ));

    // Simple vote kinds are not admin actions.
    assert_eq!(
        parse_vote_admin_instruction_data(&encode(2, &[])).unwrap(),
        None
    );
}

#[test]
fn parse_admin_rejects_bad_shapes() {
    // Commission above 100, at init and at update.
    assert_eq!(
        parse_vote_admin_instruction_data(&encode(5, &[101])),
        Err(VoteWorkflowError::CommissionTooHigh {
            commission_percent: 101
        })
    );
    // Nested authority type outside 0..=1.
    let mut payload = key(NEW_VOTER).to_vec();
    payload.extend_from_slice(&2u32.to_le_bytes());
    assert_eq!(
        parse_vote_admin_instruction_data(&encode(1, &payload)),
        Err(VoteWorkflowError::InvalidAuthorityType(2))
    );
    // Trailing bytes and truncation.
    assert!(matches!(
        parse_vote_admin_instruction_data(&encode(5, &[5, 0])),
        Err(VoteWorkflowError::Parse(
            VoteObserveError::NonCanonicalTower(_)
        ))
    ));
    assert!(matches!(
        parse_vote_admin_instruction_data(&encode(3, &[1, 2, 3])),
        Err(VoteWorkflowError::Parse(VoteObserveError::Truncated { .. }))
    ));
    // Discriminant 16 (InitializeAccountV2) stays unknown here.
    assert!(matches!(
        parse_vote_admin_instruction_data(&encode(16, &[])),
        Err(VoteWorkflowError::Parse(
            VoteObserveError::UnknownDiscriminant(16)
        ))
    ));
    // Oversized / non-UTF8 seed.
    let mut payload = 0u32.to_le_bytes().to_vec();
    payload.extend_from_slice(&key(STRANGER));
    payload.extend_from_slice(&33u64.to_le_bytes());
    payload.extend_from_slice(&[b'a'; 33]);
    payload.extend_from_slice(&key(NEW_VOTER));
    assert!(matches!(
        parse_vote_admin_instruction_data(&encode(10, &payload)),
        Err(VoteWorkflowError::SeedTooLong { len: 33, max: 32 })
    ));
    let mut payload = 0u32.to_le_bytes().to_vec();
    payload.extend_from_slice(&key(STRANGER));
    payload.extend_from_slice(&1u64.to_le_bytes());
    payload.push(0xff);
    payload.extend_from_slice(&key(NEW_VOTER));
    assert_eq!(
        parse_vote_admin_instruction_data(&encode(10, &payload)),
        Err(VoteWorkflowError::SeedNotUtf8)
    );
}

// ---------------------------------------------------------------------
// Vote-account workflow transitions
// ---------------------------------------------------------------------

#[test]
fn initialize_strict_happy_and_guards() {
    let strict = VoteWorkflowPolicy::strict();
    let state = initialized(&strict);
    assert_eq!(state.commission_percent, 5);
    assert_eq!(state.withdrawable_lamports(), BALANCE - RENT);
    assert_eq!(state.authorized_voter_at(10), key(VOTER));

    // Re-initialize is rejected.
    assert_eq!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &init_action(5),
            &init_accounts(),
            ctx(11),
            &strict,
        ),
        Err(VoteWorkflowError::AlreadyInitialized)
    );
    // Node identity must sign, and must be the payload identity.
    let mut accounts = init_accounts();
    accounts[3].is_signer = false;
    assert!(matches!(
        validate_vote_admin_transition(
            None,
            key(VOTE),
            &init_action(5),
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::MissingSigner(_))
    ));
    let mut accounts = init_accounts();
    accounts[3] = acct(STRANGER, true, false);
    assert!(matches!(
        validate_vote_admin_transition(
            None,
            key(VOTE),
            &init_action(5),
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::Unauthorized { .. })
    ));
    // Balance below rent floor.
    let poor = VoteWorkflowContext {
        balance_lamports: RENT - 1,
        ..ctx(10)
    };
    assert!(matches!(
        validate_vote_admin_transition(
            None,
            key(VOTE),
            &init_action(5),
            &init_accounts(),
            poor,
            &strict
        ),
        Err(VoteWorkflowError::BelowRentExemptFloor { .. })
    ));
    // Commission 100 / above strict ceiling.
    assert!(matches!(
        validate_vote_admin_transition(
            None,
            key(VOTE),
            &init_action(100),
            &init_accounts(),
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));
    assert!(matches!(
        validate_vote_admin_transition(
            None,
            key(VOTE),
            &init_action(11),
            &init_accounts(),
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));
}

#[test]
fn initialize_authority_separation_policy() {
    let strict = VoteWorkflowPolicy::strict();
    let collapsed = VoteAdminAction::InitializeAccount {
        node_identity: key(NODE),
        authorized_voter: key(VOTER),
        authorized_withdrawer: key(VOTER), // same as voter
        commission_percent: 5,
    };
    assert!(matches!(
        validate_vote_admin_transition(
            None,
            key(VOTE),
            &collapsed,
            &init_accounts(),
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));
    // Permissive: allowed, but warned.
    let transition = validate_vote_admin_transition(
        None,
        key(VOTE),
        &collapsed,
        &init_accounts(),
        ctx(10),
        &VoteWorkflowPolicy::permissive(),
    )
    .unwrap();
    assert!(
        transition
            .warnings
            .contains(&VoteWorkflowWarning::VoterEqualsWithdrawer)
    );

    // Withdrawer = node identity (hot key controls funds): strict rejects.
    let hot_withdrawer = VoteAdminAction::InitializeAccount {
        node_identity: key(NODE),
        authorized_voter: key(VOTER),
        authorized_withdrawer: key(NODE),
        commission_percent: 5,
    };
    assert!(matches!(
        validate_vote_admin_transition(
            None,
            key(VOTE),
            &hot_withdrawer,
            &init_accounts(),
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));
    // Zero key and vote-account-as-authority always reject.
    let zero = VoteAdminAction::InitializeAccount {
        node_identity: key(NODE),
        authorized_voter: [0u8; 32],
        authorized_withdrawer: key(WITHDRAWER),
        commission_percent: 5,
    };
    assert!(matches!(
        validate_vote_admin_transition(
            None,
            key(VOTE),
            &zero,
            &init_accounts(),
            ctx(10),
            &VoteWorkflowPolicy::permissive()
        ),
        Err(VoteWorkflowError::ZeroKey(_))
    ));
    let self_authority = VoteAdminAction::InitializeAccount {
        node_identity: key(NODE),
        authorized_voter: key(VOTER),
        authorized_withdrawer: key(VOTE),
        commission_percent: 5,
    };
    assert!(matches!(
        validate_vote_admin_transition(
            None,
            key(VOTE),
            &self_authority,
            &init_accounts(),
            ctx(10),
            &VoteWorkflowPolicy::permissive()
        ),
        Err(VoteWorkflowError::KeyReuse(_))
    ));
}

#[test]
fn voter_rotation_pending_next_epoch_and_hot_key_guard() {
    let strict = VoteWorkflowPolicy::strict();
    let state = initialized(&strict);
    let action = VoteAdminAction::Authorize {
        role: VoteAuthorityRole::Voter,
        new_authority: key(NEW_VOTER),
        checked: false,
    };
    // Signed by cold withdrawer: pending until next epoch.
    let accounts = vec![
        acct(VOTE, false, true),
        acct(51, false, false),
        acct(WITHDRAWER, true, false),
    ];
    let transition = validate_vote_admin_transition(
        Some(&state),
        key(VOTE),
        &action,
        &accounts,
        ctx(10),
        &strict,
    )
    .unwrap();
    assert_eq!(transition.effective_epoch, 11);
    assert_eq!(transition.next_state.authorized_voter_at(10), key(VOTER));
    assert_eq!(
        transition.next_state.authorized_voter_at(11),
        key(NEW_VOTER)
    );
    assert!(
        transition
            .warnings
            .contains(&VoteWorkflowWarning::UncheckedAuthorityRotation {
                role: VoteAuthorityRole::Voter
            })
    );

    // Signed by hot voter alone: strict rejects, permissive warns.
    let hot_accounts = vec![
        acct(VOTE, false, true),
        acct(51, false, false),
        acct(VOTER, true, false),
    ];
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &action,
            &hot_accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));
    let transition = validate_vote_admin_transition(
        Some(&state),
        key(VOTE),
        &action,
        &hot_accounts,
        ctx(10),
        &VoteWorkflowPolicy::permissive(),
    )
    .unwrap();
    assert!(
        transition
            .warnings
            .contains(&VoteWorkflowWarning::VoterRotatedByHotKeyOnly)
    );

    // Stranger can never rotate; no-op rotation rejects; collapsing
    // voter onto withdrawer rejects under strict.
    let stranger = vec![
        acct(VOTE, false, true),
        acct(51, false, false),
        acct(STRANGER, true, false),
    ];
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &action,
            &stranger,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::Unauthorized { .. })
    ));
    let noop = VoteAdminAction::Authorize {
        role: VoteAuthorityRole::Voter,
        new_authority: key(VOTER),
        checked: false,
    };
    assert!(matches!(
        validate_vote_admin_transition(Some(&state), key(VOTE), &noop, &accounts, ctx(10), &strict),
        Err(VoteWorkflowError::NoOp(_))
    ));
    let collapse = VoteAdminAction::Authorize {
        role: VoteAuthorityRole::Voter,
        new_authority: key(WITHDRAWER),
        checked: false,
    };
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &collapse,
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));
}

#[test]
fn withdrawer_rotation_only_by_withdrawer_and_checked() {
    let strict = VoteWorkflowPolicy::strict();
    let state = initialized(&strict);
    // Unchecked rotation: strict rejects even from the withdrawer.
    let unchecked = VoteAdminAction::Authorize {
        role: VoteAuthorityRole::Withdrawer,
        new_authority: key(NEW_WITHDRAWER),
        checked: false,
    };
    let accounts = vec![
        acct(VOTE, false, true),
        acct(51, false, false),
        acct(WITHDRAWER, true, false),
    ];
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &unchecked,
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));
    // Checked rotation: new withdrawer signs as account 3.
    let checked = VoteAdminAction::Authorize {
        role: VoteAuthorityRole::Withdrawer,
        new_authority: [0u8; 32],
        checked: true,
    };
    let checked_accounts = vec![
        acct(VOTE, false, true),
        acct(51, false, false),
        acct(WITHDRAWER, true, false),
        acct(NEW_WITHDRAWER, true, false),
    ];
    let transition = validate_vote_admin_transition(
        Some(&state),
        key(VOTE),
        &checked,
        &checked_accounts,
        ctx(10),
        &strict,
    )
    .unwrap();
    assert_eq!(
        transition.next_state.authorized_withdrawer,
        key(NEW_WITHDRAWER)
    );

    // Hot voter can never rotate the withdrawer, checked or not.
    let mut hot = checked_accounts.clone();
    hot[2] = acct(VOTER, true, false);
    assert!(matches!(
        validate_vote_admin_transition(Some(&state), key(VOTE), &checked, &hot, ctx(10), &strict),
        Err(VoteWorkflowError::Unauthorized { .. })
    ));
    // Checked rotation where the new key does not sign rejects.
    let mut unsigned_new = checked_accounts.clone();
    unsigned_new[3].is_signer = false;
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &checked,
            &unsigned_new,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::MissingSigner(_))
    ));
}

#[test]
fn commission_change_withdrawer_only_capped_increase() {
    let strict = VoteWorkflowPolicy::strict();
    let state = initialized(&strict); // commission 5
    let accounts = vec![acct(VOTE, false, true), acct(WITHDRAWER, true, false)];
    // +5 points to the strict ceiling: allowed, warned.
    let transition = validate_vote_admin_transition(
        Some(&state),
        key(VOTE),
        &VoteAdminAction::UpdateCommission {
            commission_percent: 10,
        },
        &accounts,
        ctx(10),
        &strict,
    )
    .unwrap();
    assert_eq!(transition.next_state.commission_percent, 10);
    assert!(
        transition
            .warnings
            .contains(&VoteWorkflowWarning::CommissionIncreased {
                from_percent: 5,
                to_percent: 10
            })
    );
    // Decrease is never capped.
    let transition = validate_vote_admin_transition(
        Some(&state),
        key(VOTE),
        &VoteAdminAction::UpdateCommission {
            commission_percent: 0,
        },
        &accounts,
        ctx(10),
        &strict,
    )
    .unwrap();
    assert_eq!(transition.next_state.commission_percent, 0);
    // Above ceiling / 100 / no-op / voter-signed all reject.
    for (commission, signer) in [
        (11, WITHDRAWER),
        (100, WITHDRAWER),
        (5, WITHDRAWER),
        (6, VOTER),
    ] {
        let accounts = vec![acct(VOTE, false, true), acct(signer, true, false)];
        assert!(
            validate_vote_admin_transition(
                Some(&state),
                key(VOTE),
                &VoteAdminAction::UpdateCommission {
                    commission_percent: commission
                },
                &accounts,
                ctx(10),
                &strict,
            )
            .is_err(),
            "commission {commission} signer {signer} must reject"
        );
    }
    // Permissive single-step jump 5 -> 100 is allowed but warned twice.
    let transition = validate_vote_admin_transition(
        Some(&state),
        key(VOTE),
        &VoteAdminAction::UpdateCommission {
            commission_percent: 100,
        },
        &accounts,
        ctx(10),
        &VoteWorkflowPolicy::permissive(),
    )
    .unwrap();
    assert!(
        transition
            .warnings
            .contains(&VoteWorkflowWarning::CommissionIs100Percent)
    );
}

#[test]
fn vote_withdraw_rent_floor_and_authority() {
    let strict = VoteWorkflowPolicy::strict();
    let state = initialized(&strict);
    let withdrawable = state.withdrawable_lamports();
    let accounts = vec![
        acct(VOTE, false, true),
        acct(RECIPIENT, false, true),
        acct(WITHDRAWER, true, false),
    ];
    // Exact withdrawable: leaves the rent floor, warned.
    let transition = validate_vote_admin_transition(
        Some(&state),
        key(VOTE),
        &VoteAdminAction::Withdraw {
            lamports: withdrawable,
        },
        &accounts,
        ctx(10),
        &strict,
    )
    .unwrap();
    assert_eq!(transition.next_state.balance_lamports, RENT);
    assert!(
        transition
            .warnings
            .contains(&VoteWorkflowWarning::WithdrawDrainsToRentFloor)
    );
    // One lamport into the floor rejects.
    assert_eq!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &VoteAdminAction::Withdraw {
                lamports: withdrawable + 1
            },
            &accounts,
            ctx(10),
            &strict,
        ),
        Err(VoteWorkflowError::WithdrawExceedsWithdrawable {
            requested: withdrawable + 1,
            withdrawable,
        })
    );
    // Voter-signed, zero amount, recipient = vote account reject.
    let hot = vec![
        acct(VOTE, false, true),
        acct(RECIPIENT, false, true),
        acct(VOTER, true, false),
    ];
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &VoteAdminAction::Withdraw { lamports: 1 },
            &hot,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::Unauthorized { .. })
    ));
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &VoteAdminAction::Withdraw { lamports: 0 },
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::AmountZero(_))
    ));
    let self_recipient = vec![
        acct(VOTE, false, true),
        acct(VOTE, false, true),
        acct(WITHDRAWER, true, false),
    ];
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &VoteAdminAction::Withdraw { lamports: 1 },
            &self_recipient,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::KeyReuse(_))
    ));
}

#[test]
fn identity_rotation_and_misc_guards() {
    let strict = VoteWorkflowPolicy::strict();
    let state = initialized(&strict);
    let accounts = vec![
        acct(VOTE, false, true),
        acct(NEW_NODE, true, false),
        acct(WITHDRAWER, true, false),
    ];
    let transition = validate_vote_admin_transition(
        Some(&state),
        key(VOTE),
        &VoteAdminAction::UpdateValidatorIdentity,
        &accounts,
        ctx(10),
        &strict,
    )
    .unwrap();
    assert_eq!(transition.next_state.node_identity, key(NEW_NODE));
    // New identity must sign; withdrawer must sign.
    let mut unsigned = accounts.clone();
    unsigned[1].is_signer = false;
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &VoteAdminAction::UpdateValidatorIdentity,
            &unsigned,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::MissingSigner(_))
    ));
    // Rotating identity onto the withdrawer collapses separation.
    let collapse = vec![
        acct(VOTE, false, true),
        acct(WITHDRAWER, true, false),
        acct(WITHDRAWER, true, false),
    ];
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &VoteAdminAction::UpdateValidatorIdentity,
            &collapse,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::PolicyViolation(_))
    ));

    // Epoch regression, stale balance, extra accounts, wrong vote
    // account, non-writable vote account, seed fail-closed.
    let commission = VoteAdminAction::UpdateCommission {
        commission_percent: 6,
    };
    let accounts = vec![acct(VOTE, false, true), acct(WITHDRAWER, true, false)];
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &commission,
            &accounts,
            ctx(9),
            &strict
        ),
        Err(VoteWorkflowError::EpochRegression { .. })
    ));
    let stale = VoteWorkflowContext {
        balance_lamports: BALANCE + 1,
        ..ctx(10)
    };
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &commission,
            &accounts,
            stale,
            &strict
        ),
        Err(VoteWorkflowError::StaleBalanceSnapshot { .. })
    ));
    let mut extra = accounts.clone();
    extra.push(acct(STRANGER, false, false));
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &commission,
            &extra,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::WrongAccountCount {
            expected: 2,
            got: 3
        })
    ));
    assert!(matches!(
        validate_vote_admin_transition(
            Some(&state),
            key(STRANGER),
            &commission,
            &accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::VoteAccountMismatch)
    ));
    let readonly = vec![acct(VOTE, false, false), acct(WITHDRAWER, true, false)];
    assert_eq!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &commission,
            &readonly,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::VoteAccountNotWritable)
    );
    let seed_action = VoteAdminAction::AuthorizeWithSeed {
        role: VoteAuthorityRole::Voter,
        owner: key(STRANGER),
        seed: "voter".to_string(),
        new_authority: Some(key(NEW_VOTER)),
        checked: false,
    };
    let seed_accounts = vec![
        acct(VOTE, false, true),
        acct(51, false, false),
        acct(WITHDRAWER, true, false),
    ];
    assert_eq!(
        validate_vote_admin_transition(
            Some(&state),
            key(VOTE),
            &seed_action,
            &seed_accounts,
            ctx(10),
            &strict
        ),
        Err(VoteWorkflowError::SeedAuthorityUnverifiable)
    );
    // Admin action before initialize.
    assert_eq!(
        validate_vote_admin_transition(None, key(VOTE), &commission, &accounts, ctx(10), &strict),
        Err(VoteWorkflowError::NotInitialized)
    );
}

#[test]
fn audit_safety_reports_collapsed_state() {
    let strict = VoteWorkflowPolicy::strict();
    let mut state = initialized(&strict);
    state.authorized_withdrawer = state.authorized_voter;
    state.commission_percent = 100;
    let warnings = state.audit_safety(&strict, 10).unwrap();
    assert!(warnings.contains(&VoteWorkflowWarning::VoterEqualsWithdrawer));
    assert!(warnings.contains(&VoteWorkflowWarning::CommissionIs100Percent));
    state.balance_lamports = RENT - 1;
    assert!(matches!(
        state.audit_safety(&strict, 10),
        Err(VoteWorkflowError::BelowRentExemptFloor { .. })
    ));
}

// ---------------------------------------------------------------------
// Stake delegation preflight
// ---------------------------------------------------------------------

const STAKE_ACCT: u8 = 20;
const STAKER: u8 = 21;
const STAKE_WITHDRAWER: u8 = 22;
const TARGET_VOTE: u8 = 30;
const TARGET_NODE: u8 = 31;
const TARGET_VOTER: u8 = 32;
const TARGET_WITHDRAWER: u8 = 33;

fn stake_account() -> StakeAccount {
    let mut account = StakeAccount::new(
        key(STAKE_ACCT),
        StakeConfig {
            min_delegation_lamports: 1_000_000_000,
            warmup_cooldown_rate_bps: 2_500,
        },
    )
    .unwrap();
    account
        .initialize(
            10,
            Authorized {
                staker: key(STAKER),
                withdrawer: key(STAKE_WITHDRAWER),
            },
            Lockup::NONE,
            RENT,
            RENT + 4_000_000_000,
        )
        .unwrap();
    account
}

fn history() -> StakeHistory {
    (10..=30)
        .map(|epoch| {
            (
                epoch,
                ClusterStakeHistory {
                    effective_lamports: 400_000_000_000_000_000,
                    activating_lamports: 4_000_000_000,
                    deactivating_lamports: 4_000_000_000,
                },
            )
        })
        .collect()
}

fn target() -> DelegationTargetSnapshot {
    DelegationTargetSnapshot {
        vote_account: key(TARGET_VOTE),
        node_identity: key(TARGET_NODE),
        authorized_voter: key(TARGET_VOTER),
        authorized_withdrawer: key(TARGET_WITHDRAWER),
        commission_percent: 5,
        activated_stake_lamports: 1_000_000_000_000,
        last_vote_slot: Some(999_500),
        root_slot: Some(999_000),
        observed_epoch: 10,
        observed_slot: 999_900,
    }
}

#[test]
fn delegation_preflight_happy_then_delegate() {
    let mut account = stake_account();
    let report = validate_delegation_preflight(
        &account,
        &target(),
        10,
        1_000_000,
        &DelegationPreflightPolicy::strict(),
        &history(),
    )
    .unwrap();
    assert!(report.passed(), "findings: {:?}", report.findings);
    assert_eq!(report.delegatable_lamports, 4_000_000_000);
    // Preflight pass composes with the real (model) delegation.
    let delegation = account
        .delegate(10, &key(STAKER), key(TARGET_VOTE), &history())
        .unwrap();
    assert_eq!(delegation.voter_pubkey, key(TARGET_VOTE));
    // Now already delegated: preflight blocks a second delegation.
    let report = validate_delegation_preflight(
        &account,
        &target(),
        10,
        1_000_000,
        &DelegationPreflightPolicy::strict(),
        &history(),
    )
    .unwrap();
    assert!(!report.passed());
    assert!(
        report
            .findings
            .contains(&DelegationPreflightFinding::StakeAlreadyDelegated {
                phase: Phase::Activating
            })
    );
}

#[test]
fn delegation_preflight_collects_target_problems() {
    let account = stake_account();
    let strict = DelegationPreflightPolicy::strict();
    let check = |snapshot: DelegationTargetSnapshot| {
        validate_delegation_preflight(&account, &snapshot, 10, 1_000_000, &strict, &history())
            .unwrap()
    };

    // 100% commission: above strict ceiling (hard) + warning.
    let mut snapshot = target();
    snapshot.commission_percent = 100;
    let report = check(snapshot);
    assert!(!report.passed());
    assert!(
        report
            .findings
            .contains(&DelegationPreflightFinding::CommissionIs100Percent)
    );
    // Commission above canonical bound.
    snapshot.commission_percent = 101;
    assert!(
        check(snapshot)
            .findings
            .contains(&DelegationPreflightFinding::CommissionTooHigh {
                commission_percent: 101
            })
    );

    // Key confusion: identity instead of vote account; own stake
    // account; own withdrawer.
    let mut snapshot = target();
    snapshot.vote_account = snapshot.node_identity;
    assert!(
        check(snapshot)
            .findings
            .iter()
            .any(|f| matches!(f, DelegationPreflightFinding::TargetKeyConfusion(_)))
    );
    let mut snapshot = target();
    snapshot.vote_account = key(STAKE_ACCT);
    assert!(!check(snapshot).passed());
    let mut snapshot = target();
    snapshot.vote_account = key(STAKE_WITHDRAWER);
    assert!(!check(snapshot).passed());

    // Collapsed target authorities under strict policy.
    let mut snapshot = target();
    snapshot.authorized_withdrawer = snapshot.node_identity;
    assert!(
        check(snapshot)
            .findings
            .iter()
            .any(|f| matches!(f, DelegationPreflightFinding::TargetAuthoritiesCollapsed(_)))
    );

    // Stale snapshot, future snapshot, delinquent, never voted,
    // root after last vote, future last vote.
    let mut snapshot = target();
    snapshot.observed_epoch = 8;
    assert!(
        check(snapshot)
            .findings
            .contains(&DelegationPreflightFinding::SnapshotStale {
                age_epochs: 2,
                max_age_epochs: 1
            })
    );
    let mut snapshot = target();
    snapshot.observed_epoch = 11;
    assert!(!check(snapshot).passed());
    let mut snapshot = target();
    snapshot.last_vote_slot = Some(900_000);
    assert!(
        check(snapshot)
            .findings
            .contains(&DelegationPreflightFinding::LastVoteLagTooLarge {
                lag_slots: 100_000,
                max_lag_slots: 1_000
            })
    );
    let mut snapshot = target();
    snapshot.last_vote_slot = None;
    snapshot.root_slot = None;
    assert!(
        check(snapshot)
            .findings
            .contains(&DelegationPreflightFinding::TargetNeverVoted)
    );
    let mut snapshot = target();
    snapshot.root_slot = Some(999_600);
    assert!(!check(snapshot).passed());
    let mut snapshot = target();
    snapshot.last_vote_slot = Some(1_000_001);
    assert!(!check(snapshot).passed());
    let mut snapshot = target();
    snapshot.vote_account = [0u8; 32];
    assert!(
        check(snapshot)
            .findings
            .contains(&DelegationPreflightFinding::TargetZeroKey(
                "target vote account"
            ))
    );

    // Multiple problems are all reported in one pass.
    let mut snapshot = target();
    snapshot.commission_percent = 50;
    snapshot.observed_epoch = 5;
    snapshot.last_vote_slot = Some(1);
    let report = check(snapshot);
    assert!(
        report.hard_findings().count() >= 3,
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn delegation_preflight_account_side_and_history_fail_closed() {
    let strict = DelegationPreflightPolicy::strict();
    // Uninitialized stake account.
    let fresh = StakeAccount::new(
        key(STAKE_ACCT),
        StakeConfig {
            min_delegation_lamports: 1_000_000_000,
            warmup_cooldown_rate_bps: 2_500,
        },
    )
    .unwrap();
    let report =
        validate_delegation_preflight(&fresh, &target(), 10, 1_000_000, &strict, &history())
            .unwrap();
    assert!(
        report
            .findings
            .contains(&DelegationPreflightFinding::StakeAccountNotInitialized {
                phase: Phase::Uninitialized
            })
    );

    // Below minimum delegation.
    let mut poor = StakeAccount::new(
        key(STAKE_ACCT),
        StakeConfig {
            min_delegation_lamports: 1_000_000_000,
            warmup_cooldown_rate_bps: 2_500,
        },
    )
    .unwrap();
    poor.initialize(
        10,
        Authorized {
            staker: key(STAKER),
            withdrawer: key(STAKE_WITHDRAWER),
        },
        Lockup::NONE,
        RENT,
        RENT + 500_000_000,
    )
    .unwrap();
    let report =
        validate_delegation_preflight(&poor, &target(), 10, 1_000_000, &strict, &history())
            .unwrap();
    assert!(
        report
            .findings
            .contains(&DelegationPreflightFinding::BelowMinimumDelegation {
                available: 500_000_000,
                minimum: 1_000_000_000,
            })
    );

    // Delegated account + missing history: Err, never a guessed pass.
    let mut account = stake_account();
    account
        .delegate(10, &key(STAKER), key(TARGET_VOTE), &history())
        .unwrap();
    let empty: StakeHistory = StakeHistory::new();
    assert_eq!(
        validate_delegation_preflight(&account, &target(), 12, 1_000_000, &strict, &empty),
        Err(StakeError::UnknownStakeHistory { epoch: 10 })
    );
}

#[test]
fn stake_withdraw_authority_audit_and_rotation_preflight() {
    let account = stake_account();
    // No lockup, everything withdrawable while undelegated.
    let findings = audit_stake_withdraw_authority(&account, 10, 0, &history()).unwrap();
    assert_eq!(findings, vec![StakeAuthorityFinding::NoLockup]);

    // Custodian == withdrawer defeats the lockup; in-force reported.
    let mut locked = StakeAccount::new(
        key(STAKE_ACCT),
        StakeConfig {
            min_delegation_lamports: 1_000_000_000,
            warmup_cooldown_rate_bps: 2_500,
        },
    )
    .unwrap();
    locked
        .initialize(
            10,
            Authorized {
                staker: key(STAKER),
                withdrawer: key(STAKE_WITHDRAWER),
            },
            Lockup {
                unix_timestamp: 0,
                epoch: 20,
                custodian: Some(key(STAKE_WITHDRAWER)),
            },
            RENT,
            RENT + 4_000_000_000,
        )
        .unwrap();
    let findings = audit_stake_withdraw_authority(&locked, 10, 0, &history()).unwrap();
    assert!(findings.contains(&StakeAuthorityFinding::CustodianEqualsWithdrawer));
    assert!(
        findings
            .iter()
            .any(|f| matches!(f, StakeAuthorityFinding::LockupInForce { .. }))
    );

    // Rotation asymmetry: staker by withdrawer ok (warned);
    // withdrawer by staker forbidden; collapse/no-op/zero/self reject.
    let new_key: Pubkey = key(40);
    let warnings = validate_stake_authority_rotation(
        &account,
        &key(STAKE_WITHDRAWER),
        AuthorityRole::Staker,
        new_key,
    )
    .unwrap();
    assert_eq!(
        warnings,
        vec![StakeRotationWarning::StakerRotatedByWithdrawer]
    );
    assert_eq!(
        validate_stake_authority_rotation(
            &account,
            &key(STAKER),
            AuthorityRole::Withdrawer,
            new_key
        ),
        Err(StakeRotationError::Unauthorized {
            role: AuthorityRole::Withdrawer
        })
    );
    assert_eq!(
        validate_stake_authority_rotation(
            &account,
            &key(STAKE_WITHDRAWER),
            AuthorityRole::Withdrawer,
            key(STAKER),
        ),
        Err(StakeRotationError::WouldCollapseSeparation)
    );
    assert_eq!(
        validate_stake_authority_rotation(
            &account,
            &key(STAKER),
            AuthorityRole::Staker,
            key(STAKER)
        ),
        Err(StakeRotationError::NoOp)
    );
    assert_eq!(
        validate_stake_authority_rotation(&account, &key(STAKER), AuthorityRole::Staker, [0u8; 32]),
        Err(StakeRotationError::ZeroNewAuthority)
    );
    assert_eq!(
        validate_stake_authority_rotation(
            &account,
            &key(STAKE_WITHDRAWER),
            AuthorityRole::Withdrawer,
            key(STAKE_ACCT),
        ),
        Err(StakeRotationError::NewAuthorityIsStakeAccount)
    );
    // Rotating withdrawer onto the lockup custodian warns.
    let custodian: Pubkey = key(41);
    let mut with_custodian = StakeAccount::new(
        key(STAKE_ACCT),
        StakeConfig {
            min_delegation_lamports: 1_000_000_000,
            warmup_cooldown_rate_bps: 2_500,
        },
    )
    .unwrap();
    with_custodian
        .initialize(
            10,
            Authorized {
                staker: key(STAKER),
                withdrawer: key(STAKE_WITHDRAWER),
            },
            Lockup {
                unix_timestamp: 0,
                epoch: 20,
                custodian: Some(custodian),
            },
            RENT,
            RENT + 4_000_000_000,
        )
        .unwrap();
    let warnings = validate_stake_authority_rotation(
        &with_custodian,
        &key(STAKE_WITHDRAWER),
        AuthorityRole::Withdrawer,
        custodian,
    )
    .unwrap();
    assert_eq!(
        warnings,
        vec![StakeRotationWarning::NewWithdrawerIsLockupCustodian]
    );
}
