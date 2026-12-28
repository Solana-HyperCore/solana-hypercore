//! Vote: covered-execution boundary hardening.
//!
//! Two gaps pinned here, both in `vote_program`:
//!
//! 1. `apply_vote_covered` documents that account positions are
//!    "re-derived and re-checked here so a direct caller cannot
//!    smuggle a different list past execution", but it never
//!    re-checked the clock-sysvar position (Authorize forms) or
//!    per-pubkey signer/writable flag consistency. Inconsistent
//!    flags for one pubkey are impossible in a resolved
//!    transaction (privileges merge per key), so accepting them
//!    lets a direct caller present the vote account itself as a
//!    read-only signer authority while also presenting it as the
//!    non-signer writable vote account — a signer that no
//!    signature backs. `vote_covered_shape` rejects both shapes;
//!    execution must reject them too (`ShapeMismatch`, no write).
//! 2. `parse_vote_account` claims full structural validation of
//!    covered V1_14_11/V3 state, but accepted state no canonical
//!    vote account can hold: stored commission above 100, active
//!    lockout confirmation counts of 0 or above 31 (32 roots and
//!    leaves the tower), confirmation counts rising toward the
//!    tip, a root slot not before the first active vote, and
//!    epoch credits below `prev_credits`. These are exactly the
//!    invariants `consensus_model::VoteAccount::validate`
//!    enforces for the same state; covered execution now fails
//!    closed on them (`InvalidStateData`, no write) instead of
//!    preserving malformed caller-supplied pre-state byte-exactly.
//!    Well-formed boundary state (commission 100, count 31,
//!    equal adjacent counts, root before first vote,
//!    credits == prev_credits) still executes.

use shc_core::native_programs::VOTE_PROGRAM_ID;
use shc_core::rent_sysvar::CLOCK_SYSVAR_ID;
use shc_core::system_program::{Account, AccountMap, AccountMeta, SystemContext};
use shc_core::vote_program::{
    VoteCoveredInstruction, VoteError, apply_vote_covered, vote_account_data_v3, vote_covered_shape,
};

const VOTE: [u8; 32] = [7; 32];
const NODE: [u8; 32] = [9; 32];
const WITHDRAWER: [u8; 32] = [3; 32];
const NEW_WITHDRAWER: [u8; 32] = [4; 32];

fn state_with(data: Vec<u8>) -> AccountMap {
    let account = Account {
        lamports: 10_000_000_000,
        owner: VOTE_PROGRAM_ID,
        data,
        nonce: 0,
        version: 0,
    };
    [(VOTE, account)].into_iter().collect()
}

/// V3 vote-account data with caller-chosen tower/root/credits,
/// in the exact layout `apply_vote_covered` validates:
/// tag, node, withdrawer, commission, votes deque of
/// (slot, confirmation_count, latency), root option,
/// one authorized voter, prior-voters buffer, epoch credits,
/// last timestamp.
fn v3_data(
    commission: u8,
    votes: &[(u64, u32)],
    root: Option<u64>,
    credits: &[(u64, u64, u64)],
) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&NODE);
    data.extend_from_slice(&WITHDRAWER);
    data.push(commission);
    data.extend_from_slice(&(votes.len() as u64).to_le_bytes());
    for (slot, confirmation_count) in votes {
        data.extend_from_slice(&slot.to_le_bytes());
        data.extend_from_slice(&confirmation_count.to_le_bytes());
        data.push(0); // latency
    }
    match root {
        Some(root) => {
            data.push(1);
            data.extend_from_slice(&root.to_le_bytes());
        }
        None => data.push(0),
    }
    data.extend_from_slice(&1u64.to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes());
    data.extend_from_slice(&NODE);
    data.resize(data.len() + 32 * 48 + 8, 0);
    data.extend_from_slice(&(credits.len() as u64).to_le_bytes());
    for (epoch, credits, prev_credits) in credits {
        data.extend_from_slice(&epoch.to_le_bytes());
        data.extend_from_slice(&credits.to_le_bytes());
        data.extend_from_slice(&prev_credits.to_le_bytes());
    }
    data.resize(data.len() + 16, 0);
    data
}

fn commission_ix() -> VoteCoveredInstruction {
    VoteCoveredInstruction::UpdateCommission { commission: 42 }
}

fn commission_metas() -> [AccountMeta; 2] {
    [
        AccountMeta::writable(VOTE),
        AccountMeta::readonly_signer(WITHDRAWER),
    ]
}

#[test]
fn apply_rejects_inconsistent_flags_signer_smuggling() {
    // Stored withdrawer is the vote account itself. The shape
    // check rejects presenting it as non-signer writable vote
    // account plus read-only signer authority; execution must
    // reject the same list instead of treating the second
    // presentation as a backed signature.
    let mut data = vote_account_data_v3(NODE, VOTE, 7);
    let smuggled = [
        AccountMeta::writable(VOTE),
        AccountMeta::readonly_signer(VOTE),
    ];
    let mut commission_data = 5u32.to_le_bytes().to_vec();
    commission_data.push(42);
    assert!(vote_covered_shape(&commission_data, &smuggled).is_err());

    let mut state = state_with(data.clone());
    let error = apply_vote_covered(
        &mut state,
        &smuggled,
        &commission_ix(),
        &SystemContext::default(),
    )
    .expect_err("inconsistent flags must not execute");
    assert_eq!(error, VoteError::ShapeMismatch);
    assert_eq!(state[&VOTE].data, data, "no write on shape mismatch");

    // Positive control: the same aliasing with consistent flags
    // (signer + writable at both positions, as a resolved
    // transaction would merge them) still executes.
    let consistent = [
        AccountMeta::writable_signer(VOTE),
        AccountMeta::writable_signer(VOTE),
    ];
    let mut state = state_with(std::mem::take(&mut data));
    apply_vote_covered(
        &mut state,
        &consistent,
        &commission_ix(),
        &SystemContext::default(),
    )
    .expect("consistent aliased flags execute");
    assert_eq!(state[&VOTE].data[68], 42);
}

#[test]
fn apply_rejects_non_clock_account_in_authorize_position() {
    let ix = VoteCoveredInstruction::AuthorizeWithdrawer {
        new_withdrawer: NEW_WITHDRAWER,
    };
    let data = vote_account_data_v3(NODE, WITHDRAWER, 7);
    for clock_meta in [
        // Wrong account entirely in the sysvar position.
        AccountMeta::readonly([8; 32]),
        // Right sysvar, wrong privileges.
        AccountMeta::writable(CLOCK_SYSVAR_ID),
        AccountMeta::readonly_signer(CLOCK_SYSVAR_ID),
    ] {
        let metas = [
            AccountMeta::writable(VOTE),
            clock_meta,
            AccountMeta::readonly_signer(WITHDRAWER),
        ];
        let mut state = state_with(data.clone());
        let error = apply_vote_covered(&mut state, &metas, &ix, &SystemContext::default())
            .expect_err("non-clock sysvar position must not execute");
        assert_eq!(error, VoteError::ShapeMismatch, "{clock_meta:?}");
        assert_eq!(state[&VOTE].data, data, "no write on shape mismatch");
    }

    // Positive control: exact read-only non-signer clock sysvar.
    let metas = [
        AccountMeta::writable(VOTE),
        AccountMeta::readonly(CLOCK_SYSVAR_ID),
        AccountMeta::readonly_signer(WITHDRAWER),
    ];
    let mut state = state_with(data);
    apply_vote_covered(&mut state, &metas, &ix, &SystemContext::default())
        .expect("exact clock sysvar executes");
    assert_eq!(&state[&VOTE].data[36..68], &NEW_WITHDRAWER);
}

#[test]
fn apply_rejects_malformed_vote_state_invariants() {
    let malformed: Vec<(&str, Vec<u8>)> = vec![
        ("stored commission above 100", v3_data(101, &[], None, &[])),
        (
            "confirmation count zero",
            v3_data(7, &[(100, 0)], None, &[]),
        ),
        (
            "confirmation count above 31",
            v3_data(7, &[(100, 32)], None, &[]),
        ),
        (
            "confirmation count rises toward tip",
            v3_data(7, &[(100, 2), (101, 3)], None, &[]),
        ),
        (
            "root not before first vote",
            v3_data(7, &[(100, 1)], Some(100), &[]),
        ),
        (
            "epoch credits below prev_credits",
            v3_data(7, &[], None, &[(3, 10, 11)]),
        ),
    ];
    for (name, data) in malformed {
        let mut state = state_with(data.clone());
        let error = apply_vote_covered(
            &mut state,
            &commission_metas(),
            &commission_ix(),
            &SystemContext::default(),
        )
        .expect_err(name);
        assert!(
            matches!(error, VoteError::InvalidStateData { .. }),
            "{name}: {error}"
        );
        assert_eq!(state[&VOTE].data, data, "{name}: no write");
    }
}

#[test]
fn apply_accepts_well_formed_boundary_vote_state() {
    // Commission 100, deepest count 31, equal adjacent counts
    // (older votes confirmed at least as often as newer ones),
    // root strictly before the first vote, credits == prev.
    let data = v3_data(
        100,
        &[(100, 31), (101, 31), (102, 1)],
        Some(99),
        &[(3, 11, 11)],
    );
    let mut state = state_with(data);
    apply_vote_covered(
        &mut state,
        &commission_metas(),
        &commission_ix(),
        &SystemContext::default(),
    )
    .expect("well-formed boundary state executes");
    assert_eq!(state[&VOTE].data[68], 42);
}
