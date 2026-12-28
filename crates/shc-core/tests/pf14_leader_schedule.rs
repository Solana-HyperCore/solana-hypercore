//! Leader-schedule exactness — differential vs fetched Devnet
//! reference, ChaCha seam fail-closed.
//!
//! Fixture `fixtures/leader-schedule/devnet-epoch-1242.json` is a
//! read-only Devnet RPC capture (provenance inside the file):
//! `getLeaderSchedule` for epoch 1242 (first slot 536,544,000) plus
//! `getVoteAccounts` current activated stake at fetch time. The stake
//! set is explicitly NOT the epoch-1241 epoch-stakes snapshot the
//! epoch-1242 schedule was derived from, and no `rand_chacha` exists
//! in the dependency tree, so the derivation below runs over a
//! labelled non-ChaCha stream and the differential MUST flag
//! divergence. Nothing here claims canonical exactness.

use shc_core::consensus_model::*;
use shc_core::rpc_service::base58_decode;
use std::collections::BTreeMap;

const FIXTURE: &str = include_str!("../../../fixtures/leader-schedule/devnet-epoch-1242.json");

fn json_u64(key: &str) -> u64 {
    let pat = format!("\"{key}\":");
    let start = FIXTURE.find(&pat).unwrap_or_else(|| panic!("key {key}")) + pat.len();
    let digits: String = FIXTURE[start..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().unwrap()
}

fn json_string(key: &str) -> String {
    let pat = format!("\"{key}\": \"");
    let start = FIXTURE.find(&pat).unwrap_or_else(|| panic!("key {key}")) + pat.len();
    let end = FIXTURE[start..].find('"').unwrap() + start;
    FIXTURE[start..end].to_string()
}

/// Strings inside the first `"key": [ ... ]` array of plain strings.
fn json_string_array(key: &str) -> Vec<String> {
    let pat = format!("\"{key}\": [");
    let start = FIXTURE.find(&pat).unwrap() + pat.len();
    let end = FIXTURE[start..].find(']').unwrap() + start;
    FIXTURE[start..end]
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

fn json_u64_array(key: &str) -> Vec<u64> {
    let pat = format!("\"{key}\": [");
    let start = FIXTURE.find(&pat).unwrap() + pat.len();
    let end = FIXTURE[start..].find(']').unwrap() + start;
    FIXTURE[start..end]
        .split(',')
        .map(|t| t.trim().parse().unwrap())
        .collect()
}

fn base64_decode(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad base64 byte {c}"),
        }
    };
    let bytes: Vec<u8> = s.bytes().filter(|b| *b != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= val(c) << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    out
}

fn id(base58: &str) -> ValidatorId {
    let bytes = base58_decode(base58, 32).expect("fixture identity decodes");
    assert_eq!(bytes.len(), 32, "identity {base58}");
    bytes.try_into().unwrap()
}

struct Reference {
    epoch: u64,
    first_slot: u64,
    slots_per_epoch: u64,
    identities: Vec<String>,
    slot_counts: Vec<u64>,
    window_leader_idx: Vec<u8>,
}

fn reference() -> Reference {
    Reference {
        epoch: json_u64("epoch"),
        first_slot: json_u64("first_slot"),
        slots_per_epoch: json_u64("slots_per_epoch"),
        identities: json_string_array("identities"),
        slot_counts: json_u64_array("slot_counts"),
        window_leader_idx: base64_decode(&json_string("windows_b64")),
    }
}

fn imported_reference(r: &Reference) -> LeaderSchedule {
    let mut relative: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
    for (w, &idx) in r.window_leader_idx.iter().enumerate() {
        let leader = id(&r.identities[idx as usize]);
        let entry = relative.entry(leader).or_default();
        for j in 0..LEADER_WINDOW_SLOTS {
            entry.push(w as u64 * LEADER_WINDOW_SLOTS + j);
        }
    }
    import_leader_schedule(r.epoch, r.first_slot, r.slots_per_epoch, &relative)
        .expect("fetched reference imports")
}

/// Deterministic NON-ChaCha stream (SplitMix64), labelled as such:
/// it exists only to prove the harness flags divergence.
fn non_chacha_stream(seed: u64) -> impl Iterator<Item = u64> {
    let mut state = seed;
    std::iter::from_fn(move || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        Some(z ^ (z >> 31))
    })
}

#[test]
fn fixture_provenance_is_labelled_and_seam_open() {
    assert!(FIXTURE.contains("api.devnet.solana.com"));
    assert!(FIXTURE.contains("getLeaderSchedule"));
    assert!(FIXTURE.contains("NOT the epoch-1241 epoch_stakes snapshot"));
    assert!(FIXTURE.contains("No rand_chacha in this workspace dependency tree"));
    assert!(LEADER_SCHEDULE_DIFFERENTIAL_LABEL.contains("ChaCha seam open"));
    assert!(LEADER_SCHEDULE_DIFFERENTIAL_LABEL.contains("never claimed"));
}

#[test]
fn fetched_devnet_reference_imports_exactly() {
    let r = reference();
    assert_eq!(
        (r.epoch, r.first_slot, r.slots_per_epoch),
        (1242, 536_544_000, 432_000)
    );
    assert_eq!(r.identities.len(), 19);
    assert_eq!(r.window_leader_idx.len(), 108_000);
    assert_eq!(r.slot_counts.iter().sum::<u64>(), 432_000);

    let sched = imported_reference(&r);
    assert_eq!(sched.epoch(), 1242);
    assert_eq!(sched.windows().len(), 108_000);
    assert!(sched.windows().iter().all(|w| w.slot_count == 4));
    assert_eq!(sched.provenance(), ScheduleProvenance::ImportedCanonical);
    // Exact per-leader slot counts from the fetched schedule.
    for (identity, &count) in r.identities.iter().zip(&r.slot_counts) {
        assert_eq!(sched.slot_count_for(&id(identity)), count, "{identity}");
    }
    // First windows exactly as fetched.
    let first: Vec<ValidatorId> = sched.windows()[..4].iter().map(|w| w.leader).collect();
    assert_eq!(
        first,
        vec![
            id("dv4ACNkpYPcE3aKmYDqZm9G5EB3J4MRoeE7WNDRBVJB"),
            id("dv2QCGhkn2DUwfYFHJXkZrzNeGF4Eqwu3bc5rYp3Wxo"),
            id("dv3qDFk1DTF36Z62bNvrCXe9sKATA6xvVy6A798xxAS"),
            id("dv2QCGhkn2DUwfYFHJXkZrzNeGF4Eqwu3bc5rYp3Wxo"),
        ]
    );
    assert_eq!(
        sched.leader_at(536_544_000),
        Some(id("dv4ACNkpYPcE3aKmYDqZm9G5EB3J4MRoeE7WNDRBVJB"))
    );
}

#[test]
fn differential_vs_fetched_reference_flags_divergence_fail_closed() {
    let r = reference();
    let imported = imported_reference(&r);

    // Epoch stake snapshot from fetched getVoteAccounts current set
    // (epoch 1242, labelled NOT the epoch-1241 derivation snapshot).
    let mut entries = Vec::new();
    let mut rest = FIXTURE;
    while let Some(pos) = rest.find("\"node_pubkey\": \"") {
        rest = &rest[pos + 16..];
        let end = rest.find('"').unwrap();
        let node = &rest[..end];
        let stake_key = "\"activated_stake\": ";
        let spos = rest.find(stake_key).unwrap() + stake_key.len();
        let digits: String = rest[spos..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        entries.push(StakeEntry {
            validator: id(node),
            stake_lamports: digits.parse().unwrap(),
        });
        rest = &rest[spos..];
    }
    assert_eq!(entries.len(), 23);
    let snapshot = StakeSnapshot::new(1242, entries).unwrap();
    let plan = reference_leader_schedule_plan_from_snapshot(
        1242,
        r.first_slot,
        r.slots_per_epoch,
        LEADER_WINDOW_SLOTS,
        &snapshot,
    )
    .unwrap();
    assert_eq!(plan.stakes_epoch(), Some(1242));
    assert_eq!(plan.seed(), reference_leader_schedule_seed(1242));
    assert_eq!(plan.window_count(), 108_000);
    // Weighted ordering: stake descending.
    assert!(
        plan.ordered_stakes()
            .windows(2)
            .all(|p| p[0].stake_lamports >= p[1].stake_lamports)
    );

    // Non-ChaCha stream: divergence is guaranteed and must be flagged
    // exactly, never smoothed over.
    let derived = plan
        .execute_from_draw_stream(&mut non_chacha_stream(0x9F14))
        .unwrap();
    let report = derived.differential_vs_imported(&imported);
    eprintln!(
        "PF14 differential: matching={} mismatching={} first_mismatch={:?}",
        report.matching_windows, report.mismatching_windows, report.first_mismatch_window
    );
    assert_eq!(report.verdict, LeaderScheduleDifferentialVerdict::Divergent);
    assert_eq!(
        report.matching_windows + report.mismatching_windows,
        108_000
    );
    assert_eq!(report.matching_windows, 23_982);
    assert_eq!(report.mismatching_windows, 84_018);
    assert_eq!(report.first_mismatch_window, Some(0));
    assert!(report.first_mismatch_window.is_some());
    assert_ne!(report.first_derived_leader, report.first_imported_leader);
    assert!(!report.canonical_exactness_proven);
    assert_eq!(report.label, LEADER_SCHEDULE_DIFFERENTIAL_LABEL);
    // first_mismatch harness agrees with the full report.
    assert_eq!(
        derived.first_mismatch(&imported).map(|(i, _, _)| i),
        report.first_mismatch_window
    );
}

#[test]
fn identical_windows_still_do_not_prove_canonical_exactness() {
    let a = [1u8; 32];
    let b = [2u8; 32];
    let stakes = [
        StakeEntry {
            validator: a,
            stake_lamports: 3,
        },
        StakeEntry {
            validator: b,
            stake_lamports: 1,
        },
    ];
    let plan = reference_leader_schedule_plan(7, 0, 8, 4, &stakes).unwrap();
    // Draw 0 -> chosen 0 -> first ordered stake (a, stake 3).
    let derived = plan
        .execute_from_draw_stream(&mut [0u64, 0].into_iter())
        .unwrap();
    let mut relative: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
    relative.insert(a, (0..8).collect());
    let imported = import_leader_schedule(7, 0, 8, &relative).unwrap();
    let report = derived.differential_vs_imported(&imported);
    assert_eq!(
        report.verdict,
        LeaderScheduleDifferentialVerdict::WindowsIdentical
    );
    assert_eq!(
        (report.matching_windows, report.mismatching_windows),
        (2, 0)
    );
    assert_eq!(report.first_mismatch_window, None);
    // Fail-closed: identical windows over an unverified stream prove
    // arithmetic only.
    assert!(!report.canonical_exactness_proven);
}

#[test]
fn epoch_mismatch_verdict_is_fail_closed() {
    let a = [1u8; 32];
    let stakes = [StakeEntry {
        validator: a,
        stake_lamports: 10,
    }];
    let plan = reference_leader_schedule_plan(7, 0, 4, 4, &stakes).unwrap();
    let derived = plan
        .execute_from_draw_stream(&mut [0u64].into_iter())
        .unwrap();
    let mut relative: BTreeMap<ValidatorId, Vec<u64>> = BTreeMap::new();
    relative.insert(a, (0..4).collect());
    let imported = import_leader_schedule(8, 4, 4, &relative).unwrap();
    let report = derived.differential_vs_imported(&imported);
    assert_eq!(
        report.verdict,
        LeaderScheduleDifferentialVerdict::EpochMismatch
    );
    assert_eq!(report.matching_windows, 0);
    assert!(!report.canonical_exactness_proven);
}

#[test]
fn vote_account_snapshot_derivation_composes_into_plan() {
    let node_a = [10u8; 32];
    let node_b = [11u8; 32];
    let vote = |node: ValidatorId, vote_pk: u8| VoteAccount {
        vote_pubkey: [vote_pk; 32],
        node_pubkey: node,
        authorized_voter: node,
        authorized_withdrawer: node,
        commission_percent: 5,
        votes: vec![],
        root_slot: None,
        epoch_credits: vec![],
        last_timestamp: None,
    };
    let accounts = [vote(node_a, 20), vote(node_b, 21)];
    let delegations = [
        StakeDelegation {
            stake_pubkey: [30u8; 32],
            voter_pubkey: [20u8; 32],
            stake_lamports: 700,
            activation_epoch: 100,
            deactivation_epoch: None,
        },
        StakeDelegation {
            stake_pubkey: [31u8; 32],
            voter_pubkey: [21u8; 32],
            stake_lamports: 300,
            activation_epoch: 100,
            deactivation_epoch: Some(101),
        },
    ];
    // Stakes epoch 100 (both active), schedule epoch 101: epochs kept
    // distinct, stake keyed by node identity, ordered stake-desc.
    let plan = reference_leader_schedule_plan_from_vote_accounts(
        101,
        100,
        40_400,
        400,
        4,
        &accounts,
        &delegations,
    )
    .unwrap();
    assert_eq!(plan.epoch(), 101);
    assert_eq!(plan.stakes_epoch(), Some(100));
    assert_eq!(plan.total_stake(), 1000);
    assert_eq!(plan.ordered_stakes()[0].validator, node_a);
    assert_eq!(plan.ordered_stakes()[0].stake_lamports, 700);
    assert_eq!(plan.cumulative_weights(), &[700]);
    assert_eq!(plan.seed()[0..8], 101u64.to_le_bytes());
    // At stakes epoch 101 the deactivating delegation drops out.
    let plan101 = reference_leader_schedule_plan_from_vote_accounts(
        102,
        101,
        40_800,
        400,
        4,
        &accounts,
        &delegations,
    )
    .unwrap();
    assert_eq!(plan101.total_stake(), 700);
}

#[test]
fn weighted_draw_zone_rejection_consumes_stream() {
    // total 3: zone = u64::MAX - 1; draw 0x5555.. gives
    // lo = 3 * 0x5555.. mod 2^64 = u64::MAX > zone, rejected
    // (rand <=0.8.5 instance-sample semantics).
    assert_eq!(reference_weighted_index_zone(3), Some(u64::MAX - 1));
    assert_eq!(
        reference_chosen_weight(3, 0x5555_5555_5555_5555),
        ReferenceDrawOutcome::Rejected
    );
    assert_eq!(
        reference_chosen_weight(3, 0),
        ReferenceDrawOutcome::Accepted { chosen: 0 }
    );
    assert_eq!(
        reference_chosen_weight(0, 0),
        ReferenceDrawOutcome::InvalidTotal
    );
    let stakes = [
        StakeEntry {
            validator: [1u8; 32],
            stake_lamports: 2,
        },
        StakeEntry {
            validator: [2u8; 32],
            stake_lamports: 1,
        },
    ];
    let plan = reference_leader_schedule_plan(1, 0, 4, 4, &stakes).unwrap();
    let derived = plan
        .execute_from_draw_stream(&mut [0x5555_5555_5555_5555, 0].into_iter())
        .unwrap();
    assert_eq!(derived.draws_consumed, 2);
    assert_eq!(derived.windows[0].leader, [1u8; 32]);
    // Exhausted stream fails closed, no partial schedule.
    assert_eq!(
        plan.execute_from_draw_stream(&mut [0x5555_5555_5555_5555].into_iter()),
        Err(ConsensusModelError::LeaderScheduleDrawStreamExhausted)
    );
}
