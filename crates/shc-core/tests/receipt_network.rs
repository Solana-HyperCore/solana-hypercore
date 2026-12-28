#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Receipt verification network simulation: end-to-end adversarial
//! scenarios over `contribution` (chunk challenges, duplicate/Sybil
//! detection, fake rejection, coverage, proportional credit) and
//! `replay_certificate` (sampled challenges, work fingerprints).
//!
//! Local simulation only. Canonical roots and seeds are deterministic
//! stand-ins, not real state roots; credit is an accounting unit,
//! not a token and not a payout promise. Registered-before-assignment
//! Sybil identities are measured as a limit of the equal-weight
//! assignment, then closed in the model by the identity-cost gate
//! (`small_operator::identity`: bond + per-identity work proof,
//! weight linear in bond, caps subadditive under splitting).

use shc_core::contribution::{
    ReceiptNetworkConfig, ReceiptSubmission, assign_chunk_challenges, honest_submissions,
    simulate_receipt_network, simulation_canonical_root,
};
use shc_core::replay_certificate::{
    ChallengeRejection, ChallengeVerdict, ExpectedReplay, OutcomeCounts, ReplayCertificate,
    assign_sample_challenge, detect_duplicate_work, verify_challenge_response,
};

fn config(replication: u64, pool: u64) -> ReceiptNetworkConfig {
    ReceiptNetworkConfig {
        epoch: 1,
        seed: [9u8; 32],
        num_chunks: 100,
        txs_per_chunk: 1_000,
        replication,
        credit_pool_units: pool,
    }
}

fn roots(cfg: &ReceiptNetworkConfig) -> Vec<[u8; 32]> {
    (0..cfg.num_chunks)
        .map(|c| simulation_canonical_root(cfg.seed, cfg.epoch, c))
        .collect()
}

#[test]
fn simulation_numbers_honest_sybil_fake_offline() {
    let operators: Vec<u64> = (1..=20).collect();

    // Honest: 20 operators, 100 chunks x 1,000 txs, replication 3.
    let cfg = config(3, 60_000);
    let assignments = assign_chunk_challenges(&cfg, &operators).unwrap();
    let roots3 = roots(&cfg);
    let honest = honest_submissions(&cfg, &assignments, &roots3, 1);
    let r = simulate_receipt_network(&cfg, &operators, &roots3, &honest).unwrap();
    println!(
        "honest: submitted={} verified={} unique_chunks={}/{} coverage={} permille allocated={}/{} histogram={:?}",
        r.submitted,
        r.verified_receipts,
        r.verified_unique_chunks,
        r.num_chunks,
        r.coverage_permille,
        r.allocated_credit_units,
        cfg.credit_pool_units,
        r.replication_histogram
    );
    assert_eq!((r.verified_receipts, r.verified_unique_chunks), (300, 100));
    assert_eq!(r.coverage_permille, 1000);
    assert_eq!(r.allocated_credit_units, 60_000);
    // Proportional: exactly 200 credit per verified unique chunk.
    assert!(
        r.operators
            .iter()
            .all(|o| o.credit_units == 200 * o.verified_unique_chunks)
    );

    // Sybil copies after assignment: replication 1, 99 unregistered
    // identities copy chunk 0, assigned operator resubmits 50x.
    let cfg1 = config(1, 10_000);
    let a1 = assign_chunk_challenges(&cfg1, &operators).unwrap();
    let roots1 = roots(&cfg1);
    let mut subs = honest_submissions(&cfg1, &a1, &roots1, 1);
    for i in 0..99u64 {
        subs.push(ReceiptSubmission {
            receipt_id: 10_000 + i,
            operator_id: 1_000 + i,
            chunk_id: 0,
            claimed_root: roots1[0],
            txs_verified: 1_000,
        });
    }
    for i in 0..50u64 {
        subs.push(ReceiptSubmission {
            receipt_id: 20_000 + i,
            operator_id: a1[0].operator_ids[0],
            chunk_id: 0,
            claimed_root: roots1[0],
            txs_verified: 1_000,
        });
    }
    let r = simulate_receipt_network(&cfg1, &operators, &roots1, &subs).unwrap();
    let group = r.duplicate_groups.iter().find(|g| g.chunk_id == 0).unwrap();
    println!(
        "sybil-copy: submitted={} verified={} unique={} coverage={} unknown_rejected={} duplicate={} chunk0_identities={} chunk0_credited={} excess={} allocated={}",
        r.submitted,
        r.verified_receipts,
        r.verified_unique_chunks,
        r.coverage_permille,
        r.unknown_operator_rejected,
        r.duplicate_submissions,
        group.distinct_operator_ids.len(),
        group.credited_operator_ids.len(),
        group.excess_submissions,
        r.allocated_credit_units
    );
    assert_eq!(r.verified_unique_chunks, 100);
    assert_eq!(r.allocated_credit_units, 10_000);
    assert_eq!(group.distinct_operator_ids.len(), 100);
    assert_eq!(group.excess_submissions, 149);
    assert!(r.operators.iter().all(|o| o.operator_id <= 20));

    // All fake roots: zero coverage, pool undistributed.
    let fakes: Vec<ReceiptSubmission> = honest
        .iter()
        .map(|s| ReceiptSubmission {
            claimed_root: [0xAB; 32],
            ..*s
        })
        .collect();
    let r = simulate_receipt_network(&cfg, &operators, &roots3, &fakes).unwrap();
    println!(
        "all-fake: submitted={} fake_rejected={} unique={} coverage={} allocated={}",
        r.submitted,
        r.fake_root_rejected,
        r.verified_unique_chunks,
        r.coverage_permille,
        r.allocated_credit_units
    );
    assert_eq!(r.fake_root_rejected, 300);
    assert_eq!(r.allocated_credit_units, 0);

    // Half offline at replication 3: coverage from replication only.
    let online: Vec<ReceiptSubmission> = honest
        .iter()
        .copied()
        .filter(|s| s.operator_id <= 10)
        .collect();
    let r = simulate_receipt_network(&cfg, &operators, &roots3, &online).unwrap();
    println!(
        "half-offline: submitted={} verified={} unique={}/{} coverage={} permille histogram={:?} allocated={}",
        r.submitted,
        r.verified_receipts,
        r.verified_unique_chunks,
        r.num_chunks,
        r.coverage_permille,
        r.replication_histogram,
        r.allocated_credit_units
    );
    assert!(r.coverage_permille < 1000 && r.coverage_permille > 0);
    assert!(
        r.operators
            .iter()
            .filter(|o| o.operator_id > 10)
            .all(|o| o.credit_units == 0)
    );

    // Registered Sybil limit: 1 honest id vs 99 Sybil ids registered
    // before assignment win assignments in proportion to ids. This
    // is the measured gap identity cost/stake would have to close.
    let mut many = vec![1u64];
    many.extend(1_000..1_099u64);
    let a = assign_chunk_challenges(&cfg1, &many).unwrap();
    let honest_slots = a.iter().filter(|x| x.operator_ids == vec![1]).count();
    println!(
        "registered-sybil: honest_slots={honest_slots}/100 sybil_slots={}/100 (limit: no identity cost)",
        100 - honest_slots
    );
    assert!(honest_slots <= 10);
}

#[test]
fn certificate_challenge_end_to_end() {
    // Assigned sample for op-a; honest certificate answers it.
    let challenge = assign_sample_challenge([9u8; 32], 1, b"op-a", [1u8; 32], 1000, 50).unwrap();
    let cert = |operator: &[u8], sample: Vec<u64>, post: [u8; 32]| {
        let n = sample.len() as u64;
        ReplayCertificate::new(
            [1u8; 32],
            42,
            1000,
            [2u8; 32],
            [3u8; 32],
            post,
            OutcomeCounts {
                succeeded: n,
                failed: 0,
                skipped: 0,
            },
            (n * 1000 / 1000) as u16,
            operator.to_vec(),
            sample,
        )
        .unwrap()
    };
    let canonical = ExpectedReplay {
        input_root: Some([2u8; 32]),
        pre_state_root: Some([3u8; 32]),
        post_state_root: Some([4u8; 32]),
        ..Default::default()
    };
    let honest = cert(b"op-a", challenge.sample_ids.clone(), [4u8; 32]);
    assert_eq!(
        verify_challenge_response(&honest, &challenge, &canonical),
        ChallengeVerdict::Verified {
            unique_txs: 50,
            canonical_roots_checked: true
        }
    );
    // Fake root and self-selected sample both earn nothing.
    let fake = cert(b"op-a", challenge.sample_ids.clone(), [8u8; 32]);
    assert_eq!(
        verify_challenge_response(&fake, &challenge, &canonical),
        ChallengeVerdict::Rejected(ChallengeRejection::RootMismatch("post_state_root"))
    );
    let easy = cert(b"op-a", (0..50).collect(), [4u8; 32]);
    assert_eq!(
        verify_challenge_response(&easy, &challenge, &canonical),
        ChallengeVerdict::Rejected(ChallengeRejection::SampleMismatch)
    );
    // Same work, ten identities: one duplicate group, nine excess.
    let copies: Vec<ReplayCertificate> = (0..10)
        .map(|i| cert(format!("sybil-{i}").as_bytes(), vec![1, 2, 3], [4u8; 32]))
        .collect();
    let groups = detect_duplicate_work(&copies).unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].distinct_operator_ids.len(), 10);
    assert_eq!(groups[0].excess_copies, 9);
}

use shc_core::small_operator::identity::{
    IdentityCostParams, IdentityRegistration, WeightedAssignmentConfig, allocate_capped_credit,
    assign_weighted_chunks, eligible_operator_ids, evaluate_registrations, split_scenario,
};

fn identity_reg(operator_id: u64, bond_units: u64, work_units: u64) -> IdentityRegistration {
    let mut digest = [0u8; 32];
    digest[24..].copy_from_slice(&operator_id.to_be_bytes());
    IdentityRegistration {
        operator_id,
        bond_id: 10_000 + operator_id,
        bond_units,
        work_proof_units: work_units,
        work_proof_digest: digest,
        registered_epoch: 0,
        lock_until_epoch: 10,
    }
}

#[test]
fn identity_cost_gate_closes_registered_sybil_gap() {
    let params = IdentityCostParams::illustrative();
    let cfg = config(1, 10_000);
    let roots1 = roots(&cfg);

    // Before: 1 honest id vs 99 free pre-registered Sybil ids win
    // assignments in proportion to ids (measured limit above).
    // After: the identity gate admits only bonded+worked ids into
    // the operator list, so the same 99 unfunded ids win exactly
    // zero slots and the honest operator covers 100/100.
    let mut regs = vec![identity_reg(1, 1_000, 50)];
    regs.extend((1_000..1_099u64).map(|id| identity_reg(id, 0, 0)));
    let evaluated = evaluate_registrations(&params, &regs, 1).unwrap();
    let eligible = eligible_operator_ids(&evaluated);
    assert_eq!(eligible, vec![1]);
    let assignments = assign_chunk_challenges(&cfg, &eligible).unwrap();
    let subs = honest_submissions(&cfg, &assignments, &roots1, 1);
    let r = simulate_receipt_network(&cfg, &eligible, &roots1, &subs).unwrap();
    println!(
        "identity-gate: eligible={} verified={} unique={}/{} allocated={}",
        eligible.len(),
        r.verified_receipts,
        r.verified_unique_chunks,
        r.num_chunks,
        r.allocated_credit_units
    );
    assert_eq!((r.verified_unique_chunks, r.coverage_permille), (100, 1000));
    assert_eq!(r.operators.len(), 1);
    assert_eq!(r.operators[0].credit_units, 10_000);

    // Funded split vs single, same 10,000-unit bond budget against
    // 19 honest min-bond operators, 100 chunks x replication 3,
    // pool 60,000: realized assigned slots equal, summed credit
    // cap and quota never exceed the single identity, epoch cost
    // strictly rises with identity count.
    let wcfg = WeightedAssignmentConfig {
        epoch: 1,
        seed: [9u8; 32],
        num_chunks: 100,
        replication: 3,
    };
    let mut single_regs: Vec<_> = (1..=19u64).map(|id| identity_reg(id, 1_000, 50)).collect();
    single_regs.push(identity_reg(100, 10_000, 50));
    let single = assign_weighted_chunks(&params, &single_regs, &wcfg).unwrap();
    let single_actor = single.slots.iter().find(|s| s.0 == 100).unwrap();
    let single_eval = evaluate_registrations(&params, &single_regs, 1).unwrap();
    let single_credit = allocate_capped_credit(60_000, &single_eval, &[(100, 100)])[0];

    let mut split_regs: Vec<_> = (1..=19u64).map(|id| identity_reg(id, 1_000, 50)).collect();
    split_regs.extend((100..110u64).map(|id| identity_reg(id, 1_000, 50)));
    let split = assign_weighted_chunks(&params, &split_regs, &wcfg).unwrap();
    let split_assigned: u64 = split.slots.iter().filter(|s| s.0 >= 100).map(|s| s.1).sum();
    let split_eval = evaluate_registrations(&params, &split_regs, 1).unwrap();
    let split_verified: Vec<(u64, u64)> = (100..110u64).map(|id| (id, 10)).collect();
    let split_credit: u64 = allocate_capped_credit(60_000, &split_eval, &split_verified)
        .iter()
        .map(|a| a.credit_units)
        .sum();
    println!(
        "identity-split: single assigned={} quota={} credit={} | split10 assigned={} credit={} unfilled single={} split={}",
        single_actor.1,
        single_actor.2,
        single_credit.credit_units,
        split_assigned,
        split_credit,
        single.unfilled_slots,
        split.unfilled_slots
    );
    assert_eq!(split_assigned, single_actor.1);
    assert!(split_credit <= single_credit.credit_units);

    // Every split count 1..=99 of the same budget is dominated.
    let one = split_scenario(&params, 10_000, 1, 190, 60_000, 300).unwrap();
    for k in 1..=99u64 {
        let s = split_scenario(&params, 10_000, k, 190, 60_000, 300).unwrap();
        assert!(s.total_weight <= one.total_weight, "k {k}");
        assert!(
            s.total_credit_cap_units <= one.total_credit_cap_units,
            "k {k}"
        );
        assert!(s.total_slot_quota <= one.total_slot_quota, "k {k}");
    }
}
