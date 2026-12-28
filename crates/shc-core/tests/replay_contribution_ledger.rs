//! Replay-verifier receipts -> anti-Sybil contribution ledger.
//! Real strict Ed25519 signatures (auth::sign_message /
//! verify_signature); no unsigned or flag-trusting path is credited.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::contribution::{
    BoundAssignment, EpochConfig, ExternalPaymentPool, RootEvidence, SignedWorkReceipt, WorkReceipt,
};
use shc_core::replay_contribution_ledger::{
    BondSnapshot, EpochInput, LedgerError, ReplayContributionLedger, ReplayLedgerConfig,
};
use shc_core::small_operator::Role;

fn verify(pubkey: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> bool {
    verify_signature(pubkey, signature, message)
}

fn pubkey(seed: u8) -> [u8; 32] {
    sign_message(&[seed; 32], b"").1
}

/// Bond registered epoch 0, locked far past any test epoch.
fn bond(operator_id: u64, seed: u8, bond_units: u64) -> BondSnapshot {
    BondSnapshot {
        operator_id,
        bond_id: 10_000 + operator_id,
        bond_units,
        work_pubkey: pubkey(seed),
        registered_epoch: 0,
        lock_until_epoch: 1_000,
    }
}

fn assignment(operator_id: u64, work: u8) -> BoundAssignment {
    BoundAssignment {
        operator_id,
        work_key: [work; 32],
        assigned_root: [200u8.wrapping_add(work); 32],
        role: Role::ReplayVerifier,
        max_coverage_permille: 100,
        max_txs_verified: 100_000,
        max_txs_relayed: 0,
        max_txs_archived: 0,
        max_bytes_served: 0,
        max_duration_secs: 86_400,
    }
}

fn receipt(
    receipt_id: u64,
    operator_id: u64,
    epoch: u64,
    work: u8,
    txs_verified: u64,
) -> WorkReceipt {
    WorkReceipt {
        receipt_id,
        operator_id,
        epoch,
        role: Role::ReplayVerifier,
        coverage_permille: 50,
        txs_verified,
        txs_relayed: 0,
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 3_600,
        work_key: [work; 32],
        root_evidence: Some(RootEvidence {
            hash: [200u8.wrapping_add(work); 32],
            // Deliberately false: the ledger recomputes root
            // matching against the assignment, never trusts the flag.
            checked_against_canonical_root: false,
        }),
    }
}

fn signed(seed: u8, receipt: WorkReceipt) -> SignedWorkReceipt {
    SignedWorkReceipt {
        signature: sign_message(&[seed; 32], &receipt.signing_bytes()).0,
        receipt,
    }
}

fn input(
    epoch: u64,
    pool: u64,
    bonds: Vec<BondSnapshot>,
    assignments: Vec<BoundAssignment>,
    receipts: Vec<SignedWorkReceipt>,
) -> EpochInput {
    EpochInput {
        config: EpochConfig::new(epoch, pool, 1),
        bonds,
        assignments,
        receipts,
    }
}

fn new_ledger() -> ReplayContributionLedger {
    ReplayContributionLedger::new(ReplayLedgerConfig::illustrative()).unwrap()
}

#[test]
fn honest_work_earns_exactly_its_bond_share_cap() {
    // Weights 20 vs 10 (bonds 2000/1000, unit 100), work 2000 vs
    // 1000 txs, pool 90: exactly 60 / 30, pool fully allocated.
    let mut ledger = new_ledger();
    let entry = ledger
        .settle_epoch(
            &input(
                1,
                90,
                vec![bond(10, 1, 2_000), bond(20, 2, 1_000)],
                vec![assignment(10, 1), assignment(20, 2)],
                vec![
                    signed(1, receipt(1, 10, 1, 1, 2_000)),
                    signed(2, receipt(1, 20, 1, 2, 1_000)),
                ],
            ),
            &verify,
        )
        .unwrap();
    assert_eq!(entry.operator(10).unwrap().credit_units, 60);
    assert_eq!(entry.operator(20).unwrap().credit_units, 30);
    assert_eq!(entry.allocated_credit_units, 90);
    assert_eq!(entry.undistributed_credit_units(), 0);
    assert_eq!(ledger.balance_of(10), 60);
    ledger.verify_chain().unwrap();

    // Same work, equal bonds: caps are 45/45, so the harder worker
    // is capped at 45 and 15 units stay undistributed — never
    // reallocated past a cap.
    let mut ledger = new_ledger();
    let entry = ledger
        .settle_epoch(
            &input(
                1,
                90,
                vec![bond(10, 1, 1_000), bond(20, 2, 1_000)],
                vec![assignment(10, 1), assignment(20, 2)],
                vec![
                    signed(1, receipt(1, 10, 1, 1, 2_000)),
                    signed(2, receipt(1, 20, 1, 2, 1_000)),
                ],
            ),
            &verify,
        )
        .unwrap();
    assert_eq!(entry.operator(10).unwrap().credit_units, 45);
    assert_eq!(entry.operator(20).unwrap().credit_units, 30);
    assert_eq!(entry.credit_capped_units, 15);
    assert_eq!(entry.undistributed_credit_units(), 15);
}

#[test]
fn sybil_split_never_beats_single_identity_and_unbonded_earns_zero() {
    // One honest operator (weight 10) plus an attacker with a
    // 10,000-unit bond. Pool 1,100.
    let honest = bond(1, 1, 1_000);
    // Single identity: weight 100, ten assigned receipts.
    let mut single = new_ledger();
    let mut assignments = vec![assignment(1, 1)];
    let mut receipts = vec![signed(1, receipt(1, 1, 1, 1, 1_000))];
    for i in 0..10u8 {
        assignments.push(assignment(2, 10 + i));
        receipts.push(signed(2, receipt(1 + i as u64, 2, 1, 10 + i, 1_000)));
    }
    let entry = single
        .settle_epoch(
            &input(
                1,
                1_100,
                vec![honest, bond(2, 2, 10_000)],
                assignments,
                receipts,
            ),
            &verify,
        )
        .unwrap();
    let single_attacker = entry.operator(2).unwrap().credit_units;
    assert_eq!(single_attacker, 1_000);
    assert_eq!(entry.operator(1).unwrap().credit_units, 100);

    // Split into ten identities of 1,000 each (same total bond,
    // same total work, distinct keys/bonds): total is no greater.
    let mut split = new_ledger();
    let mut bonds = vec![honest];
    let mut assignments = vec![assignment(1, 1)];
    let mut receipts = vec![signed(1, receipt(1, 1, 1, 1, 1_000))];
    for i in 0..10u8 {
        let operator = 100 + i as u64;
        bonds.push(bond(operator, 10 + i, 1_000));
        assignments.push(assignment(operator, 10 + i));
        receipts.push(signed(10 + i, receipt(1, operator, 1, 10 + i, 1_000)));
    }
    let entry = split
        .settle_epoch(&input(1, 1_100, bonds, assignments, receipts), &verify)
        .unwrap();
    let split_attacker: u64 = (0..10u64)
        .map(|i| entry.operator(100 + i).unwrap().credit_units)
        .sum();
    assert!(
        split_attacker <= single_attacker,
        "split {split_attacker} beat single {single_attacker}"
    );
    assert_eq!(entry.operator(1).unwrap().credit_units, 100);

    // Split below the minimum bond (20 x 500): every piece is
    // ineligible and earns exactly zero despite assigned work.
    let mut below_min = new_ledger();
    let mut bonds = vec![honest];
    let mut assignments = vec![assignment(1, 1)];
    let mut receipts = vec![signed(1, receipt(1, 1, 1, 1, 1_000))];
    for i in 0..20u8 {
        let operator = 200 + i as u64;
        bonds.push(bond(operator, 30 + i, 500));
        assignments.push(assignment(operator, 20 + i));
        receipts.push(signed(30 + i, receipt(1, operator, 1, 20 + i, 1_000)));
    }
    let entry = below_min
        .settle_epoch(&input(1, 1_100, bonds, assignments, receipts), &verify)
        .unwrap();
    for i in 0..20u64 {
        let row = entry.operator(200 + i).unwrap();
        assert_eq!(row.weight, 0);
        assert_eq!(row.credit_units, 0);
    }

    // 99 unbonded identities copying the honest receipt's work:
    // zero credit, and they cannot block the honest operator.
    let mut swarm = new_ledger();
    let mut receipts = vec![signed(1, receipt(1, 1, 1, 1, 1_000))];
    for i in 0..99u8 {
        receipts.push(signed(
            60 + (i % 30),
            receipt(1, 1_000 + i as u64, 1, 1, 1_000),
        ));
    }
    let entry = swarm
        .settle_epoch(
            &input(1, 100, vec![honest], vec![assignment(1, 1)], receipts),
            &verify,
        )
        .unwrap();
    assert_eq!(entry.operator(1).unwrap().credit_units, 100);
    assert_eq!(entry.receipts_credited, 1);
    assert_eq!(entry.receipts_zero_credit_filtered, 99);
}

#[test]
fn forged_unassigned_wrong_root_and_shared_bond_or_key_earn_zero() {
    let mut ledger = new_ledger();
    let mut shared_bond_a = bond(30, 3, 1_000);
    let mut shared_bond_b = bond(31, 4, 1_000);
    shared_bond_a.bond_id = 777;
    shared_bond_b.bond_id = 777; // one bond, two ids: both zero
    let mut shared_key_a = bond(32, 5, 1_000);
    let mut shared_key_b = bond(33, 6, 1_000);
    shared_key_b.work_pubkey = shared_key_a.work_pubkey; // one key, two ids
    shared_key_a.bond_id = 778;
    shared_key_b.bond_id = 779;
    let mut late = bond(34, 7, 1_000);
    late.registered_epoch = 1; // registered in the settled epoch
    let mut expiring = bond(35, 8, 1_000);
    expiring.lock_until_epoch = 2; // epoch 1 + dispute 2 needs >= 3

    let mut wrong_root = receipt(2, 10, 1, 2, 1_000);
    wrong_root.root_evidence = Some(RootEvidence {
        hash: [9u8; 32],
        checked_against_canonical_root: true, // flag lies; root differs
    });
    let mut wrong_role = receipt(3, 10, 1, 3, 1_000);
    wrong_role.role = Role::StateDiffRelay;
    wrong_role.txs_verified = 0;
    wrong_role.txs_relayed = 1_000;

    let entry = ledger
        .settle_epoch(
            &input(
                1,
                100,
                vec![
                    bond(10, 1, 1_000),
                    shared_bond_a,
                    shared_bond_b,
                    shared_key_a,
                    shared_key_b,
                    late,
                    expiring,
                ],
                vec![
                    assignment(10, 1),
                    assignment(10, 2),
                    assignment(30, 4),
                    assignment(32, 5),
                    assignment(34, 6),
                    assignment(35, 7),
                ],
                vec![
                    signed(1, receipt(1, 10, 1, 1, 1_000)),  // honest
                    signed(99, receipt(9, 10, 1, 1, 1_000)), // forged for op 10
                    signed(1, wrong_root),
                    signed(1, wrong_role),
                    signed(1, receipt(4, 10, 1, 40, 1_000)), // unassigned work
                    signed(3, receipt(1, 30, 1, 4, 1_000)),
                    signed(5, receipt(1, 32, 1, 5, 1_000)),
                    signed(7, receipt(1, 34, 1, 6, 1_000)),
                    signed(8, receipt(1, 35, 1, 7, 1_000)),
                ],
            ),
            &verify,
        )
        .unwrap();
    assert_eq!(entry.operator(10).unwrap().credit_units, 100);
    for operator in [30, 31, 32, 33, 34, 35] {
        let row = entry.operator(operator).unwrap();
        assert_eq!(row.weight, 0, "operator {operator}");
        assert_eq!(row.credit_units, 0, "operator {operator}");
    }
    assert_eq!(entry.receipts_credited, 1);
    assert_eq!(entry.receipts_submitted, 9);
}

#[test]
fn rate_limit_bounds_disproportionate_assignment() {
    // Rate limit 1 credited receipt per weight unit; small operator
    // weight 10 is handed 50 assignments while a weight-90 operator
    // has 1: at most 10 of its receipts can be credited, and its
    // credit is still capped at its bond share of the pool.
    let mut config = ReplayLedgerConfig::illustrative();
    config.identity.credited_receipts_per_weight_unit_epoch = 1;
    let mut ledger = ReplayContributionLedger::new(config).unwrap();
    let mut assignments = vec![assignment(1, 1)];
    let mut receipts = vec![signed(1, receipt(1, 1, 1, 1, 1_000))];
    for i in 0..50u8 {
        assignments.push(assignment(2, 10 + i));
        receipts.push(signed(2, receipt(1 + i as u64, 2, 1, 10 + i, 1_000)));
    }
    let entry = ledger
        .settle_epoch(
            &input(
                1,
                1_000,
                vec![bond(1, 1, 9_000), bond(2, 2, 1_000)],
                assignments,
                receipts,
            ),
            &verify,
        )
        .unwrap();
    assert_eq!(entry.operator(2).unwrap().receipts_credited, 10);
    assert!(entry.operator(2).unwrap().credit_units <= 100); // cap floor(1000*10/100)
}

#[test]
fn replication_cap_credits_one_copy_of_assigned_work() {
    // Both bonded operators assigned the same work, cap 1: exactly
    // one copy earns, deterministically, whichever order submitted.
    let settle = |reverse: bool| {
        let mut ledger = new_ledger();
        let mut receipts = vec![
            signed(1, receipt(1, 10, 1, 1, 1_000)),
            signed(2, receipt(1, 20, 1, 1, 1_000)),
        ];
        if reverse {
            receipts.reverse();
        }
        ledger
            .settle_epoch(
                &input(
                    1,
                    100,
                    vec![bond(10, 1, 1_000), bond(20, 2, 1_000)],
                    vec![assignment(10, 1), assignment(20, 1)],
                    receipts,
                ),
                &verify,
            )
            .unwrap()
    };
    let forward = settle(false);
    let reversed = settle(true);
    assert_eq!(forward.entry_hash, reversed.entry_hash);
    assert_eq!(forward.receipts_credited, 1);
    assert_eq!(forward.allocated_credit_units, 50); // winner capped at half pool
}

#[test]
fn replay_and_equivocation_are_caught_across_epochs() {
    let mut ledger = new_ledger();
    let bonds = || vec![bond(10, 1, 1_000), bond(20, 2, 1_000)];
    let first = signed(1, receipt(1, 10, 1, 1, 1_000));
    ledger
        .settle_epoch(
            &input(
                1,
                100,
                bonds(),
                vec![assignment(10, 1), assignment(20, 2)],
                vec![first, signed(2, receipt(1, 20, 1, 2, 1_000))],
            ),
            &verify,
        )
        .unwrap();
    assert_eq!(ledger.balance_of(10), 50);

    // Epochs cannot repeat or go backwards, and refusal is atomic.
    let head = ledger.head_hash();
    let err = ledger
        .settle_epoch(&input(1, 100, bonds(), vec![], vec![]), &verify)
        .unwrap_err();
    assert!(matches!(err, LedgerError::EpochNotIncreasing { .. }));
    assert_eq!(ledger.head_hash(), head);

    // Epoch 2: exact replay of epoch-1 receipt earns zero (counted),
    // a forged "equivocation" against operator 20 does not frame it,
    // but operator 10 reusing receipt id 1 with different signed
    // content quarantines operator 10 from this epoch onward.
    let entry = ledger
        .settle_epoch(
            &input(
                2,
                100,
                bonds(),
                vec![assignment(10, 3), assignment(20, 4)],
                vec![
                    first,
                    signed(99, receipt(1, 20, 2, 4, 5_000)), // forged frame attempt
                    signed(1, receipt(1, 10, 2, 3, 1_000)),  // id reuse, new content
                    signed(1, receipt(2, 10, 2, 3, 1_000)),  // honest-looking, still zero
                    signed(2, receipt(2, 20, 2, 4, 1_000)),
                ],
            ),
            &verify,
        )
        .unwrap();
    assert_eq!(entry.newly_quarantined, vec![10]);
    assert_eq!(entry.receipts_replay_duplicates, 1);
    assert_eq!(entry.operator(10).unwrap().credit_units, 0);
    assert_eq!(entry.operator(10).unwrap().credit_cap_units, 0);
    // Operator 20 keeps its own cap (50); the quarantined share is
    // burned undistributed, not handed over.
    assert_eq!(entry.operator(20).unwrap().credit_units, 50);
    assert_eq!(entry.undistributed_credit_units(), 50);
    assert!(ledger.is_quarantined(10));
    assert!(!ledger.is_quarantined(20));

    // Epoch 3: quarantine persists even for clean assigned work.
    let entry = ledger
        .settle_epoch(
            &input(
                3,
                100,
                bonds(),
                vec![assignment(10, 5), assignment(20, 6)],
                vec![
                    signed(1, receipt(3, 10, 3, 5, 1_000)),
                    signed(2, receipt(3, 20, 3, 6, 1_000)),
                ],
            ),
            &verify,
        )
        .unwrap();
    assert_eq!(entry.operator(10).unwrap().credit_units, 0);
    assert_eq!(ledger.balance_of(10), 50);
    assert_eq!(ledger.balance_of(20), 150);
    ledger.verify_chain().unwrap();
}

#[test]
fn conflicting_signed_roots_for_one_work_quarantine() {
    let mut ledger = new_ledger();
    let mut conflicting = receipt(2, 10, 1, 1, 1_000);
    conflicting.root_evidence = Some(RootEvidence {
        hash: [42u8; 32],
        checked_against_canonical_root: false,
    });
    let entry = ledger
        .settle_epoch(
            &input(
                1,
                100,
                vec![bond(10, 1, 1_000), bond(20, 2, 1_000)],
                vec![assignment(10, 1), assignment(20, 2)],
                vec![
                    signed(1, receipt(1, 10, 1, 1, 1_000)),
                    signed(1, conflicting),
                    signed(2, receipt(1, 20, 1, 2, 1_000)),
                ],
            ),
            &verify,
        )
        .unwrap();
    assert_eq!(entry.newly_quarantined, vec![10]);
    assert_eq!(entry.operator(10).unwrap().credit_units, 0);
    assert_eq!(entry.operator(20).unwrap().credit_units, 50);
}

#[test]
fn input_order_never_changes_settlement_and_encode_roundtrips() {
    let build = |reverse: bool| {
        let mut ledger = new_ledger();
        let mut bonds = vec![bond(10, 1, 2_000), bond(20, 2, 1_000), bond(30, 3, 1_000)];
        let mut assignments = vec![assignment(10, 1), assignment(20, 2), assignment(30, 3)];
        let mut receipts = vec![
            signed(1, receipt(1, 10, 1, 1, 2_000)),
            signed(2, receipt(1, 20, 1, 2, 1_000)),
            signed(3, receipt(1, 30, 1, 3, 1_000)),
        ];
        if reverse {
            bonds.reverse();
            assignments.reverse();
            receipts.reverse();
        }
        let mut epoch_input = input(1, 400, bonds, assignments, receipts);
        epoch_input.config.external_payment = Some(ExternalPaymentPool {
            amount_minor_units: 10_000,
            currency_label: "USD",
        });
        ledger.settle_epoch(&epoch_input, &verify).unwrap();
        ledger
    };
    let forward = build(false);
    let reversed = build(true);
    assert_eq!(forward.head_hash(), reversed.head_hash());
    assert_eq!(forward.balances(), reversed.balances());

    // External pool is capped like credit: weights 20/10/10 of 40,
    // pool 400 -> caps 200/100/100; external 10,000 split by work
    // 2:1:1 -> 5,000/2,500/2,500, within caps.
    let entry = &forward.entries()[0];
    assert_eq!(
        entry
            .operator(10)
            .unwrap()
            .external_payment_if_paid_minor_units,
        Some(5_000)
    );

    let encoded = forward.encode();
    let mut restored = ReplayContributionLedger::decode(&encoded).unwrap();
    assert_eq!(restored.head_hash(), forward.head_hash());
    assert_eq!(restored.balances(), forward.balances());
    assert_eq!(restored.seen_receipt_count(), forward.seen_receipt_count());
    restored.verify_chain().unwrap();

    // Restored ledger keeps settling and still rejects replays of
    // receipts settled before the restart.
    let replay = signed(1, receipt(1, 10, 1, 1, 2_000));
    let entry = restored
        .settle_epoch(
            &input(
                2,
                100,
                vec![bond(10, 1, 1_000)],
                vec![assignment(10, 9)],
                vec![replay, signed(1, receipt(2, 10, 2, 9, 1_000))],
            ),
            &verify,
        )
        .unwrap();
    assert_eq!(entry.receipts_replay_duplicates, 1);
    assert_eq!(entry.operator(10).unwrap().credit_units, 100);

    // Tampering, truncation, and trailing bytes are all refused.
    let mut tampered = encoded.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 1;
    assert!(ReplayContributionLedger::decode(&tampered).is_err());
    assert!(ReplayContributionLedger::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded;
    trailing.push(0);
    assert!(ReplayContributionLedger::decode(&trailing).is_err());
}

#[test]
fn refused_settlement_never_mutates_the_ledger() {
    let mut ledger = new_ledger();
    ledger
        .settle_epoch(
            &input(
                1,
                100,
                vec![bond(10, 1, 1_000)],
                vec![assignment(10, 1)],
                vec![signed(1, receipt(1, 10, 1, 1, 1_000))],
            ),
            &verify,
        )
        .unwrap();
    let head = ledger.head_hash();
    let balance = ledger.balance_of(10);
    let seen = ledger.seen_receipt_count();

    // Total weight beyond the configured maximum fails closed.
    let err = ledger
        .settle_epoch(
            &input(2, 100, vec![bond(10, 1, u64::MAX / 2)], vec![], vec![]),
            &verify,
        )
        .unwrap_err();
    assert!(matches!(err, LedgerError::TotalWeightExceeded { .. }));
    assert_eq!(ledger.head_hash(), head);
    assert_eq!(ledger.balance_of(10), balance);
    assert_eq!(ledger.seen_receipt_count(), seen);
    assert_eq!(ledger.entries().len(), 1);
}
