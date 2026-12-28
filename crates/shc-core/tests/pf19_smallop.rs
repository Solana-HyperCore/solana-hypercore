//! Small-operator hardening (respawn; no earlier file).
//!
//! Simple words: a guessable salt/answer shaped as a repeating
//! 5/7/9-byte pattern must earn zero, flipping a signed receipt's
//! evidence flag must break its signature, quota carry must not
//! bypass the per-weight rate limit, a bond locked shorter than
//! the stated lock horizon must earn zero, equivocating in
//! another role must quarantine, and a cap-exceeding front-runner
//! must not burn an honest operator's bond. Credit is accounting
//! only: no token, no payout promise, no real payer is asserted.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::contribution::{
    BoundAssignment, EpochConfig, ReceiptNetworkConfig, RootEvidence, SignedWorkReceipt,
    WorkReceipt, aggregate_epoch_bound_signed, assign_chunk_challenges,
};
use shc_core::hash::hash_domain;
use shc_core::replay_contribution_ledger::{
    BondSnapshot, EpochInput, ReplayContributionLedger, ReplayLedgerConfig,
};
use shc_core::small_operator::Role;
use shc_core::small_operator::identity::{
    IdentityCostParams, IdentityRegistration, QuotaCarry, evaluate_registrations,
};
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundRejection, BoundReveal, ReceiptSubmission,
    RevealedSeed, RootCommitment, RootCommitmentSubmission, SeedCommitment, VerifyContext,
    WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration, WorkProofReceipt, bound_reveal_signing_bytes,
    derive_challenge_id, root_commitment_digest, seed_commitment_digest, verify_bound_credit,
    verify_seed_reveal,
};

// ---------- bound work-proof harness (real SHA-256 + Ed25519) ----------

const EPOCH: u64 = 5;
const SEED: [u8; 32] = [7u8; 32];

fn revealed() -> &'static RevealedSeed {
    Box::leak(Box::new(
        verify_seed_reveal(
            &hash_domain,
            &SeedCommitment {
                epoch: EPOCH,
                commitment: seed_commitment_digest(&hash_domain, EPOCH, &SEED),
                committed_slot: 10,
                registration_close_slot: 20,
            },
            EPOCH,
            SEED,
            21,
        )
        .unwrap(),
    ))
}
fn key_seed(op: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[24..].copy_from_slice(&op.to_be_bytes());
    s[0] = 0xA5;
    s
}
fn pubkey(op: u64) -> [u8; 32] {
    sign_message(&key_seed(op), b"pubkey probe").1
}
fn roots() -> Vec<[u8; 32]> {
    (0..10u64)
        .map(|c| hash_domain(b"pf19 canonical root", &[&c.to_be_bytes()]))
        .collect()
}
fn response(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(
        b"pf19 private response",
        &[&op.to_be_bytes(), &chunk.to_be_bytes()],
    )
}
fn salt(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(b"pf19 salt", &[&op.to_be_bytes(), &chunk.to_be_bytes()])
}
fn wp_receipt(op: u64, chunk: u64) -> WorkProofReceipt {
    let mut r = WorkProofReceipt {
        version: WORK_PROOF_RECEIPT_VERSION,
        operator_id: op,
        epoch: EPOCH,
        chunk_id: chunk,
        challenge_id: derive_challenge_id(&hash_domain, &SEED, EPOCH, op, chunk),
        claimed_root: roots()[chunk as usize],
        txs_verified: 1_000,
        nonce: chunk + 1,
        signature: [0u8; 64],
    };
    r.signature = sign_message(&key_seed(op), &r.signing_bytes()).0;
    r
}
fn commitment(op: u64, chunk: u64, resp: [u8; 32], salt: [u8; 32]) -> RootCommitmentSubmission {
    let challenge_id = derive_challenge_id(&hash_domain, &SEED, EPOCH, op, chunk);
    let mut c = RootCommitment {
        operator_id: op,
        epoch: EPOCH,
        chunk_id: chunk,
        challenge_id,
        commitment: root_commitment_digest(
            &hash_domain,
            op,
            EPOCH,
            chunk,
            &challenge_id,
            130,
            160,
            &resp,
            &salt,
        ),
        signature: [0u8; 64],
    };
    c.signature = sign_message(&key_seed(op), &c.signing_bytes()).0;
    RootCommitmentSubmission {
        commitment: c,
        observed_slot: 120,
    }
}
fn reveal(op: u64, chunk: u64, resp: [u8; 32], salt: [u8; 32]) -> BoundReveal {
    let receipt = wp_receipt(op, chunk);
    let bytes = bound_reveal_signing_bytes(
        op,
        EPOCH,
        chunk,
        &receipt.challenge_id,
        130,
        160,
        &resp,
        &salt,
        &receipt.digest(&hash_domain),
    );
    BoundReveal {
        submission: ReceiptSubmission {
            receipt,
            observed_slot: 170,
        },
        response_root: resp,
        salt,
        signature: sign_message(&key_seed(op), &bytes).0,
    }
}
fn run_bound(
    expected: &[(u64, u64, [u8; 32])],
    commitments: &[RootCommitmentSubmission],
    reveals: &[BoundReveal],
) -> shc_core::small_operator::work_proof::BoundCreditReport {
    let roots = roots();
    let challenged = [(1u64, 3u64), (2, 3)];
    let context = VerifyContext {
        epoch: EPOCH,
        revealed: revealed(),
        num_chunks: 10,
        txs_per_chunk: 1_000,
        issued_slot: 100,
        deadline_slot: 200,
        canonical_roots: &roots,
    };
    let policy = BoundChallengePolicy {
        assignment: AssignmentPolicy {
            challenged: &challenged,
            max_verified_per_operator: 4,
            replication_cap: 10,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: expected,
    };
    let registry: Vec<WorkKeyRegistration> = [1u64, 2]
        .iter()
        .map(|&op| WorkKeyRegistration {
            operator_id: op,
            work_pubkey: pubkey(op),
            registered_epoch: EPOCH - 1,
            revoked_epoch: None,
        })
        .collect();
    verify_bound_credit(
        &hash_domain,
        &verify_signature,
        &context,
        &policy,
        &registry,
        commitments,
        reveals,
    )
    .unwrap()
}
fn patterned(period: usize) -> [u8; 32] {
    // Distinct, non-arithmetic pattern bytes, repeated with a
    // non-divisor period: determined by `period` bytes only.
    let base: Vec<u8> = (0..period)
        .map(|i| 0x31u8.wrapping_add((i as u8).wrapping_mul(37)))
        .collect();
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = base[i % period];
    }
    out
}

#[test]
fn non_divisor_period_patterns_earn_zero_as_salt_and_response() {
    // Control: honest pair credits.
    let honest = run_bound(
        &[(1, 3, response(1, 3)), (2, 3, response(2, 3))],
        &[
            commitment(1, 3, response(1, 3), salt(1, 3)),
            commitment(2, 3, response(2, 3), salt(2, 3)),
        ],
        &[
            reveal(1, 3, response(1, 3), salt(1, 3)),
            reveal(2, 3, response(2, 3), salt(2, 3)),
        ],
    );
    assert_eq!(honest.credited, 2, "{honest:?}");

    for period in [3usize, 5, 7, 9, 11, 13, 15] {
        let guessable = patterned(period);
        // As salt: dictionary-searchable commitment hiding.
        let report = run_bound(
            &[(1, 3, response(1, 3)), (2, 3, response(2, 3))],
            &[
                commitment(1, 3, response(1, 3), guessable),
                commitment(2, 3, response(2, 3), salt(2, 3)),
            ],
            &[
                reveal(1, 3, response(1, 3), guessable),
                reveal(2, 3, response(2, 3), salt(2, 3)),
            ],
        );
        assert_eq!(
            report.credited_pairs(),
            vec![(2, 3)],
            "period {period} salt: {report:?}"
        );
        assert_eq!(report.rejected(BoundRejection::PredictableSalt), 1);
        // As expected response: commit the pattern, no execution.
        let report = run_bound(
            &[(1, 3, guessable), (2, 3, response(2, 3))],
            &[
                commitment(1, 3, guessable, salt(1, 3)),
                commitment(2, 3, response(2, 3), salt(2, 3)),
            ],
            &[
                reveal(1, 3, guessable, salt(1, 3)),
                reveal(2, 3, response(2, 3), salt(2, 3)),
            ],
        );
        assert_eq!(
            report.credited_pairs(),
            vec![(2, 3)],
            "period {period} response: {report:?}"
        );
        assert_eq!(report.rejected(BoundRejection::PublicRootResponse), 1);
    }
}

// ---------- contribution signed-receipt flag binding ----------

fn work_receipt(id: u64, op: u64, work: u8, flag: bool) -> WorkReceipt {
    WorkReceipt {
        receipt_id: id,
        operator_id: op,
        epoch: 1,
        role: Role::ReplayVerifier,
        coverage_permille: 50,
        txs_verified: 1_000,
        txs_relayed: 0,
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 3_600,
        work_key: [work; 32],
        root_evidence: Some(RootEvidence {
            hash: [200 + work; 32],
            checked_against_canonical_root: flag,
        }),
    }
}
fn signed(seed: u8, receipt: WorkReceipt) -> SignedWorkReceipt {
    SignedWorkReceipt {
        signature: sign_message(&[seed; 32], &receipt.signing_bytes()).0,
        receipt,
    }
}
fn assignment(op: u64, work: u8) -> BoundAssignment {
    BoundAssignment {
        operator_id: op,
        work_key: [work; 32],
        assigned_root: [200 + work; 32],
        role: Role::ReplayVerifier,
        max_coverage_permille: 100,
        max_txs_verified: 100_000,
        max_txs_relayed: 0,
        max_txs_archived: 0,
        max_bytes_served: 0,
        max_duration_secs: 86_400,
    }
}

#[test]
fn flipping_signed_evidence_flag_breaks_signature_and_earns_zero() {
    // The flag is inside the signed bytes now: the two encodings
    // differ, so a post-signing flip is tampering, not a free
    // upgrade from unchecked to checked evidence.
    assert_ne!(
        work_receipt(1, 1, 1, false).signing_bytes(),
        work_receipt(1, 1, 1, true).signing_bytes()
    );
    let config = EpochConfig::new(1, 100, 1);
    let honest = signed(1, work_receipt(1, 1, 1, false));
    let mut flipped = signed(2, work_receipt(1, 2, 2, false));
    flipped
        .receipt
        .root_evidence
        .as_mut()
        .unwrap()
        .checked_against_canonical_root = true;
    let bound = aggregate_epoch_bound_signed(
        &config,
        &[honest, flipped],
        &[assignment(1, 1), assignment(2, 2)],
        &[(1, 100), (2, 100)],
        &[
            (1, sign_message(&[1u8; 32], b"").1),
            (2, sign_message(&[2u8; 32], b"").1),
        ],
        &verify_signature,
    )
    .unwrap();
    let credit = |op: u64| {
        bound
            .aggregation
            .operators
            .iter()
            .find(|o| o.operator_id == op)
            .map_or(0, |o| o.credit_units)
    };
    assert_eq!(
        credit(1),
        100,
        "honest signed-as-unchecked still credits via assigned root"
    );
    assert_eq!(credit(2), 0, "flag-flipped forgery earns zero");
    assert_eq!(bound.aggregation.allocated_credit_units, 100);
}

#[test]
fn zero_seed_simulation_assignment_is_refused() {
    let mut cfg = ReceiptNetworkConfig {
        epoch: 1,
        seed: [0u8; 32],
        num_chunks: 10,
        txs_per_chunk: 100,
        replication: 2,
        credit_pool_units: 100,
    };
    assert!(assign_chunk_challenges(&cfg, &[1, 2, 3]).is_err());
    cfg.seed = [9u8; 32];
    assert_eq!(assign_chunk_challenges(&cfg, &[1, 2, 3]).unwrap().len(), 10);
}

// ---------- identity: quota carry rate cap + front-runner ----------

#[test]
fn quota_carry_capped_never_bypasses_rate_limit_or_multiplies_under_split() {
    let params = IdentityCostParams::illustrative(); // rate 2 / weight / epoch
    // Raw proportional share: weight 1 of 10, 1,000 slots = 100.
    // That is 50x the rate limit (2) and must not be the quota.
    let mut raw = QuotaCarry::new();
    assert_eq!(raw.advance_for_epoch(1, 1_000, 1, 10), 100);
    let mut capped = QuotaCarry::new();
    for epoch in 1..=5u64 {
        assert_eq!(
            capped.advance_for_epoch_capped(&params, epoch, 1_000, 1, 10),
            2
        );
        // Same-epoch replay mints nothing.
        assert_eq!(
            capped.advance_for_epoch_capped(&params, epoch, 1_000, 1, 10),
            0
        );
    }
    // Invalid params do not consume the epoch.
    let mut bad = params;
    bad.credited_receipts_per_weight_unit_epoch = 0;
    let mut carry = QuotaCarry::new();
    assert_eq!(carry.advance_for_epoch_capped(&bad, 7, 1_000, 1, 10), 0);
    assert_eq!(carry.advance_for_epoch_capped(&params, 7, 1_000, 1, 10), 2);

    // Split: weight 10 as one identity vs ten weight-1 identities,
    // same total weight and slot budget, over 20 epochs. Capped
    // split total never exceeds the single identity's.
    let single: u64 = {
        let mut c = QuotaCarry::new();
        (1..=20u64)
            .map(|e| c.advance_for_epoch_capped(&params, e, 1_000, 10, 100))
            .sum()
    };
    let split: u64 = (0..10)
        .map(|_| {
            let mut c = QuotaCarry::new();
            (1..=20u64)
                .map(|e| c.advance_for_epoch_capped(&params, e, 1_000, 1, 100))
                .sum::<u64>()
        })
        .sum();
    assert_eq!(single, 400); // min(proportional 100, rate 20) x 20
    assert!(split <= single, "split {split} beat single {single}");
}

#[test]
fn cap_exceeding_front_runner_does_not_burn_honest_bond_or_digest() {
    let params = IdentityCostParams::illustrative(); // max_total_weight 100_000
    let reg = |op: u64, bond_id: u64, units: u64, digest_byte: u8| IdentityRegistration {
        operator_id: op,
        bond_id,
        bond_units: units,
        work_proof_units: 50,
        work_proof_digest: [digest_byte; 32],
        registered_epoch: 0,
        lock_until_epoch: 10,
    };
    // Attacker first: copies the victim's bond id and work-proof
    // digest but claims a bond whose weight exceeds the total cap.
    // It must be classified zero WITHOUT claiming either id, so the
    // honest victim recorded after it keeps full weight.
    let evaluated = evaluate_registrations(
        &params,
        &[reg(99, 555, 20_000_000, 0xEE), reg(1, 555, 5_000, 0xEE)],
        1,
    )
    .unwrap();
    let victim = evaluated.iter().find(|e| e.operator_id == 1).unwrap();
    let attacker = evaluated.iter().find(|e| e.operator_id == 99).unwrap();
    assert_eq!(victim.weight, 50, "{evaluated:?}");
    assert_eq!(attacker.weight, 0);
    assert!(!attacker.reasons.is_empty());
}

// ---------- replay ledger: lock horizon + cross-role equivocation ----------

fn bond(op: u64, seed: u8, units: u64, lock_until: u64) -> BondSnapshot {
    BondSnapshot {
        operator_id: op,
        bond_id: 10_000 + op,
        bond_units: units,
        work_pubkey: sign_message(&[seed; 32], b"").1,
        registered_epoch: 0,
        lock_until_epoch: lock_until,
    }
}

#[test]
fn bond_locked_shorter_than_lock_horizon_earns_zero() {
    // Long stated bond lock (10 epochs), short dispute window (1):
    // a bond locked only through epoch+1 previously admitted.
    let mut config = ReplayLedgerConfig::illustrative();
    config.identity.bond_lock_epochs = 10;
    config.dispute_lock_epochs = 1;
    let settle = |lock_until: u64| {
        let mut ledger = ReplayContributionLedger::new(config).unwrap();
        ledger
            .settle_epoch(
                &EpochInput {
                    config: EpochConfig::new(1, 100, 1),
                    bonds: vec![bond(1, 1, 1_000, lock_until)],
                    assignments: vec![assignment(1, 1)],
                    receipts: vec![signed(1, work_receipt(1, 1, 1, false))],
                },
                &verify_signature,
            )
            .unwrap()
    };
    // Epoch 1: identity horizon needs lock_until >= 1 + 10 - 1 = 10.
    let short = settle(2);
    assert_eq!(short.operator(1).unwrap().weight, 0, "{short:?}");
    assert_eq!(short.operator(1).unwrap().credit_units, 0);
    let enough = settle(10);
    assert_eq!(enough.operator(1).unwrap().weight, 10);
    assert_eq!(enough.operator(1).unwrap().credit_units, 100);

    // Zero / dust slash pricing is refused at config time.
    let mut no_slash = ReplayLedgerConfig::illustrative();
    no_slash.identity.slash_bps_on_fake = 0;
    assert!(ReplayContributionLedger::new(no_slash).is_err());
}

#[test]
fn cross_role_equivocation_quarantines_and_honest_unaffected() {
    let mut ledger = ReplayContributionLedger::new(ReplayLedgerConfig::illustrative()).unwrap();
    let bonds = vec![bond(1, 1, 1_000, 1_000), bond(2, 2, 1_000, 1_000)];
    // Epoch 1: op1 honest replay receipt id 1; op2 honest.
    let entry = ledger
        .settle_epoch(
            &EpochInput {
                config: EpochConfig::new(1, 100, 1),
                bonds: bonds.clone(),
                assignments: vec![assignment(1, 1), assignment(2, 2)],
                receipts: vec![
                    signed(1, work_receipt(1, 1, 1, false)),
                    signed(2, work_receipt(1, 2, 2, false)),
                ],
            },
            &verify_signature,
        )
        .unwrap();
    assert_eq!(entry.operator(1).unwrap().credit_units, 50);

    // Epoch 2: op1 signs a conflicting receipt reusing id 1 in the
    // relay role (previously filtered before signature check, so
    // it evaded equivocation entirely), plus an honest-looking
    // replay receipt. Both must earn zero and op1 quarantines;
    // op2 is untouched.
    let mut relay_conflict = work_receipt(1, 1, 3, false);
    relay_conflict.epoch = 2;
    relay_conflict.role = Role::StateDiffRelay;
    relay_conflict.txs_verified = 0;
    relay_conflict.txs_relayed = 1_000;
    let mut honest2 = work_receipt(2, 1, 3, false);
    honest2.epoch = 2;
    let mut other = work_receipt(2, 2, 4, false);
    other.epoch = 2;
    let entry = ledger
        .settle_epoch(
            &EpochInput {
                config: EpochConfig::new(2, 100, 1),
                bonds,
                assignments: vec![assignment(1, 3), assignment(2, 4)],
                receipts: vec![
                    signed(1, relay_conflict),
                    signed(1, honest2),
                    signed(2, other),
                ],
            },
            &verify_signature,
        )
        .unwrap();
    assert_eq!(entry.newly_quarantined, vec![1], "{entry:?}");
    assert_eq!(entry.operator(1).unwrap().credit_units, 0);
    assert_eq!(entry.operator(2).unwrap().credit_units, 50);
    assert!(ledger.is_quarantined(1));
    ledger.verify_chain().unwrap();
}
