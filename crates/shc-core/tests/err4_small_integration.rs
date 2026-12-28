//! Small-operator integration audit.
//!
//! Simple words: one honest path is wired through every layer —
//! verified bonded identities, exact work-key registry, bound
//! private-input work proof, final credited pairs, proportional
//! credit + distinct-coverage accounting, signed bound contribution
//! aggregation, and the multi-epoch replay ledger. At each seam an
//! attacker tries the same tricks: split one bond into Sybil
//! siblings, copy a root/receipt/pair, forge a signature, inflate
//! counts, swap role, replay a batch/receipt/pair in this or the
//! next epoch, equivocate, or reuse a stale/inflated budget. The
//! invariant every time: summed actor credit never beats the
//! single-identity bound, copied/replayed work earns exactly zero,
//! honest credit is unchanged by attacks, allocated + undistributed
//! equals the pool, and no row ever exceeds its bond-share cap.
//!
//! Trust points are not hidden: the identity verifier closure is a
//! labelled stand-in (no custody/proof system exists in this crate),
//! and assignments, expected private responses, canonical roots,
//! caps, pubkeys, and bond snapshots are caller-supplied inputs that
//! this test derives only from the verified set / registry / final
//! credited pairs — never from the attacker. The proportional,
//! contribution, and replay-ledger figures below are alternative
//! allocations of the same epoch pool and must never be summed
//! together. Credit is accounting only: no token, no payout
//! promise, no vote.

use shc_core::auth::{sign_message, verify_signature};
use shc_core::contribution::{
    BoundAssignment, BoundEpochAggregation, EpochConfig, ExternalPaymentPool, RootEvidence,
    SignedWorkReceipt, WorkReceipt, aggregate_epoch_bound_signed, bound_work_key,
};
use shc_core::hash::hash_domain;
use shc_core::replay_contribution_ledger::{
    BondSnapshot, EpochInput, ReplayContributionLedger, ReplayLedgerConfig,
};
use shc_core::small_operator::identity::{
    IdentityCostParams, IdentityRegistration, VerifiedIdentitySet, verify_identity_set,
};
use shc_core::small_operator::work_proof::{
    AssignmentPolicy, BoundChallengePolicy, BoundCreditLedger, BoundReveal, ReceiptSubmission,
    RevealedSeed, RootCommitment, RootCommitmentSubmission, SeedCommitment, VerifyContext,
    WORK_PROOF_RECEIPT_VERSION, WorkKeyRegistration, WorkProofReceipt, bound_reveal_signing_bytes,
    derive_challenge_id, root_commitment_digest, seed_commitment_digest, verify_seed_reveal,
};
use shc_core::small_operator::{
    Role, coverage_accounting, identity_cost_accounting, proportional_credit_accounting,
    verify_bound_credit_verified_identity,
};

const EPOCH: u64 = 5;
const SEED: [u8; 32] = [7u8; 32];
const NUM_CHUNKS: u64 = 10;
const REPLICATION_CAP: u64 = 3;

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
    (0..NUM_CHUNKS)
        .map(|c| hash_domain(b"integration canonical root", &[&c.to_be_bytes()]))
        .collect()
}
fn response(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(
        b"integration private response",
        &[&op.to_be_bytes(), &chunk.to_be_bytes()],
    )
}
fn salt(op: u64, chunk: u64) -> [u8; 32] {
    hash_domain(
        b"integration salt",
        &[&op.to_be_bytes(), &chunk.to_be_bytes()],
    )
}
fn registration(op: u64, bond_units: u64) -> IdentityRegistration {
    let mut digest = [0u8; 32];
    digest[24..].copy_from_slice(&op.to_be_bytes());
    digest[0] = 0xB0;
    IdentityRegistration {
        operator_id: op,
        bond_id: 10_000 + op,
        bond_units,
        work_proof_units: 50,
        work_proof_digest: digest,
        registered_epoch: EPOCH - 1,
        lock_until_epoch: 20,
    }
}
fn verified_set(bonds: &[(u64, u64)]) -> VerifiedIdentitySet {
    let regs: Vec<_> = bonds
        .iter()
        .map(|&(op, bond)| registration(op, bond))
        .collect();
    // Labelled stand-in verifier: custody binding is the named blocker.
    let verifier = |_: &IdentityRegistration, _: u64| true;
    verify_identity_set(&IdentityCostParams::illustrative(), &regs, EPOCH, &verifier).unwrap()
}
fn registry(ops: &[u64]) -> Vec<WorkKeyRegistration> {
    ops.iter()
        .map(|&op| WorkKeyRegistration {
            operator_id: op,
            work_pubkey: pubkey(op),
            registered_epoch: EPOCH - 1,
            revoked_epoch: None,
        })
        .collect()
}
fn proof_receipt(op: u64, chunk: u64) -> WorkProofReceipt {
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
fn commitment_with_salt(
    op: u64,
    chunk: u64,
    resp: [u8; 32],
    salt: [u8; 32],
) -> RootCommitmentSubmission {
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
fn commitment(op: u64, chunk: u64) -> RootCommitmentSubmission {
    commitment_with_salt(op, chunk, response(op, chunk), salt(op, chunk))
}
fn reveal(op: u64, chunk: u64) -> BoundReveal {
    reveal_with(op, chunk, response(op, chunk), salt(op, chunk))
}
fn reveal_with(op: u64, chunk: u64, resp: [u8; 32], salt: [u8; 32]) -> BoundReveal {
    let receipt = proof_receipt(op, chunk);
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

struct Pipeline {
    set: VerifiedIdentitySet,
    ops: Vec<u64>,
    challenged: Vec<(u64, u64)>,
    expected: Vec<(u64, u64, [u8; 32])>,
    commitments: Vec<RootCommitmentSubmission>,
    reveals: Vec<BoundReveal>,
    ledger: BoundCreditLedger,
    final_pairs: Vec<(u64, u64)>,
}

fn context<'a>(roots: &'a [[u8; 32]]) -> VerifyContext<'a> {
    VerifyContext {
        epoch: EPOCH,
        revealed: revealed(),
        num_chunks: NUM_CHUNKS,
        txs_per_chunk: 1_000,
        issued_slot: 100,
        deadline_slot: 200,
        canonical_roots: roots,
    }
}
fn policy<'a>(
    challenged: &'a [(u64, u64)],
    expected: &'a [(u64, u64, [u8; 32])],
) -> BoundChallengePolicy<'a> {
    BoundChallengePolicy {
        assignment: AssignmentPolicy {
            challenged,
            // Generous uniform quota: only verified weight may bind.
            max_verified_per_operator: 100,
            replication_cap: REPLICATION_CAP,
        },
        commit_deadline_slot: 130,
        root_disclosure_slot: 160,
        expected_responses: expected,
    }
}
impl Pipeline {
    fn verify_batch(
        &mut self,
        registry: &[WorkKeyRegistration],
        commitments: &[RootCommitmentSubmission],
        reveals: &[BoundReveal],
        total_slots: u64,
    ) -> Result<
        shc_core::small_operator::work_proof::BoundCreditReport,
        shc_core::small_operator::work_proof::WorkProofError,
    > {
        let roots = roots();
        let challenged = self.challenged.clone();
        let expected = self.expected.clone();
        verify_bound_credit_verified_identity(
            &hash_domain,
            &verify_signature,
            &context(&roots),
            &policy(&challenged, &expected),
            registry,
            commitments,
            reveals,
            &self.set,
            total_slots,
            &mut self.ledger,
        )
    }
}

/// Every listed operator is challenged on every chunk with its own
/// private response; only the weight-derived quota can bind.
fn run_pipeline(bonds: &[(u64, u64)], total_slots: u64) -> Pipeline {
    let set = verified_set(bonds);
    let ops: Vec<u64> = bonds.iter().map(|&(op, _)| op).collect();
    let challenged: Vec<(u64, u64)> = ops
        .iter()
        .flat_map(|&op| (0..NUM_CHUNKS).map(move |chunk| (op, chunk)))
        .collect();
    let expected: Vec<_> = challenged
        .iter()
        .map(|&(op, chunk)| (op, chunk, response(op, chunk)))
        .collect();
    let commitments: Vec<_> = challenged
        .iter()
        .map(|&(op, c)| commitment(op, c))
        .collect();
    let reveals: Vec<_> = challenged.iter().map(|&(op, c)| reveal(op, c)).collect();
    let mut pipe = Pipeline {
        set,
        ops,
        challenged,
        expected,
        commitments,
        reveals,
        ledger: BoundCreditLedger::new(EPOCH),
        final_pairs: Vec::new(),
    };
    let reg = registry(&pipe.ops.clone());
    let commitments = pipe.commitments.clone();
    let reveals = pipe.reveals.clone();
    let report = pipe
        .verify_batch(&reg, &commitments, &reveals, total_slots)
        .unwrap();
    assert_eq!(
        report.credited as usize,
        pipe.ledger.final_credited_pairs().len()
    );
    pipe.final_pairs = pipe.ledger.final_credited_pairs();
    pipe
}

fn work_key(epoch: u64, op: u64, chunk: u64) -> [u8; 32] {
    bound_work_key(
        epoch,
        chunk,
        &derive_challenge_id(&hash_domain, &SEED, epoch, op, chunk),
    )
}
fn assignments_for(epoch: u64, pairs: &[(u64, u64)]) -> Vec<BoundAssignment> {
    pairs
        .iter()
        .map(|&(op, chunk)| BoundAssignment {
            operator_id: op,
            work_key: work_key(epoch, op, chunk),
            assigned_root: roots()[chunk as usize],
            role: Role::ReplayVerifier,
            max_coverage_permille: 100,
            max_txs_verified: 1_000,
            max_txs_relayed: 0,
            max_txs_archived: 0,
            max_bytes_served: 0,
            max_duration_secs: 3_600,
        })
        .collect()
}
#[allow(clippy::too_many_arguments)]
fn signed_receipt(
    receipt_id: u64,
    op: u64,
    epoch: u64,
    chunk: u64,
    key: [u8; 32],
    txs_verified: u64,
    role: Role,
    signer: u64,
) -> SignedWorkReceipt {
    let receipt = WorkReceipt {
        receipt_id,
        operator_id: op,
        epoch,
        role,
        coverage_permille: 100,
        txs_verified,
        txs_relayed: if role == Role::StateDiffRelay {
            1_000
        } else {
            0
        },
        txs_archived: 0,
        bytes_served: 0,
        duration_secs: 3_600,
        work_key: key,
        root_evidence: Some(RootEvidence {
            hash: roots()[chunk as usize],
            checked_against_canonical_root: false,
        }),
    };
    SignedWorkReceipt {
        signature: sign_message(&key_seed(signer), &receipt.signing_bytes()).0,
        receipt,
    }
}
fn honest_signed(epoch: u64, pairs: &[(u64, u64)]) -> Vec<SignedWorkReceipt> {
    pairs
        .iter()
        .enumerate()
        .map(|(i, &(op, chunk))| {
            signed_receipt(
                epoch * 10_000 + i as u64 + 1,
                op,
                epoch,
                chunk,
                work_key(epoch, op, chunk),
                1_000,
                Role::ReplayVerifier,
                op,
            )
        })
        .collect()
}
fn epoch_config(epoch: u64, pool: u64) -> EpochConfig {
    let mut config = EpochConfig::new(epoch, pool, REPLICATION_CAP);
    config.external_payment = Some(ExternalPaymentPool {
        amount_minor_units: pool,
        currency_label: "USD",
    });
    config
}
/// Signed bound aggregation with caps/pubkeys/assignments derived
/// only from the verified set, registry, and final pairs.
fn contribution(pipe: &Pipeline, pool: u64, extra: &[SignedWorkReceipt]) -> BoundEpochAggregation {
    let caps = pipe.set.credit_caps_epoch(EPOCH, pool).unwrap();
    let pubkeys: Vec<_> = pipe.ops.iter().map(|&op| (op, pubkey(op))).collect();
    let mut receipts = honest_signed(EPOCH, &pipe.final_pairs);
    receipts.extend_from_slice(extra);
    aggregate_epoch_bound_signed(
        &epoch_config(EPOCH, pool),
        &receipts,
        &assignments_for(EPOCH, &pipe.final_pairs),
        &caps,
        &pubkeys,
        &verify_signature,
    )
    .unwrap()
}
fn credit_of(bound: &BoundEpochAggregation, op: u64) -> u64 {
    bound
        .aggregation
        .operators
        .iter()
        .find(|o| o.operator_id == op)
        .map(|o| o.credit_units)
        .unwrap_or(0)
}
fn proportional_row(
    accounting: &shc_core::small_operator::ProportionalCreditAccounting,
    op: u64,
) -> shc_core::small_operator::ProportionalCreditRow {
    *accounting
        .rows
        .iter()
        .find(|r| r.operator_id == op)
        .unwrap()
}

#[test]
fn end_to_end_exact_proportional_and_contribution_agree_under_cap() {
    // Weights 100/10/10, 12 slots: quotas 10/1/1 despite every
    // operator being challenged on all 10 chunks.
    let pipe = run_pipeline(&[(1, 10_000), (2, 1_000), (3, 1_000)], 12);
    let count = |op: u64| pipe.final_pairs.iter().filter(|&&(o, _)| o == op).count();
    assert_eq!((count(1), count(2), count(3)), (10, 1, 1));

    // Pool 9,999: op1 uncapped 8,332 = cap floor(9,999*100/120);
    // op2/op3 833 each. One unit stays undistributed, never past cap.
    let acct =
        proportional_credit_accounting(&pipe.set, EPOCH, 9_999, 12, &pipe.final_pairs).unwrap();
    assert_eq!(acct.allocated_units, 9_998);
    assert_eq!(acct.undistributed_units, 1);
    assert_eq!(acct.allocated_units + acct.undistributed_units, 9_999);
    assert_eq!(proportional_row(&acct, 1).credit_units, 8_332);
    assert_eq!(proportional_row(&acct, 2).credit_units, 833);
    assert_eq!(proportional_row(&acct, 3).credit_units, 833);
    for row in &acct.rows {
        assert!(row.credit_units <= row.cap_units, "{row:?}");
        assert!(row.quota_capped_chunks <= row.slot_quota, "{row:?}");
    }
    assert!(acct.label.contains("no payout promise"));

    // Reversed + duplicated pair list: identical allocation.
    let mut replayed = pipe.final_pairs.clone();
    replayed.reverse();
    replayed.extend_from_slice(&pipe.final_pairs);
    let again = proportional_credit_accounting(&pipe.set, EPOCH, 9_999, 12, &replayed).unwrap();
    assert_eq!(again.rows, acct.rows);
    assert_eq!(again.allocated_units, acct.allocated_units);

    // Coverage: duplicates/unknown/zero pairs never inflate distinct.
    let mut pairs = pipe.final_pairs.clone();
    pairs.extend_from_slice(&pipe.final_pairs);
    pairs.push((99, 0));
    pairs.push((0, 1));
    let cov = coverage_accounting(&pipe.set, EPOCH, NUM_CHUNKS, 2, &pairs).unwrap();
    assert_eq!(cov.credited_slots, 12);
    assert_eq!(cov.duplicate_pairs, 12);
    assert_eq!(cov.rejected_pairs, 2);
    assert_eq!(cov.distinct_chunks_covered, NUM_CHUNKS);
    assert_eq!(cov.distinct_coverage_permille, 1_000);
    assert!(cov.label.contains("not independent actors"));

    // Signed contribution layer agrees exactly, including the cap
    // trimming the largest-remainder unit (8,333 -> 8,332).
    let bound = contribution(&pipe, 9_999, &[]);
    assert!(!bound.aggregation.unsigned_simulation_only);
    assert_eq!(bound.aggregation.allocated_credit_units, 9_998);
    assert_eq!(bound.credit_capped_units, 1);
    assert_eq!(credit_of(&bound, 1), 8_332);
    assert_eq!(credit_of(&bound, 2), 833);
    assert_eq!(credit_of(&bound, 3), 833);
    for op in &bound.aggregation.operators {
        assert_eq!(
            op.external_payment_if_paid_minor_units,
            Some(op.credit_units),
            "external share is capped like credit (pool-sized external pool)"
        );
    }
}

#[test]
fn sybil_split_end_to_end_never_beats_single_identity() {
    // Single: actor op1 bonds 20,000, honest op2 bonds 20,000.
    let single = run_pipeline(&[(1, 20_000), (2, 20_000)], 20);
    // Split: same actor budget as op11+op12 at 10,000 each.
    let split = run_pipeline(&[(11, 10_000), (12, 10_000), (2, 20_000)], 20);

    let actor_slots = |pipe: &Pipeline, actor: &[u64]| {
        pipe.final_pairs
            .iter()
            .filter(|&&(op, _)| actor.contains(&op))
            .count()
    };
    assert_eq!(actor_slots(&single, &[1]), 10);
    assert_eq!(
        actor_slots(&split, &[11, 12]),
        10,
        "split slots must not multiply"
    );

    let single_acct =
        proportional_credit_accounting(&single.set, EPOCH, 10_000, 20, &single.final_pairs)
            .unwrap();
    let split_acct =
        proportional_credit_accounting(&split.set, EPOCH, 10_000, 20, &split.final_pairs).unwrap();
    let actor_credit = |acct: &shc_core::small_operator::ProportionalCreditAccounting,
                        actor: &[u64]| {
        acct.rows
            .iter()
            .filter(|r| actor.contains(&r.operator_id))
            .map(|r| r.credit_units)
            .sum::<u64>()
    };
    assert_eq!(actor_credit(&single_acct, &[1]), 5_000);
    assert_eq!(actor_credit(&split_acct, &[11, 12]), 5_000);
    assert_eq!(split_acct.allocated_units, 10_000);

    let single_bound = contribution(&single, 10_000, &[]);
    let split_bound = contribution(&split, 10_000, &[]);
    assert_eq!(credit_of(&single_bound, 1), 5_000);
    assert_eq!(
        credit_of(&split_bound, 11) + credit_of(&split_bound, 12),
        5_000
    );
    assert_eq!(split_bound.aggregation.allocated_credit_units, 10_000);

    // Splitting burns strictly more identity cost for the same credit.
    let single_cost = identity_cost_accounting(&single.set, EPOCH).unwrap();
    let split_cost = identity_cost_accounting(&split.set, EPOCH).unwrap();
    assert_eq!(single_cost.total_epoch_cost_units, 140);
    assert_eq!(split_cost.total_epoch_cost_units, 190);
    assert_eq!(single_cost.total_weight, split_cost.total_weight);

    // Copied bond: op12 re-claims op11's bond id. Only the first
    // claim keeps weight; registering both work keys is refused and
    // the ledger stays empty (no partial credit on error).
    let mut regs = vec![
        registration(11, 10_000),
        registration(12, 10_000),
        registration(2, 20_000),
    ];
    regs[1].bond_id = regs[0].bond_id;
    let verifier = |_: &IdentityRegistration, _: u64| true;
    let set =
        verify_identity_set(&IdentityCostParams::illustrative(), &regs, EPOCH, &verifier).unwrap();
    assert_eq!(set.weight_of(11), 100);
    assert_eq!(set.weight_of(12), 0, "same bond cannot back two identities");
    let mut pipe = run_pipeline(&[(11, 10_000), (2, 20_000)], 20);
    pipe.set = set;
    let before = pipe.ledger.final_credited_pairs();
    let reg = registry(&[11, 12, 2]);
    let commitments = pipe.commitments.clone();
    let reveals = pipe.reveals.clone();
    assert!(pipe.verify_batch(&reg, &commitments, &reveals, 20).is_err());
    assert_eq!(pipe.ledger.final_credited_pairs(), before);
}

#[test]
fn copy_and_forgery_at_every_seam_earn_zero_honest_unchanged() {
    let mut pipe = run_pipeline(&[(1, 10_000), (2, 10_000)], 20);
    assert_eq!(pipe.final_pairs.len(), 20);
    let baseline = contribution(&pipe, 10_000, &[]);
    assert_eq!(
        (credit_of(&baseline, 1), credit_of(&baseline, 2)),
        (5_000, 5_000)
    );

    let honest = honest_signed(EPOCH, &pipe.final_pairs);
    let attacks = vec![
        // Unbonded copier 99 copies op1's work key + canonical root.
        signed_receipt(
            900_001,
            99,
            EPOCH,
            0,
            work_key(EPOCH, 1, 0),
            1_000,
            Role::ReplayVerifier,
            99,
        ),
        // Sibling op2 copies op1's assigned pair under its own id/key.
        signed_receipt(
            900_002,
            2,
            EPOCH,
            0,
            work_key(EPOCH, 1, 0),
            1_000,
            Role::ReplayVerifier,
            2,
        ),
        // Forged: names op1, signed by op2's key.
        signed_receipt(
            900_003,
            1,
            EPOCH,
            0,
            work_key(EPOCH, 1, 0),
            1_000,
            Role::ReplayVerifier,
            2,
        ),
        // Count inflation past the assignment bound (1,001 > 1,000).
        signed_receipt(
            900_004,
            1,
            EPOCH,
            0,
            work_key(EPOCH, 1, 0),
            1_001,
            Role::ReplayVerifier,
            1,
        ),
        // Role swap: assigned replay work claimed as relay.
        signed_receipt(
            900_005,
            1,
            EPOCH,
            0,
            work_key(EPOCH, 1, 0),
            0,
            Role::StateDiffRelay,
            1,
        ),
        // Exact replay of an honest signed receipt.
        honest[0],
        // Cross-epoch replay: last epoch's pair in next epoch's clothing.
        signed_receipt(
            900_006,
            1,
            EPOCH + 1,
            0,
            work_key(EPOCH, 1, 0),
            1_000,
            Role::ReplayVerifier,
            1,
        ),
        // New-id replay of the same assigned pair and counts.
        signed_receipt(
            900_007,
            1,
            EPOCH,
            0,
            work_key(EPOCH, 1, 0),
            1_000,
            Role::ReplayVerifier,
            1,
        ),
    ];
    let attacked = contribution(&pipe, 10_000, &attacks);
    assert_eq!(attacked.aggregation.allocated_credit_units, 10_000);
    assert_eq!(
        (credit_of(&attacked, 1), credit_of(&attacked, 2)),
        (5_000, 5_000)
    );
    assert_eq!(credit_of(&attacked, 99), 0);
    // Copier, sibling copy, forgery, inflation, role swap, exact
    // replay are excluded before aggregation; the cross-epoch
    // receipt is skipped invalid; the new-id replay is replication
    // capped inside aggregation. None blocks or dilutes honest work.
    assert_eq!(attacked.receipts_zero_credit_unassigned, 6, "{attacked:?}");
    assert_eq!(
        attacked.aggregation.receipts_skipped_invalid, 1,
        "{attacked:?}"
    );

    // Work-proof seam: unregistered copier 99 submits a commitment +
    // reveal copying op1's private response after disclosure.
    let reg = registry(&pipe.ops.clone());
    let copy_commit = commitment_with_salt(99, 0, response(1, 0), salt(99, 0));
    let copy_reveal = reveal_with(99, 0, response(1, 0), salt(99, 0));
    let report = pipe
        .verify_batch(&reg, &[copy_commit], &[copy_reveal], 20)
        .unwrap();
    assert_eq!(report.credited, 0, "{report:?}");
    assert_eq!(pipe.ledger.final_credited_pairs(), pipe.final_pairs);

    // Accounting seam: injecting the copier's pair changes nothing.
    let mut pairs = pipe.final_pairs.clone();
    pairs.push((99, 0));
    pairs.push((99, 0));
    let acct = proportional_credit_accounting(&pipe.set, EPOCH, 10_000, 20, &pairs).unwrap();
    assert_eq!(acct.allocated_units, 10_000);
    assert_eq!(proportional_row(&acct, 99).credit_units, 0);
    assert_eq!(proportional_row(&acct, 99).cap_units, 0);
}

#[test]
fn replay_equivocation_and_failed_batches_do_not_mint_or_mutate() {
    let mut pipe = run_pipeline(&[(1, 10_000), (2, 10_000)], 20);
    let reg = registry(&pipe.ops.clone());

    // Whole-batch replay, shuffled: zero new credit, final unchanged.
    let mut commitments = pipe.commitments.clone();
    let mut reveals = pipe.reveals.clone();
    commitments.reverse();
    reveals.reverse();
    let report = pipe.verify_batch(&reg, &commitments, &reveals, 20).unwrap();
    assert_eq!(report.credited, 0, "{report:?}");
    assert_eq!(pipe.ledger.final_credited_pairs(), pipe.final_pairs);

    // Failed batches mutate nothing: inflated slot budget, registry
    // with an unbonded operator, and a shared work pubkey.
    let commitments = pipe.commitments.clone();
    let reveals = pipe.reveals.clone();
    assert!(
        pipe.verify_batch(
            &reg,
            &commitments,
            &reveals,
            NUM_CHUNKS * REPLICATION_CAP + 1
        )
        .is_err()
    );
    assert!(pipe.verify_batch(&reg, &commitments, &reveals, 0).is_err());
    assert!(
        pipe.verify_batch(&registry(&[1, 2, 99]), &commitments, &reveals, 20)
            .is_err()
    );
    let mut shared_key = reg.clone();
    shared_key[1].work_pubkey = shared_key[0].work_pubkey;
    assert!(
        pipe.verify_batch(&shared_key, &commitments, &reveals, 20)
            .is_err()
    );
    assert_eq!(pipe.ledger.final_credited_pairs(), pipe.final_pairs);

    // Equivocation: a second, different signed commitment for (1,0)
    // retroactively removes exactly that pair from final credit.
    let alt_salt = hash_domain(b"integration alt salt", &[&1u64.to_be_bytes()]);
    let alt_commit = commitment_with_salt(1, 0, response(1, 0), alt_salt);
    let report = pipe
        .verify_batch(&reg, &[alt_commit], &[reveal(1, 0)], 20)
        .unwrap();
    assert_eq!(report.credited, 0, "{report:?}");
    assert!(pipe.ledger.is_equivocated_pair(1, 0));
    let final_pairs = pipe.ledger.final_credited_pairs();
    assert_eq!(final_pairs.len(), 19);
    assert!(!final_pairs.contains(&(1, 0)));

    // Accounting follows final pairs only: op1 9 chunks -> 4,736,
    // op2 capped at 5,000, remainder undistributed (not to op2).
    let acct = proportional_credit_accounting(&pipe.set, EPOCH, 10_000, 20, &final_pairs).unwrap();
    assert_eq!(proportional_row(&acct, 1).credit_units, 4_736);
    assert_eq!(proportional_row(&acct, 2).credit_units, 5_000);
    assert_eq!(acct.allocated_units, 9_736);
    assert_eq!(acct.undistributed_units, 264);
    let cov = coverage_accounting(&pipe.set, EPOCH, NUM_CHUNKS, 2, &final_pairs).unwrap();
    assert_eq!(cov.credited_slots, 19);
    assert_eq!(cov.distinct_chunks_covered, NUM_CHUNKS);
    assert_eq!(cov.chunks_at_replication_target, 9);
}

#[test]
fn replay_ledger_cross_epoch_replay_copy_forgery_and_quarantine() {
    let pipe = run_pipeline(&[(1, 10_000), (2, 10_000)], 20);
    let bonds = vec![
        BondSnapshot {
            operator_id: 1,
            bond_id: 10_001,
            bond_units: 10_000,
            work_pubkey: pubkey(1),
            registered_epoch: EPOCH - 1,
            lock_until_epoch: 20,
        },
        BondSnapshot {
            operator_id: 2,
            bond_id: 10_002,
            bond_units: 10_000,
            work_pubkey: pubkey(2),
            registered_epoch: EPOCH - 1,
            lock_until_epoch: 20,
        },
    ];
    let mut ledger = ReplayContributionLedger::new(ReplayLedgerConfig::illustrative()).unwrap();

    // Epoch 5 settles the pipeline's final pairs exactly.
    let epoch5_receipts = honest_signed(EPOCH, &pipe.final_pairs);
    let entry = ledger
        .settle_epoch(
            &EpochInput {
                config: epoch_config(EPOCH, 10_000),
                bonds: bonds.clone(),
                assignments: assignments_for(EPOCH, &pipe.final_pairs),
                receipts: epoch5_receipts.clone(),
            },
            &verify_signature,
        )
        .unwrap();
    assert_eq!(entry.allocated_credit_units, 10_000);
    assert_eq!(entry.operator(1).unwrap().credit_units, 5_000);
    assert_eq!(entry.operator(2).unwrap().credit_units, 5_000);
    assert_eq!(entry.undistributed_credit_units(), 0);
    ledger.verify_chain().unwrap();

    // Persist/restore preserves replay memory and head hash.
    let mut ledger = ReplayContributionLedger::decode(&ledger.encode()).unwrap();
    ledger.verify_chain().unwrap();
    assert_eq!((ledger.balance_of(1), ledger.balance_of(2)), (5_000, 5_000));

    // Epoch 6: fresh globally-unique receipt ids earn again; exact
    // epoch-5 replay, an unbonded copier, and a forged equivocation
    // attempt against op2 all earn zero and quarantine nobody.
    let mut epoch6_receipts = honest_signed(EPOCH + 1, &pipe.final_pairs);
    epoch6_receipts.push(epoch5_receipts[0]);
    epoch6_receipts.push(signed_receipt(
        900_101,
        99,
        EPOCH + 1,
        0,
        work_key(EPOCH + 1, 1, 0),
        1_000,
        Role::ReplayVerifier,
        99,
    ));
    // Names op2, reuses its epoch-5 receipt id, signed by copier 99.
    epoch6_receipts.push(signed_receipt(
        epoch5_receipts
            .iter()
            .find(|r| r.receipt.operator_id == 2)
            .unwrap()
            .receipt
            .receipt_id,
        2,
        EPOCH + 1,
        1,
        work_key(EPOCH + 1, 2, 1),
        999,
        Role::ReplayVerifier,
        99,
    ));
    let entry = ledger
        .settle_epoch(
            &EpochInput {
                config: epoch_config(EPOCH + 1, 10_000),
                bonds: bonds.clone(),
                assignments: assignments_for(EPOCH + 1, &pipe.final_pairs),
                receipts: epoch6_receipts,
            },
            &verify_signature,
        )
        .unwrap();
    assert_eq!(entry.allocated_credit_units, 10_000);
    assert_eq!(entry.receipts_replay_duplicates, 1, "{entry:?}");
    assert!(entry.newly_quarantined.is_empty(), "{entry:?}");
    assert_eq!(
        (ledger.balance_of(1), ledger.balance_of(2)),
        (10_000, 10_000)
    );

    // Epoch 7: op1 reuses its epoch-5 receipt id for different
    // signed content = equivocation. Op1 is quarantined (cap zero,
    // weight stays in the denominator), op2 still capped at 5,000;
    // op1's share is burned, never handed to its ally.
    let mut epoch7_receipts: Vec<_> = honest_signed(EPOCH + 2, &pipe.final_pairs)
        .into_iter()
        .filter(|r| r.receipt.operator_id == 2)
        .collect();
    epoch7_receipts.push(signed_receipt(
        epoch5_receipts[0].receipt.receipt_id,
        1,
        EPOCH + 2,
        0,
        work_key(EPOCH + 2, 1, 0),
        999,
        Role::ReplayVerifier,
        1,
    ));
    let entry = ledger
        .settle_epoch(
            &EpochInput {
                config: epoch_config(EPOCH + 2, 10_000),
                bonds,
                assignments: assignments_for(EPOCH + 2, &pipe.final_pairs),
                receipts: epoch7_receipts,
            },
            &verify_signature,
        )
        .unwrap();
    assert_eq!(entry.newly_quarantined, vec![1]);
    assert_eq!(entry.operator(1).unwrap().credit_cap_units, 0);
    assert_eq!(entry.operator(1).unwrap().credit_units, 0);
    assert_eq!(entry.operator(2).unwrap().credit_units, 5_000);
    assert_eq!(entry.allocated_credit_units, 5_000);
    assert_eq!(entry.undistributed_credit_units(), 5_000);
    assert!(ledger.is_quarantined(1));
    assert_eq!(
        (ledger.balance_of(1), ledger.balance_of(2)),
        (10_000, 15_000)
    );
    ledger.verify_chain().unwrap();

    // Re-settling a settled epoch is refused without mutation.
    let head = ledger.head_hash();
    assert!(
        ledger
            .settle_epoch(
                &EpochInput {
                    config: epoch_config(EPOCH + 2, 10_000),
                    bonds: Vec::new(),
                    assignments: Vec::new(),
                    receipts: Vec::new(),
                },
                &verify_signature,
            )
            .is_err()
    );
    assert_eq!(ledger.head_hash(), head);
}

#[test]
fn stale_epoch_fails_closed_at_every_layer() {
    let pipe = run_pipeline(&[(1, 10_000), (2, 10_000)], 20);

    // Accounting layers: stale set is an error / None, never a
    // plausible-looking zero allocation.
    assert!(identity_cost_accounting(&pipe.set, EPOCH + 1).is_err());
    assert!(coverage_accounting(&pipe.set, EPOCH + 1, NUM_CHUNKS, 1, &pipe.final_pairs).is_err());
    assert!(
        proportional_credit_accounting(&pipe.set, EPOCH + 1, 10_000, 20, &pipe.final_pairs)
            .is_err()
    );
    assert!(pipe.set.credit_caps_epoch(EPOCH + 1, 10_000).is_none());
    assert!(pipe.set.operator_quotas_epoch(EPOCH + 1, 20).is_none());

    // Contribution layer: epoch-5 receipts settled under an epoch-6
    // config earn exactly zero (all skipped as wrong-epoch).
    let caps = pipe.set.credit_caps_epoch(EPOCH, 10_000).unwrap();
    let pubkeys: Vec<_> = pipe.ops.iter().map(|&op| (op, pubkey(op))).collect();
    let bound = aggregate_epoch_bound_signed(
        &epoch_config(EPOCH + 1, 10_000),
        &honest_signed(EPOCH, &pipe.final_pairs),
        &assignments_for(EPOCH, &pipe.final_pairs),
        &caps,
        &pubkeys,
        &verify_signature,
    )
    .unwrap();
    assert_eq!(bound.aggregation.allocated_credit_units, 0);
    assert_eq!(
        bound.aggregation.receipts_skipped_invalid as usize,
        pipe.final_pairs.len()
    );

    // Work-proof layer: a set verified for epoch 6 cannot credit
    // epoch-5 work, and the fresh ledger records nothing.
    let regs = vec![registration(1, 10_000), registration(2, 10_000)];
    let verifier = |_: &IdentityRegistration, _: u64| true;
    let stale_set = verify_identity_set(
        &IdentityCostParams::illustrative(),
        &regs,
        EPOCH + 1,
        &verifier,
    )
    .unwrap();
    let roots = roots();
    let mut ledger = BoundCreditLedger::new(EPOCH);
    let result = verify_bound_credit_verified_identity(
        &hash_domain,
        &verify_signature,
        &context(&roots),
        &policy(&pipe.challenged, &pipe.expected),
        &registry(&pipe.ops),
        &pipe.commitments,
        &pipe.reveals,
        &stale_set,
        20,
        &mut ledger,
    );
    assert!(result.is_err());
    assert!(ledger.final_credited_pairs().is_empty());
}

#[test]
fn duplicate_or_conflicting_trust_inputs_fail_closed() {
    let pipe = run_pipeline(&[(1, 10_000), (2, 10_000)], 20);
    let receipts = honest_signed(EPOCH, &pipe.final_pairs);
    let assignments = assignments_for(EPOCH, &pipe.final_pairs);
    let caps = pipe.set.credit_caps_epoch(EPOCH, 10_000).unwrap();
    let pubkeys: Vec<_> = pipe.ops.iter().map(|&op| (op, pubkey(op))).collect();
    let run =
        |assignments: &[BoundAssignment], caps: &[(u64, u64)], pubkeys: &[(u64, [u8; 32])]| {
            aggregate_epoch_bound_signed(
                &epoch_config(EPOCH, 10_000),
                &receipts,
                assignments,
                caps,
                pubkeys,
                &verify_signature,
            )
            .unwrap()
        };

    // A duplicated cap entry with a huge value cannot raise the cap:
    // duplicates take the minimum.
    let mut inflated_caps = caps.clone();
    inflated_caps.push((1, u64::MAX));
    inflated_caps.push((99, u64::MAX));
    let bound = run(&assignments, &inflated_caps, &pubkeys);
    assert_eq!((credit_of(&bound, 1), credit_of(&bound, 2)), (5_000, 5_000));
    assert_eq!(credit_of(&bound, 99), 0);

    // A conflicting duplicate assignment for (1, chunk0) makes that
    // pair ambiguous and zero-credit; honest op2 stays capped, the
    // freed share is undistributed rather than reallocated.
    let mut conflicting = assignments.clone();
    let mut bad = assignments[0];
    assert_eq!(bad.operator_id, 1);
    bad.assigned_root = hash_domain(b"integration conflicting root", &[&0u64.to_be_bytes()]);
    conflicting.push(bad);
    let bound = run(&conflicting, &caps, &pubkeys);
    // Largest-remainder split of 9:10 work: 4,737 (floor 4,736 +
    // remainder unit) vs op2 capped at 5,000.
    assert_eq!(credit_of(&bound, 1), 4_737, "{bound:?}");
    assert_eq!(credit_of(&bound, 2), 5_000);
    assert_eq!(bound.aggregation.allocated_credit_units, 9_737);

    // One work pubkey claimed by both operators: both fail closed,
    // so a single key cannot sign credit for many identities.
    let shared = vec![(1, pubkey(1)), (2, pubkey(1))];
    let bound = run(&assignments, &caps, &shared);
    assert_eq!(bound.aggregation.allocated_credit_units, 0);
    assert_eq!(
        bound.receipts_zero_credit_unassigned as usize,
        pipe.final_pairs.len()
    );
}
