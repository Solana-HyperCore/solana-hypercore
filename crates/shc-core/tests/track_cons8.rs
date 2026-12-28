//! Consensus/vote safety regressions.
//!
//! Simulation / observe-only model tests. Nothing here casts,
//! signs, or sends a real vote, verifies a BLS certificate, or
//! claims canonical Tower/Alpenglow/Votor behaviour. In
//! particular the BLS gate must stay fail-closed: a perfectly
//! shaped certificate is still blocked, never verified, because
//! no established BLS12-381 library is integrated.

use shc_core::consensus_model::{
    AlpenglowCertificateKind, AlpenglowVote, AlpenglowVoteKind, LeaderSchedule, LeaderWindow,
    ScheduleProvenance, StakeEntry, StakeSnapshot, sim_validator,
};
use shc_core::consensus_runtime::{
    AuthShapeStatus, AuthenticatedShapedVote, BlsCertificateShape, BlsGateStatus, ConsensusRuntime,
    ConsensusRuntimeConfig, ConsensusRuntimeError, RawLeaderSchedule, SimVote,
    account_leader_schedule_stake, bls_gate_status, detect_double_votes,
    require_bls_certificate_verification, sim_root,
};

const EPOCH: u64 = 7;
const FIRST: u64 = 1_000;

fn snapshot(epoch: u64, stakes: &[u64]) -> StakeSnapshot {
    StakeSnapshot::new(
        epoch,
        stakes
            .iter()
            .enumerate()
            .map(|(i, stake)| StakeEntry {
                validator: sim_validator(i as u64 + 1),
                stake_lamports: *stake,
            })
            .collect(),
    )
    .unwrap()
}

fn raw_schedule(epoch: u64) -> RawLeaderSchedule {
    RawLeaderSchedule {
        epoch,
        first_slot: FIRST,
        slots_per_epoch: 8,
        provenance: ScheduleProvenance::ImportedCanonical,
        windows: vec![
            LeaderWindow {
                start_slot: FIRST,
                slot_count: 4,
                leader: sim_validator(1),
            },
            LeaderWindow {
                start_slot: FIRST + 4,
                slot_count: 4,
                leader: sim_validator(2),
            },
        ],
    }
}

fn shaped_notarize(validator: u64, root: [u8; 32]) -> AuthenticatedShapedVote {
    AuthenticatedShapedVote {
        vote: AlpenglowVote {
            validator: sim_validator(validator),
            slot: FIRST,
            kind: AlpenglowVoteKind::Notarize,
            root: Some(root),
        },
        observed_at_slot: Some(FIRST),
        auth: AuthShapeStatus::CallerAssertedVerified,
        proof_digest: Some([7u8; 32]),
    }
}

/// Stake from one epoch must never account for another epoch's
/// leader schedule: a leader who is staked in epoch 7 says
/// nothing about epoch 8, and vice versa.
#[test]
fn leader_schedule_stake_accounting_rejects_epoch_mismatch() {
    let snap = snapshot(EPOCH, &[50, 50]);
    assert!(account_leader_schedule_stake(&snap, &raw_schedule(EPOCH)).is_ok());
    assert_eq!(
        account_leader_schedule_stake(&snap, &raw_schedule(EPOCH + 1)),
        Err(ConsensusRuntimeError::EpochMismatch {
            snapshot_epoch: EPOCH,
            schedule_epoch: EPOCH + 1,
        })
    );
    // Mismatch is reported even if the foreign schedule is also
    // shape-invalid: epoch binding is checked first, fail-closed.
    let mut foreign_and_invalid = raw_schedule(EPOCH + 1);
    foreign_and_invalid.windows.clear();
    assert!(matches!(
        account_leader_schedule_stake(&snap, &foreign_and_invalid),
        Err(ConsensusRuntimeError::EpochMismatch { .. })
    ));
}

/// With a snapshot supplied, an identity absent from that
/// snapshot must not manufacture double-vote evidence or an
/// equivocating-validator entry; known validators still do.
/// With no snapshot there is no membership set, so records are
/// stake-less shape evidence only (documented boundary).
#[test]
fn double_vote_detection_excludes_validators_absent_from_snapshot() {
    let (a, b) = (sim_root(1), sim_root(2));
    let votes = vec![
        shaped_notarize(9, a), // unknown identity, conflicting pair
        shaped_notarize(9, b),
        shaped_notarize(1, a), // known validator, conflicting pair
        shaped_notarize(1, b),
    ];
    let snap = snapshot(EPOCH, &[100]);
    let report = detect_double_votes(&votes, Some(&snap)).unwrap();
    assert_eq!(report.total_records, 1);
    assert_eq!(report.equivocating_validators, vec![sim_validator(1)]);
    assert_eq!(report.unauthenticated_votes_excluded, 2);
    assert_eq!(report.records[0].stake_lamports, Some(100));

    let unknown_only = vec![shaped_notarize(9, a), shaped_notarize(9, b)];
    let report = detect_double_votes(&unknown_only, None).unwrap();
    assert_eq!(report.total_records, 1);
    assert_eq!(report.records[0].stake_lamports, None);
}

/// Zero-stake and unknown identities cannot move finality:
/// zero stake tallies zero, unknown validators are rejected.
#[test]
fn zero_stake_and_unknown_votes_cannot_finalize() {
    let schedule = LeaderSchedule::new(
        EPOCH,
        FIRST,
        4,
        ScheduleProvenance::ImportedCanonical,
        vec![LeaderWindow {
            start_slot: FIRST,
            slot_count: 4,
            leader: sim_validator(1),
        }],
    )
    .unwrap();
    let mut rt = ConsensusRuntime::new(
        snapshot(EPOCH, &[100, 0]),
        schedule,
        ConsensusRuntimeConfig::default(),
    )
    .unwrap();
    let root = sim_root(3);
    rt.propose_block(sim_validator(1), root, None).unwrap();
    let receipt = rt
        .cast_vote(SimVote {
            validator: sim_validator(2),
            slot: FIRST,
            root,
            round: 1,
            for_block: true,
        })
        .unwrap();
    assert!(!receipt.newly_model_finalized);
    assert_eq!(rt.tally(FIRST, root).unwrap().round1_for_stake(), 0);
    assert_eq!(rt.model_finalized_root(FIRST), None);
    assert!(
        rt.cast_vote(SimVote {
            validator: sim_validator(9),
            slot: FIRST,
            root,
            round: 1,
            for_block: true,
        })
        .is_err()
    );
    assert_eq!(rt.tally(FIRST, root).unwrap().round1_for_stake(), 0);
}

fn bls_shape(kind: AlpenglowCertificateKind, root: Option<[u8; 32]>) -> BlsCertificateShape {
    // Shape bytes only: no canonical BLS encoding, length, or
    // subgroup property is claimed or checked by the gate.
    BlsCertificateShape {
        slot: FIRST,
        root,
        kind,
        signer_count: 2,
        signer_bitmap: vec![0b0000_0011],
        aggregate_signature: vec![1u8; 96],
    }
}

/// BLS boundary stays honest: perfectly shaped certificates are
/// blocked (not verified), and shape errors are distinct from
/// the blocked gate. Threshold arithmetic is never verification.
#[test]
fn bls_gate_fails_closed_for_perfectly_shaped_certificates() {
    assert_eq!(
        bls_gate_status(),
        BlsGateStatus::BlockedNoEstablishedLibrary
    );
    for cert in [
        bls_shape(AlpenglowCertificateKind::Finalization, Some(sim_root(4))),
        bls_shape(
            AlpenglowCertificateKind::FastFinalization,
            Some(sim_root(4)),
        ),
        bls_shape(AlpenglowCertificateKind::Notarization, Some(sim_root(4))),
        bls_shape(AlpenglowCertificateKind::Skip, None),
    ] {
        assert!(
            matches!(
                require_bls_certificate_verification(&cert),
                Err(ConsensusRuntimeError::BlsVerificationBlocked(_))
            ),
            "shaped certificate must be blocked, never verified: {cert:?}"
        );
    }

    // Shape inconsistencies are shape errors, not "would verify".
    let mut popcount_mismatch =
        bls_shape(AlpenglowCertificateKind::Finalization, Some(sim_root(4)));
    popcount_mismatch.signer_count = 3;
    let mut zero_root = bls_shape(AlpenglowCertificateKind::Finalization, Some([0u8; 32]));
    zero_root.signer_count = 2;
    let skip_with_root = bls_shape(AlpenglowCertificateKind::Skip, Some(sim_root(4)));
    let rootless_finalization = bls_shape(AlpenglowCertificateKind::Finalization, None);
    let mut zero_signers = bls_shape(AlpenglowCertificateKind::Skip, None);
    zero_signers.signer_count = 0;
    zero_signers.signer_bitmap = vec![0];
    let mut zero_signature = bls_shape(AlpenglowCertificateKind::Finalization, Some(sim_root(4)));
    zero_signature.aggregate_signature = vec![0u8; 96];
    for cert in [
        popcount_mismatch,
        zero_root,
        skip_with_root,
        rootless_finalization,
        zero_signers,
        zero_signature,
    ] {
        assert!(
            matches!(
                require_bls_certificate_verification(&cert),
                Err(ConsensusRuntimeError::InvalidDecisionInput(_))
            ),
            "inconsistent shape must be a shape error: {cert:?}"
        );
    }
}
