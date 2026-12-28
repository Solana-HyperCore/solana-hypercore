//! Gossip/CRDS: equivocation evidence must survive
//! freshness rejection. A signature-valid value that conflicts
//! with the stored entry at the same merge tuple is owner
//! equivocation even when it arrives too stale (or, after a
//! local clock rollback, too future-dated) to admit; the
//! admission outcome still rejects it, but the signed conflict
//! must not be silently forgotten while the stored half of the
//! pair is still in the table. Forged or non-conflicting stale
//! values must record nothing. In-memory only.

use shc_core::auth::sign_message;
use shc_core::gossip_crds::*;

const NOW: u64 = 1_700_000_000_000;

fn pubkey_of(seed: [u8; 32]) -> [u8; 32] {
    sign_message(&seed, b"probe").1
}

fn signed(data: Vec<u8>, seed: [u8; 32]) -> Vec<u8> {
    let (signature, _) = sign_message(&seed, &data);
    let mut out = signature.to_vec();
    out.extend(data);
    out
}

fn version_data(from: [u8; 32], wallclock: u64, feature_set: u32) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&7u32.to_le_bytes());
    d.extend_from_slice(&from);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&1u16.to_le_bytes());
    d.push(1);
    d.extend_from_slice(&0xabcd_u32.to_le_bytes());
    d.extend_from_slice(&feature_set.to_le_bytes());
    d
}

#[test]
fn stale_conflict_records_evidence_but_stays_rejected() {
    let seed = [61u8; 32];
    let from = pubkey_of(seed);
    let first = signed(version_data(from, NOW, 1), seed);
    // Same label, same wallclock tuple, different signed payload.
    let conflict = signed(version_data(from, NOW, 2), seed);
    let mut table = CrdsTableModel::new(TableConfig::default());
    assert_eq!(
        table.admit(None, &first, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    // The conflict only shows up after the age window. It must
    // not be admitted (or displace the stored value), but the
    // owner-signed conflict is still evidence.
    let stale_at = NOW + PULL_CRDS_TIMEOUT_MS + 1;
    assert_eq!(
        table.admit(None, &conflict, stale_at).unwrap(),
        AdmissionOutcome::RejectedStale
    );
    assert_eq!(table.len(), 1);
    assert_eq!(table.equivocation_count(), 1);
    assert!(table.has_equivocation(&from));
    let evidence = table.equivocation_evidence();
    assert_eq!(evidence[0].wallclock, NOW);
    assert_eq!(evidence[0].observations, 1);
    assert!(verify_equivocation_evidence(&evidence[0]));

    // A replay of the same stale conflict counts as another
    // observation of the same record, not a second record.
    assert_eq!(
        table.admit(None, &conflict, stale_at + 1_000).unwrap(),
        AdmissionOutcome::RejectedStale
    );
    assert_eq!(table.equivocation_count(), 1);
    assert_eq!(table.equivocation_evidence()[0].observations, 2);

    // A forged stale conflict records nothing: signature
    // verification still gates evidence recording.
    let mut forged = signed(version_data(from, NOW, 3), seed);
    forged[0] ^= 1;
    assert_eq!(
        table.admit(None, &forged, stale_at + 2_000).unwrap(),
        AdmissionOutcome::RejectedSignature
    );
    assert_eq!(table.equivocation_count(), 1);
    assert_eq!(table.equivocation_evidence()[0].observations, 2);
}

#[test]
fn future_conflict_after_clock_rollback_records_evidence() {
    let seed = [62u8; 32];
    let from = pubkey_of(seed);
    let first = signed(version_data(from, NOW, 1), seed);
    let conflict = signed(version_data(from, NOW, 2), seed);
    let mut table = CrdsTableModel::new(TableConfig::default());
    // Stored one second after its wallclock, so the candidate
    // wallclock is strictly below the receipt time.
    assert_eq!(
        table.admit(None, &first, NOW + 1_000).unwrap(),
        AdmissionOutcome::Inserted
    );
    // Local clock rolls back past the future window: the same
    // signed conflict now looks future-dated. Rejected for
    // admission, but the cheap equivocation gate must not skip
    // it merely because receipt time precedes the wallclock.
    let rolled_back = NOW - PULL_CRDS_TIMEOUT_MS - 1;
    assert_eq!(
        table.admit(None, &conflict, rolled_back).unwrap(),
        AdmissionOutcome::RejectedFuture
    );
    assert_eq!(table.len(), 1);
    assert_eq!(table.equivocation_count(), 1);
    assert!(verify_equivocation_evidence(
        &table.equivocation_evidence()[0]
    ));
}

#[test]
fn stale_non_conflicting_value_records_no_evidence() {
    let seed = [63u8; 32];
    let from = pubkey_of(seed);
    let first = signed(version_data(from, NOW, 1), seed);
    // Different wallclock tuple: an ordinary old update, not
    // equivocation, however late it arrives.
    let older = signed(version_data(from, NOW - 1_000, 2), seed);
    let mut table = CrdsTableModel::new(TableConfig::default());
    assert_eq!(
        table.admit(None, &first, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table
            .admit(None, &older, NOW + PULL_CRDS_TIMEOUT_MS + 1)
            .unwrap(),
        AdmissionOutcome::RejectedStale
    );
    assert_eq!(table.equivocation_count(), 0);
    assert_eq!(table.equivocation_observations(), 0);
    assert!(!table.has_equivocation(&from));
}
