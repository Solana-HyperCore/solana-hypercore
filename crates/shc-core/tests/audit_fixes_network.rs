#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Regression tests for internal (networking/consensus)
//! Internal audit findings, 2026-12-16.
//!
//! Scope fixed here, in `shred_ingest.rs`, `vote_observe.rs`, and
//! `gossip_crds.rs` only:
//! - a conflicted slot is never complete and never FEC-recovered,
//!   and completeness verdicts carry their provenance label;
//! - conflicting-certificate and equivocation pair counts are
//!   exact but computed combinatorially, with bounded samples
//!   (no quadratic enumeration or record materialisation);
//! - fork-choice subtree accounting is one propagation pass and a
//!   zero-subtree-stake leaf is never named leader;
//! - CRDS admission uses an owner-count index (no per-admission
//!   table scan), peer quota windows are bounded, and table
//!   config is clamped to hard caps.
//!
//! Honest limits that remain: shred metadata and votes are still
//! caller-asserted and unauthenticated (no authenticated ingest
//! chain), FEC "recovery" is threshold accounting with
//! no recovered bytes, and certificate outcomes are tallies, not
//! finality. The labels pinned below say exactly that.

use shc_core::auth::sign_message;
use shc_core::gossip_crds::*;
use shc_core::shred_ingest::*;
use shc_core::vote_observe::*;

// ---------------------------------------------------------------------
// shred_ingest: conflicted => never complete / recovered
// ---------------------------------------------------------------------

fn data(slot: u64, index: u32) -> IngestShred {
    IngestShred {
        slot,
        kind: ShredKind::Data,
        index,
        fec_set_index: index - (index % 32),
        parent_offset: Some(1),
        last_in_slot: false,
        payload_len: 1_000,
        content_digest: [(index % 251) as u8; 32],
        source: ShredSource::Turbine,
    }
}

fn coding(slot: u64, index: u32) -> IngestShred {
    IngestShred {
        kind: ShredKind::Coding,
        parent_offset: None,
        content_digest: [200u8.wrapping_add((index % 50) as u8); 32],
        ..data(slot, index)
    }
}

fn fill_complete(ing: &mut ShredIngest, slot: u64, count: u32) {
    for i in 0..count {
        let mut shred = data(slot, i);
        shred.last_in_slot = i + 1 == count;
        assert!(matches!(
            ing.ingest(&shred, 1_000),
            IngestOutcome::Accepted { .. }
        ));
    }
}

#[test]
fn conflict_after_completion_revokes_complete_verdict() {
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    fill_complete(&mut ing, 100, 4);
    let status = ing.slot_status(100).unwrap();
    assert!(status.complete);
    assert_eq!(status.label, SLOT_COMPLETENESS_PROVENANCE_LABEL);
    assert!(status.label.contains("not finality"));
    assert_eq!(ing.snapshot().complete_slots, 1);
    assert_eq!(ing.snapshot().label, SLOT_COMPLETENESS_PROVENANCE_LABEL);

    // Conflicting copy of an existing shred: the slot must stop
    // reporting complete everywhere, immediately.
    let mut conflicting = data(100, 0);
    conflicting.content_digest = [99; 32];
    assert_eq!(ing.ingest(&conflicting, 1_001), IngestOutcome::Conflict);
    let status = ing.slot_status(100).unwrap();
    assert!(status.conflicted);
    assert!(!status.complete, "conflicted slot reported complete");
    assert_eq!(ing.snapshot().complete_slots, 0);

    // Later arrivals never re-complete it, and its shreds are not
    // retransmitted (no amplifying either side of an equivocation).
    let extra = coding(100, 0);
    let outcome = ing.ingest(&extra, 1_002);
    assert!(matches!(
        outcome,
        IngestOutcome::Accepted {
            slot_complete: false,
            ..
        }
    ));
    assert_eq!(
        ing.decide_retransmit(&extra, &outcome, 1_002),
        RetransmitDecision::SuppressConflict
    );
    assert!(!ing.slot_status(100).unwrap().complete);
}

#[test]
fn conflicted_slot_is_never_fec_recovered() {
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    // 30 data (missing 5, 9), last known, then a conflict, then
    // coding shreds crossing the 32 threshold.
    for i in 0..32u32 {
        if i == 5 || i == 9 {
            continue;
        }
        let mut shred = data(100, i);
        shred.last_in_slot = i == 31;
        ing.ingest(&shred, 1_000);
    }
    let mut conflicting = data(100, 0);
    conflicting.content_digest = [77; 32];
    assert_eq!(ing.ingest(&conflicting, 1_001), IngestOutcome::Conflict);
    for i in 0..2u32 {
        let outcome = ing.ingest(&coding(100, i), 1_002);
        assert!(matches!(
            outcome,
            IngestOutcome::Accepted {
                recovered_now: 0,
                slot_complete: false,
                ..
            }
        ));
    }
    let status = ing.slot_status(100).unwrap();
    assert_eq!(status.data_recovered, 0);
    assert!(!status.complete);
    assert_eq!(ing.missing_data(100, 10), vec![5, 9]);
}

#[test]
fn conflict_revokes_prior_fec_recovery_credit() {
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    for i in 0..32u32 {
        if i == 5 || i == 9 {
            continue;
        }
        let mut shred = data(100, i);
        shred.last_in_slot = i == 31;
        ing.ingest(&shred, 1_000);
    }
    ing.ingest(&coding(100, 0), 1_001);
    let outcome = ing.ingest(&coding(100, 1), 1_002);
    assert!(matches!(
        outcome,
        IngestOutcome::Accepted {
            recovered_now: 2,
            slot_complete: true,
            ..
        }
    ));
    assert_eq!(ing.slot_status(100).unwrap().data_recovered, 2);

    // Equivocation evidence arrives after the credit: both the
    // recovered accounting and the complete verdict are revoked,
    // and the previously "recovered" shreds need real repair again.
    let mut conflicting = data(100, 1);
    conflicting.content_digest = [55; 32];
    assert_eq!(ing.ingest(&conflicting, 1_003), IngestOutcome::Conflict);
    let status = ing.slot_status(100).unwrap();
    assert!(!status.complete);
    assert_eq!(status.data_recovered, 0);
    assert_eq!(ing.missing_data(100, 10), vec![5, 9]);
    // A real arrival of a formerly recovered shred is accepted
    // (not a duplicate), but still cannot complete the slot.
    let outcome = ing.ingest(&data(100, 5), 1_004);
    assert!(matches!(
        outcome,
        IngestOutcome::Accepted {
            slot_complete: false,
            ..
        }
    ));
}

#[test]
fn fec_recovery_credit_requires_known_last_index() {
    let mut ing = ShredIngest::new(ShredIngestConfig::default()).unwrap();
    // 30 data (missing 5), no last-in-slot known; coding crosses
    // the threshold. Extent is unknown, so position 5 might be
    // padding: no recovery credit is invented.
    for i in 0..31u32 {
        if i == 5 {
            continue;
        }
        ing.ingest(&data(100, i), 1_000);
    }
    ing.ingest(&coding(100, 0), 1_001);
    let outcome = ing.ingest(&coding(100, 1), 1_002);
    assert!(matches!(
        outcome,
        IngestOutcome::Accepted {
            recovered_now: 0,
            slot_complete: false,
            ..
        }
    ));
    assert_eq!(ing.slot_status(100).unwrap().data_recovered, 0);

    // Once the last index is known, the threshold credit applies.
    let mut last = data(100, 31);
    last.last_in_slot = true;
    let outcome = ing.ingest(&last, 1_003);
    assert!(matches!(
        outcome,
        IngestOutcome::Accepted {
            recovered_now: 1,
            slot_complete: true,
            ..
        }
    ));
    let status = ing.slot_status(100).unwrap();
    assert!(status.complete && !status.conflicted);
    assert_eq!(status.label, SLOT_COMPLETENESS_PROVENANCE_LABEL);
}

// ---------------------------------------------------------------------
// vote_observe: bounded pair accounting, provenance
// ---------------------------------------------------------------------

fn validator(n: u8) -> ValidatorId {
    let mut id = [0u8; 32];
    id[0] = n;
    id[1] = 0xA0;
    id
}

fn root_n(n: u32) -> Hash32 {
    let mut root = [0u8; 32];
    root[..4].copy_from_slice(&n.to_le_bytes());
    root[31] = 0xB0;
    root
}

fn stakes(amounts: &[u64]) -> Vec<StakeEntry> {
    amounts
        .iter()
        .enumerate()
        .map(|(i, stake)| StakeEntry {
            validator: validator((i + 1) as u8),
            stake: *stake,
        })
        .collect()
}

fn vote(
    validator_id: u8,
    slot: u64,
    kind: ObservedAlpenglowVoteKind,
    root: Option<Hash32>,
) -> ObservedAlpenglowVote {
    ObservedAlpenglowVote {
        validator: validator(validator_id),
        slot,
        kind,
        root,
        observed_at_slot: Some(slot),
    }
}

#[test]
fn conflicting_certificates_counted_exactly_sample_bounded() {
    // Audit attack shape: one validator with 100% of stake
    // notarizes + finalizes 2,000 roots. Every root meets 4
    // certificates (M = 8,000); conflicting pairs are
    // (8000^2 - 2000*4^2)/2 = 31,984,000 — counted, not built.
    let mut votes = Vec::new();
    for n in 0..2_000u32 {
        votes.push(vote(
            1,
            50,
            ObservedAlpenglowVoteKind::Notarize,
            Some(root_n(n)),
        ));
        votes.push(vote(
            1,
            50,
            ObservedAlpenglowVoteKind::Finalize,
            Some(root_n(n)),
        ));
    }
    let report = account_certificate_observations(&stakes(&[100]), 50, &votes).unwrap();
    assert_eq!(report.roots.len(), 2_000);
    assert_eq!(report.conflicting_certificates_total, 31_984_000);
    assert_eq!(
        report.conflicting_certificates.len(),
        MAX_CONFLICTING_CERTIFICATE_SAMPLE
    );
    assert!(report.conflicting_certificates_truncated);
    // No root reads as a clean fast/slow verdict, and every
    // verdict carries its provenance label.
    assert!(report.roots.iter().all(|r| {
        r.outcome == ObservedRootOutcome::ConflictingThresholdsObserved
            && r.label == CERTIFICATE_OBSERVATION_LABEL
    }));
    assert_eq!(report.conflicting_validators, vec![validator(1)]);
}

#[test]
fn certificate_conflict_totals_exact_on_small_inputs() {
    // Two roots notarized at 60/100: each meets Notarization +
    // NotarFallback (c = 2, 2), so 4 conflicting pairs, no
    // truncation, both outcomes conflicting.
    let votes = [
        vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(1))),
        vote(2, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(1))),
        vote(2, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(2))),
        vote(3, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(2))),
    ];
    let report = account_certificate_observations(&stakes(&[40, 20, 40]), 50, &votes).unwrap();
    assert_eq!(report.conflicting_certificates_total, 4);
    assert_eq!(report.conflicting_certificates.len(), 4);
    assert!(!report.conflicting_certificates_truncated);
    assert!(
        report
            .conflicting_certificates
            .iter()
            .all(|c| c.minimum_overlap_stake == 20)
    );
    assert!(
        report
            .roots
            .iter()
            .all(|r| { r.outcome == ObservedRootOutcome::ConflictingThresholdsObserved })
    );

    // Fast-finalized root + skip threshold: exactly one
    // finality-vs-skip pair, outcome conflicting, not fast.
    let votes = [
        vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(1))),
        vote(1, 50, ObservedAlpenglowVoteKind::Skip, None),
        vote(2, 50, ObservedAlpenglowVoteKind::Skip, None),
    ];
    let report = account_certificate_observations(&stakes(&[80, 20]), 50, &votes).unwrap();
    assert_eq!(report.conflicting_certificates_total, 1);
    assert_eq!(report.conflicting_certificates[0].minimum_overlap_stake, 80);
    assert_eq!(
        report.roots[0].outcome,
        ObservedRootOutcome::ConflictingThresholdsObserved
    );

    // Clean fast tally stays fast, with zero conflicts.
    let votes = [
        vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(1))),
        vote(2, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(1))),
    ];
    let report = account_certificate_observations(&stakes(&[50, 30, 20]), 50, &votes).unwrap();
    assert_eq!(report.conflicting_certificates_total, 0);
    assert!(report.conflicting_certificates.is_empty());
    assert_eq!(
        report.roots[0].outcome,
        ObservedRootOutcome::FastThresholdObserved
    );
    assert_eq!(report.roots[0].label, CERTIFICATE_OBSERVATION_LABEL);
}

#[test]
fn equivocation_evidence_bounded_with_exact_total() {
    // One validator, 2,000 roots, one slot: C(2000,2) records
    // counted exactly, sample capped.
    let votes: Vec<ObservedAlpenglowVote> = (0..2_000u32)
        .map(|n| vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(n))))
        .collect();
    let report = detect_alpenglow_equivocation_evidence_bounded(&votes, &stakes(&[10])).unwrap();
    assert_eq!(report.total_records, 1_999_000);
    assert_eq!(report.records.len(), MAX_EQUIVOCATION_EVIDENCE_RECORDS);
    assert!(report.truncated);
    assert_eq!(report.label, OBSERVER_LABEL);
    // Plain detector returns the same bounded sample.
    let plain = detect_alpenglow_equivocation_evidence(&votes, &stakes(&[10])).unwrap();
    assert_eq!(plain.len(), MAX_EQUIVOCATION_EVIDENCE_RECORDS);

    // Tower shape: 2,000 hashes, one slot, same bound.
    let tower: Vec<TowerVoteObservation> = (0..2_000u32)
        .map(|n| TowerVoteObservation {
            validator: validator(1),
            slot: 100,
            hash: root_n(n),
            block_id: None,
            observed_at_slot: Some(101),
        })
        .collect();
    let report = detect_tower_equivocation_evidence_bounded(&tower, &stakes(&[10])).unwrap();
    assert_eq!(report.total_records, 1_999_000);
    assert_eq!(report.records.len(), MAX_EQUIVOCATION_EVIDENCE_RECORDS);
    assert!(report.truncated);

    // Small inputs stay exact and untruncated, including the
    // fallback transition that is not evidence.
    let votes = [
        vote(1, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(1))),
        vote(1, 50, ObservedAlpenglowVoteKind::Finalize, Some(root_n(2))),
        vote(2, 50, ObservedAlpenglowVoteKind::Skip, None),
        vote(
            2,
            50,
            ObservedAlpenglowVoteKind::NotarizeFallback,
            Some(root_n(1)),
        ),
        vote(3, 50, ObservedAlpenglowVoteKind::Notarize, Some(root_n(1))),
        vote(3, 50, ObservedAlpenglowVoteKind::Skip, None),
    ];
    let report =
        detect_alpenglow_equivocation_evidence_bounded(&votes, &stakes(&[10, 20, 30])).unwrap();
    assert_eq!(report.total_records, 2);
    assert_eq!(report.records.len(), 2);
    assert!(!report.truncated);
}

#[test]
fn fork_leader_requires_own_subtree_stake() {
    // Finalized root A; only leaf B is eligible. Stake counted
    // for A (non-leaf) must not name zero-stake B as leader.
    let candidates = [
        ForkCandidateInput {
            root: root_n(1),
            slot: 10,
            parent_root: None,
        },
        ForkCandidateInput {
            root: root_n(2),
            slot: 11,
            parent_root: Some(root_n(1)),
        },
    ];
    let votes = [ObservedForkVote {
        validator: validator(1),
        slot: 10,
        root: root_n(1),
    }];
    let report = account_fork_choice_observation(
        &stakes(&[100]),
        &candidates,
        &votes,
        Some(root_n(1)),
        20,
        100,
    )
    .unwrap();
    assert_eq!(report.counted_stake, 100);
    assert_eq!(report.observed_leader_root, None);
    assert_eq!(report.leader_margin_stake, None);
    assert_eq!(report.label, FORK_CHOICE_OBSERVATION_LABEL);

    // A vote in B's subtree names B, with stake propagated to A.
    let votes = [ObservedForkVote {
        validator: validator(1),
        slot: 11,
        root: root_n(2),
    }];
    let report = account_fork_choice_observation(
        &stakes(&[100]),
        &candidates,
        &votes,
        Some(root_n(1)),
        20,
        100,
    )
    .unwrap();
    assert_eq!(report.observed_leader_root, Some(root_n(2)));
    let a = report.ranked.iter().find(|r| r.root == root_n(1)).unwrap();
    assert_eq!(a.subtree_stake, 100);
}

#[test]
fn fork_subtree_propagation_deep_chain() {
    // 500-deep chain, one vote at the tip: every ancestor's
    // subtree carries the stake (linear propagation).
    let candidates: Vec<ForkCandidateInput> = (0..500u32)
        .map(|n| ForkCandidateInput {
            root: root_n(n),
            slot: 100 + u64::from(n),
            parent_root: (n > 0).then(|| root_n(n - 1)),
        })
        .collect();
    let votes = [ObservedForkVote {
        validator: validator(1),
        slot: 599,
        root: root_n(499),
    }];
    let report = account_fork_choice_observation(
        &stakes(&[42]),
        &candidates,
        &votes,
        Some(root_n(0)),
        600,
        1_000,
    )
    .unwrap();
    assert_eq!(report.observed_leader_root, Some(root_n(499)));
    assert!(
        report.ranked.iter().all(|r| r.subtree_stake == 42),
        "stake must propagate to every ancestor"
    );
}

// ---------------------------------------------------------------------
// gossip_crds: owner index, bounded peer windows, config clamps
// ---------------------------------------------------------------------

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

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return out;
        }
    }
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

fn legacy_version_data(from: [u8; 32], wallclock: u64) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&6u32.to_le_bytes());
    d.extend_from_slice(&from);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&1u16.to_le_bytes());
    d.extend_from_slice(&18u16.to_le_bytes());
    d.extend_from_slice(&22u16.to_le_bytes());
    d.push(0);
    d
}

fn contact_info_data(pubkey: [u8; 32], wallclock: u64, outset: u64) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&pubkey);
    d.extend(varint(wallclock));
    d.extend_from_slice(&outset.to_le_bytes());
    d.extend_from_slice(&42u16.to_le_bytes());
    d.extend(varint(3));
    d.extend(varint(0));
    d.extend(varint(8));
    d.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    d.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    d.extend(varint(3));
    d.push(1);
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&[1, 2, 3, 4]);
    d.push(1);
    d.extend_from_slice(&[0, 0]);
    d.extend(varint(8000));
    d.push(0);
    d
}

#[test]
fn crds_owner_index_tracks_insert_replace_purge() {
    let seed = [31u8; 32];
    let from = pubkey_of(seed);
    let peer = [0xaa_u8; 32];
    let mut table = CrdsTableModel::new(TableConfig::default());
    for value in [
        signed(version_data(from, NOW, 1), seed),
        signed(legacy_version_data(from, NOW), seed),
        signed(contact_info_data(from, NOW, 1_000), seed),
    ] {
        assert_eq!(
            table.admit(Some(peer), &value, NOW).unwrap(),
            AdmissionOutcome::Inserted
        );
    }
    assert_eq!(table.entries_for_owner(&from), 3);
    assert_eq!(table.entries_for_owner(&[9u8; 32]), 0);

    // Replacement under the same label does not change the count.
    let newer = signed(version_data(from, NOW + 1, 2), seed);
    assert_eq!(
        table.admit(Some(peer), &newer, NOW + 1).unwrap(),
        AdmissionOutcome::Replaced
    );
    assert_eq!(table.entries_for_owner(&from), 3);
    assert_eq!(table.len(), 3);

    // Purge decrements the index back to zero.
    assert_eq!(table.purge_stale_entries(NOW + 15_002), 3);
    assert_eq!(table.entries_for_owner(&from), 0);
    assert!(table.is_empty());
}

#[test]
fn crds_per_owner_cap_uses_index() {
    let seed = [32u8; 32];
    let from = pubkey_of(seed);
    let config = TableConfig {
        max_entries_per_owner: 2,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    assert_eq!(
        table
            .admit(None, &signed(version_data(from, NOW, 1), seed), NOW)
            .unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table
            .admit(None, &signed(legacy_version_data(from, NOW), seed), NOW)
            .unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table
            .admit(
                None,
                &signed(contact_info_data(from, NOW, 1_000), seed),
                NOW
            )
            .unwrap(),
        AdmissionOutcome::RejectedQuota("per-owner entry cap")
    );
    assert_eq!(table.entries_for_owner(&from), 2);
}

#[test]
fn crds_peer_windows_bounded_and_expire() {
    let seed = [33u8; 32];
    let from = pubkey_of(seed);
    let config = TableConfig {
        max_peer_windows: 2,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    let value = signed(version_data(from, NOW, 1), seed);
    assert_eq!(
        table.admit(Some([1u8; 32]), &value, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table.admit(Some([2u8; 32]), &value, NOW).unwrap(),
        AdmissionOutcome::Duplicate
    );
    // Third distinct (caller-asserted) peer: quota-rejected
    // instead of growing the window map without bound.
    assert_eq!(
        table.admit(Some([3u8; 32]), &value, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota("peer window cap")
    );
    assert_eq!(table.peer_window_count(), 2);

    // After the window expires, expired windows are purged and
    // the new peer is admitted.
    let later = NOW + DEFAULT_PEER_WINDOW_MS + 1;
    let fresh = signed(version_data(from, later, 2), seed);
    assert_eq!(
        table.admit(Some([3u8; 32]), &fresh, later).unwrap(),
        AdmissionOutcome::Replaced
    );
    assert!(table.peer_window_count() <= 2);
}

#[test]
fn crds_table_config_clamped_and_zero_window_not_disabled() {
    let config = TableConfig {
        max_entries: usize::MAX,
        max_entries_per_owner: usize::MAX,
        max_values_per_peer_window: usize::MAX,
        max_distinct_owners_per_peer_window: usize::MAX,
        max_value_bytes: usize::MAX,
        failed_hash_capacity: usize::MAX,
        max_peer_windows: usize::MAX,
        peer_window_ms: 0,
        ..TableConfig::default()
    };
    let table = CrdsTableModel::new(config);
    let effective = table.config();
    assert_eq!(effective.max_entries, HARD_MAX_TABLE_ENTRIES);
    assert_eq!(effective.max_entries_per_owner, MAX_LABELS_PER_OWNER);
    assert_eq!(
        effective.max_values_per_peer_window,
        HARD_MAX_VALUES_PER_PEER_WINDOW
    );
    assert_eq!(
        effective.max_distinct_owners_per_peer_window,
        HARD_MAX_DISTINCT_OWNERS_PER_PEER_WINDOW
    );
    assert_eq!(effective.max_value_bytes, HARD_MAX_VALUE_BYTES);
    assert_eq!(
        effective.failed_hash_capacity,
        HARD_MAX_FAILED_HASH_CAPACITY
    );
    assert_eq!(effective.max_peer_windows, HARD_MAX_PEER_WINDOWS);
    assert_eq!(effective.peer_window_ms, DEFAULT_PEER_WINDOW_MS);

    // peer_window_ms = 0 previously reset the window on every
    // call, silently disabling the rate quota. Now the default
    // window applies and the quota bites.
    let seed = [34u8; 32];
    let from = pubkey_of(seed);
    let config = TableConfig {
        max_values_per_peer_window: 1,
        peer_window_ms: 0,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    let value = signed(version_data(from, NOW, 1), seed);
    assert_eq!(
        table.admit(Some([1u8; 32]), &value, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table.admit(Some([1u8; 32]), &value, NOW).unwrap(),
        // Verification budget is charged first, same cap.
        AdmissionOutcome::RejectedQuota("per-peer verification rate cap")
    );
}
