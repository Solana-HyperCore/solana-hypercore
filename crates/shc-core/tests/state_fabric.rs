//! Versioned State Fabric: compaction governor, streaming
//! snapshot/restart, differential checkpoints, fail-closed
//! trust labels, and chaos recovery (dropped / duplicated /
//! corrupted frames, crash-resume of staged state).

use shc_core::bank_accounts::{Account, BankConfig, BankStatus};
use shc_core::state_fabric::{
    Checkpoint, FabricError, Frame, FrameBody, GovernorConfig, GovernorDecision,
    MAX_MANIFEST_CHUNK_BYTES, ReceiverConfig, SnapshotPins, SnapshotReceiver, StateFabric,
    TrustLabel, compare_checkpoints,
};

fn id(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn bank_config() -> BankConfig {
    BankConfig {
        max_banks: 64,
        max_root_distance_slots: 1_000,
        max_accounts: 1_000,
        max_total_data_bytes: 64 * 1024 * 1024,
        slots_per_epoch: 10,
        ..BankConfig::default()
    }
}

fn governor() -> GovernorConfig {
    GovernorConfig {
        // Fixture holds 8 index entries: 666 permille, over the
        // 500 trigger and under the 950 critical line.
        max_index_entries: 12,
        max_banks: 64,
        max_root_distance_slots: 1_000,
        trigger_permille: 500,
        critical_permille: 950,
        max_work_units_per_step: 1_000,
    }
}

/// Genesis slot 0 with 3 accounts, then banks 1..=4 each
/// rewriting account 1 (history grows), plus a fork bank 5 on
/// parent 2. Banks 1..=4 and 5 frozen. Root stays 0.
fn fabric_with_history() -> StateFabric {
    let mut fabric = StateFabric::genesis(
        bank_config(),
        governor(),
        0,
        vec![
            (id(1), Account::system(1_000_000)),
            (id(2), Account::system(500_000)),
            (id(3), {
                let mut a = Account::system(250_000);
                a.data = vec![9u8; 128];
                a
            }),
        ],
    )
    .unwrap();
    for slot in 1..=4u64 {
        fabric.forks_mut().new_bank(slot, slot - 1).unwrap();
        let version = fabric.forks().account_version(slot, &id(1)).unwrap();
        let mut acct = Account::system(1_000_000 - slot * 1_000);
        acct.data = vec![slot as u8; 32];
        fabric
            .forks_mut()
            .write_account(slot, id(1), Some(acct), version)
            .unwrap();
        fabric.freeze_bank(slot).unwrap();
    }
    // Divergent fork off bank 2.
    fabric.forks_mut().new_bank(5, 2).unwrap();
    let version = fabric.forks().account_version(5, &id(2)).unwrap();
    fabric
        .forks_mut()
        .write_account(5, id(2), Some(Account::system(499_000)), version)
        .unwrap();
    fabric.freeze_bank(5).unwrap();
    fabric
}

fn stream_all(
    fabric: &StateFabric,
    slot: u64,
    trust: TrustLabel,
    chunk_bytes: usize,
) -> Vec<Frame> {
    let mut streamer = fabric.streamer(slot, trust, chunk_bytes).unwrap();
    let mut frames = Vec::new();
    while let Some(frame) = streamer.next_frame() {
        frames.push(frame);
    }
    assert!(streamer.is_exhausted());
    frames
}

fn receive(frames: &[Frame]) -> SnapshotReceiver {
    let mut receiver = SnapshotReceiver::new(ReceiverConfig::default()).unwrap();
    for frame in frames {
        receiver.accept(frame.clone()).unwrap();
    }
    receiver
}

// ---------------------------------------------------------------------
// Governor
// ---------------------------------------------------------------------

#[test]
fn governor_idle_below_trigger_even_with_candidate() {
    let mut fabric = StateFabric::genesis(
        bank_config(),
        GovernorConfig {
            max_index_entries: 1_000_000,
            ..governor()
        },
        0,
        vec![(id(1), Account::system(1_000))],
    )
    .unwrap();
    fabric.forks_mut().new_bank(1, 0).unwrap();
    fabric.freeze_bank(1).unwrap();
    let outcome = fabric.govern(Some(1)).unwrap();
    assert_eq!(outcome.decision, GovernorDecision::Idle);
    assert!(outcome.prune.is_none());
    assert_eq!(fabric.forks().root_slot(), 0);
}

#[test]
fn governor_never_invents_a_root() {
    let mut fabric = fabric_with_history();
    assert!(
        fabric.pressure().pressure_permille >= governor().trigger_permille,
        "fixture must be over trigger: {:?}",
        fabric.pressure()
    );
    let entries_before = fabric.pressure().index_entries;
    let outcome = fabric.govern(None).unwrap();
    assert_eq!(outcome.decision, GovernorDecision::BlockedNoConsensusRoot);
    assert_eq!(fabric.forks().root_slot(), 0);
    assert_eq!(fabric.pressure().index_entries, entries_before);
}

#[test]
fn governor_rejects_unusable_and_non_advancing_candidates() {
    let mut fabric = fabric_with_history();
    // Root itself does not advance.
    assert_eq!(
        fabric.govern(Some(0)).unwrap().decision,
        GovernorDecision::BlockedCandidateNotAdvancing {
            candidate: 0,
            root_slot: 0
        }
    );
    // Unknown bank.
    assert_eq!(
        fabric.govern(Some(99)).unwrap().decision,
        GovernorDecision::BlockedCandidateUnusable { candidate: 99 }
    );
    // Open bank.
    fabric.forks_mut().new_bank(6, 4).unwrap();
    assert_eq!(
        fabric.govern(Some(6)).unwrap().decision,
        GovernorDecision::BlockedCandidateUnusable { candidate: 6 }
    );
    assert_eq!(fabric.forks().root_slot(), 0);
}

#[test]
fn governor_compacts_history_and_fork_preserving_rooted_state() {
    let mut fabric = fabric_with_history();
    let checkpoint_before = fabric.checkpoint(3).unwrap();
    let live_before: Vec<_> = fabric
        .forks()
        .live_accounts(3)
        .unwrap()
        .into_iter()
        .map(|(id, version, account)| (id, version, account.clone()))
        .collect();
    let entries_before = fabric.pressure().index_entries;

    let outcome = fabric.govern(Some(3)).unwrap();
    assert_eq!(
        outcome.decision,
        GovernorDecision::Compacted { new_root: 3 }
    );
    assert!(!outcome.over_budget);
    let prune = outcome.prune.unwrap();
    assert_eq!(prune.new_root, 3);
    assert!(prune.entries_removed > 0);
    assert!(
        prune.banks_removed >= 3,
        "root/fork banks pruned: {prune:?}"
    );
    assert_eq!(fabric.forks().root_slot(), 3);
    assert_eq!(fabric.forks().bank(3).unwrap().status, BankStatus::Rooted);
    // Fork bank 5 (not containing 3) is gone; descendant 4 stays.
    assert!(fabric.forks().bank(5).is_none());
    assert!(fabric.forks().bank(4).is_some());
    assert!(fabric.pressure().index_entries < entries_before);
    assert!(
        outcome.max_reclaimable_entries.unwrap() >= prune.entries_removed,
        "estimate is an upper bound"
    );

    // Differential checkpoint: rooted state is byte-identical
    // after compaction, versions included.
    let checkpoint_after = fabric.checkpoint(3).unwrap();
    assert!(compare_checkpoints(&checkpoint_before, &checkpoint_after).identical);
    let live_after: Vec<_> = fabric
        .forks()
        .live_accounts(3)
        .unwrap()
        .into_iter()
        .map(|(id, version, account)| (id, version, account.clone()))
        .collect();
    assert_eq!(live_before, live_after);

    // Work continues on the compacted fabric.
    fabric.forks_mut().new_bank(7, 4).unwrap();
    fabric.freeze_bank(7).unwrap();
}

#[test]
fn governor_defers_over_budget_until_critical() {
    // Tight budget, pressure over trigger but below critical.
    let mut fabric = StateFabric::from_forks(
        fabric_with_history().into_forks(),
        GovernorConfig {
            max_work_units_per_step: 1,
            ..governor()
        },
    )
    .unwrap();
    let pressure = fabric.pressure().pressure_permille;
    assert!((500..950).contains(&pressure), "pressure {pressure}");
    let outcome = fabric.govern(Some(3)).unwrap();
    assert!(matches!(
        outcome.decision,
        GovernorDecision::DeferredOverBudget { budget: 1, .. }
    ));
    assert_eq!(fabric.forks().root_slot(), 0, "deferred: nothing pruned");

    // Same fabric, critical threshold at/below current pressure:
    // compaction runs and the over-budget fact is explicit.
    let mut fabric = StateFabric::from_forks(
        fabric.into_forks(),
        GovernorConfig {
            max_work_units_per_step: 1,
            trigger_permille: 500,
            critical_permille: 500,
            ..governor()
        },
    )
    .unwrap();
    let outcome = fabric.govern(Some(3)).unwrap();
    assert_eq!(
        outcome.decision,
        GovernorDecision::Compacted { new_root: 3 }
    );
    assert!(outcome.over_budget);
    assert!(outcome.work_units > 1);
}

#[test]
fn governor_and_receiver_config_validation() {
    assert!(
        StateFabric::genesis(
            bank_config(),
            GovernorConfig {
                max_index_entries: 0,
                ..governor()
            },
            0,
            vec![],
        )
        .is_err()
    );
    assert!(
        StateFabric::genesis(
            bank_config(),
            GovernorConfig {
                trigger_permille: 900,
                critical_permille: 800,
                ..governor()
            },
            0,
            vec![],
        )
        .is_err()
    );
    assert!(
        SnapshotReceiver::new(ReceiverConfig {
            max_frame_payload: 10,
            ..ReceiverConfig::default()
        })
        .is_err()
    );
    assert!(
        SnapshotReceiver::new(ReceiverConfig {
            max_total_data_bytes: 0,
            ..ReceiverConfig::default()
        })
        .is_err()
    );
}

// ---------------------------------------------------------------------
// Differential checkpoints
// ---------------------------------------------------------------------

#[test]
fn checkpoints_identical_for_same_state_and_name_divergence() {
    let a = fabric_with_history();
    // Same genesis, different account insertion order.
    let b = StateFabric::genesis(
        bank_config(),
        governor(),
        0,
        vec![
            (id(3), {
                let mut acct = Account::system(250_000);
                acct.data = vec![9u8; 128];
                acct
            }),
            (id(1), Account::system(1_000_000)),
            (id(2), Account::system(500_000)),
        ],
    )
    .unwrap();
    let genesis_a = a.checkpoint(0).unwrap();
    let genesis_b = b.checkpoint(0).unwrap();
    assert!(compare_checkpoints(&genesis_a, &genesis_b).identical);

    // Encode/decode round-trip is exact; truncation and
    // trailing bytes are refused.
    let encoded = genesis_a.encode();
    assert_eq!(Checkpoint::decode(&encoded).unwrap(), genesis_a);
    assert!(Checkpoint::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(Checkpoint::decode(&trailing).is_err());

    // A later bank diverges and the comparison names fields.
    let later = a.checkpoint(4).unwrap();
    let comparison = compare_checkpoints(&genesis_a, &later);
    assert!(!comparison.identical);
    for field in ["slot", "bank_hash", "state_root", "manifest_hash"] {
        assert!(
            comparison.differing_fields.contains(&field),
            "missing {field} in {:?}",
            comparison.differing_fields
        );
    }
    assert!(!comparison.differing_fields.contains(&"account_count"));
}

// ---------------------------------------------------------------------
// Streaming snapshot / restart
// ---------------------------------------------------------------------

#[test]
fn pinned_stream_restarts_identical_state() {
    let fabric = fabric_with_history();
    let checkpoint = fabric.checkpoint(4).unwrap();
    let pins = checkpoint.pins();
    // Small manifest chunks force a multi-chunk stream.
    let frames = stream_all(&fabric, 4, TrustLabel::ConsensusPinned(pins), 64);
    assert!(frames.len() > 6, "header+chunks+accounts+trailer");
    // Frames encode/decode exactly and chain in sequence.
    for (i, frame) in frames.iter().enumerate() {
        assert_eq!(frame.seq, i as u64);
        assert_eq!(Frame::decode(&frame.encode()).unwrap(), *frame);
        if i > 0 {
            assert_eq!(frame.prev_hash, frames[i - 1].hash);
        }
    }

    let receiver = receive(&frames);
    assert!(receiver.is_complete());
    assert_eq!(receiver.checkpoint(), Some(checkpoint));
    let progress = receiver.progress();
    assert_eq!(progress.accounts_received, 3);
    assert_eq!(progress.frames_expected, Some(frames.len() as u64));

    let mut restarted = StateFabric::restart(&receiver, bank_config(), governor(), pins).unwrap();
    assert_eq!(restarted.forks().root_slot(), 4);
    assert_eq!(
        restarted.forks().bank(4).unwrap().status,
        BankStatus::Rooted
    );
    assert!(compare_checkpoints(&restarted.checkpoint(4).unwrap(), &checkpoint).identical);
    for (account_id, version, account) in fabric.forks().live_accounts(4).unwrap() {
        let (restored_version, restored) = restarted
            .forks()
            .get_account(4, &account_id)
            .unwrap()
            .unwrap();
        assert_eq!(restored_version, version);
        assert_eq!(restored, account);
    }
    // Restarted fabric keeps building; version tokens continue
    // above every restored token (no reuse).
    restarted.forks_mut().new_bank(8, 4).unwrap();
    let version = restarted.forks().account_version(8, &id(1)).unwrap();
    let new_version = restarted
        .forks_mut()
        .write_account(8, id(1), Some(Account::system(999_000)), version)
        .unwrap();
    assert!(new_version > version.unwrap());
    restarted.freeze_bank(8).unwrap();
}

#[test]
fn empty_state_stream_restarts() {
    let fabric = StateFabric::genesis(bank_config(), governor(), 0, vec![]).unwrap();
    let pins = fabric.checkpoint(0).unwrap().pins();
    let frames = stream_all(&fabric, 0, TrustLabel::ConsensusPinned(pins), 1024);
    let receiver = receive(&frames);
    let restarted = receiver.restart(bank_config(), pins).unwrap();
    assert_eq!(restarted.root_slot(), 0);
    assert_eq!(restarted.bank(0).unwrap().live_accounts, 0);
}

#[test]
fn large_account_data_streams_in_one_bounded_frame() {
    let mut big = Account::system(10_000_000);
    big.data = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let fabric = StateFabric::genesis(
        bank_config(),
        governor(),
        0,
        vec![(id(1), big.clone()), (id(2), Account::system(5))],
    )
    .unwrap();
    let pins = fabric.checkpoint(0).unwrap().pins();
    let frames = stream_all(&fabric, 0, TrustLabel::ConsensusPinned(pins), 4096);
    let receiver = receive(&frames);
    let restarted = receiver.restart(bank_config(), pins).unwrap();
    let (_, account) = restarted.get_account(0, &id(1)).unwrap().unwrap();
    assert_eq!(account.data, big.data);
}

#[test]
fn streamer_rejects_bad_chunk_size_and_wrong_pins() {
    let fabric = fabric_with_history();
    assert!(fabric.streamer(4, TrustLabel::Untrusted, 0).is_err());
    assert!(
        fabric
            .streamer(4, TrustLabel::Untrusted, MAX_MANIFEST_CHUNK_BYTES + 1)
            .is_err()
    );
    let wrong = SnapshotPins {
        bank_hash: id(0xaa),
        manifest_hash: id(0xbb),
    };
    assert!(matches!(
        fabric.streamer(4, TrustLabel::ConsensusPinned(wrong), 1024),
        Err(FabricError::UntrustedSnapshot(_))
    ));
    // Open bank cannot be streamed.
    let mut fabric = fabric_with_history();
    fabric.forks_mut().new_bank(9, 4).unwrap();
    assert!(fabric.streamer(9, TrustLabel::Untrusted, 1024).is_err());
}

// ---------------------------------------------------------------------
// Fail-closed trust labels
// ---------------------------------------------------------------------

#[test]
fn untrusted_and_internally_consistent_streams_never_restart() {
    let fabric = fabric_with_history();
    let pins = fabric.checkpoint(4).unwrap().pins();
    for trust in [TrustLabel::Untrusted, TrustLabel::InternallyConsistent] {
        let frames = stream_all(&fabric, 4, trust, 256);
        let receiver = receive(&frames);
        assert!(receiver.is_complete());
        assert!(!receiver.trust_label().unwrap().is_restartable());
        // Even with the correct pins in hand: the label gates.
        assert!(matches!(
            receiver.restart(bank_config(), pins),
            Err(FabricError::UntrustedSnapshot(_))
        ));
    }
}

#[test]
fn pinned_stream_requires_exact_operator_pins() {
    let fabric = fabric_with_history();
    let pins = fabric.checkpoint(4).unwrap().pins();
    let frames = stream_all(&fabric, 4, TrustLabel::ConsensusPinned(pins), 256);
    let receiver = receive(&frames);

    let wrong_bank = SnapshotPins {
        bank_hash: id(0xaa),
        ..pins
    };
    assert!(matches!(
        receiver.restart(bank_config(), wrong_bank),
        Err(FabricError::UntrustedSnapshot(_))
    ));
    let wrong_manifest = SnapshotPins {
        manifest_hash: id(0xbb),
        ..pins
    };
    assert!(matches!(
        receiver.restart(bank_config(), wrong_manifest),
        Err(FabricError::UntrustedSnapshot(_))
    ));
    let zero = SnapshotPins {
        bank_hash: [0; 32],
        manifest_hash: [0; 32],
    };
    assert!(matches!(
        receiver.restart(bank_config(), zero),
        Err(FabricError::UntrustedSnapshot(_))
    ));
    // Refused restarts did not destroy the staged snapshot.
    assert!(receiver.restart(bank_config(), pins).is_ok());
}

#[test]
fn relabelled_stream_with_recomputed_chain_still_fails_closed() {
    // Attacker takes an untrusted stream, flips the header
    // label to ConsensusPinned with invented pins, and
    // recomputes the whole hash chain. The chain verifies;
    // trust must not.
    let fabric = fabric_with_history();
    let real_pins = fabric.checkpoint(4).unwrap().pins();
    let frames = stream_all(&fabric, 4, TrustLabel::Untrusted, 256);
    let invented = SnapshotPins {
        bank_hash: id(0xaa),
        manifest_hash: id(0xbb),
    };
    let mut forged = Vec::new();
    let mut prev = [0u8; 32];
    for frame in &frames {
        let body = match &frame.body {
            FrameBody::Header(header) => {
                let mut header = *header;
                header.trust = TrustLabel::ConsensusPinned(invented);
                FrameBody::Header(header)
            }
            other => other.clone(),
        };
        let frame = Frame::new(frame.seq, prev, body);
        prev = frame.hash;
        forged.push(frame);
    }
    let mut receiver = SnapshotReceiver::new(ReceiverConfig::default()).unwrap();
    // Header pins disagree with header hashes: refused at once.
    assert!(matches!(
        receiver.accept(forged[0].clone()),
        Err(FabricError::UntrustedSnapshot(_))
    ));

    // Attacker instead labels with the real hashes copied from
    // the header but the operator pins a different checkpoint
    // (e.g. from consensus for another slot): still refused.
    let mut forged = Vec::new();
    let mut prev = [0u8; 32];
    for frame in &frames {
        let body = match &frame.body {
            FrameBody::Header(header) => {
                let mut header = *header;
                header.trust = TrustLabel::ConsensusPinned(real_pins);
                FrameBody::Header(header)
            }
            other => other.clone(),
        };
        let frame = Frame::new(frame.seq, prev, body);
        prev = frame.hash;
        forged.push(frame);
    }
    let receiver = receive(&forged);
    let other_slot_pins = fabric.checkpoint(3).unwrap().pins();
    assert!(matches!(
        receiver.restart(bank_config(), other_slot_pins),
        Err(FabricError::UntrustedSnapshot(_))
    ));
}

#[test]
fn tampered_account_data_rejected_against_manifest() {
    // Attacker rewrites an account frame's data and recomputes
    // the chain from there; the manifest row hash catches it.
    let fabric = fabric_with_history();
    let pins = fabric.checkpoint(4).unwrap().pins();
    let frames = stream_all(&fabric, 4, TrustLabel::ConsensusPinned(pins), 4096);
    let account_pos = frames
        .iter()
        .position(|f| matches!(f.body, FrameBody::Account { .. }))
        .unwrap();
    let mut receiver = SnapshotReceiver::new(ReceiverConfig::default()).unwrap();
    for frame in &frames[..account_pos] {
        receiver.accept(frame.clone()).unwrap();
    }
    let original = &frames[account_pos];
    let forged_body = match &original.body {
        FrameBody::Account {
            index,
            id,
            version,
            data,
        } => {
            let mut data = data.clone();
            if data.is_empty() {
                data.push(1);
            } else {
                data[0] ^= 0xff;
            }
            FrameBody::Account {
                index: *index,
                id: *id,
                version: *version,
                data,
            }
        }
        _ => unreachable!(),
    };
    let forged = Frame::new(original.seq, original.prev_hash, forged_body);
    assert!(matches!(
        receiver.accept(forged),
        Err(FabricError::ContentMismatch(_))
    ));
    // Receiver unchanged: the genuine frame is still accepted.
    receiver.accept(original.clone()).unwrap();
}

// ---------------------------------------------------------------------
// Chaos recovery
// ---------------------------------------------------------------------

#[test]
fn duplicate_gap_and_corrupt_frames_rejected_without_mutation() {
    let fabric = fabric_with_history();
    let pins = fabric.checkpoint(4).unwrap().pins();
    let frames = stream_all(&fabric, 4, TrustLabel::ConsensusPinned(pins), 128);
    let mut receiver = SnapshotReceiver::new(ReceiverConfig::default()).unwrap();
    receiver.accept(frames[0].clone()).unwrap();
    let progress = receiver.progress();

    // Duplicate.
    assert!(matches!(
        receiver.accept(frames[0].clone()),
        Err(FabricError::UnexpectedSequence { .. })
    ));
    // Gap (skip frame 1).
    assert!(matches!(
        receiver.accept(frames[2].clone()),
        Err(FabricError::UnexpectedSequence { .. })
    ));
    // Corrupted bytes: hash no longer recomputes.
    let mut bytes = frames[1].encode();
    let last = bytes.len() - 40;
    bytes[last] ^= 0xff;
    assert!(receiver.accept_bytes(&bytes).is_err());
    // Truncated bytes.
    assert!(receiver.accept_bytes(&frames[1].encode()[..10]).is_err());
    assert_eq!(receiver.progress(), progress, "no mutation on rejection");

    // The genuine stream still completes and restarts.
    for frame in &frames[1..] {
        receiver.accept(frame.clone()).unwrap();
    }
    assert!(receiver.restart(bank_config(), pins).is_ok());
    // Frames after completion are refused.
    assert!(receiver.accept(frames[0].clone()).is_err());
}

#[test]
fn truncated_stream_cannot_restart() {
    let fabric = fabric_with_history();
    let pins = fabric.checkpoint(4).unwrap().pins();
    let frames = stream_all(&fabric, 4, TrustLabel::ConsensusPinned(pins), 128);
    let receiver = receive(&frames[..frames.len() - 1]);
    assert!(!receiver.is_complete());
    assert!(matches!(
        receiver.restart(bank_config(), pins),
        Err(FabricError::IncompleteStream)
    ));
}

#[test]
fn crash_resume_via_staged_export_and_producer_resume() {
    let fabric = fabric_with_history();
    let pins = fabric.checkpoint(4).unwrap().pins();
    let mut streamer = fabric
        .streamer(4, TrustLabel::ConsensusPinned(pins), 96)
        .unwrap();
    let total = streamer.frame_count();

    // Receiver takes half the stream, then "crashes": only the
    // exported staged bytes survive.
    let mut receiver = SnapshotReceiver::new(ReceiverConfig::default()).unwrap();
    let half = total / 2;
    for _ in 0..half {
        receiver.accept(streamer.next_frame().unwrap()).unwrap();
    }
    let staged = receiver.export_staged();
    let progress = receiver.progress();
    drop(receiver);

    let mut receiver = SnapshotReceiver::import_staged(&staged).unwrap();
    assert_eq!(receiver.progress(), progress);

    // Producer resumes from the receiver's reported position;
    // a wrong chain hash is refused and changes nothing.
    let mut producer = fabric
        .streamer(4, TrustLabel::ConsensusPinned(pins), 96)
        .unwrap();
    assert!(matches!(
        producer.resume_from(progress.next_seq, id(0xee)),
        Err(FabricError::ChainMismatch)
    ));
    assert_eq!(producer.position(), 0);
    producer
        .resume_from(progress.next_seq, progress.chain_hash)
        .unwrap();
    while let Some(frame) = producer.next_frame() {
        receiver.accept(frame).unwrap();
    }
    assert!(receiver.is_complete());
    let restarted = receiver.restart(bank_config(), pins).unwrap();
    assert_eq!(restarted.root_slot(), 4);
}

#[test]
fn staged_export_import_at_every_stream_position() {
    let fabric = fabric_with_history();
    let pins = fabric.checkpoint(4).unwrap().pins();
    let frames = stream_all(&fabric, 4, TrustLabel::ConsensusPinned(pins), 80);
    for cut in 0..=frames.len() {
        let receiver = receive(&frames[..cut]);
        let imported = SnapshotReceiver::import_staged(&receiver.export_staged()).unwrap();
        assert_eq!(imported.progress(), receiver.progress(), "cut {cut}");
        // And the imported receiver can finish the stream.
        let mut imported = imported;
        for frame in &frames[cut..] {
            imported.accept(frame.clone()).unwrap();
        }
        assert!(imported.restart(bank_config(), pins).is_ok(), "cut {cut}");
    }
}

#[test]
fn tampered_staged_state_refused() {
    let fabric = fabric_with_history();
    let pins = fabric.checkpoint(4).unwrap().pins();
    let frames = stream_all(&fabric, 4, TrustLabel::ConsensusPinned(pins), 128);
    let receiver = receive(&frames[..frames.len() - 2]);
    let staged = receiver.export_staged();
    for pos in [0, staged.len() / 2, staged.len() - 1] {
        let mut tampered = staged.clone();
        tampered[pos] ^= 0xff;
        assert!(
            SnapshotReceiver::import_staged(&tampered).is_err(),
            "tamper at {pos}"
        );
    }
    assert!(SnapshotReceiver::import_staged(&staged[..staged.len() - 10]).is_err());
    assert!(SnapshotReceiver::import_staged(&[]).is_err());
}

#[test]
fn receiver_bounds_refuse_oversized_streams_at_header() {
    let fabric = fabric_with_history();
    let pins = fabric.checkpoint(4).unwrap().pins();
    let frames = stream_all(&fabric, 4, TrustLabel::ConsensusPinned(pins), 4096);

    let mut receiver = SnapshotReceiver::new(ReceiverConfig {
        max_accounts: 2,
        ..ReceiverConfig::default()
    })
    .unwrap();
    assert!(matches!(
        receiver.accept(frames[0].clone()),
        Err(FabricError::BoundExceeded {
            bound: "max_accounts",
            ..
        })
    ));

    let mut receiver = SnapshotReceiver::new(ReceiverConfig {
        max_total_data_bytes: 10,
        ..ReceiverConfig::default()
    })
    .unwrap();
    assert!(matches!(
        receiver.accept(frames[0].clone()),
        Err(FabricError::BoundExceeded {
            bound: "max_total_data_bytes",
            ..
        })
    ));

    let mut receiver = SnapshotReceiver::new(ReceiverConfig {
        max_manifest_bytes: 10,
        ..ReceiverConfig::default()
    })
    .unwrap();
    assert!(matches!(
        receiver.accept(frames[0].clone()),
        Err(FabricError::BoundExceeded {
            bound: "max_manifest_bytes",
            ..
        })
    ));
}

#[test]
fn compaction_then_snapshot_restart_roundtrip() {
    // End-to-end fabric story: history grows, governor compacts
    // to the consensus root, the tip streams out pinned, and a
    // fresh fabric restarts from it with an identical
    // differential checkpoint.
    let mut fabric = fabric_with_history();
    let outcome = fabric.govern(Some(3)).unwrap();
    assert_eq!(
        outcome.decision,
        GovernorDecision::Compacted { new_root: 3 }
    );
    let checkpoint = fabric.checkpoint(4).unwrap();
    let frames = stream_all(
        &fabric,
        4,
        TrustLabel::ConsensusPinned(checkpoint.pins()),
        100,
    );
    let receiver = receive(&frames);
    let restarted =
        StateFabric::restart(&receiver, bank_config(), governor(), checkpoint.pins()).unwrap();
    assert!(compare_checkpoints(&restarted.checkpoint(4).unwrap(), &checkpoint).identical);
    assert_eq!(restarted.pressure().index_entries, 3);
}
