#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Validator-ready gossip/CRDS remainder tests: shred-version
//! gating, contact-info peer view, push/pull batch framing and
//! admission, pull-response/push selection, dedup and eclipse
//! caps. Local model only: no peer contacted, no cluster join
//! claimed, layouts per the cited source text in the module.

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

/// Modern contact info, gossip socket 1.2.3.4:8000.
fn contact_info_data(pubkey: [u8; 32], wallclock: u64, outset: u64, shred_version: u16) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&11u32.to_le_bytes());
    d.extend_from_slice(&pubkey);
    d.extend(varint(wallclock));
    d.extend_from_slice(&outset.to_le_bytes());
    d.extend_from_slice(&shred_version.to_le_bytes());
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

fn node_instance_data(from: [u8; 32], wallclock: u64, timestamp: u64, token: u64) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&8u32.to_le_bytes());
    d.extend_from_slice(&from);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&timestamp.to_le_bytes());
    d.extend_from_slice(&token.to_le_bytes());
    d
}

fn restart_heaviest_data(from: [u8; 32], wallclock: u64, shred_version: u16) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&13u32.to_le_bytes());
    d.extend_from_slice(&from);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&123_456u64.to_le_bytes());
    d.extend_from_slice(&[7u8; 32]);
    d.extend_from_slice(&1_000u64.to_le_bytes());
    d.extend_from_slice(&shred_version.to_le_bytes());
    d
}

fn prune_datagram(
    seed: [u8; 32],
    prunes: &[[u8; 32]],
    destination: [u8; 32],
    wallclock: u64,
) -> Vec<u8> {
    let pubkey = pubkey_of(seed);
    let unsigned = ParsedPruneMessage {
        from: pubkey,
        pubkey,
        prunes: prunes.to_vec(),
        signature: [0u8; 64],
        destination,
        wallclock,
    };
    let (signature, _) = sign_message(&seed, &prune_signable_bytes(&unsigned, true));
    let mut d = Vec::new();
    d.extend_from_slice(&3u32.to_le_bytes());
    d.extend_from_slice(&pubkey);
    d.extend_from_slice(&pubkey);
    d.extend_from_slice(&(prunes.len() as u64).to_le_bytes());
    for p in prunes {
        d.extend_from_slice(p);
    }
    d.extend_from_slice(&signature);
    d.extend_from_slice(&destination);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d
}

/// Filter covering every partition, containing exactly `hashes`.
fn filter_containing(hashes: &[[u8; 32]]) -> ParsedCrdsFilter {
    let keys = [1u64, 2];
    let bit_len = 256u64;
    let mut blocks = vec![0u64; 4];
    for hash in hashes {
        for key in keys {
            let pos = bloom_position(key, hash, bit_len);
            blocks[(pos / 64) as usize] |= 1u64 << (pos % 64);
        }
    }
    let num_bits_set: u64 = blocks.iter().map(|b| u64::from(b.count_ones())).sum();
    let mut d = Vec::new();
    d.extend_from_slice(&(keys.len() as u64).to_le_bytes());
    for k in keys {
        d.extend_from_slice(&k.to_le_bytes());
    }
    d.push(1);
    d.extend_from_slice(&(blocks.len() as u64).to_le_bytes());
    for b in &blocks {
        d.extend_from_slice(&b.to_le_bytes());
    }
    d.extend_from_slice(&bit_len.to_le_bytes());
    d.extend_from_slice(&num_bits_set.to_le_bytes());
    d.extend_from_slice(&(!0u64).to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    parse_crds_filter_prefix(&d).unwrap().0
}

fn table_with_gate(gate: ShredVersionGate) -> CrdsTableModel {
    CrdsTableModel::new(TableConfig {
        shred_version_gate: gate,
        ..TableConfig::default()
    })
}

#[test]
fn shred_version_gate_semantics() {
    assert!(ShredVersionGate::Disabled.allows(0));
    assert!(ShredVersionGate::Disabled.allows(42));
    assert!(ShredVersionGate::ExactOrUnknown(42).allows(42));
    assert!(ShredVersionGate::ExactOrUnknown(42).allows(0));
    assert!(!ShredVersionGate::ExactOrUnknown(42).allows(43));
    assert!(ShredVersionGate::Exact(42).allows(42));
    assert!(!ShredVersionGate::Exact(42).allows(0));
    assert!(!ShredVersionGate::Exact(42).allows(43));
    // Expected 0 is the unknown sentinel, never an enforced version.
    assert_eq!(ShredVersionGate::Exact(0).expected(), None);
    assert!(ShredVersionGate::Exact(0).allows(42));
    assert_eq!(ShredVersionGate::Exact(42).expected(), Some(42));
}

#[test]
fn admission_shred_version_gating() {
    let seed = [41u8; 32];
    let from = pubkey_of(seed);
    let ci42 = signed(contact_info_data(from, NOW, 1_000, 42), seed);
    let ci0 = signed(contact_info_data(from, NOW, 1_000, 0), seed);
    let restart43 = signed(restart_heaviest_data(from, NOW, 43), seed);
    let version = signed(version_data(from, NOW, 1), seed);

    let mut table = table_with_gate(ShredVersionGate::Exact(42));
    assert_eq!(
        table.admit(None, &ci42, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table.admit(None, &ci0, NOW).unwrap(),
        AdmissionOutcome::RejectedShredVersion {
            expected: 42,
            got: 0
        }
    );
    assert_eq!(
        table.admit(None, &restart43, NOW).unwrap(),
        AdmissionOutcome::RejectedShredVersion {
            expected: 42,
            got: 43
        }
    );
    // Values carrying no shred version are not admission-gated;
    // owner filtering happens at selection/peer-query time.
    assert_eq!(
        table.admit(None, &version, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );

    let mut table = table_with_gate(ShredVersionGate::ExactOrUnknown(42));
    assert_eq!(
        table.admit(None, &ci0, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table.admit(None, &restart43, NOW).unwrap(),
        AdmissionOutcome::RejectedShredVersion {
            expected: 42,
            got: 43
        }
    );

    // Parsed accessors agree.
    let parsed = parse_any_crds_value(&ci42).unwrap();
    assert_eq!(parsed.data.shred_version(), Some(42));
    assert_eq!(
        parse_any_crds_value(&version).unwrap().data.shred_version(),
        None
    );
}

#[test]
fn contact_info_view_and_peer_eligibility() {
    let seed = [42u8; 32];
    let from = pubkey_of(seed);
    let ci = signed(contact_info_data(from, NOW, 777, 42), seed);
    let view = parse_any_crds_value(&ci)
        .unwrap()
        .data
        .contact_info_view()
        .unwrap();
    assert_eq!(view.owner, from);
    assert_eq!(view.outset, Some(777));
    assert_eq!(view.shred_version, 42);
    assert!(!view.legacy);
    assert_eq!(
        view.gossip_socket.map(|a| a.to_string()),
        Some("1.2.3.4:8000".to_string())
    );

    let mut table = table_with_gate(ShredVersionGate::Exact(42));
    table.admit(None, &ci, NOW).unwrap();
    assert_eq!(table.contact_infos(NOW), vec![view]);
    assert!(table.peer_eligible(&from, NOW));
    assert!(!table.peer_eligible(&[9u8; 32], NOW));
    // Stale contact info is neither listed nor eligible.
    let later = NOW + PULL_CRDS_TIMEOUT_MS + 1;
    assert!(table.contact_infos(later).is_empty());
    assert!(!table.peer_eligible(&from, later));
}

#[test]
fn push_pull_encode_parse_roundtrip_and_rejects() {
    let seed = [43u8; 32];
    let from = pubkey_of(seed);
    let sender = [0xaa_u8; 32];
    let v1 = signed(version_data(from, NOW, 1), seed);
    let ci = signed(contact_info_data(from, NOW, 5, 42), seed);

    let datagram =
        encode_gossip_values_message(GossipValuesKind::PushMessage, &sender, &[&v1, &ci]).unwrap();
    let parsed = parse_push_message(&datagram).unwrap();
    assert_eq!(parsed.kind, GossipValuesKind::PushMessage);
    assert_eq!(parsed.sender, sender);
    assert_eq!(parsed.values.len(), 2);
    assert_eq!(parsed.values[0].bytes, v1);
    assert_eq!(parsed.values[1].bytes, ci);
    // Relayed values: sender need not be the owner.
    assert_ne!(parsed.sender, parsed.values[0].value.data.pubkey());

    // Wrong-kind wrappers reject.
    assert!(matches!(
        parse_pull_response_message(&datagram),
        Err(GossipCrdsError::WrongMessageKind {
            expected: 1,
            got: 2
        })
    ));
    // Non-values kinds reject distinctly.
    let mut ping = datagram.clone();
    ping[0] = 4;
    assert_eq!(
        parse_gossip_values_message(&ping),
        Err(GossipCrdsError::NotValuesMessage(4))
    );
    // Trailing bytes and a lying count reject the whole datagram.
    let mut trailing = datagram.clone();
    trailing.push(0);
    assert!(matches!(
        parse_gossip_values_message(&trailing),
        Err(GossipCrdsError::TrailingBytes(1))
    ));
    let mut lying = datagram.clone();
    lying[36] = 9;
    assert!(matches!(
        parse_gossip_values_message(&lying),
        Err(GossipCrdsError::Truncated { .. })
    ));
    // Empty push is the canonical 44-byte datagram.
    let empty = encode_gossip_values_message(GossipValuesKind::PushMessage, &sender, &[]).unwrap();
    assert_eq!(empty.len(), 44);
    assert!(parse_push_message(&empty).unwrap().values.is_empty());
    // Encoding refuses to overflow the datagram or emit junk.
    let many: Vec<&[u8]> = vec![&v1; MAX_VALUES_PER_PUSH_PULL_DATAGRAM + 1];
    assert!(encode_gossip_values_message(GossipValuesKind::PushMessage, &sender, &many).is_err());
    assert!(
        encode_gossip_values_message(GossipValuesKind::PushMessage, &sender, &[&[1u8, 2, 3]])
            .is_err()
    );
}

#[test]
fn batch_admission_dedup_owner_cap_and_atomic_framing() {
    let seed_a = [44u8; 32];
    let seed_b = [45u8; 32];
    let va = signed(version_data(pubkey_of(seed_a), NOW, 1), seed_a);
    let vb = signed(version_data(pubkey_of(seed_b), NOW, 1), seed_b);
    let sender = [0xbb_u8; 32];

    // In-batch duplicate is deduped, not double-admitted.
    let datagram =
        encode_gossip_values_message(GossipValuesKind::PushMessage, &sender, &[&va, &va, &vb])
            .unwrap();
    let mut table = CrdsTableModel::new(TableConfig::default());
    let report = table
        .admit_gossip_message(&datagram, NOW, BatchLimits::default())
        .unwrap();
    assert_eq!(report.inserted, 2);
    assert_eq!(report.duplicate, 1);
    assert_eq!(report.rejected, 0);
    assert_eq!(report.outcomes[1].outcome, BatchOutcome::DuplicateInBatch);
    assert_eq!(table.len(), 2);

    // Per-batch distinct-owner cap rejects the second owner.
    let mut table = CrdsTableModel::new(TableConfig::default());
    let report = table
        .admit_gossip_message(
            &datagram,
            NOW,
            BatchLimits {
                max_distinct_owners: 1,
            },
        )
        .unwrap();
    assert_eq!(report.inserted, 1);
    assert_eq!(report.duplicate, 1);
    assert_eq!(report.rejected, 1);
    assert_eq!(
        report.outcomes[2].outcome,
        BatchOutcome::RejectedBatchOwnerCap
    );
    assert_eq!(table.len(), 1);

    // Framing failure is atomic: nothing admitted.
    let mut broken = datagram.clone();
    broken.push(0);
    let mut table = CrdsTableModel::new(TableConfig::default());
    assert!(
        table
            .admit_gossip_message(&broken, NOW, BatchLimits::default())
            .is_err()
    );
    assert!(table.is_empty());

    // Quotas charge the relayer sender.
    let config = TableConfig {
        max_values_per_peer_window: 1,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    let report = table
        .admit_gossip_message(&datagram, NOW, BatchLimits::default())
        .unwrap();
    assert_eq!(report.inserted, 1);
    assert_eq!(report.duplicate, 1);
    assert_eq!(report.rejected, 1);
    assert!(matches!(
        report.outcomes[2].outcome,
        BatchOutcome::Admitted(AdmissionOutcome::RejectedQuota(_))
    ));
}

#[test]
fn batch_merge_outdated_keeps_newer() {
    let seed = [46u8; 32];
    let from = pubkey_of(seed);
    let newer = signed(version_data(from, NOW, 2), seed);
    let older = signed(version_data(from, NOW - 1_000, 1), seed);
    let sender = [0xcc_u8; 32];
    let mut table = CrdsTableModel::new(TableConfig::default());
    let d1 =
        encode_gossip_values_message(GossipValuesKind::PullResponse, &sender, &[&newer]).unwrap();
    let d2 =
        encode_gossip_values_message(GossipValuesKind::PullResponse, &sender, &[&older]).unwrap();
    assert_eq!(
        table
            .admit_gossip_message(&d1, NOW, BatchLimits::default())
            .unwrap()
            .inserted,
        1
    );
    let report = table
        .admit_gossip_message(&d2, NOW, BatchLimits::default())
        .unwrap();
    assert_eq!(report.outdated, 1);
    let entry = table.get(&CrdsLabel::Version(from)).unwrap();
    assert_eq!(entry.candidate.wallclock, NOW);
    assert_eq!(entry.value_bytes, newer);
}

#[test]
fn distinct_owner_table_cap_and_clamp() {
    let config = TableConfig {
        max_distinct_owners: 1,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    let seed_a = [47u8; 32];
    let seed_b = [48u8; 32];
    let from_a = pubkey_of(seed_a);
    assert_eq!(
        table
            .admit(None, &signed(version_data(from_a, NOW, 1), seed_a), NOW)
            .unwrap(),
        AdmissionOutcome::Inserted
    );
    // Same owner, another label: unaffected by the owner cap.
    assert_eq!(
        table
            .admit(
                None,
                &signed(contact_info_data(from_a, NOW, 1, 42), seed_a),
                NOW
            )
            .unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table
            .admit(
                None,
                &signed(version_data(pubkey_of(seed_b), NOW, 1), seed_b),
                NOW
            )
            .unwrap(),
        AdmissionOutcome::RejectedQuota("distinct owner cap")
    );
    // Caller config is clamped to the hard cap.
    let table = CrdsTableModel::new(TableConfig {
        max_distinct_owners: usize::MAX,
        ..TableConfig::default()
    });
    assert_eq!(table.config().max_distinct_owners, HARD_MAX_DISTINCT_OWNERS);
}

#[test]
fn pull_response_selection_filter_budget_and_jitter() {
    let mut table = CrdsTableModel::new(TableConfig::default());
    let mut hashes = Vec::new();
    let mut value_len = 0;
    for s in [51u8, 52, 53] {
        let seed = [s; 32];
        let v = signed(version_data(pubkey_of(seed), NOW, 1), seed);
        value_len = v.len();
        hashes.push(parse_any_crds_value(&v).unwrap().identity_hash);
        table.admit(None, &v, NOW).unwrap();
    }

    // Empty filter: everything in partition and absent is selected.
    let report = table
        .select_pull_response(
            &filter_containing(&[]),
            NOW,
            PullSelectionOptions::default(),
            NOW,
        )
        .unwrap();
    assert_eq!(report.considered, 3);
    assert_eq!(report.values.len(), 3);
    assert_eq!(report.total_bytes, 3 * value_len);
    // Deterministic identity-hash order.
    let mut sorted = report.identity_hashes.clone();
    sorted.sort();
    assert_eq!(report.identity_hashes, sorted);

    // A hash the requester already has is suppressed by the filter.
    let report = table
        .select_pull_response(
            &filter_containing(&[hashes[0]]),
            NOW,
            PullSelectionOptions::default(),
            NOW,
        )
        .unwrap();
    assert_eq!(report.values.len(), 2);
    assert_eq!(report.excluded_filter, 1);
    assert!(!report.identity_hashes.contains(&hashes[0]));

    // Byte budget packs greedily and reports the skips.
    let options = PullSelectionOptions {
        max_total_bytes: value_len,
        ..PullSelectionOptions::default()
    };
    let report = table
        .select_pull_response(&filter_containing(&[]), NOW, options, NOW)
        .unwrap();
    assert_eq!(report.values.len(), 1);
    assert_eq!(report.skipped_over_budget, 2);
    assert!(report.total_bytes <= value_len);

    // Out-of-range jitter is an explicit error, not clamped silently.
    let options = PullSelectionOptions {
        jitter_ms: PULL_CRDS_TIMEOUT_MS / 4,
        ..PullSelectionOptions::default()
    };
    assert!(
        table
            .select_pull_response(&filter_containing(&[]), NOW, options, NOW)
            .is_err()
    );
}

#[test]
fn pull_selection_shred_gate_unknown_owner_policy() {
    let seed_a = [54u8; 32];
    let seed_b = [55u8; 32];
    let from_a = pubkey_of(seed_a);
    let from_b = pubkey_of(seed_b);
    let mut table = table_with_gate(ShredVersionGate::Exact(42));
    table
        .admit(
            None,
            &signed(contact_info_data(from_a, NOW, 1, 42), seed_a),
            NOW,
        )
        .unwrap();
    table
        .admit(None, &signed(version_data(from_a, NOW, 1), seed_a), NOW)
        .unwrap();
    // Owner B has no contact info: unknown shred version.
    table
        .admit(None, &signed(version_data(from_b, NOW, 1), seed_b), NOW)
        .unwrap();

    let report = table
        .select_pull_response(
            &filter_containing(&[]),
            NOW,
            PullSelectionOptions::default(),
            NOW,
        )
        .unwrap();
    assert_eq!(report.values.len(), 3);
    assert_eq!(report.excluded_unknown_owner, 0);

    let options = PullSelectionOptions {
        exclude_unknown_owner: true,
        ..PullSelectionOptions::default()
    };
    let report = table
        .select_pull_response(&filter_containing(&[]), NOW, options, NOW)
        .unwrap();
    assert_eq!(report.values.len(), 2);
    assert_eq!(report.excluded_unknown_owner, 1);
}

#[test]
fn push_selection_prune_dedup_and_force_push() {
    let me = [0xdd_u8; 32];
    let peer_seed = [56u8; 32];
    let peer = pubkey_of(peer_seed);
    let seed_a = [57u8; 32];
    let seed_b = [58u8; 32];
    let from_a = pubkey_of(seed_a);
    let from_b = pubkey_of(seed_b);

    let mut table = CrdsTableModel::new(TableConfig::default());
    table
        .admit(None, &signed(version_data(from_a, NOW, 1), seed_a), NOW)
        .unwrap();
    table
        .admit(None, &signed(version_data(from_b, NOW, 1), seed_b), NOW)
        .unwrap();
    // Peer's own NodeInstance: force-pushed despite prunes.
    table
        .admit(
            None,
            &signed(node_instance_data(peer, NOW, NOW, 9), peer_seed),
            NOW,
        )
        .unwrap();

    let mut prune = PruneState::new(me);
    let datagram = prune_datagram(peer_seed, &[from_a, peer], me, NOW);
    let parsed = parse_prune_message(&datagram).unwrap();
    assert_eq!(
        prune.apply(&parsed, NOW),
        PruneApplyOutcome::Applied {
            origins_recorded: 2
        }
    );

    let mut dedup = PushDedup::new(16);
    let report =
        table.select_push_values(&peer, &prune, &dedup, PushSelectionOptions::default(), NOW);
    assert_eq!(report.considered, 3);
    assert_eq!(report.excluded_pruned, 1);
    assert_eq!(report.values.len(), 2);

    // After recording what was sent, the same selection is empty.
    dedup.record_many(report.identity_hashes.iter());
    let report =
        table.select_push_values(&peer, &prune, &dedup, PushSelectionOptions::default(), NOW);
    assert_eq!(report.values.len(), 0);
    assert_eq!(report.excluded_already_sent, 2);
    assert_eq!(report.excluded_pruned, 1);
}

#[test]
fn push_dedup_bounded_eviction() {
    let mut dedup = PushDedup::new(2);
    assert!(dedup.record([1u8; 32]));
    assert!(dedup.record([2u8; 32]));
    assert!(!dedup.record([1u8; 32]));
    assert!(dedup.record([3u8; 32]));
    assert_eq!(dedup.len(), 2);
    assert!(!dedup.contains(&[1u8; 32]));
    assert!(dedup.contains(&[3u8; 32]));
    // Capacity 0 is stated-disabled; huge capacity is clamped.
    let mut disabled = PushDedup::new(0);
    assert!(!disabled.record([1u8; 32]));
    assert!(disabled.is_empty());
    assert_eq!(
        PushDedup::new(usize::MAX).capacity(),
        HARD_MAX_PUSH_DEDUP_HASHES
    );
}
