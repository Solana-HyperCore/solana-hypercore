//! Gossip/CRDS hardening tests: equivocation evidence,
//! failed-hash replay dedup under quota, prune replay/verify
//! bounds, Sybil peer-window quota, and the localhost UDP
//! live-proof harness. The only sockets opened are 127.0.0.1
//! ephemeral loopback ports inside the harness itself; no
//! devnet or reference peer is contacted and nothing here
//! proves live-cluster compatibility.

use shc_core::auth::sign_message;
use shc_core::gossip_crds::*;

const NOW: u64 = 1_700_000_000_000;
const OWN: [u8; 32] = [0x99; 32];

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

fn contact_info_data(pubkey: [u8; 32], wallclock: u64, outset: u64, port: u64) -> Vec<u8> {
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
    d.extend(varint(port));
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

fn hash_of(value: &[u8]) -> [u8; 32] {
    parse_any_crds_value(value).unwrap().identity_hash
}

fn prune_message(
    seed: [u8; 32],
    prunes: &[[u8; 32]],
    destination: [u8; 32],
    wallclock: u64,
) -> ParsedPruneMessage {
    let pubkey = pubkey_of(seed);
    let mut prune = ParsedPruneMessage {
        from: pubkey,
        pubkey,
        prunes: prunes.to_vec(),
        signature: [0; 64],
        destination,
        wallclock,
    };
    prune.signature = sign_message(&seed, &prune_signable_bytes(&prune, false)).0;
    prune
}

fn node(seed: [u8; 32], port: u64) -> HandshakeNode {
    let identity = pubkey_of(seed);
    let value = signed(contact_info_data(identity, NOW, 1, port), seed);
    HandshakeNode::new(identity, value, TableConfig::default(), NOW).unwrap()
}

#[test]
fn equivocation_evidence_is_order_independent_and_replay_counted() {
    let seed = [51u8; 32];
    let from = pubkey_of(seed);
    let a = signed(version_data(from, NOW, 111), seed);
    let b = signed(version_data(from, NOW, 222), seed);
    let (ha, hb) = (hash_of(&a), hash_of(&b));
    assert_ne!(ha, hb);
    let (winner, loser) = if ha > hb { (&a, &b) } else { (&b, &a) };

    for order in [[&a, &b], [&b, &a]] {
        let mut table = CrdsTableModel::new(TableConfig::default());
        assert_eq!(
            table.admit(None, order[0], NOW).unwrap(),
            AdmissionOutcome::Inserted
        );
        let second = table.admit(None, order[1], NOW).unwrap();
        assert!(matches!(
            second,
            AdmissionOutcome::Replaced | AdmissionOutcome::Outdated
        ));
        // Merge winner is the larger identity hash either way,
        // and the conflict is recorded, not forgotten.
        let entry = table.get(&CrdsLabel::Version(from)).unwrap();
        assert_eq!(entry.candidate.identity_hash, ha.max(hb));
        assert_eq!(entry.value_bytes, *winner);
        assert_eq!(table.equivocation_count(), 1);
        assert!(table.has_equivocation(&from));
        let evidence = table.equivocation_evidence();
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].label, CrdsLabel::Version(from));
        assert_eq!(evidence[0].wallclock, NOW);
        assert_eq!(evidence[0].first_hash, ha.min(hb));
        assert_eq!(evidence[0].conflicting_hash, ha.max(hb));
        assert_eq!(evidence[0].observations, 1);

        // Replaying the loser is Outdated, counts as another
        // observation, and does not duplicate retained hashes.
        assert_eq!(
            table.admit(None, loser, NOW).unwrap(),
            AdmissionOutcome::Outdated
        );
        assert_eq!(table.equivocation_count(), 1);
        assert_eq!(table.equivocation_evidence()[0].observations, 2);
        assert_eq!(table.equivocation_observations(), 2);
        assert_eq!(table.retained_failed_hashes(NOW).len(), 1);
        assert_eq!(
            table.get(&CrdsLabel::Version(from)).unwrap().value_bytes,
            *winner
        );
    }
}

#[test]
fn no_false_equivocation_for_updates_future_or_forgery() {
    let seed = [52u8; 32];
    let from = pubkey_of(seed);
    let mut table = CrdsTableModel::new(TableConfig::default());
    // Ordinary newer-wallclock update: no evidence.
    table
        .admit(None, &signed(version_data(from, NOW, 1), seed), NOW)
        .unwrap();
    assert_eq!(
        table
            .admit(None, &signed(version_data(from, NOW + 1, 2), seed), NOW + 1)
            .unwrap(),
        AdmissionOutcome::Replaced
    );
    assert_eq!(table.equivocation_count(), 0);

    // Two distinct future wallclocks clamp to the same receipt
    // time for merge ordering, but their original tuples
    // differ: not equivocation.
    let mut table = CrdsTableModel::new(TableConfig::default());
    table
        .admit(None, &signed(version_data(from, NOW + 1_000, 1), seed), NOW)
        .unwrap();
    table
        .admit(None, &signed(version_data(from, NOW + 2_000, 2), seed), NOW)
        .unwrap();
    assert_eq!(table.equivocation_count(), 0);

    // A forged conflicting value creates no evidence.
    let mut table = CrdsTableModel::new(TableConfig::default());
    table
        .admit(None, &signed(version_data(from, NOW, 1), seed), NOW)
        .unwrap();
    let mut forged = signed(version_data(from, NOW, 2), seed);
    forged[0] ^= 1;
    assert_eq!(
        table.admit(None, &forged, NOW).unwrap(),
        AdmissionOutcome::RejectedSignature
    );
    assert_eq!(table.equivocation_count(), 0);

    // A stale conflicting value is rejected for admission, but
    // the signed equivocation evidence is still recorded
    // (freshness must not erase a signed conflict).
    let stale_conflict = signed(version_data(from, NOW, 3), seed);
    assert_eq!(
        table
            .admit(None, &stale_conflict, NOW + PULL_CRDS_TIMEOUT_MS + 1)
            .unwrap(),
        AdmissionOutcome::RejectedStale
    );
    assert_eq!(table.equivocation_count(), 1);
}

#[test]
fn contact_info_equivocation_records_outset() {
    let seed = [53u8; 32];
    let from = pubkey_of(seed);
    let mut table = CrdsTableModel::new(TableConfig::default());
    table
        .admit(
            None,
            &signed(contact_info_data(from, NOW, 7, 8001), seed),
            NOW,
        )
        .unwrap();
    // Same wallclock and outset, different gossip port: the
    // owner signed two conflicting contact infos.
    table
        .admit(
            None,
            &signed(contact_info_data(from, NOW, 7, 8002), seed),
            NOW,
        )
        .unwrap();
    assert_eq!(table.equivocation_count(), 1);
    let evidence = table.equivocation_evidence()[0].clone();
    assert_eq!(evidence.label, CrdsLabel::ContactInfo(from));
    assert_eq!(evidence.outset, Some(7));
    // A newer outset is a restart, not equivocation.
    table
        .admit(
            None,
            &signed(contact_info_data(from, NOW, 8, 8003), seed),
            NOW,
        )
        .unwrap();
    assert_eq!(table.equivocation_count(), 1);
}

#[test]
fn batch_equivocation_recorded_and_exact_duplicate_is_not() {
    let seed = [54u8; 32];
    let from = pubkey_of(seed);
    let a = signed(version_data(from, NOW, 1), seed);
    let b = signed(version_data(from, NOW, 2), seed);
    let datagram =
        encode_gossip_values_message(GossipValuesKind::PushMessage, &[0xaa; 32], &[&a, &b, &a])
            .unwrap();
    let mut table = CrdsTableModel::new(TableConfig::default());
    let report = table
        .admit_gossip_message_from([0xbb; 32], &datagram, NOW, BatchLimits::default())
        .unwrap();
    assert_eq!(report.inserted, 1);
    assert_eq!(report.duplicate, 1);
    assert_eq!(report.outcomes[2].outcome, BatchOutcome::DuplicateInBatch);
    assert_eq!(table.equivocation_count(), 1);
}

#[test]
fn failed_hash_replay_is_quota_bounded_and_cannot_evict_others() {
    let seed = [55u8; 32];
    let from = pubkey_of(seed);
    let peer = [0xcc; 32];
    let config = TableConfig {
        failed_hash_capacity: 2,
        max_values_per_peer_window: 3,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    let winner = signed(version_data(from, NOW, 1), seed);
    let loser = signed(version_data(from, NOW - 1, 2), seed);
    assert_eq!(
        table.admit(Some(peer), &winner, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table.admit(Some(peer), &loser, NOW).unwrap(),
        AdmissionOutcome::Outdated
    );
    // One replay fits the remaining quota and is Outdated
    // without re-verification; the next hits the verify cap.
    assert_eq!(
        table.admit(Some(peer), &loser, NOW).unwrap(),
        AdmissionOutcome::Outdated
    );
    assert!(matches!(
        table.admit(Some(peer), &loser, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota(_)
    ));
    assert_eq!(table.retained_failed_hashes(NOW), vec![hash_of(&loser)]);

    // Replay floods from a fresh peer cannot flush retained
    // hashes: the same loser recorded once stays one entry.
    let mut table = CrdsTableModel::new(TableConfig {
        failed_hash_capacity: 2,
        ..TableConfig::default()
    });
    table.admit(None, &winner, NOW).unwrap();
    for _ in 0..20 {
        assert_eq!(
            table.admit(None, &loser, NOW).unwrap(),
            AdmissionOutcome::Outdated
        );
    }
    assert_eq!(table.retained_failed_hashes(NOW).len(), 1);
    // A second distinct loser fits; a third evicts the oldest.
    let loser2 = signed(version_data(from, NOW - 2, 3), seed);
    let loser3 = signed(version_data(from, NOW - 3, 4), seed);
    table.admit(None, &loser2, NOW).unwrap();
    table.admit(None, &loser3, NOW).unwrap();
    let retained = table.retained_failed_hashes(NOW);
    assert_eq!(retained.len(), 2);
    assert!(!retained.contains(&hash_of(&loser)));
    assert!(retained.contains(&hash_of(&loser3)));
    // The evicted loser replays through the normal path and
    // is recorded afresh (still Outdated, table unchanged).
    assert_eq!(
        table.admit(None, &loser, NOW).unwrap(),
        AdmissionOutcome::Outdated
    );
    assert!(table.retained_failed_hashes(NOW).contains(&hash_of(&loser)));
    assert_eq!(
        table.get(&CrdsLabel::Version(from)).unwrap().value_bytes,
        winner
    );
}

#[test]
fn prune_alternating_replay_and_verify_rate_cap() {
    let seed = [56u8; 32];
    let mut state = PruneState::new(OWN);
    let a = prune_message(seed, &[[1u8; 32]], OWN, NOW);
    let b = prune_message(seed, &[[2u8; 32]], OWN, NOW);
    // Alternating prunes: both stay in the multi-entry replay
    // cache, so replays neither re-verify nor extend expiry.
    for prune in [&a, &b, &a, &b] {
        assert!(matches!(
            state.apply(prune, NOW),
            PruneApplyOutcome::Applied { .. }
        ));
    }
    assert_eq!(state.replay_cache_len(), 2);
    assert!(matches!(
        state.apply(&a, NOW + 400),
        PruneApplyOutcome::Applied { .. }
    ));
    assert!(state.is_suppressed(&a.pubkey, &[1u8; 32], NOW + 500));
    assert!(!state.is_suppressed(&a.pubkey, &[1u8; 32], NOW + 501));
    assert_eq!(state.apply(&a, NOW + 501), PruneApplyOutcome::Expired);

    // Forged prunes from one claimed peer: verification work
    // is rate-capped per timeout window.
    let mut state = PruneState::new(OWN);
    for i in 0..MAX_PRUNE_VERIFIES_PER_WINDOW {
        let mut forged = prune_message(seed, &[[3u8; 32]], OWN, NOW);
        forged.signature[0] ^= 1;
        forged.prunes = vec![[i as u8; 32]];
        assert_eq!(
            state.apply(&forged, NOW),
            PruneApplyOutcome::SignatureInvalid
        );
    }
    let good = prune_message(seed, &[[3u8; 32]], OWN, NOW);
    assert_eq!(state.apply(&good, NOW), PruneApplyOutcome::QuotaExceeded);
    assert!(state.is_empty());
    // Next window: the same valid prune applies.
    let later = prune_message(seed, &[[3u8; 32]], OWN, NOW + PRUNE_TIMEOUT_MS + 1);
    assert!(matches!(
        state.apply(&later, NOW + PRUNE_TIMEOUT_MS + 1),
        PruneApplyOutcome::Applied { .. }
    ));

    // Replay cache stays bounded per peer.
    let mut state = PruneState::new(OWN);
    for i in 0..(MAX_PRUNE_REPLAYS_PER_PEER + 4) {
        let prune = prune_message(seed, &[[i as u8; 32]], OWN, NOW);
        assert!(matches!(
            state.apply(&prune, NOW),
            PruneApplyOutcome::Applied { .. }
        ));
    }
    assert!(state.replay_cache_len() <= MAX_PRUNE_REPLAYS_PER_PEER);
}

#[test]
fn sybil_peer_windows_bounded_and_recover_after_window() {
    let config = TableConfig {
        max_peer_windows: 2,
        peer_window_ms: 60_000,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    for i in 0..2u8 {
        let seed = [60 + i; 32];
        let value = signed(version_data(pubkey_of(seed), NOW, 1), seed);
        assert_eq!(
            table.admit(Some([i; 32]), &value, NOW).unwrap(),
            AdmissionOutcome::Inserted
        );
    }
    // A third distinct peer identity is quota-rejected before
    // verification, however valid its value is.
    let seed = [63u8; 32];
    let value = signed(version_data(pubkey_of(seed), NOW, 1), seed);
    assert!(matches!(
        table.admit(Some([9u8; 32]), &value, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota(_)
    ));
    assert_eq!(table.peer_window_count(), 2);
    // After the window passes, expired windows are purged and
    // the new peer is admitted with a fresh value.
    let later = NOW + 60_001;
    let fresh = signed(version_data(pubkey_of(seed), later, 1), seed);
    assert_eq!(
        table.admit(Some([9u8; 32]), &fresh, later).unwrap(),
        AdmissionOutcome::Inserted
    );
}

#[test]
fn localhost_udp_proof_converges_over_real_loopback() {
    let mut a = node([71u8; 32], 8101);
    let mut b = node([72u8; 32], 8102);
    let (a_id, b_id) = (a.identity(), b.identity());
    // Seed A with a third party's value so push/pull carries
    // more than the two contact infos.
    let third_seed = [73u8; 32];
    let third = signed(version_data(pubkey_of(third_seed), NOW, 9), third_seed);
    assert_eq!(
        a.table_mut().admit_local(&third, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );

    let report =
        run_localhost_gossip_proof(&mut a, &mut b, NOW, HandshakeLimits::default()).unwrap();
    assert!(report.label.contains("localhost UDP loopback"));
    assert!(report.label.contains("no devnet peer contacted"));
    assert!(report.a_addr.ip().is_loopback());
    assert!(report.b_addr.ip().is_loopback());
    assert_ne!(report.a_addr, report.b_addr);
    assert!(report.converged, "report: {report:?}");
    assert!(report.a_knows_b && report.b_knows_a);
    assert_eq!(report.stopped, HandshakeStopped::Converged);
    assert!(report.datagrams_sent > 0);
    assert_eq!(report.datagrams_sent, report.datagrams_received);
    assert_eq!(report.bytes_sent, report.bytes_received);
    assert!(report.pull_requests >= 2);
    assert!(report.values_inserted >= 2);
    assert_eq!(report.values_rejected, 0);
    // Both tables really hold each other's contact info, and
    // B learned the third-party value through the exchange.
    assert!(a.table().get(&CrdsLabel::ContactInfo(b_id)).is_some());
    assert!(b.table().get(&CrdsLabel::ContactInfo(a_id)).is_some());
    assert!(
        b.table()
            .get(&CrdsLabel::Version(pubkey_of(third_seed)))
            .is_some()
    );

    // A second proof run is replay: values are duplicates or
    // filtered, nothing is re-inserted, still converged.
    let replay =
        run_localhost_gossip_proof(&mut a, &mut b, NOW, HandshakeLimits::default()).unwrap();
    assert!(replay.converged);
    assert_eq!(replay.values_inserted, 0);
    assert_eq!(replay.values_rejected, 0);
}

#[test]
fn localhost_udp_proof_respects_byte_budget_and_identity() {
    let mut a = node([74u8; 32], 8103);
    let mut b = node([75u8; 32], 8104);
    let limits = HandshakeLimits {
        max_total_bytes: 10,
        ..HandshakeLimits::default()
    };
    let report = run_localhost_gossip_proof(&mut a, &mut b, NOW, limits).unwrap();
    assert!(!report.converged);
    assert_eq!(report.stopped, HandshakeStopped::TotalByteBudget);
    assert_eq!(report.datagrams_sent, 0);
    assert_eq!(report.bytes_sent, 0);

    // Same identity on both ends fails closed before sockets.
    let mut same = node([74u8; 32], 8105);
    assert!(matches!(
        run_localhost_gossip_proof(&mut a, &mut same, NOW, HandshakeLimits::default()),
        Err(GossipCrdsError::Sanitize(_))
    ));
}
