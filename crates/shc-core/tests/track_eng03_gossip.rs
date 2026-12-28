//! Gossip/CRDS hardening tests: prune verify-quota
//! transport attribution, independently re-verifiable
//! equivocation evidence (signed bytes retained, per-owner
//! cap, recorded before admission-policy rejection), and
//! localhost UDP proofs (prune + equivocation over the real
//! loopback harness, plus a threaded raw-socket adversarial
//! exchange). The only sockets opened are 127.0.0.1 ephemeral
//! loopback ports; no devnet or reference peer is contacted
//! and nothing here proves live-cluster compatibility,
//! stake/active-set membership, or ping/pong authentication.
//! Transport identities in the raw-socket test are
//! caller-asserted labels for the sending socket, exactly as
//! the admission API requires its caller to supply.

use std::net::UdpSocket;
use std::sync::mpsc;
use std::time::Duration;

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
    node_with_config(seed, port, TableConfig::default())
}

fn node_with_config(seed: [u8; 32], port: u64, config: TableConfig) -> HandshakeNode {
    let identity = pubkey_of(seed);
    let value = signed(contact_info_data(identity, NOW, 1, port), seed);
    HandshakeNode::new(identity, value, config, NOW).unwrap()
}

#[test]
fn prune_verify_quota_charges_transport_not_claimed_victim() {
    let victim_seed = [81u8; 32];
    let victim = pubkey_of(victim_seed);
    let attacker_transport = [0xee; 32];

    // Forged prunes claiming the victim, sent by the attacker:
    // they burn the attacker's transport budget, then quota.
    let mut state = PruneState::new(OWN);
    for i in 0..MAX_PRUNE_VERIFIES_PER_WINDOW {
        let mut forged = prune_message(victim_seed, &[[i as u8; 32]], OWN, NOW);
        forged.signature[0] ^= 1;
        assert_eq!(
            state.apply_from(attacker_transport, &forged, NOW),
            PruneApplyOutcome::SignatureInvalid
        );
    }
    let mut forged = prune_message(victim_seed, &[[0xf0; 32]], OWN, NOW);
    forged.signature[0] ^= 1;
    assert_eq!(
        state.apply_from(attacker_transport, &forged, NOW),
        PruneApplyOutcome::QuotaExceeded
    );
    assert!(state.is_empty());
    // The victim's real prune, from the victim's transport
    // identity, still applies in the same window.
    let real = prune_message(victim_seed, &[[7u8; 32]], OWN, NOW);
    assert_eq!(
        state.apply_from(victim, &real, NOW),
        PruneApplyOutcome::Applied {
            origins_recorded: 1
        }
    );
    assert!(state.is_suppressed(&victim, &[7u8; 32], NOW));

    // Legacy no-transport entry: forged claims exhaust only
    // the shared bucket, never the victim's transport budget.
    let mut state = PruneState::new(OWN);
    for i in 0..MAX_PRUNE_VERIFIES_PER_WINDOW {
        let mut forged = prune_message(victim_seed, &[[i as u8; 32]], OWN, NOW);
        forged.signature[0] ^= 1;
        assert_eq!(
            state.apply(&forged, NOW),
            PruneApplyOutcome::SignatureInvalid
        );
    }
    assert_eq!(
        state.apply_from(victim, &real, NOW),
        PruneApplyOutcome::Applied {
            origins_recorded: 1
        }
    );
}

#[test]
fn equivocation_evidence_retains_signed_bytes_and_reverifies() {
    let seed = [82u8; 32];
    let from = pubkey_of(seed);
    let a = signed(version_data(from, NOW, 111), seed);
    let b = signed(version_data(from, NOW, 222), seed);
    let (ha, hb) = (hash_of(&a), hash_of(&b));

    for order in [[&a, &b], [&b, &a]] {
        let mut table = CrdsTableModel::new(TableConfig::default());
        table.admit(None, order[0], NOW).unwrap();
        table.admit(None, order[1], NOW).unwrap();
        assert_eq!(table.equivocation_count(), 1);
        assert_eq!(
            table.equivocation_evidence_bytes(),
            a.len() + b.len(),
            "both exact signed encodings retained"
        );
        let evidence = table.equivocation_evidence()[0].clone();
        assert_eq!(evidence.first_hash, ha.min(hb));
        assert_eq!(evidence.conflicting_hash, ha.max(hb));
        // Retained bytes are exactly the two signed values,
        // sorted by identity hash, whichever arrived first.
        let (first, conflicting) = if ha < hb { (&a, &b) } else { (&b, &a) };
        assert_eq!(&evidence.first_value, first);
        assert_eq!(&evidence.conflicting_value, conflicting);
        assert!(verify_equivocation_evidence(&evidence));

        // Tampering with bytes, hashes, or tuple breaks it.
        let mut tampered = evidence.clone();
        tampered.first_value[0] ^= 1;
        assert!(!verify_equivocation_evidence(&tampered));
        let mut tampered = evidence.clone();
        std::mem::swap(&mut tampered.first_hash, &mut tampered.conflicting_hash);
        assert!(!verify_equivocation_evidence(&tampered));
        let mut tampered = evidence.clone();
        tampered.wallclock += 1;
        assert!(!verify_equivocation_evidence(&tampered));
        let mut tampered = evidence.clone();
        tampered.conflicting_value = tampered.first_value.clone();
        assert!(!verify_equivocation_evidence(&tampered));

        // Evidence outlives the table entry: after the winner
        // is purged as stale, the record still re-verifies
        // from its retained bytes alone.
        assert_eq!(table.purge_stale_entries(NOW + PULL_CRDS_TIMEOUT_MS + 1), 1);
        assert!(table.is_empty());
        assert!(verify_equivocation_evidence(
            &table.equivocation_evidence()[0]
        ));
    }
}

#[test]
fn equivocation_per_owner_cap_cannot_crowd_out_other_owners() {
    let seed = [83u8; 32];
    let from = pubkey_of(seed);
    let mut table = CrdsTableModel::new(TableConfig::default());
    let attempts = MAX_EQUIVOCATION_EVIDENCE_PER_OWNER + 5;
    for i in 0..attempts {
        let now = NOW + i as u64;
        table
            .admit(None, &signed(version_data(from, now, 1), seed), now)
            .unwrap();
        table
            .admit(None, &signed(version_data(from, now, 2), seed), now)
            .unwrap();
    }
    assert_eq!(
        table.equivocation_count(),
        MAX_EQUIVOCATION_EVIDENCE_PER_OWNER
    );
    assert_eq!(table.equivocation_dropped(), 5);
    assert_eq!(table.equivocation_observations(), attempts as u64);
    assert!(table.equivocation_evidence_bytes() <= HARD_MAX_EQUIVOCATION_EVIDENCE_BYTES);

    // A different owner's conflict is still recorded.
    let other_seed = [84u8; 32];
    let other = pubkey_of(other_seed);
    let now = NOW + attempts as u64;
    table
        .admit(None, &signed(version_data(other, now, 1), other_seed), now)
        .unwrap();
    table
        .admit(None, &signed(version_data(other, now, 2), other_seed), now)
        .unwrap();
    assert_eq!(
        table.equivocation_count(),
        MAX_EQUIVOCATION_EVIDENCE_PER_OWNER + 1
    );
    assert!(table.has_equivocation(&other));
    assert!(
        table
            .equivocation_evidence()
            .iter()
            .all(verify_equivocation_evidence)
    );
}

#[test]
fn equivocation_recorded_despite_admission_quota_rejection() {
    // Peer may introduce only one distinct owner per window.
    // Its second value is a signed conflict for an owner the
    // table already holds: admission quota rejects it, but
    // the equivocation evidence is recorded first.
    let config = TableConfig {
        max_distinct_owners_per_peer_window: 1,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    let owner_seed = [85u8; 32];
    let owner = pubkey_of(owner_seed);
    let winner = signed(version_data(owner, NOW, 1), owner_seed);
    let conflict = signed(version_data(owner, NOW, 2), owner_seed);
    assert_eq!(
        table.admit_local(&winner, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    let peer = [0xcc; 32];
    let other_seed = [86u8; 32];
    let other = signed(version_data(pubkey_of(other_seed), NOW, 1), other_seed);
    assert_eq!(
        table.admit(Some(peer), &other, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table.admit(Some(peer), &conflict, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota("per-peer distinct-owner cap")
    );
    assert_eq!(table.equivocation_count(), 1);
    assert!(verify_equivocation_evidence(
        &table.equivocation_evidence()[0]
    ));
    // Table still holds the original winner (quota rejection
    // changed nothing but the evidence record).
    assert_eq!(
        table.get(&CrdsLabel::Version(owner)).unwrap().value_bytes,
        winner
    );
}

#[test]
fn localhost_udp_prune_and_equivocation_converge() {
    let a_seed = [87u8; 32];
    let b_seed = [88u8; 32];
    let mut a = node(a_seed, 8201);
    let mut b = node(b_seed, 8202);
    let (a_id, b_id) = (a.identity(), b.identity());

    // A third owner equivocated: A holds one signed version
    // value, B holds a conflicting one at the same wallclock.
    let third_seed = [89u8; 32];
    let third = pubkey_of(third_seed);
    let v1 = signed(version_data(third, NOW, 1), third_seed);
    let v2 = signed(version_data(third, NOW, 2), third_seed);
    a.table_mut().admit_local(&v1, NOW).unwrap();
    b.table_mut().admit_local(&v2, NOW).unwrap();
    let winner_hash = hash_of(&v1).max(hash_of(&v2));

    // B prunes the third origin to A over UDP; a second prune
    // signed by B but addressed into the B direction is
    // wrong-direction and must be counted rejected.
    let prune_to_a = encode_prune_datagram(&prune_message(b_seed, &[third], a_id, NOW)).unwrap();
    let wrong_direction =
        encode_prune_datagram(&prune_message(b_seed, &[third], b_id, NOW)).unwrap();

    let report = run_localhost_gossip_proof_with_prunes(
        &mut a,
        &mut b,
        NOW,
        HandshakeLimits::default(),
        &[prune_to_a],
        &[wrong_direction],
    )
    .unwrap();
    assert!(report.gossip.label.contains("localhost UDP loopback"));
    assert!(report.gossip.label.contains("no devnet peer contacted"));
    assert!(report.gossip.a_addr.ip().is_loopback());
    assert!(report.gossip.b_addr.ip().is_loopback());
    assert_eq!(report.prune_datagrams_delivered, 2);
    assert_eq!(report.prune_applied, 1);
    assert_eq!(report.prune_rejected, 1);
    assert_eq!(report.prune_origins_recorded, 1);
    assert!(a.push_suppressed(&b_id, &third, NOW));
    assert!(!b.push_suppressed(&a_id, &third, NOW));

    assert!(report.gossip.converged, "report: {report:?}");
    assert_eq!(
        report.gossip.datagrams_sent,
        report.gossip.datagrams_received
    );
    assert_eq!(report.gossip.bytes_sent, report.gossip.bytes_received);
    // Both nodes learned the conflict over the wire, recorded
    // re-verifiable evidence, and converged on the same
    // deterministic merge winner.
    for node in [&a, &b] {
        assert_eq!(node.table().equivocation_count(), 1);
        assert!(verify_equivocation_evidence(
            &node.table().equivocation_evidence()[0]
        ));
        let entry = node.table().get(&CrdsLabel::Version(third)).unwrap();
        assert_eq!(entry.candidate.identity_hash, winner_hash);
    }
}

#[test]
fn localhost_udp_quota_rejections_are_counted_not_silent() {
    // B admits at most one value per peer window: the pull
    // caller admission consumes it, later push values from A
    // hit the verification/admission quota and are counted.
    let config = TableConfig {
        max_values_per_peer_window: 1,
        ..TableConfig::default()
    };
    let mut a = node([90u8; 32], 8203);
    let mut b = node_with_config([91u8; 32], 8204, config);
    let report =
        run_localhost_gossip_proof(&mut a, &mut b, NOW, HandshakeLimits::default()).unwrap();
    assert!(report.a_addr.ip().is_loopback() && report.b_addr.ip().is_loopback());
    assert_eq!(report.datagrams_sent, report.datagrams_received);
    assert_eq!(report.bytes_sent, report.bytes_received);
    assert!(
        report.values_rejected >= 1,
        "quota rejections must be counted, report: {report:?}"
    );
}

#[test]
fn threaded_raw_udp_adversarial_exchange() {
    // Receiver thread: real loopback socket + table with a
    // tight per-peer quota (3 verifications per window).
    let (addr_tx, addr_rx) = mpsc::channel();
    let receiver = std::thread::spawn(move || {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        addr_tx.send(socket.local_addr().unwrap()).unwrap();
        let mut table = CrdsTableModel::new(TableConfig {
            max_values_per_peer_window: 3,
            ..TableConfig::default()
        });
        // Caller-asserted transport identity for the sending
        // socket (no ping/pong authentication is modelled).
        let transport = [0xee; 32];
        let mut outcomes = Vec::new();
        let mut buf = vec![0u8; 2048];
        for _ in 0..4 {
            let len = socket.recv(&mut buf).unwrap();
            let report = table
                .admit_gossip_message_from(transport, &buf[..len], NOW, BatchLimits::default())
                .unwrap();
            outcomes.push(report.outcomes[0].outcome);
        }
        (outcomes, table)
    });
    let receiver_addr = addr_rx.recv().unwrap();
    assert!(receiver_addr.ip().is_loopback());

    let sender = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    sender.connect(receiver_addr).unwrap();
    let claimed_sender = [0xaa; 32];

    let owner_seed = [92u8; 32];
    let owner = pubkey_of(owner_seed);
    let valid = signed(version_data(owner, NOW, 1), owner_seed);
    let conflict = signed(version_data(owner, NOW, 2), owner_seed);
    let mut forged = signed(version_data(owner, NOW, 3), owner_seed);
    forged[0] ^= 1;
    let other_seed = [93u8; 32];
    let other = signed(version_data(pubkey_of(other_seed), NOW, 1), other_seed);

    // Forged value framed by hand (the encoder refuses to
    // relay unverified values, as it should).
    let mut forged_datagram = Vec::new();
    forged_datagram.extend_from_slice(&2u32.to_le_bytes());
    forged_datagram.extend_from_slice(&claimed_sender);
    forged_datagram.extend_from_slice(&1u64.to_le_bytes());
    forged_datagram.extend_from_slice(&forged);

    let datagrams = [
        forged_datagram,
        encode_gossip_values_message(GossipValuesKind::PushMessage, &claimed_sender, &[&valid])
            .unwrap(),
        encode_gossip_values_message(GossipValuesKind::PushMessage, &claimed_sender, &[&conflict])
            .unwrap(),
        encode_gossip_values_message(GossipValuesKind::PushMessage, &claimed_sender, &[&other])
            .unwrap(),
    ];
    for datagram in &datagrams {
        assert_eq!(sender.send(datagram).unwrap(), datagram.len());
    }

    let (outcomes, table) = receiver.join().unwrap();
    assert_eq!(
        outcomes[0],
        BatchOutcome::Admitted(AdmissionOutcome::RejectedSignature)
    );
    assert_eq!(
        outcomes[1],
        BatchOutcome::Admitted(AdmissionOutcome::Inserted)
    );
    assert!(matches!(
        outcomes[2],
        BatchOutcome::Admitted(AdmissionOutcome::Replaced | AdmissionOutcome::Outdated)
    ));
    // Fourth datagram exceeds the per-peer verification quota
    // (forged + valid + conflict already charged it).
    assert_eq!(
        outcomes[3],
        BatchOutcome::Admitted(AdmissionOutcome::RejectedQuota(
            "per-peer verification rate cap"
        ))
    );
    // Forged value never entered the table; the equivocation
    // over UDP is recorded with re-verifiable signed bytes,
    // and the merge winner is the larger identity hash.
    assert_eq!(table.equivocation_count(), 1);
    assert!(verify_equivocation_evidence(
        &table.equivocation_evidence()[0]
    ));
    let entry = table.get(&CrdsLabel::Version(owner)).unwrap();
    assert_eq!(
        entry.candidate.identity_hash,
        hash_of(&valid).max(hash_of(&conflict))
    );
    assert!(
        table
            .get(&CrdsLabel::Version(pubkey_of(other_seed)))
            .is_none()
    );
}
