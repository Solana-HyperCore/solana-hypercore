//! Gossip/CRDS differential-style tests (Track 14/20).
//!
//! Local model proof only: exact signed bytes through the
//! in-memory parse/verify/admit/merge/prune/select paths.
//! No socket is opened, no peer is contacted, and nothing
//! here proves compatibility with a running reference
//! client or devnet. Live proof needs a host with
//! non-loopback UDP egress (blocked in this VM) plus a
//! reference client; see
//! `gossip_ping_pong::LIVE_GOSSIP_UDP_BLOCKER`.
//!
//! "Differential" here means the same inputs driven through
//! two orders / two directions / two profiles must agree
//! (or disagree exactly where the pinned semantics say):
//! merge convergence under permutation, push-vs-pull prune
//! asymmetry, Agave 2.2 vs 3.1 NodeInstance merge, and
//! contact-info listing vs eligibility vs selection.

use shc_core::auth::sign_message;
use shc_core::gossip_crds::*;
use shc_core::gossip_ping_pong::*;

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

/// Modern ContactInfo (11), gossip socket `ip:8000`.
fn contact_info_data(
    pubkey: [u8; 32],
    wallclock: u64,
    outset: u64,
    shred_version: u16,
    ip: [u8; 4],
) -> Vec<u8> {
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
    d.extend_from_slice(&ip);
    d.push(1);
    d.extend_from_slice(&[0, 0]);
    d.extend(varint(8000));
    d.push(0);
    d
}

fn contact_info(seed: [u8; 32], wallclock: u64, outset: u64, shred: u16, ip: [u8; 4]) -> Vec<u8> {
    signed(
        contact_info_data(pubkey_of(seed), wallclock, outset, shred, ip),
        seed,
    )
}

/// LegacyContactInfo (0): gossip socket first, nine unused.
fn legacy_contact_info(seed: [u8; 32], wallclock: u64, shred: u16, ip: [u8; 4]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&pubkey_of(seed));
    for i in 0..10 {
        d.extend_from_slice(&0u32.to_le_bytes()); // IPv4
        if i == 0 {
            d.extend_from_slice(&ip);
            d.extend_from_slice(&8000u16.to_le_bytes());
        } else {
            d.extend_from_slice(&[0, 0, 0, 0]);
            d.extend_from_slice(&0u16.to_le_bytes());
        }
    }
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&shred.to_le_bytes());
    signed(d, seed)
}

fn version_value(seed: [u8; 32], wallclock: u64, feature_set: u32) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&7u32.to_le_bytes());
    d.extend_from_slice(&pubkey_of(seed));
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&1u16.to_le_bytes());
    d.push(1);
    d.extend_from_slice(&0xabcd_u32.to_le_bytes());
    d.extend_from_slice(&feature_set.to_le_bytes());
    signed(d, seed)
}

fn node_instance_value(seed: [u8; 32], wallclock: u64, timestamp: u64, token: u64) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&8u32.to_le_bytes());
    d.extend_from_slice(&pubkey_of(seed));
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&timestamp.to_le_bytes());
    d.extend_from_slice(&token.to_le_bytes());
    signed(d, seed)
}

fn restart_heaviest_value(seed: [u8; 32], wallclock: u64, shred: u16) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&13u32.to_le_bytes());
    d.extend_from_slice(&pubkey_of(seed));
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&123_456u64.to_le_bytes());
    d.extend_from_slice(&[9u8; 32]);
    d.extend_from_slice(&1_000_000u64.to_le_bytes());
    d.extend_from_slice(&shred.to_le_bytes());
    signed(d, seed)
}

fn hash_of(value: &[u8]) -> [u8; 32] {
    parse_any_crds_value(value).unwrap().identity_hash
}

fn table(config: TableConfig) -> CrdsTableModel {
    CrdsTableModel::new(config)
}

// ---------------------------------------------------------------------
// Merge convergence (differential under permutation)
// ---------------------------------------------------------------------

#[test]
fn merge_converges_under_every_arrival_permutation() {
    let seed = [14u8; 32];
    let owner = pubkey_of(seed);
    let values = [
        version_value(seed, NOW, 1),
        version_value(seed, NOW + 500, 2),
        version_value(seed, NOW + 1_000, 3),
    ];
    let winner = hash_of(&values[2]);
    for perm in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut t = table(TableConfig::default());
        for i in perm {
            t.admit(None, &values[i], NOW + 1_000).unwrap();
        }
        let entry = t.get(&CrdsLabel::Version(owner)).unwrap();
        assert_eq!(entry.candidate.identity_hash, winner, "perm {perm:?}");
        assert_eq!(t.len(), 1);
    }
}

#[test]
fn same_wallclock_conflict_converges_and_evidence_is_order_independent() {
    let seed = [15u8; 32];
    let owner = pubkey_of(seed);
    let a = version_value(seed, NOW, 1);
    let b = version_value(seed, NOW, 2);
    let (winner, loser) = if hash_of(&a) > hash_of(&b) {
        (hash_of(&a), hash_of(&b))
    } else {
        (hash_of(&b), hash_of(&a))
    };
    let mut evidence_pairs = Vec::new();
    for order in [[&a, &b], [&b, &a]] {
        let mut t = table(TableConfig::default());
        for v in order {
            t.admit(None, v, NOW).unwrap();
        }
        assert_eq!(
            t.get(&CrdsLabel::Version(owner))
                .unwrap()
                .candidate
                .identity_hash,
            winner
        );
        let evidence = t.equivocation_evidence();
        assert_eq!(evidence.len(), 1);
        assert!(verify_equivocation_evidence(&evidence[0]));
        evidence_pairs.push((evidence[0].first_hash, evidence[0].conflicting_hash));
        // Replaying the loser is Outdated, never a resurrection.
        let loser_bytes = if hash_of(&a) == loser { &a } else { &b };
        assert_eq!(
            t.admit(None, loser_bytes, NOW).unwrap(),
            AdmissionOutcome::Outdated
        );
    }
    assert_eq!(evidence_pairs[0], evidence_pairs[1]);
    assert_eq!(evidence_pairs[0], (loser, winner));
}

#[test]
fn contact_info_outset_dominates_wallclock_in_both_orders() {
    let seed = [16u8; 32];
    let owner = pubkey_of(seed);
    // Newer outset (restart) but older wallclock wins.
    let restarted = contact_info(seed, NOW, NOW, 42, [1, 2, 3, 4]);
    let stale_outset = contact_info(seed, NOW + 5_000, NOW - 60_000, 42, [1, 2, 3, 4]);
    for order in [[&restarted, &stale_outset], [&stale_outset, &restarted]] {
        let mut t = table(TableConfig::default());
        for v in order {
            t.admit(None, v, NOW + 5_000).unwrap();
        }
        assert_eq!(
            t.get(&CrdsLabel::ContactInfo(owner))
                .unwrap()
                .candidate
                .identity_hash,
            hash_of(&restarted)
        );
    }
}

#[test]
fn node_instance_merge_differs_by_profile_exactly() {
    let owner = [7u8; 32];
    let old = MergeCandidate {
        label: CrdsLabel::NodeInstance(owner),
        wallclock: NOW + 1_000,
        identity_hash: [0xff; 32],
        outset: None,
        node_instance: Some((NOW, 1)),
    };
    let new = MergeCandidate {
        wallclock: NOW,
        identity_hash: [0x00; 32],
        node_instance: Some((NOW + 1_000, 2)),
        ..old
    };
    // 2.2: newer NodeInstance timestamp wins despite older
    // wallclock/smaller hash. 3.1: plain wallclock rule.
    assert!(overrides(&new, &old, MergeProfile::Agave22));
    assert!(!overrides(&new, &old, MergeProfile::Agave31));
    // Label mismatch never overrides (fail-closed, no panic).
    let other_label = MergeCandidate {
        label: CrdsLabel::Version(owner),
        ..new
    };
    assert!(!overrides(&other_label, &old, MergeProfile::Agave22));
}

#[test]
fn future_wallclock_is_clamped_and_cannot_win_forever() {
    let seed = [17u8; 32];
    let mut t = table(TableConfig::default());
    let future = contact_info(seed, NOW + 10_000, NOW, 42, [1, 2, 3, 4]);
    assert_eq!(
        t.admit(None, &future, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    // A legitimate update 2s later (same outset) replaces it;
    // unclamped, the future wallclock would win for 10s.
    let legit = contact_info(seed, NOW + 2_000, NOW, 42, [5, 6, 7, 8]);
    assert_eq!(
        t.admit(None, &legit, NOW + 2_000).unwrap(),
        AdmissionOutcome::Replaced
    );
    // Freshness boundaries are exact: age == window admits,
    // age == window + 1 is stale; future == window admits.
    let seed2 = [18u8; 32];
    let mut t2 = table(TableConfig::default());
    assert_eq!(
        t2.admit(
            None,
            &version_value(seed2, NOW - PULL_CRDS_TIMEOUT_MS, 1),
            NOW
        )
        .unwrap(),
        AdmissionOutcome::Inserted
    );
    let mut t3 = table(TableConfig::default());
    assert_eq!(
        t3.admit(
            None,
            &version_value(seed2, NOW - PULL_CRDS_TIMEOUT_MS - 1, 1),
            NOW
        )
        .unwrap(),
        AdmissionOutcome::RejectedStale
    );
    assert_eq!(
        t3.admit(
            None,
            &version_value(seed2, NOW + PULL_CRDS_TIMEOUT_MS + 1, 1),
            NOW
        )
        .unwrap(),
        AdmissionOutcome::RejectedFuture
    );
}

// ---------------------------------------------------------------------
// Bounded table: stale eviction before caps, fresh never evicted
// ---------------------------------------------------------------------

#[test]
fn stale_sybil_owners_are_evicted_before_distinct_owner_cap() {
    let config = TableConfig {
        max_distinct_owners: 2,
        ..TableConfig::default()
    };
    let mut t = table(config);
    for seed_byte in [21u8, 22] {
        let v = contact_info([seed_byte; 32], NOW, NOW, 42, [1, 2, 3, 4]);
        assert_eq!(t.admit(None, &v, NOW).unwrap(), AdmissionOutcome::Inserted);
    }
    // Fresh first-come owners fill the cap: a third fresh
    // owner is rejected and nobody fresh is evicted. This is
    // the honest eclipse limit without stake weighting.
    let third = contact_info([23u8; 32], NOW, NOW, 42, [1, 2, 3, 4]);
    assert_eq!(
        t.admit(None, &third, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota("distinct owner cap")
    );
    assert_eq!(t.len(), 2);
    // Once the blockers are stale, the same admission evicts
    // them instead of rejecting until a manual purge.
    let later = NOW + PULL_CRDS_TIMEOUT_MS + 1;
    let third_fresh = contact_info([23u8; 32], later, later, 42, [1, 2, 3, 4]);
    assert_eq!(
        t.admit(None, &third_fresh, later).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(t.len(), 1);
    assert!(t.peer_eligible(&pubkey_of([23u8; 32]), later));
}

#[test]
fn stale_labels_are_evicted_before_per_owner_cap() {
    let config = TableConfig {
        max_entries_per_owner: 1,
        ..TableConfig::default()
    };
    let seed = [24u8; 32];
    let mut t = table(config);
    assert_eq!(
        t.admit(None, &version_value(seed, NOW, 1), NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    // Same owner, new label, while the old label is fresh:
    // per-owner cap rejects.
    let ci_now = contact_info(seed, NOW, NOW, 42, [1, 2, 3, 4]);
    assert_eq!(
        t.admit(None, &ci_now, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota("per-owner entry cap")
    );
    // After the old label goes stale it is evicted first.
    let later = NOW + PULL_CRDS_TIMEOUT_MS + 1;
    let ci_later = contact_info(seed, later, later, 42, [1, 2, 3, 4]);
    assert_eq!(
        t.admit(None, &ci_later, later).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(t.entries_for_owner(&pubkey_of(seed)), 1);
}

fn duplicate_shred_value(seed: [u8; 32], wallclock: u64, chunk_len: usize) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&9u32.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes());
    d.extend_from_slice(&pubkey_of(seed));
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&777u64.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    d.push(90);
    d.push(1);
    d.push(0);
    d.extend_from_slice(&(chunk_len as u64).to_le_bytes());
    d.extend_from_slice(&vec![7u8; chunk_len]);
    signed(d, seed)
}

#[test]
fn winning_replacement_evicts_stale_third_party_before_byte_cap() {
    let seed_a = [25u8; 32];
    let seed_b = [26u8; 32];
    let stale_b = version_value(seed_b, NOW, 1);
    // Same label (DuplicateShred index 0), larger encoding:
    // a genuine replacement, not a new-label insert.
    let old_a = duplicate_shred_value(seed_a, NOW + 10_000, 0);
    let new_a = duplicate_shred_value(seed_a, NOW + 20_000, 50);
    assert!(new_a.len() > old_a.len() && new_a.len() <= old_a.len() + stale_b.len());
    let config = TableConfig {
        max_total_bytes: old_a.len() + stale_b.len(),
        ..TableConfig::default()
    };
    let mut t = table(config);
    assert_eq!(
        t.admit(None, &stale_b, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        t.admit(None, &old_a, NOW + 10_000).unwrap(),
        AdmissionOutcome::Inserted
    );
    // Replacement only exceeds the byte cap because of the
    // now-stale third-party entry; it is evicted first.
    assert_eq!(
        t.admit(None, &new_a, NOW + 20_000).unwrap(),
        AdmissionOutcome::Replaced
    );
    assert_eq!(t.len(), 1);
    assert_eq!(t.total_bytes(), new_a.len());
    assert!(t.get(&CrdsLabel::Version(pubkey_of(seed_b))).is_none());
}

// ---------------------------------------------------------------------
// Contact-info decision unity + legacy socket policy
// ---------------------------------------------------------------------

#[test]
fn stale_modern_does_not_veto_fresh_legacy() {
    let seed = [31u8; 32];
    let owner = pubkey_of(seed);
    let mut t = table(TableConfig::default());
    let modern = contact_info(seed, NOW, NOW, 42, [1, 2, 3, 4]);
    assert_eq!(
        t.admit(None, &modern, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    let later = NOW + PULL_CRDS_TIMEOUT_MS + 1;
    let legacy = legacy_contact_info(seed, later, 42, [5, 6, 7, 8]);
    assert_eq!(
        t.admit(None, &legacy, later).unwrap(),
        AdmissionOutcome::Inserted
    );
    // Listing and eligibility agree on the fresh legacy view.
    let listed = t.contact_infos(later);
    assert_eq!(listed.len(), 1);
    assert!(listed[0].legacy);
    assert!(t.peer_eligible(&owner, later));
}

#[test]
fn fresh_modern_decides_over_fresh_legacy() {
    let seed = [32u8; 32];
    let owner = pubkey_of(seed);
    let mut t = table(TableConfig::default());
    // Fresh modern with a private (unusable) gossip socket,
    // fresh legacy with a public one: the modern statement
    // decides, legacy does not resurrect eligibility.
    let modern = contact_info(seed, NOW, NOW, 42, [127, 0, 0, 1]);
    let legacy = legacy_contact_info(seed, NOW, 42, [5, 6, 7, 8]);
    t.admit(None, &legacy, NOW).unwrap();
    t.admit(None, &modern, NOW).unwrap();
    let listed = t.contact_infos(NOW);
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].legacy);
    assert_eq!(listed[0].gossip_socket, None);
    assert!(!t.peer_eligible(&owner, NOW));
}

#[test]
fn legacy_gossip_socket_uses_same_public_only_policy_as_modern() {
    for ip in [
        [127, 0, 0, 1],
        [10, 0, 0, 9],
        [192, 168, 1, 9],
        [0, 0, 0, 0],
    ] {
        let seed = [33u8; 32];
        let value = legacy_contact_info(seed, NOW, 42, ip);
        let view = parse_any_crds_value(&value)
            .unwrap()
            .data
            .contact_info_view()
            .unwrap();
        assert_eq!(view.gossip_socket, None, "ip {ip:?} must not be dialable");
        let mut t = table(TableConfig::default());
        t.admit(None, &value, NOW).unwrap();
        assert!(!t.peer_eligible(&pubkey_of(seed), NOW), "ip {ip:?}");
    }
    let seed = [34u8; 32];
    let value = legacy_contact_info(seed, NOW, 42, [5, 6, 7, 8]);
    let mut t = table(TableConfig::default());
    t.admit(None, &value, NOW).unwrap();
    assert!(t.peer_eligible(&pubkey_of(seed), NOW));
}

// ---------------------------------------------------------------------
// Shred-version gating matrix + selection-time owner gating
// ---------------------------------------------------------------------

#[test]
fn shred_version_gate_matrix_at_admission() {
    let seed = [41u8; 32];
    let cases: [(ShredVersionGate, u16, bool); 9] = [
        (ShredVersionGate::Exact(42), 42, true),
        (ShredVersionGate::Exact(42), 43, false),
        (ShredVersionGate::Exact(42), 0, false),
        (ShredVersionGate::ExactOrUnknown(42), 42, true),
        (ShredVersionGate::ExactOrUnknown(42), 0, true),
        (ShredVersionGate::ExactOrUnknown(42), 43, false),
        (ShredVersionGate::Disabled, 43, true),
        // Expected 0 is the unknown sentinel: gate disabled,
        // never "reject every known version".
        (ShredVersionGate::Exact(0), 43, true),
        (ShredVersionGate::ExactOrUnknown(0), 43, true),
    ];
    for (gate, shred, admitted) in cases {
        let config = TableConfig {
            shred_version_gate: gate,
            ..TableConfig::default()
        };
        let mut t = table(config);
        let outcome = t
            .admit(
                None,
                &contact_info(seed, NOW, NOW, shred, [1, 2, 3, 4]),
                NOW,
            )
            .unwrap();
        if admitted {
            assert_eq!(
                outcome,
                AdmissionOutcome::Inserted,
                "{gate:?} shred {shred}"
            );
        } else {
            assert_eq!(
                outcome,
                AdmissionOutcome::RejectedShredVersion {
                    expected: 42,
                    got: shred
                },
                "{gate:?} shred {shred}"
            );
            assert!(t.is_empty());
        }
    }
    // Restart values carry a shred version and are gated too.
    let config = TableConfig {
        shred_version_gate: ShredVersionGate::Exact(42),
        ..TableConfig::default()
    };
    let mut t = table(config);
    assert_eq!(
        t.admit(None, &restart_heaviest_value(seed, NOW, 43), NOW)
            .unwrap(),
        AdmissionOutcome::RejectedShredVersion {
            expected: 42,
            got: 43
        }
    );
}

#[test]
fn non_carrying_values_are_gated_by_owner_contact_info_at_selection() {
    let seed = [42u8; 32];
    let peer = [0xaa; 32];
    let prune = PruneState::new(OWN);
    let dedup = PushDedup::new(16);
    let options = PushSelectionOptions {
        exclude_unknown_owner: true,
        ..PushSelectionOptions::default()
    };
    let config = TableConfig {
        shred_version_gate: ShredVersionGate::Exact(42),
        ..TableConfig::default()
    };
    let mut t = table(config);
    // Version carries no shred version: admitted, but with
    // no owner contact info it is unknown-owner excluded.
    t.admit(None, &version_value(seed, NOW, 1), NOW).unwrap();
    let report = t.select_push_values(&peer, &prune, &dedup, options, NOW);
    assert_eq!(report.excluded_unknown_owner, 1);
    assert!(report.values.is_empty());
    // Fresh gate-passing owner contact info unlocks it.
    t.admit(None, &contact_info(seed, NOW, NOW, 42, [1, 2, 3, 4]), NOW)
        .unwrap();
    let report = t.select_push_values(&peer, &prune, &dedup, options, NOW);
    assert_eq!(report.values.len(), 2);
    // Once the contact info is stale the owner is unknown
    // again (the version value is stale by then too, so use
    // a refreshed version with an unrefreshed contact info).
    let later = NOW + PULL_CRDS_TIMEOUT_MS + 1;
    t.admit(None, &version_value(seed, later, 2), later)
        .unwrap();
    let report = t.select_push_values(&peer, &prune, &dedup, options, later);
    assert_eq!(report.excluded_unknown_owner, 1);
    assert!(report.values.is_empty());
}

// ---------------------------------------------------------------------
// Prune: push-only suppression, own exemption, NodeInstance force
// ---------------------------------------------------------------------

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

#[test]
fn prune_suppresses_push_not_pull_and_never_own_origin() {
    let seed_x = [51u8; 32];
    let owner_x = pubkey_of(seed_x);
    let seed_peer = [52u8; 32];
    let peer = pubkey_of(seed_peer);
    let mut t = table(TableConfig::default());
    let value_x = version_value(seed_x, NOW, 1);
    t.admit(None, &value_x, NOW).unwrap();
    // Peer's own NodeInstance: force-pushed despite prunes.
    let ni_peer = node_instance_value(seed_peer, NOW, NOW, 7);
    t.admit(None, &ni_peer, NOW).unwrap();

    let mut prune = PruneState::new(OWN);
    let msg = prune_message(seed_peer, &[owner_x, peer, OWN], OWN, NOW);
    assert_eq!(
        prune.apply_from(peer, &msg, NOW),
        PruneApplyOutcome::Applied {
            origins_recorded: 2 // own origin exempted
        }
    );
    assert!(prune.is_suppressed(&peer, &owner_x, NOW));
    assert!(!prune.is_suppressed(&peer, &OWN, NOW));

    // Push to the peer: X suppressed, NodeInstance forced.
    let dedup = PushDedup::new(16);
    let push = t.select_push_values(&peer, &prune, &dedup, PushSelectionOptions::default(), NOW);
    assert_eq!(push.excluded_pruned, 1);
    assert_eq!(push.identity_hashes, vec![hash_of(&ni_peer)]);

    // Pull is not prune-suppressed: an empty filter selects X.
    let filter = build_crds_filter(&[], &[1], 1_024).unwrap();
    let pull = t
        .select_pull_response(&filter, NOW, PullSelectionOptions::default(), NOW)
        .unwrap();
    assert!(pull.identity_hashes.contains(&hash_of(&value_x)));

    // Suppression expires with the prune timeout.
    let after = NOW + PRUNE_TIMEOUT_MS + 1;
    assert!(!prune.is_suppressed(&peer, &owner_x, after));
    let push = t.select_push_values(
        &peer,
        &prune,
        &dedup,
        PushSelectionOptions::default(),
        after,
    );
    assert_eq!(push.excluded_pruned, 0);
    assert!(push.identity_hashes.contains(&hash_of(&value_x)));
}

// ---------------------------------------------------------------------
// Push/pull batch admission differential
// ---------------------------------------------------------------------

#[test]
fn push_and_pull_batches_admit_identically_and_framing_is_atomic() {
    let seed = [61u8; 32];
    let sender = [0xbb; 32];
    let transport = [0xcc; 32];
    let v1 = version_value(seed, NOW, 1);
    let v2 = contact_info(seed, NOW, NOW, 42, [1, 2, 3, 4]);
    for kind in [
        GossipValuesKind::PushMessage,
        GossipValuesKind::PullResponse,
    ] {
        let datagram = encode_gossip_values_message(kind, &sender, &[&v1, &v1, &v2]).unwrap();
        let mut t = table(TableConfig::default());
        let report = t
            .admit_gossip_message_from(transport, &datagram, NOW, BatchLimits::default())
            .unwrap();
        assert_eq!(report.kind, kind);
        assert_eq!(report.inserted, 2);
        assert_eq!(report.duplicate, 1); // in-batch dedup
        assert_eq!(t.len(), 2);
        // Trailing bytes fail the whole datagram: nothing new.
        let mut bad = datagram.clone();
        bad.push(0);
        let mut t2 = table(TableConfig::default());
        assert!(
            t2.admit_gossip_message_from(transport, &bad, NOW, BatchLimits::default())
                .is_err()
        );
        assert!(t2.is_empty());
    }
    // A forged value inside a well-framed batch rejects
    // per-value; the honest value still admits.
    let mut forged = version_value([62u8; 32], NOW, 1);
    forged[0] ^= 1;
    let datagram = {
        // encode_* refuses forged values, so frame manually.
        let mut d = Vec::new();
        d.extend_from_slice(&2u32.to_le_bytes());
        d.extend_from_slice(&sender);
        d.extend_from_slice(&2u64.to_le_bytes());
        d.extend_from_slice(&forged);
        d.extend_from_slice(&v1);
        d
    };
    let mut t = table(TableConfig::default());
    let report = t
        .admit_gossip_message_from(transport, &datagram, NOW, BatchLimits::default())
        .unwrap();
    assert_eq!(report.rejected, 1);
    assert_eq!(report.inserted, 1);
}

// ---------------------------------------------------------------------
// Ping/pong cache: bounded, stale eviction, single-use pong
// ---------------------------------------------------------------------

fn pong_datagram(seed: [u8; 32], token: &[u8; 32]) -> Vec<u8> {
    let hash = hash_ping_token(token);
    let (signature, from) = sign_message(&seed, &hash);
    encode_pong_datagram(&ParsedPong {
        from,
        hash,
        signature,
    })
    .unwrap()
}

#[test]
fn ping_cache_capacity_recovers_by_stale_eviction() {
    let addr: std::net::SocketAddr = "5.6.7.8:8000".parse().unwrap();
    let mut cache = GossipPingCache::new(PingCacheConfig {
        ttl_ms: 1_000,
        rate_limit_ms: 0,
        max_peers: 1,
    })
    .unwrap();
    let token = [9u8; 32];
    assert_eq!(
        cache
            .record_ping_sent(pubkey_of([71u8; 32]), addr, &token, NOW)
            .unwrap(),
        PingRecordOutcome::Recorded
    );
    // Fresh occupant: a second peer fails closed.
    assert_eq!(
        cache
            .record_ping_sent(pubkey_of([72u8; 32]), addr, &token, NOW)
            .unwrap(),
        PingRecordOutcome::AtCapacity
    );
    // After the TTL the stale occupant is evicted.
    assert_eq!(
        cache
            .record_ping_sent(pubkey_of([72u8; 32]), addr, &token, NOW + 1_001)
            .unwrap(),
        PingRecordOutcome::Recorded
    );
}

#[test]
fn pong_is_single_use_and_bound_to_source_socket() {
    let seed = [73u8; 32];
    let peer = pubkey_of(seed);
    let addr: std::net::SocketAddr = "5.6.7.8:8000".parse().unwrap();
    let other_addr: std::net::SocketAddr = "5.6.7.8:9000".parse().unwrap();
    let token = [3u8; 32];
    let mut cache = GossipPingCache::new(PingCacheConfig {
        ttl_ms: 1_000,
        rate_limit_ms: 0,
        max_peers: 4,
    })
    .unwrap();
    cache.record_ping_sent(peer, addr, &token, NOW).unwrap();
    let pong = pong_datagram(seed, &token);
    // Right pong, wrong source socket: no verification, and
    // the pending ping is not consumed.
    assert_eq!(
        cache.add_pong(&pong, other_addr, NOW).unwrap(),
        PongAddOutcome::UnknownPending
    );
    assert!(!cache.is_verified(&peer, addr, NOW));
    assert_eq!(
        cache.add_pong(&pong, addr, NOW).unwrap(),
        PongAddOutcome::Verified
    );
    assert!(cache.is_verified(&peer, addr, NOW));
    // Replay does not refresh verification.
    assert_eq!(
        cache.add_pong(&pong, addr, NOW + 500).unwrap(),
        PongAddOutcome::UnknownPending
    );
    assert!(!cache.is_verified(&peer, addr, NOW + 1_001));
    // Live gossip stays gated in this tree (UDP blocked /
    // no reference client): the gate must keep refusing.
    assert!(!live_gossip_udp_gate_status().available);
    assert!(open_live_gossip_udp().is_err());
}
