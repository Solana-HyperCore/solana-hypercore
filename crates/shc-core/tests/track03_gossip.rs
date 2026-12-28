//! Gossip/CRDS hardening tests: signature identity,
//! replay/stale handling, bounds, dedup, and prune expiry.
//! In-memory only; nothing here contacts a peer or proves a
//! live join.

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
fn prune_identity_and_bounds_checked_before_verify() {
    let seed = [31u8; 32];
    let origins = [[1u8; 32]];
    let good = prune_message(seed, &origins, OWN, NOW);
    assert!(verify_prune_signature(&good));

    // Outer sender differing from the signing pubkey: parse
    // rejects this framing, and direct construction must not
    // bypass it through verify/apply.
    let mut wrong_from = good.clone();
    wrong_from.from = [7u8; 32];
    assert!(!verify_prune_signature(&wrong_from));
    let mut state = PruneState::new(OWN);
    assert_eq!(
        state.apply(&wrong_from, NOW),
        PruneApplyOutcome::SignatureInvalid
    );
    assert!(state.is_empty());

    // Origin count above the wire cap, even correctly signed.
    let many: Vec<[u8; 32]> = (0..=MAX_PRUNE_DATA_NODES as u8).map(|i| [i; 32]).collect();
    let too_many = prune_message(seed, &many, OWN, NOW);
    assert!(!verify_prune_signature(&too_many));
    assert_eq!(
        state.apply(&too_many, NOW),
        PruneApplyOutcome::SignatureInvalid
    );

    // Wallclock at the sanitize bound, even correctly signed
    // and applied with a matching (broken) clock.
    let bad_clock = prune_message(seed, &origins, OWN, 1_000_000_000_000_000);
    assert!(!verify_prune_signature(&bad_clock));
    assert_eq!(
        state.apply(&bad_clock, 1_000_000_000_000_000),
        PruneApplyOutcome::SignatureInvalid
    );
    assert!(state.is_empty());
}

#[test]
fn prune_exact_replay_does_not_extend_expiry() {
    let seed = [32u8; 32];
    let origin = [1u8; 32];
    // Future-dated within the timeout: expiry is receipt +
    // timeout, and a replay 400 ms later must not push it out.
    let prune = prune_message(seed, &[origin], OWN, NOW + 500);
    let mut state = PruneState::new(OWN);
    assert_eq!(
        state.apply(&prune, NOW),
        PruneApplyOutcome::Applied {
            origins_recorded: 1
        }
    );
    assert_eq!(
        state.apply(&prune, NOW + 400),
        PruneApplyOutcome::Applied {
            origins_recorded: 1
        }
    );
    assert!(state.is_suppressed(&prune.pubkey, &origin, NOW + 500));
    assert!(!state.is_suppressed(&prune.pubkey, &origin, NOW + 501));
    // After expiry the same bytes are simply expired.
    assert_eq!(state.apply(&prune, NOW + 1_001), PruneApplyOutcome::Expired);
}

#[test]
fn prune_replay_after_purge_records_afresh() {
    let seed = [33u8; 32];
    let origin = [2u8; 32];
    let prune = prune_message(seed, &[origin], OWN, NOW);
    let mut state = PruneState::new(OWN);
    assert!(matches!(
        state.apply(&prune, NOW),
        PruneApplyOutcome::Applied { .. }
    ));
    // A purge past expiry drops both the suppression and the
    // replay cache; replaying at an earlier clock then
    // verifies and records again instead of answering from a
    // cache whose suppressions are gone.
    assert_eq!(state.purge_expired(NOW + 501), 1);
    assert!(state.is_empty());
    assert_eq!(
        state.apply(&prune, NOW),
        PruneApplyOutcome::Applied {
            origins_recorded: 1
        }
    );
    assert!(state.is_suppressed(&prune.pubkey, &origin, NOW));
}

#[test]
fn prune_older_reapply_does_not_shorten_suppression() {
    let seed = [34u8; 32];
    let origin = [3u8; 32];
    let newer = prune_message(seed, &[origin], OWN, NOW + 400);
    let older = prune_message(seed, &[origin], OWN, NOW);
    let mut state = PruneState::new(OWN);
    assert!(matches!(
        state.apply(&newer, NOW + 400),
        PruneApplyOutcome::Applied { .. }
    ));
    // Expiry from the newer prune is NOW + 900; the older
    // prune (expiry NOW + 500) must not shorten it.
    assert!(matches!(
        state.apply(&older, NOW + 400),
        PruneApplyOutcome::Applied { .. }
    ));
    assert!(state.is_suppressed(&newer.pubkey, &origin, NOW + 900));
    assert!(!state.is_suppressed(&newer.pubkey, &origin, NOW + 901));
}

#[test]
fn prune_purge_frees_peer_quota() {
    let seed = [35u8; 32];
    let mut state = PruneState::with_limits(OWN, PRUNE_TIMEOUT_MS, 2, 1);
    let first = prune_message(seed, &[[1u8; 32], [2u8; 32]], OWN, NOW);
    assert!(matches!(
        state.apply(&first, NOW),
        PruneApplyOutcome::Applied { .. }
    ));
    assert_eq!(state.len(), 2);
    // Per-peer quota is full until expiry purge frees it.
    let second = prune_message(seed, &[[3u8; 32]], OWN, NOW);
    assert_eq!(state.apply(&second, NOW), PruneApplyOutcome::QuotaExceeded);
    assert_eq!(state.purge_expired(NOW + 501), 2);
    let third = prune_message(seed, &[[3u8; 32]], OWN, NOW + 501);
    assert!(matches!(
        state.apply(&third, NOW + 501),
        PruneApplyOutcome::Applied { .. }
    ));
    assert_eq!(state.len(), 1);
}

#[test]
fn encode_gossip_values_rejects_forged_signature() {
    let seed = [36u8; 32];
    let from = pubkey_of(seed);
    let value = signed(version_data(from, NOW, 1), seed);
    let sender = [0xaa; 32];
    assert!(
        encode_gossip_values_message(GossipValuesKind::PushMessage, &sender, &[&value]).is_ok()
    );

    let mut forged = value.clone();
    forged[0] ^= 1;
    assert_eq!(
        encode_gossip_values_message(GossipValuesKind::PushMessage, &sender, &[&forged]),
        Err(GossipCrdsError::SignatureInvalid)
    );
    // One forged value poisons the whole encode, nothing partial.
    assert!(
        encode_gossip_values_message(GossipValuesKind::PullResponse, &sender, &[&value, &forged])
            .is_err()
    );
}

#[test]
fn table_exact_replay_is_duplicate_after_quota_without_freshness() {
    let seed = [37u8; 32];
    let from = pubkey_of(seed);
    let value = signed(version_data(from, NOW, 1), seed);
    let peer = [0xbb; 32];
    let config = TableConfig {
        max_values_per_peer_window: 1,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    assert_eq!(
        table.admit(Some(peer), &value, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    // Replay spam is quota-bounded first: the exhausted peer
    // window rejects even an exact replay.
    assert!(matches!(
        table.admit(Some(peer), &value, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota(_)
    ));
    // A different value from the same peer still hits quota.
    let other_seed = [38u8; 32];
    let other = signed(version_data(pubkey_of(other_seed), NOW, 1), other_seed);
    assert!(matches!(
        table.admit(Some(peer), &other, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota(_)
    ));
    // Replay long after the freshness window: still the exact
    // stored bytes, so Duplicate and the table is unchanged.
    let later = NOW + PULL_CRDS_TIMEOUT_MS + 60_000;
    assert_eq!(
        table.admit(Some(peer), &value, later).unwrap(),
        AdmissionOutcome::Duplicate
    );
    assert_eq!(table.len(), 1);
    assert_eq!(table.stats().duplicate, 1);
}

#[test]
fn table_cap_reclaim_still_purges_stale() {
    let seed_a = [39u8; 32];
    let seed_b = [40u8; 32];
    let old = signed(version_data(pubkey_of(seed_a), NOW, 1), seed_a);
    let config = TableConfig {
        max_entries: 1,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    assert_eq!(
        table.admit(None, &old, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    // Full and nothing stale: quota rejection, no eviction.
    let fresh_b = signed(version_data(pubkey_of(seed_b), NOW, 1), seed_b);
    assert!(matches!(
        table.admit(None, &fresh_b, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota(_)
    ));
    assert_eq!(table.len(), 1);
    // Once the stored entry is stale, a cap-hit admission
    // reclaims it and inserts.
    let later = NOW + PULL_CRDS_TIMEOUT_MS + 1;
    let later_b = signed(version_data(pubkey_of(seed_b), later, 1), seed_b);
    assert_eq!(
        table.admit(None, &later_b, later).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(table.len(), 1);
    assert!(table.get(&CrdsLabel::Version(pubkey_of(seed_b))).is_some());
}

fn dup_chunk(from: [u8; 32], slot: u64, chunk_index: u8, chunk: Vec<u8>) -> DuplicateShredValue {
    DuplicateShredValue {
        from,
        wallclock: NOW,
        slot,
        unused: 0,
        shred_type: 165,
        num_chunks: 16,
        chunk_index,
        chunk,
    }
}

#[test]
fn duplicate_shred_assembler_sanitize_and_byte_cap() {
    let from = [1u8; 32];
    let mut asm = DuplicateShredAssembler::new(16, HARD_MAX_DUP_PENDING);
    // Directly constructed values that wire parse would reject.
    let mut bad = dup_chunk(from, 1, 0, vec![1]);
    bad.shred_type = 7;
    assert_eq!(asm.add(&bad), ChunkOutcome::RejectedTooManyChunks);
    let mut bad = dup_chunk(from, 1, 0, vec![1]);
    bad.wallclock = u64::MAX;
    assert_eq!(asm.add(&bad), ChunkOutcome::RejectedTooManyChunks);
    let bad = dup_chunk(from, 1, 0, Vec::new());
    assert_eq!(asm.add(&bad), ChunkOutcome::RejectedTooManyChunks);
    let bad = dup_chunk(from, 1, 0, vec![0; HARD_MAX_DUP_CHUNK_BYTES + 1]);
    assert_eq!(asm.add(&bad), ChunkOutcome::RejectedTooManyChunks);
    assert_eq!(asm.pending_len(), 0);
    assert_eq!(asm.pending_bytes(), 0);

    // Fill toward the total pending-bytes cap with distinct
    // assemblies; the cap must trip before memory grows past it.
    let chunk = vec![0x5a; HARD_MAX_DUP_CHUNK_BYTES];
    let mut rejected = false;
    'outer: for slot in 0..HARD_MAX_DUP_PENDING as u64 {
        for index in 0..15u8 {
            match asm.add(&dup_chunk(from, slot, index, chunk.clone())) {
                ChunkOutcome::Stored { .. } => {}
                ChunkOutcome::RejectedPendingCap => {
                    rejected = true;
                    break 'outer;
                }
                other => panic!("unexpected outcome {other:?}"),
            }
        }
    }
    assert!(rejected, "pending byte cap never tripped");
    assert!(asm.pending_bytes() <= HARD_MAX_DUP_PENDING_BYTES);
    // Purging expired assemblies frees the byte budget.
    assert!(asm.purge_expired(NOW + 60_001, 60_000) > 0);
    assert_eq!(asm.pending_bytes(), 0);
    assert!(matches!(
        asm.add(&dup_chunk(from, 999_999, 0, vec![1])),
        ChunkOutcome::Stored { .. }
    ));
}

#[test]
fn direct_struct_expansions_are_bounded() {
    // Raw restart offsets with a bit_len far beyond blocks.
    let offsets = SlotsOffsets::RawOffsets(BitVecU8 {
        blocks: vec![0b1010_0101],
        bit_len: u64::MAX,
    });
    assert_eq!(offsets.selected_offsets(), [0, 2, 5, 7]);

    // RLE offsets at or beyond the canonical slot cap denote
    // nothing, however the run list was constructed.
    let offsets = SlotsOffsets::RunLengthEncoding(vec![2, 65_533, 5]);
    assert_eq!(offsets.selected_offsets(), [0, 1]);

    // EpochSlots entry with num far beyond its bits.
    let entry = CompressedSlotsEntry::Uncompressed {
        first_slot: 100,
        num: u64::MAX,
        bits: BitVecU8 {
            blocks: vec![0b0000_0101],
            bit_len: u64::MAX,
        },
    };
    assert_eq!(entry.slots().unwrap(), [100, 102]);

    // Total expansion across entries is capped.
    let big_entry = CompressedSlotsEntry::Uncompressed {
        first_slot: 0,
        num: 16_383,
        bits: BitVecU8 {
            blocks: vec![0xff; 2_048],
            bit_len: 16_384,
        },
    };
    let value = EpochSlotsValue {
        from: [1u8; 32],
        entries: vec![big_entry; 5],
        wallclock: NOW,
    };
    assert!(matches!(
        value.uncompressed_slots(),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
}

#[test]
fn filter_bounds_apply_to_constructed_filters() {
    // Extra zero blocks beyond the bit length reject at parse.
    let mut d = Vec::new();
    d.extend_from_slice(&1u64.to_le_bytes());
    d.extend_from_slice(&1u64.to_le_bytes());
    d.push(1);
    d.extend_from_slice(&2u64.to_le_bytes());
    d.extend_from_slice(&1u64.to_le_bytes());
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&64u64.to_le_bytes());
    d.extend_from_slice(&1u64.to_le_bytes());
    d.extend_from_slice(&u64::MAX.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        parse_crds_filter_prefix(&d),
        Err(GossipCrdsError::BoundExceeded(_))
    ));

    // A constructed filter beyond the key cap suppresses
    // nothing and cannot drive pull selection.
    let filter = ParsedCrdsFilter {
        keys: vec![1; MAX_FILTER_KEYS + 1],
        blocks: vec![u64::MAX],
        bit_len: 64,
        num_bits_set: 64,
        mask: u64::MAX,
        mask_bits: 0,
    };
    assert!(!filter.bloom_contains(&[0u8; 32]));
    assert!(!filter.suppresses(&[0u8; 32]));
    assert!(matches!(
        pull_response_selected(&filter, &[0u8; 32], NOW, NOW, 0, PULL_CRDS_TIMEOUT_MS),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
}

#[test]
fn batch_rejected_value_does_not_consume_owner_slot() {
    let seed_a = [41u8; 32];
    let seed_b = [42u8; 32];
    // Stale owner A first, fresh owner B second, cap of one
    // distinct owner: B must still be admitted.
    let stale_a = signed(
        version_data(pubkey_of(seed_a), NOW - PULL_CRDS_TIMEOUT_MS - 1, 1),
        seed_a,
    );
    let fresh_b = signed(version_data(pubkey_of(seed_b), NOW, 1), seed_b);
    let datagram = encode_gossip_values_message(
        GossipValuesKind::PushMessage,
        &[0xcc; 32],
        &[&stale_a, &fresh_b],
    )
    .unwrap();
    let mut table = CrdsTableModel::new(TableConfig::default());
    let report = table
        .admit_gossip_message_from(
            [0xdd; 32],
            &datagram,
            NOW,
            BatchLimits {
                max_distinct_owners: 1,
            },
        )
        .unwrap();
    assert_eq!(report.inserted, 1);
    assert_eq!(report.rejected, 1);
    assert_eq!(
        report.outcomes[0].outcome,
        BatchOutcome::Admitted(AdmissionOutcome::RejectedStale)
    );
    assert_eq!(
        report.outcomes[1].outcome,
        BatchOutcome::Admitted(AdmissionOutcome::Inserted)
    );
}
