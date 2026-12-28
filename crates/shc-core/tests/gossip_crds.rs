#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Tests for `gossip_crds`. The module is not yet declared in
//! `lib.rs` (coordinator integrates), so it is path-included
//! here and its `crate::` paths are satisfied by aliasing the
//! real `shc_core` modules at this test crate's root. After
//! integration this file keeps working unchanged.

use shc_core::{auth, canonical_net, hash, net_runtime};

#[path = "../src/gossip_crds.rs"]
mod gossip_crds;

use auth::sign_message;
use gossip_crds::*;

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

fn legacy_version_data(from: [u8; 32], wallclock: u64, commit: Option<u32>) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&6u32.to_le_bytes());
    d.extend_from_slice(&from);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&1u16.to_le_bytes());
    d.extend_from_slice(&18u16.to_le_bytes());
    d.extend_from_slice(&22u16.to_le_bytes());
    match commit {
        Some(c) => {
            d.push(1);
            d.extend_from_slice(&c.to_le_bytes());
        }
        None => d.push(0),
    }
    d
}

fn bitvec_u8_bytes(blocks: &[u8], bit_len: u64) -> Vec<u8> {
    let mut d = vec![1u8];
    d.extend_from_slice(&(blocks.len() as u64).to_le_bytes());
    d.extend_from_slice(blocks);
    d.extend_from_slice(&bit_len.to_le_bytes());
    d
}

fn uncompressed_entry(first_slot: u64, num: u64, blocks: &[u8], bit_len: u64) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&1u32.to_le_bytes());
    d.extend_from_slice(&first_slot.to_le_bytes());
    d.extend_from_slice(&num.to_le_bytes());
    d.extend(bitvec_u8_bytes(blocks, bit_len));
    d
}

fn flate_entry(first_slot: u64, num: u64, compressed: &[u8]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&first_slot.to_le_bytes());
    d.extend_from_slice(&num.to_le_bytes());
    d.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
    d.extend_from_slice(compressed);
    d
}

fn epoch_slots_data(index: u8, from: [u8; 32], entries: Vec<Vec<u8>>, wallclock: u64) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&5u32.to_le_bytes());
    d.push(index);
    d.extend_from_slice(&from);
    d.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for e in entries {
        d.extend(e);
    }
    d.extend_from_slice(&wallclock.to_le_bytes());
    d
}

fn dup_shred_data(
    index: u16,
    from: [u8; 32],
    wallclock: u64,
    slot: u64,
    num_chunks: u8,
    chunk_index: u8,
    chunk: &[u8],
) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&9u32.to_le_bytes());
    d.extend_from_slice(&index.to_le_bytes());
    d.extend_from_slice(&from);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&slot.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    d.push(90);
    d.push(num_chunks);
    d.push(chunk_index);
    d.extend_from_slice(&(chunk.len() as u64).to_le_bytes());
    d.extend_from_slice(chunk);
    d
}

fn restart_last_rle_data(
    from: [u8; 32],
    wallclock: u64,
    runs: &[u16],
    last_voted_slot: u64,
) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&12u32.to_le_bytes());
    d.extend_from_slice(&from);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&(runs.len() as u64).to_le_bytes());
    for run in runs {
        d.extend(varint(u64::from(*run)));
    }
    d.extend_from_slice(&last_voted_slot.to_le_bytes());
    d.extend_from_slice(&[7u8; 32]);
    d.extend_from_slice(&42u16.to_le_bytes());
    d
}

fn restart_heaviest_data(from: [u8; 32], wallclock: u64) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&13u32.to_le_bytes());
    d.extend_from_slice(&from);
    d.extend_from_slice(&wallclock.to_le_bytes());
    d.extend_from_slice(&123_456u64.to_le_bytes());
    d.extend_from_slice(&[9u8; 32]);
    d.extend_from_slice(&1_000_000u64.to_le_bytes());
    d.extend_from_slice(&42u16.to_le_bytes());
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

fn vote_data(index: u8, from: [u8; 32]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&1u32.to_le_bytes());
    d.push(index);
    d.extend_from_slice(&from);
    d.extend_from_slice(&[0u8; 64]); // unpinned transaction bytes
    d
}

// ---------- classification & header ----------

#[test]
fn classification_covers_all_variants() {
    let names: Vec<&str> = (0..=13)
        .map(|d| classify_crds_variant(d).unwrap().name)
        .collect();
    assert_eq!(
        names,
        [
            "LegacyContactInfo",
            "Vote",
            "LowestSlot",
            "LegacySnapshotHashes",
            "AccountsHashes",
            "EpochSlots",
            "LegacyVersion",
            "Version",
            "NodeInstance",
            "DuplicateShred",
            "SnapshotHashes",
            "ContactInfo",
            "RestartLastVotedForkSlots",
            "RestartHeaviestFork",
        ]
    );
    assert!(classify_crds_variant(14).is_none());
    assert!(classify_crds_variant(u32::MAX).is_none());
    assert!(matches!(
        classify_crds_variant(1).unwrap().grammar,
        GrammarStatus::ExplicitlyRejected(_)
    ));
    for d in [5, 6, 7, 9, 12, 13] {
        assert_eq!(
            classify_crds_variant(d).unwrap().grammar,
            GrammarStatus::DecodedHere,
            "disc {d}"
        );
    }
    for d in [0, 2, 3, 4, 8, 10, 11] {
        assert_eq!(
            classify_crds_variant(d).unwrap().grammar,
            GrammarStatus::DecodedInCanonicalNet,
            "disc {d}"
        );
    }
    assert_eq!(
        classify_crds_variant(2).unwrap().deprecated,
        DeprecatedKind::LowestSlotIndexNonZero
    );
    assert_eq!(
        classify_crds_variant(9).unwrap().index,
        Some(IndexSpec {
            width_bytes: 2,
            limit: 512
        })
    );
}

#[test]
fn header_frames_vote_without_guessing_length() {
    let seed = [3u8; 32];
    let from = pubkey_of(seed);
    let bytes = signed(vote_data(31, from), seed);
    let header = parse_crds_value_header(&bytes).unwrap();
    assert_eq!(header.discriminant, 1);
    assert_eq!(header.index, Some(31));
    assert_eq!(header.owner, from);
    assert_eq!(header.label(), CrdsLabel::Vote(31, from));
    // Full parse rejects explicitly, distinct from unknown.
    assert!(matches!(
        parse_any_crds_value(&bytes),
        Err(GossipCrdsError::UnsupportedCrdsVariant {
            discriminant: 1,
            ..
        })
    ));
    // Index bound is checked before the unsupported rejection.
    let bad = signed(vote_data(32, from), seed);
    assert!(matches!(
        parse_any_crds_value(&bad),
        Err(GossipCrdsError::IndexOutOfRange {
            discriminant: 1,
            index: 32,
            limit: 32
        })
    ));
    assert!(parse_crds_value_header(&bad).is_err());
}

#[test]
fn unknown_variant_and_truncation_reject() {
    let seed = [4u8; 32];
    let from = pubkey_of(seed);
    let mut data = Vec::new();
    data.extend_from_slice(&14u32.to_le_bytes());
    data.extend_from_slice(&from);
    let bytes = signed(data, seed);
    assert_eq!(
        parse_any_crds_value(&bytes),
        Err(GossipCrdsError::UnknownCrdsVariant(14))
    );
    assert!(matches!(
        parse_any_crds_value(&bytes[..40]),
        Err(GossipCrdsError::Truncated { .. })
    ));
    // Unknown discriminant is reported before owner truncation.
    assert_eq!(
        parse_crds_value_header(&bytes[..70]),
        Err(GossipCrdsError::UnknownCrdsVariant(14))
    );
}

// ---------- remaining variants ----------

#[test]
fn version_and_legacy_version_parse_verify_label() {
    let seed = [5u8; 32];
    let from = pubkey_of(seed);
    let bytes = signed(version_data(from, NOW, 777), seed);
    let value = parse_any_crds_value(&bytes).unwrap();
    verify_any_crds_value_signature(&bytes, &value).unwrap();
    assert_eq!(value.data.discriminant(), 7);
    assert_eq!(value.data.pubkey(), from);
    assert_eq!(value.data.wallclock(), NOW);
    assert_eq!(value.data.label(), CrdsLabel::Version(from));
    let AnyCrdsData::Remaining(RemainingCrdsData::Version(v)) = value.data else {
        panic!("version expected");
    };
    assert_eq!((v.major, v.minor, v.patch), (2, 2, 1));
    assert_eq!(v.commit, Some(0xabcd));
    assert_eq!(v.feature_set, 777);
    // Identity hash is SHA256(signature || data).
    assert_eq!(
        value.identity_hash,
        crds_identity_hash(&value.signature, &bytes[64..])
    );
    assert_eq!(value.identity_hash, {
        let mut buf = value.signature.to_vec();
        buf.extend_from_slice(&bytes[64..]);
        hash::sha256(&buf)
    });

    let bytes = signed(legacy_version_data(from, NOW, None), seed);
    let value = parse_any_crds_value(&bytes).unwrap();
    verify_any_crds_value_signature(&bytes, &value).unwrap();
    assert_eq!(value.data.label(), CrdsLabel::LegacyVersion(from));
    let AnyCrdsData::Remaining(RemainingCrdsData::LegacyVersion(v)) = value.data else {
        panic!("legacy version expected");
    };
    assert_eq!(v.commit, None);

    // Trailing bytes and bad option tag reject.
    let mut trailing = signed(version_data(from, NOW, 1), seed);
    trailing.push(0);
    assert!(matches!(
        parse_any_crds_value(&trailing),
        Err(GossipCrdsError::TrailingBytes(1))
    ));
    let mut bad = legacy_version_data(from, NOW, None);
    let last = bad.len() - 1;
    bad[last] = 2;
    assert_eq!(
        parse_any_crds_value(&signed(bad, seed)),
        Err(GossipCrdsError::InvalidOptionTag(2))
    );
    // Wallclock bound.
    let bytes = signed(version_data(from, CRDS_MAX_WALLCLOCK_FOR_TEST, 1), seed);
    assert!(matches!(
        parse_any_crds_value(&bytes),
        Err(GossipCrdsError::Sanitize(_))
    ));
}

const CRDS_MAX_WALLCLOCK_FOR_TEST: u64 = 1_000_000_000_000_000;

#[test]
fn epoch_slots_uncompressed_and_flate() {
    let seed = [6u8; 32];
    let from = pubkey_of(seed);
    // Bits 0, 2, 9 set within num=10.
    let entry = uncompressed_entry(1000, 10, &[0b0000_0101, 0b0000_0010], 16);
    let bytes = signed(epoch_slots_data(254, from, vec![entry], NOW), seed);
    let value = parse_any_crds_value(&bytes).unwrap();
    verify_any_crds_value_signature(&bytes, &value).unwrap();
    assert_eq!(value.data.label(), CrdsLabel::EpochSlots(254, from));
    let AnyCrdsData::Remaining(RemainingCrdsData::EpochSlots { value: es, .. }) = &value.data
    else {
        panic!("epoch slots expected");
    };
    assert_eq!(es.uncompressed_slots().unwrap(), [1000, 1002, 1009]);

    // Flate2 entry frames and preserves bytes, expansion refuses.
    let entry = flate_entry(2000, 100, &[1, 2, 3, 4]);
    let bytes = signed(epoch_slots_data(0, from, vec![entry], NOW), seed);
    let value = parse_any_crds_value(&bytes).unwrap();
    let AnyCrdsData::Remaining(RemainingCrdsData::EpochSlots { value: es, .. }) = &value.data
    else {
        panic!("epoch slots expected");
    };
    assert_eq!(
        es.uncompressed_slots(),
        Err(GossipCrdsError::UnsupportedFlate2Inflation)
    );
    assert_eq!(es.entries[0].first_slot(), 2000);
    assert_eq!(es.entries[0].num(), 100);
}

#[test]
fn epoch_slots_bounds_reject() {
    let seed = [7u8; 32];
    let from = pubkey_of(seed);
    let good = uncompressed_entry(1000, 10, &[0xff, 0xff], 16);
    // Index 255 at limit.
    assert!(matches!(
        parse_any_crds_value(&signed(
            epoch_slots_data(255, from, vec![good.clone()], NOW),
            seed
        )),
        Err(GossipCrdsError::IndexOutOfRange {
            discriminant: 5,
            index: 255,
            limit: 255
        })
    ));
    // num == MAX_SLOTS_PER_ENTRY rejects (strictly below).
    let entry = uncompressed_entry(1000, 16_384, &[0xff; 2048], 16_384);
    assert!(matches!(
        parse_any_crds_value(&signed(epoch_slots_data(0, from, vec![entry], NOW), seed)),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // first_slot at bound.
    let entry = uncompressed_entry(CRDS_MAX_WALLCLOCK_FOR_TEST, 1, &[1], 8);
    assert!(matches!(
        parse_any_crds_value(&signed(epoch_slots_data(0, from, vec![entry], NOW), seed)),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // num beyond bit length (local bound).
    let entry = uncompressed_entry(1000, 20, &[0xff, 0xff], 16);
    assert!(matches!(
        parse_any_crds_value(&signed(epoch_slots_data(0, from, vec![entry], NOW), seed)),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
    // Unknown CompressedSlots discriminant.
    let mut entry = Vec::new();
    entry.extend_from_slice(&2u32.to_le_bytes());
    entry.extend_from_slice(&1000u64.to_le_bytes());
    entry.extend_from_slice(&1u64.to_le_bytes());
    entry.extend(bitvec_u8_bytes(&[1], 8));
    assert_eq!(
        parse_any_crds_value(&signed(epoch_slots_data(0, from, vec![entry], NOW), seed)),
        Err(GossipCrdsError::InvalidEnumDiscriminant {
            what: "CompressedSlots",
            got: 2
        })
    );
    // Huge entry count must reject without huge allocation.
    let mut data = Vec::new();
    data.extend_from_slice(&5u32.to_le_bytes());
    data.push(0);
    data.extend_from_slice(&from);
    data.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        parse_any_crds_value(&signed(data, seed)),
        Err(GossipCrdsError::Truncated { .. })
    ));
    // BitVec option tag invalid.
    let mut entry = Vec::new();
    entry.extend_from_slice(&1u32.to_le_bytes());
    entry.extend_from_slice(&1000u64.to_le_bytes());
    entry.extend_from_slice(&1u64.to_le_bytes());
    entry.push(7);
    entry.extend_from_slice(&8u64.to_le_bytes());
    assert_eq!(
        parse_any_crds_value(&signed(epoch_slots_data(0, from, vec![entry], NOW), seed)),
        Err(GossipCrdsError::InvalidOptionTag(7))
    );
}

#[test]
fn duplicate_shred_parse_and_bounds() {
    let seed = [8u8; 32];
    let from = pubkey_of(seed);
    let bytes = signed(dup_shred_data(511, from, NOW, 555, 3, 1, b"chunk"), seed);
    let value = parse_any_crds_value(&bytes).unwrap();
    verify_any_crds_value_signature(&bytes, &value).unwrap();
    assert_eq!(value.data.label(), CrdsLabel::DuplicateShred(511, from));
    let AnyCrdsData::Remaining(RemainingCrdsData::DuplicateShred { value: ds, .. }) = &value.data
    else {
        panic!("duplicate shred expected");
    };
    assert_eq!(ds.chunk, b"chunk");
    assert_eq!(ds.shred_type, 90);

    assert!(matches!(
        parse_any_crds_value(&signed(
            dup_shred_data(512, from, NOW, 555, 3, 1, b"x"),
            seed
        )),
        Err(GossipCrdsError::IndexOutOfRange {
            discriminant: 9,
            index: 512,
            limit: 512
        })
    ));
    // chunk_index >= num_chunks, and num_chunks == 0.
    assert!(matches!(
        parse_any_crds_value(&signed(dup_shred_data(0, from, NOW, 555, 3, 3, b"x"), seed)),
        Err(GossipCrdsError::Sanitize(_))
    ));
    assert!(matches!(
        parse_any_crds_value(&signed(dup_shred_data(0, from, NOW, 555, 0, 0, b"x"), seed)),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // Bad shred-type byte.
    let mut data = dup_shred_data(0, from, NOW, 555, 3, 1, b"x");
    // disc(4)+index(2)+from(32)+wc(8)+slot(8)+unused(4) = 58
    data[58] = 42;
    assert!(matches!(
        parse_any_crds_value(&signed(data, seed)),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // Slot at bound (labelled local bound).
    assert!(matches!(
        parse_any_crds_value(&signed(
            dup_shred_data(0, from, NOW, CRDS_MAX_WALLCLOCK_FOR_TEST, 3, 1, b"x"),
            seed
        )),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // Huge chunk length rejects before allocation.
    let mut data = dup_shred_data(0, from, NOW, 555, 3, 1, b"x");
    let len_pos = data.len() - 9;
    data[len_pos..len_pos + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        parse_any_crds_value(&signed(data, seed)),
        Err(GossipCrdsError::Truncated { .. })
    ));
}

#[test]
fn duplicate_shred_assembly() {
    let from = [1u8; 32];
    let chunk = |idx: u8, bytes: &[u8]| DuplicateShredValue {
        from,
        wallclock: NOW,
        slot: 555,
        unused: 0,
        shred_type: 90,
        num_chunks: 3,
        chunk_index: idx,
        chunk: bytes.to_vec(),
    };
    let mut asm = DuplicateShredAssembler::new(3, 16);
    assert_eq!(
        asm.add(&chunk(1, b"BB")),
        ChunkOutcome::Stored { have: 1, need: 3 }
    );
    assert_eq!(asm.add(&chunk(1, b"BB")), ChunkOutcome::Duplicate);
    assert_eq!(
        asm.add(&chunk(0, b"AA")),
        ChunkOutcome::Stored { have: 2, need: 3 }
    );
    assert_eq!(
        asm.add(&chunk(2, b"CC")),
        ChunkOutcome::Complete(b"AABBCC".to_vec())
    );
    assert_eq!(asm.pending_len(), 0);

    // Conflict drops the entry.
    assert_eq!(
        asm.add(&chunk(0, b"AA")),
        ChunkOutcome::Stored { have: 1, need: 3 }
    );
    assert_eq!(asm.add(&chunk(0, b"ZZ")), ChunkOutcome::Conflict);
    assert_eq!(asm.pending_len(), 0);

    // Inconsistent num_chunks conflicts.
    let mut other = chunk(0, b"AA");
    assert_eq!(asm.add(&other), ChunkOutcome::Stored { have: 1, need: 3 });
    other.num_chunks = 2;
    other.chunk_index = 1;
    assert_eq!(asm.add(&other), ChunkOutcome::Conflict);

    // Handler-policy chunk cap and pending cap.
    let mut many = chunk(0, b"AA");
    many.num_chunks = 4;
    assert_eq!(asm.add(&many), ChunkOutcome::RejectedTooManyChunks);
    let mut small = DuplicateShredAssembler::new(3, 1);
    assert_eq!(
        small.add(&chunk(0, b"AA")),
        ChunkOutcome::Stored { have: 1, need: 3 }
    );
    let mut second = chunk(0, b"AA");
    second.slot = 556;
    assert_eq!(small.add(&second), ChunkOutcome::RejectedPendingCap);
}

#[test]
fn restart_variants_parse_and_expand() {
    let seed = [9u8; 32];
    let from = pubkey_of(seed);
    // Runs [1,4,1]: selected offsets 0 and 5; last voted 53.
    let bytes = signed(restart_last_rle_data(from, NOW, &[1, 4, 1], 53), seed);
    let value = parse_any_crds_value(&bytes).unwrap();
    verify_any_crds_value_signature(&bytes, &value).unwrap();
    assert_eq!(
        value.data.label(),
        CrdsLabel::RestartLastVotedForkSlots(from)
    );
    let AnyCrdsData::Remaining(RemainingCrdsData::RestartLastVotedForkSlots(v)) = &value.data
    else {
        panic!("restart last voted expected");
    };
    assert_eq!(v.to_slots(0), [48, 53]);
    assert_eq!(v.to_slots(49), [53]);

    // Raw offsets: bits 0 and 5.
    let mut data = Vec::new();
    data.extend_from_slice(&12u32.to_le_bytes());
    data.extend_from_slice(&from);
    data.extend_from_slice(&NOW.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend(bitvec_u8_bytes(&[0b0010_0001], 8));
    data.extend_from_slice(&53u64.to_le_bytes());
    data.extend_from_slice(&[7u8; 32]);
    data.extend_from_slice(&42u16.to_le_bytes());
    let value = parse_any_crds_value(&signed(data, seed)).unwrap();
    let AnyCrdsData::Remaining(RemainingCrdsData::RestartLastVotedForkSlots(v)) = &value.data
    else {
        panic!("restart last voted expected");
    };
    assert_eq!(v.to_slots(0), [48, 53]);

    // Underflow offsets denote no slot.
    let bytes = signed(restart_last_rle_data(from, NOW, &[1, 4, 1], 3), seed);
    let value = parse_any_crds_value(&bytes).unwrap();
    let AnyCrdsData::Remaining(RemainingCrdsData::RestartLastVotedForkSlots(v)) = &value.data
    else {
        panic!("restart last voted expected");
    };
    assert_eq!(v.to_slots(0), [3]);

    // Heaviest fork fixed payload.
    let bytes = signed(restart_heaviest_data(from, NOW), seed);
    assert_eq!(bytes.len(), 64 + 4 + 90);
    let value = parse_any_crds_value(&bytes).unwrap();
    verify_any_crds_value_signature(&bytes, &value).unwrap();
    assert_eq!(value.data.label(), CrdsLabel::RestartHeaviestFork(from));
}

#[test]
fn restart_bounds_reject() {
    let seed = [10u8; 32];
    let from = pubkey_of(seed);
    // Non-canonical varint run (0x80 0x00).
    let mut data = Vec::new();
    data.extend_from_slice(&12u32.to_le_bytes());
    data.extend_from_slice(&from);
    data.extend_from_slice(&NOW.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&1u64.to_le_bytes());
    data.extend_from_slice(&[0x80, 0x00]);
    data.extend_from_slice(&53u64.to_le_bytes());
    data.extend_from_slice(&[7u8; 32]);
    data.extend_from_slice(&42u16.to_le_bytes());
    assert_eq!(
        parse_any_crds_value(&signed(data, seed)),
        Err(GossipCrdsError::NonCanonicalVarint)
    );
    // Unknown SlotsOffsets discriminant.
    let mut data = restart_last_rle_data(from, NOW, &[1], 53);
    // disc(4)+from(32)+wc(8) = 44
    data[44..48].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(
        parse_any_crds_value(&signed(data, seed)),
        Err(GossipCrdsError::InvalidEnumDiscriminant {
            what: "SlotsOffsets",
            got: 2
        })
    );
    // Huge RLE count.
    let mut data = Vec::new();
    data.extend_from_slice(&12u32.to_le_bytes());
    data.extend_from_slice(&from);
    data.extend_from_slice(&NOW.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        parse_any_crds_value(&signed(data, seed)),
        Err(GossipCrdsError::Truncated { .. })
    ));
    // Wallclock bound on heaviest fork.
    assert!(matches!(
        parse_any_crds_value(&signed(
            restart_heaviest_data(from, CRDS_MAX_WALLCLOCK_FOR_TEST),
            seed
        )),
        Err(GossipCrdsError::Sanitize(_))
    ));
}

#[test]
fn subset_variants_delegate_and_label() {
    let seed = [11u8; 32];
    let from = pubkey_of(seed);
    let bytes = signed(contact_info_data(from, NOW, 123), seed);
    let value = parse_any_crds_value(&bytes).unwrap();
    verify_any_crds_value_signature(&bytes, &value).unwrap();
    assert!(matches!(value.data, AnyCrdsData::Subset(_)));
    assert_eq!(value.data.label(), CrdsLabel::ContactInfo(from));
    assert_eq!(value.data.outset(), Some(123));

    let bytes = signed(node_instance_data(from, NOW, 999, 555), seed);
    let value = parse_any_crds_value(&bytes).unwrap();
    assert_eq!(value.data.label(), CrdsLabel::NodeInstance(from));
    assert_eq!(value.data.node_instance(), Some((999, 555)));

    // Tampered signature fails verification, not parsing.
    let mut bytes = signed(version_data(from, NOW, 1), seed);
    bytes[0] ^= 1;
    let value = parse_any_crds_value(&bytes).unwrap();
    assert_eq!(
        verify_any_crds_value_signature(&bytes, &value),
        Err(GossipCrdsError::SignatureInvalid)
    );
    // Bytes that do not match the parsed value reject.
    let other = signed(version_data(from, NOW, 2), seed);
    assert!(verify_any_crds_value_signature(&other, &value).is_err());
    // canonical_net subset parser still rejects remaining
    // variants itself (this module is additive).
    let bytes = signed(version_data(from, NOW, 1), seed);
    assert!(canonical_net::parse_crds_value(&bytes).is_err());
    let _ = net_runtime::MAX_UDP_DATAGRAM_BYTES;
}

// ---------- pull filter ----------

fn filter_bytes(
    keys: &[u64],
    blocks: &[u64],
    bit_len: u64,
    num_bits_set: u64,
    mask: u64,
    mask_bits: u32,
) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&(keys.len() as u64).to_le_bytes());
    for k in keys {
        d.extend_from_slice(&k.to_le_bytes());
    }
    d.push(1);
    d.extend_from_slice(&(blocks.len() as u64).to_le_bytes());
    for b in blocks {
        d.extend_from_slice(&b.to_le_bytes());
    }
    d.extend_from_slice(&bit_len.to_le_bytes());
    d.extend_from_slice(&num_bits_set.to_le_bytes());
    d.extend_from_slice(&mask.to_le_bytes());
    d.extend_from_slice(&mask_bits.to_le_bytes());
    d
}

/// Builds a filter containing `hashes`, covering the partition
/// selected by the top `mask_bits` bits of `seed_top`.
fn bloom_filter_for(
    hashes: &[[u8; 32]],
    keys: &[u64],
    bit_len: u64,
    seed_top: u64,
    mask_bits: u32,
) -> Vec<u8> {
    let nblocks = bit_len.div_ceil(64) as usize;
    let mut blocks = vec![0u64; nblocks];
    for hash in hashes {
        for key in keys {
            let pos = bloom_position(*key, hash, bit_len);
            blocks[(pos / 64) as usize] |= 1u64 << (pos % 64);
        }
    }
    let num_bits_set: u64 = blocks.iter().map(|b| u64::from(b.count_ones())).sum();
    let mask = if mask_bits == 0 {
        !0u64
    } else {
        (seed_top << (64 - mask_bits)) | ((!0u64) >> mask_bits)
    };
    filter_bytes(keys, &blocks, bit_len, num_bits_set, mask, mask_bits)
}

#[test]
fn bloom_position_matches_independent_fnv() {
    // Independent recomputation of the pinned formula.
    let hash = [0xabu8; 32];
    let key = 0x1234_5678_9abc_def0u64;
    let mut state = key;
    for byte in hash {
        state = (state ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    assert_eq!(bloom_position(key, &hash, 256), state % 256);
    assert_eq!(bloom_position(key, &hash, 0), 0);
    assert_eq!(hash_as_u64(&hash), 0xabab_abab_abab_abab);
}

#[test]
fn filter_partition_bloom_and_suppresses() {
    let known = [0x11u8; 32];
    let unknown = [0x22u8; 32];
    // mask_bits=2, partition = top bits 01.
    let mut in_partition = [0u8; 32];
    in_partition[7] = 0x40; // hash_as_u64 top byte 0x40 => top bits 01
    let mut known_in = known;
    known_in[7] = 0x40;
    let bytes = bloom_filter_for(&[known_in], &[1, 2, 3], 256, 1, 2);
    let (filter, consumed) = parse_crds_filter_prefix(&bytes).unwrap();
    assert_eq!(consumed, bytes.len());
    assert!(filter.partition_matches(&in_partition));
    assert!(!filter.partition_matches(&unknown));
    assert!(filter.bloom_contains(&known_in));
    assert!(filter.suppresses(&known_in));
    // In-partition but not Bloom-present: not suppressed.
    assert!(!filter.suppresses(&in_partition));
    // Bloom-present shape but out of partition: never
    // suppressed (selection partitions first).
    let mut known_out = known_in;
    known_out[7] = 0x80;
    assert!(!filter.partition_matches(&known_out));
    assert!(!filter.suppresses(&known_out));
    // mask_bits=0 covers everything.
    let bytes = bloom_filter_for(&[known], &[7], 128, 0, 0);
    let (filter, _) = parse_crds_filter_prefix(&bytes).unwrap();
    assert!(filter.partition_matches(&unknown));
    assert!(filter.suppresses(&known));
}

#[test]
fn filter_parse_bounds_reject() {
    // Empty keys (local bound; canonical contains would be
    // vacuously true).
    assert!(matches!(
        parse_crds_filter_prefix(&filter_bytes(&[], &[1], 64, 1, !0, 0)),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
    // Too many keys.
    let keys: Vec<u64> = (0..33).collect();
    assert!(matches!(
        parse_crds_filter_prefix(&filter_bytes(&keys, &[1], 64, 1, !0, 0)),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
    // Empty bits (canonical Bloom sanitize).
    assert!(matches!(
        parse_crds_filter_prefix(&filter_bytes(&[1], &[0], 0, 0, !0, 0)),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // mask_bits above 64.
    assert!(matches!(
        parse_crds_filter_prefix(&filter_bytes(&[1], &[1], 64, 1, !0, 65)),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
    // num_bits_set mismatch.
    assert!(matches!(
        parse_crds_filter_prefix(&filter_bytes(&[1], &[0b101], 64, 3, !0, 0)),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
    // Padding bits above bit_len set.
    assert!(matches!(
        parse_crds_filter_prefix(&filter_bytes(&[1], &[0b1_0000], 4, 1, !0, 0)),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
    // Huge key count.
    let mut d = Vec::new();
    d.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        parse_crds_filter_prefix(&d),
        Err(GossipCrdsError::Truncated { .. })
    ));
    // Huge block count.
    let mut d = Vec::new();
    d.extend_from_slice(&1u64.to_le_bytes());
    d.extend_from_slice(&1u64.to_le_bytes());
    d.push(1);
    d.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        parse_crds_filter_prefix(&d),
        Err(GossipCrdsError::Truncated { .. })
    ));
    // BitVec option tag invalid.
    let mut d = Vec::new();
    d.extend_from_slice(&1u64.to_le_bytes());
    d.extend_from_slice(&1u64.to_le_bytes());
    d.push(3);
    assert_eq!(
        parse_crds_filter_prefix(&d),
        Err(GossipCrdsError::InvalidOptionTag(3))
    );
}

#[test]
fn pull_request_parse_and_caller_rules() {
    let seed = [12u8; 32];
    let from = pubkey_of(seed);
    let known = [0x33u8; 32];
    let mut datagram = Vec::new();
    datagram.extend_from_slice(&0u32.to_le_bytes());
    datagram.extend(bloom_filter_for(&[known], &[1, 2], 128, 0, 0));
    let caller_bytes = signed(contact_info_data(from, NOW, 1), seed);
    datagram.extend(&caller_bytes);
    let request = parse_pull_request(&datagram).unwrap();
    assert_eq!(request.caller.data.pubkey(), from);
    verify_any_crds_value_signature(&caller_bytes, &request.caller).unwrap();
    assert!(request.filter.suppresses(&known));

    // Wrong message kind.
    let mut bad = datagram.clone();
    bad[0] = 2;
    assert_eq!(
        parse_pull_request(&bad),
        Err(GossipCrdsError::WrongMessageKind {
            expected: 0,
            got: 2
        })
    );
    // Caller not contact info.
    let mut bad = Vec::new();
    bad.extend_from_slice(&0u32.to_le_bytes());
    bad.extend(bloom_filter_for(&[known], &[1], 128, 0, 0));
    bad.extend(signed(node_instance_data(from, NOW, 1, 2), seed));
    assert_eq!(
        parse_pull_request(&bad),
        Err(GossipCrdsError::CallerNotContactInfo(8))
    );
    // Trailing bytes after caller.
    let mut bad = datagram.clone();
    bad.push(0);
    assert!(matches!(
        parse_pull_request(&bad),
        Err(GossipCrdsError::TrailingBytes(1))
    ));
    // Oversized datagram.
    let big = vec![0u8; 1_233];
    assert_eq!(
        parse_pull_request(&big),
        Err(GossipCrdsError::OversizedDatagram(1_233))
    );
}

#[test]
fn pull_freshness_and_selection() {
    // Window [now-15000, now+15000): low inclusive, high not.
    assert!(pull_caller_fresh(NOW - 15_000, NOW, PULL_CRDS_TIMEOUT_MS));
    assert!(!pull_caller_fresh(NOW - 15_001, NOW, PULL_CRDS_TIMEOUT_MS));
    assert!(pull_caller_fresh(NOW + 14_999, NOW, PULL_CRDS_TIMEOUT_MS));
    assert!(!pull_caller_fresh(NOW + 15_000, NOW, PULL_CRDS_TIMEOUT_MS));
    // Saturating at zero.
    assert!(pull_caller_fresh(0, 100, PULL_CRDS_TIMEOUT_MS));

    let known = [0x44u8; 32];
    let fresh = [0x55u8; 32];
    let bytes = bloom_filter_for(&[known], &[1, 2], 256, 0, 0);
    let (filter, _) = parse_crds_filter_prefix(&bytes).unwrap();
    // Known hash: not selected. Unknown, not too new: selected.
    assert!(!pull_response_selected(&filter, &known, NOW, NOW, 0, PULL_CRDS_TIMEOUT_MS).unwrap());
    assert!(pull_response_selected(&filter, &fresh, NOW, NOW, 0, PULL_CRDS_TIMEOUT_MS).unwrap());
    // Too new beyond caller + jitter: not selected.
    assert!(
        !pull_response_selected(&filter, &fresh, NOW + 1_000, NOW, 999, PULL_CRDS_TIMEOUT_MS)
            .unwrap()
    );
    assert!(
        pull_response_selected(
            &filter,
            &fresh,
            NOW + 1_000,
            NOW,
            1_000,
            PULL_CRDS_TIMEOUT_MS
        )
        .unwrap()
    );
    // Jitter at timeout/4 rejects.
    assert!(matches!(
        pull_response_selected(&filter, &fresh, NOW, NOW, 3_750, PULL_CRDS_TIMEOUT_MS),
        Err(GossipCrdsError::BoundExceeded(_))
    ));
}

// ---------- prune ----------

fn prune_datagram(
    seed: [u8; 32],
    prunes: &[[u8; 32]],
    destination: [u8; 32],
    wallclock: u64,
    with_prefix: bool,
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
    let (signature, _) = sign_message(&seed, &prune_signable_bytes(&unsigned, with_prefix));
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

#[test]
fn prune_parse_both_signature_forms() {
    let seed = [13u8; 32];
    let own = [0x99u8; 32];
    let origins = [[1u8; 32], [2u8; 32]];
    for with_prefix in [false, true] {
        let datagram = prune_datagram(seed, &origins, own, NOW, with_prefix);
        // 180 + 32 * count framing.
        assert_eq!(datagram.len(), 180 + 64);
        let prune = parse_prune_message(&datagram).unwrap();
        assert!(verify_prune_signature(&prune));
        assert_eq!(prune.prunes, origins);
        let mut state = PruneState::new(own);
        assert_eq!(
            state.apply(&prune, NOW),
            PruneApplyOutcome::Applied {
                origins_recorded: 2
            }
        );
        assert!(state.is_suppressed(&prune.pubkey, &[1u8; 32], NOW));
        assert!(!state.should_push(&prune.pubkey, &[1u8; 32], false, NOW));
        // Force-push exception for the peer's own NodeInstance.
        assert!(state.should_push(&prune.pubkey, &prune.pubkey, true, NOW));
        // Suppression expires after wallclock + 500.
        assert!(state.is_suppressed(&prune.pubkey, &[1u8; 32], NOW + 500));
        assert!(!state.is_suppressed(&prune.pubkey, &[1u8; 32], NOW + 501));
        assert_eq!(state.purge_expired(NOW + 501), 2);
        assert!(state.is_empty());
    }
    // Tampered origin breaks the signature.
    let mut datagram = prune_datagram(seed, &origins, own, NOW, false);
    datagram[80] ^= 1;
    let prune = parse_prune_message(&datagram).unwrap();
    assert!(!verify_prune_signature(&prune));
    let mut state = PruneState::new(own);
    assert_eq!(
        state.apply(&prune, NOW),
        PruneApplyOutcome::SignatureInvalid
    );
}

#[test]
fn prune_semantics_boundaries_and_quotas() {
    let seed = [14u8; 32];
    let own = [0x99u8; 32];
    let origins = [[1u8; 32]];
    // Expiry boundary: now == wallclock + 500 still applies.
    let prune = parse_prune_message(&prune_datagram(seed, &origins, own, NOW, false)).unwrap();
    let mut state = PruneState::new(own);
    assert!(matches!(
        state.apply(&prune, NOW + 500),
        PruneApplyOutcome::Applied { .. }
    ));
    let mut state = PruneState::new(own);
    assert_eq!(state.apply(&prune, NOW + 501), PruneApplyOutcome::Expired);
    // Future bound (local): +500 ok, +501 rejected.
    let future =
        parse_prune_message(&prune_datagram(seed, &origins, own, NOW + 500, false)).unwrap();
    let mut state = PruneState::new(own);
    assert!(matches!(
        state.apply(&future, NOW),
        PruneApplyOutcome::Applied { .. }
    ));
    let future =
        parse_prune_message(&prune_datagram(seed, &origins, own, NOW + 501, false)).unwrap();
    let mut state = PruneState::new(own);
    assert_eq!(state.apply(&future, NOW), PruneApplyOutcome::FutureDated);
    // Wrong destination.
    let wrong =
        parse_prune_message(&prune_datagram(seed, &origins, [0x88u8; 32], NOW, false)).unwrap();
    let mut state = PruneState::new(own);
    assert_eq!(
        state.apply(&wrong, NOW),
        PruneApplyOutcome::WrongDestination
    );
    // Own origin never suppressed; duplicates collapse.
    let mixed = parse_prune_message(&prune_datagram(
        seed,
        &[own, [1u8; 32], [1u8; 32]],
        own,
        NOW,
        false,
    ))
    .unwrap();
    let mut state = PruneState::new(own);
    assert_eq!(
        state.apply(&mixed, NOW),
        PruneApplyOutcome::Applied {
            origins_recorded: 1
        }
    );
    assert!(!state.is_suppressed(&mixed.pubkey, &own, NOW));
    // Per-peer origin quota is atomic.
    let many: Vec<[u8; 32]> = (0..5u8).map(|i| [i; 32]).collect();
    let prune = parse_prune_message(&prune_datagram(seed, &many, own, NOW, false)).unwrap();
    let mut state = PruneState::with_limits(own, PRUNE_TIMEOUT_MS, 4, 16);
    assert_eq!(state.apply(&prune, NOW), PruneApplyOutcome::QuotaExceeded);
    assert!(state.is_empty());
    // Peer-count quota.
    let mut state = PruneState::with_limits(own, PRUNE_TIMEOUT_MS, 256, 1);
    let first =
        parse_prune_message(&prune_datagram([15u8; 32], &origins, own, NOW, false)).unwrap();
    assert!(matches!(
        state.apply(&first, NOW),
        PruneApplyOutcome::Applied { .. }
    ));
    let second =
        parse_prune_message(&prune_datagram([16u8; 32], &origins, own, NOW, false)).unwrap();
    assert_eq!(state.apply(&second, NOW), PruneApplyOutcome::QuotaExceeded);
}

#[test]
fn prune_parse_rejects() {
    let seed = [17u8; 32];
    let own = [0x99u8; 32];
    // Wrong kind.
    let mut datagram = prune_datagram(seed, &[[1u8; 32]], own, NOW, false);
    datagram[0] = 0;
    assert_eq!(
        parse_prune_message(&datagram),
        Err(GossipCrdsError::WrongMessageKind {
            expected: 3,
            got: 0
        })
    );
    // Outer sender differs from prune pubkey.
    let mut datagram = prune_datagram(seed, &[[1u8; 32]], own, NOW, false);
    datagram[4] ^= 1;
    assert!(matches!(
        parse_prune_message(&datagram),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // Origin count above MAX_PRUNE_DATA_NODES (33) cannot fit
    // one datagram (180 + 33*32 = 1236 > 1232), so the framing
    // ceiling rejects it before the count cap is reached.
    let many: Vec<[u8; 32]> = (0..33u8).map(|i| [i; 32]).collect();
    let datagram = prune_datagram(seed, &many, own, NOW, false);
    assert_eq!(
        parse_prune_message(&datagram),
        Err(GossipCrdsError::OversizedDatagram(1_236))
    );
    // A count field of 33 inside a legal-size datagram hits
    // the count cap itself.
    let mut datagram = prune_datagram(seed, &[[1u8; 32]], own, NOW, false);
    datagram[68..76].copy_from_slice(&33u64.to_le_bytes());
    datagram.resize(1_200, 0);
    assert!(matches!(
        parse_prune_message(&datagram),
        Err(GossipCrdsError::Sanitize(_))
    ));
    // Huge count.
    let mut datagram = prune_datagram(seed, &[[1u8; 32]], own, NOW, false);
    datagram[68..76].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        parse_prune_message(&datagram),
        Err(GossipCrdsError::Truncated { .. })
    ));
    // Trailing byte.
    let mut datagram = prune_datagram(seed, &[[1u8; 32]], own, NOW, false);
    datagram.push(0);
    assert!(matches!(
        parse_prune_message(&datagram),
        Err(GossipCrdsError::TrailingBytes(1))
    ));
    // Wallclock bound.
    let datagram = prune_datagram(seed, &[[1u8; 32]], own, CRDS_MAX_WALLCLOCK_FOR_TEST, false);
    assert!(matches!(
        parse_prune_message(&datagram),
        Err(GossipCrdsError::Sanitize(_))
    ));
}

// ---------- merge rules ----------

fn candidate(
    label: CrdsLabel,
    wallclock: u64,
    hash_byte: u8,
    outset: Option<u64>,
    node_instance: Option<(u64, u64)>,
) -> MergeCandidate {
    MergeCandidate {
        label,
        wallclock,
        identity_hash: [hash_byte; 32],
        outset,
        node_instance,
    }
}

#[test]
fn overrides_wallclock_and_hash_tiebreak() {
    let label = CrdsLabel::Version([1u8; 32]);
    let old = candidate(label, 100, 0x10, None, None);
    assert!(overrides(
        &candidate(label, 101, 0x01, None, None),
        &old,
        MergeProfile::Agave22
    ));
    assert!(!overrides(
        &candidate(label, 99, 0xff, None, None),
        &old,
        MergeProfile::Agave22
    ));
    // Equal wallclock: larger identity hash wins, both ways.
    assert!(overrides(
        &candidate(label, 100, 0x20, None, None),
        &old,
        MergeProfile::Agave22
    ));
    assert!(!overrides(
        &candidate(label, 100, 0x05, None, None),
        &old,
        MergeProfile::Agave22
    ));
    // Equal hash: duplicate, never overrides.
    assert!(!overrides(&old, &old, MergeProfile::Agave22));
    // Label mismatch: fail-closed false, no panic.
    assert!(!overrides(
        &candidate(CrdsLabel::Version([2u8; 32]), 200, 0xff, None, None),
        &old,
        MergeProfile::Agave22
    ));
    assert!(!overrides(
        &candidate(CrdsLabel::EpochSlots(1, [1u8; 32]), 200, 0xff, None, None),
        &candidate(CrdsLabel::EpochSlots(2, [1u8; 32]), 100, 0x01, None, None),
        MergeProfile::Agave22
    ));
}

#[test]
fn overrides_contact_info_outset() {
    let label = CrdsLabel::ContactInfo([1u8; 32]);
    let old = candidate(label, 200, 0xff, Some(1000), None);
    // Newer outset wins despite older wallclock and hash.
    assert!(overrides(
        &candidate(label, 100, 0x01, Some(1001), None),
        &old,
        MergeProfile::Agave31
    ));
    // Older outset loses despite newer wallclock.
    assert!(!overrides(
        &candidate(label, 300, 0xff, Some(999), None),
        &old,
        MergeProfile::Agave31
    ));
    // Equal outset: wallclock decides inside the tuple.
    assert!(overrides(
        &candidate(label, 201, 0x01, Some(1000), None),
        &old,
        MergeProfile::Agave31
    ));
    // Equal tuple: hash tie-break.
    let old2 = candidate(label, 200, 0x10, Some(1000), None);
    assert!(overrides(
        &candidate(label, 200, 0x20, Some(1000), None),
        &old2,
        MergeProfile::Agave31
    ));
}

#[test]
fn overrides_node_instance_profiles() {
    let label = CrdsLabel::NodeInstance([1u8; 32]);
    let old = candidate(label, 200, 0xff, None, Some((1000, 7)));
    // 2.2 profile: newer timestamp wins regardless of wallclock.
    assert!(overrides(
        &candidate(label, 100, 0x01, None, Some((1001, 9))),
        &old,
        MergeProfile::Agave22
    ));
    // 3.1 profile: no special case, wallclock decides.
    assert!(!overrides(
        &candidate(label, 100, 0x01, None, Some((1001, 9))),
        &old,
        MergeProfile::Agave31
    ));
    // Equal timestamp: larger token wins (2.2).
    assert!(overrides(
        &candidate(label, 100, 0x01, None, Some((1000, 8))),
        &old,
        MergeProfile::Agave22
    ));
    assert!(!overrides(
        &candidate(label, 300, 0xff, None, Some((1000, 6))),
        &old,
        MergeProfile::Agave22
    ));
    // Equal token: fall through to wallclock.
    assert!(overrides(
        &candidate(label, 201, 0x01, None, Some((500, 7))),
        &old,
        MergeProfile::Agave22
    ));
}

// ---------- table model ----------

#[test]
fn table_insert_replace_duplicate_outdated() {
    let seed = [20u8; 32];
    let from = pubkey_of(seed);
    let peer = [0xaa_u8; 32];
    let mut table = CrdsTableModel::new(TableConfig::default());
    let v1 = signed(version_data(from, NOW, 1), seed);
    assert_eq!(
        table.admit(Some(peer), &v1, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table.admit(Some(peer), &v1, NOW).unwrap(),
        AdmissionOutcome::Duplicate
    );
    let v2 = signed(version_data(from, NOW + 1, 2), seed);
    assert_eq!(
        table.admit(Some(peer), &v2, NOW + 1).unwrap(),
        AdmissionOutcome::Replaced
    );
    // Older value loses and its hash is retained.
    let v0 = signed(version_data(from, NOW - 1, 3), seed);
    assert_eq!(
        table.admit(Some(peer), &v0, NOW + 1).unwrap(),
        AdmissionOutcome::Outdated
    );
    let v0_hash = parse_any_crds_value(&v0).unwrap().identity_hash;
    let v1_hash = parse_any_crds_value(&v1).unwrap().identity_hash;
    let retained = table.retained_failed_hashes(NOW + 1);
    assert!(retained.contains(&v0_hash));
    assert!(retained.contains(&v1_hash)); // displaced by v2
    // Retention expires after 20 s.
    assert!(table.retained_failed_hashes(NOW + 20_002).is_empty());
    assert_eq!(table.len(), 1);
    assert_eq!(
        table.stats(),
        TableStats {
            inserted: 1,
            replaced: 1,
            duplicate: 1,
            outdated: 1,
            rejected: 0
        }
    );
    // Different indexed labels coexist for one owner.
    let e1 = signed(
        epoch_slots_data(1, from, vec![uncompressed_entry(10, 1, &[1], 8)], NOW),
        seed,
    );
    let e2 = signed(
        epoch_slots_data(2, from, vec![uncompressed_entry(10, 1, &[1], 8)], NOW),
        seed,
    );
    assert_eq!(
        table.admit(Some(peer), &e1, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table.admit(Some(peer), &e2, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(table.entries_for_owner(&from), 3);
}

#[test]
fn table_equal_wallclock_hash_winner_is_order_independent() {
    let seed = [21u8; 32];
    let from = pubkey_of(seed);
    let a = signed(version_data(from, NOW, 111), seed);
    let b = signed(version_data(from, NOW, 222), seed);
    let ha = parse_any_crds_value(&a).unwrap().identity_hash;
    let hb = parse_any_crds_value(&b).unwrap().identity_hash;
    assert_ne!(ha, hb);
    let winner = ha.max(hb);
    for order in [[&a, &b], [&b, &a]] {
        let mut table = CrdsTableModel::new(TableConfig::default());
        table.admit(None, order[0], NOW).unwrap();
        table.admit(None, order[1], NOW).unwrap();
        let entry = table.get(&CrdsLabel::Version(from)).unwrap();
        assert_eq!(entry.candidate.identity_hash, winner);
    }
}

#[test]
fn table_contact_info_outset_and_node_instance_profiles() {
    let seed = [22u8; 32];
    let from = pubkey_of(seed);
    let mut table = CrdsTableModel::new(TableConfig::default());
    let old = signed(contact_info_data(from, NOW, 1000), seed);
    let new_start = signed(contact_info_data(from, NOW - 5_000, 1001), seed);
    assert_eq!(
        table.admit(None, &old, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    assert_eq!(
        table.admit(None, &new_start, NOW).unwrap(),
        AdmissionOutcome::Replaced
    );

    // NodeInstance: 2.2 profile replaces on timestamp,
    // 3.1 profile keeps the higher-wallclock entry.
    let ni_old = signed(node_instance_data(from, NOW, 1000, 7), seed);
    let ni_new = signed(node_instance_data(from, NOW - 5_000, 1001, 9), seed);
    let mut table22 = CrdsTableModel::new(TableConfig::default());
    table22.admit(None, &ni_old, NOW).unwrap();
    assert_eq!(
        table22.admit(None, &ni_new, NOW).unwrap(),
        AdmissionOutcome::Replaced
    );
    let config31 = TableConfig {
        profile: MergeProfile::Agave31,
        ..TableConfig::default()
    };
    let mut table31 = CrdsTableModel::new(config31);
    table31.admit(None, &ni_old, NOW).unwrap();
    assert_eq!(
        table31.admit(None, &ni_new, NOW).unwrap(),
        AdmissionOutcome::Outdated
    );
}

#[test]
fn table_stale_future_signature_oversized() {
    let seed = [23u8; 32];
    let from = pubkey_of(seed);
    let mut table = CrdsTableModel::new(TableConfig::default());
    // Age boundary: exactly max_age passes, one ms more rejects.
    let edge = signed(version_data(from, NOW - 15_000, 1), seed);
    assert_eq!(
        table.admit(None, &edge, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    let stale = signed(legacy_version_data(from, NOW - 15_001, None), seed);
    assert_eq!(
        table.admit(None, &stale, NOW).unwrap(),
        AdmissionOutcome::RejectedStale
    );
    // Future boundary likewise.
    let edge = signed(restart_heaviest_data(from, NOW + 15_000), seed);
    assert_eq!(
        table.admit(None, &edge, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    let future = signed(restart_last_rle_data(from, NOW + 15_001, &[1], 53), seed);
    assert_eq!(
        table.admit(None, &future, NOW).unwrap(),
        AdmissionOutcome::RejectedFuture
    );
    // Bad signature never inserts.
    let mut bad = signed(epoch_slots_data(0, from, vec![], NOW), seed);
    bad[0] ^= 1;
    assert_eq!(
        table.admit(None, &bad, NOW).unwrap(),
        AdmissionOutcome::RejectedSignature
    );
    assert!(table.get(&CrdsLabel::EpochSlots(0, from)).is_none());
    // Vote propagates as an explicit parse error, never inserts.
    let vote = signed(vote_data(0, from), seed);
    assert!(matches!(
        table.admit(None, &vote, NOW),
        Err(GossipCrdsError::UnsupportedCrdsVariant { .. })
    ));
    // Oversized value policy.
    let config = TableConfig {
        max_value_bytes: 100,
        ..TableConfig::default()
    };
    let mut small = CrdsTableModel::new(config);
    let big = signed(version_data(from, NOW, 1), seed);
    assert!(big.len() > 100);
    assert_eq!(
        small.admit(None, &big, NOW).unwrap(),
        AdmissionOutcome::RejectedOversizedValue
    );
    assert_eq!(table.stats().rejected, 3);
}

#[test]
fn table_peer_quotas_and_caps() {
    let peer = [0xbb_u8; 32];
    // Rate cap: 3 attempts per window, then quota; window
    // reset restores admission.
    let config = TableConfig {
        max_values_per_peer_window: 3,
        peer_window_ms: 1_000,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    let seed = [24u8; 32];
    let from = pubkey_of(seed);
    for i in 0..3u64 {
        let v = signed(version_data(from, NOW + i, i as u32), seed);
        table.admit(Some(peer), &v, NOW + i).unwrap();
    }
    let v = signed(version_data(from, NOW + 3, 3), seed);
    assert!(matches!(
        table.admit(Some(peer), &v, NOW + 3).unwrap(),
        AdmissionOutcome::RejectedQuota(_)
    ));
    // A different peer is unaffected.
    assert_eq!(
        table.admit(Some([0xcc_u8; 32]), &v, NOW + 3).unwrap(),
        AdmissionOutcome::Replaced
    );
    // After the window, the first peer may admit again.
    let v = signed(version_data(from, NOW + 1_001, 4), seed);
    assert_eq!(
        table.admit(Some(peer), &v, NOW + 1_001).unwrap(),
        AdmissionOutcome::Replaced
    );

    // Distinct-owner cap: one peer introducing many owners.
    let config = TableConfig {
        max_distinct_owners_per_peer_window: 2,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    for s in [25u8, 26] {
        let seed = [s; 32];
        let v = signed(version_data(pubkey_of(seed), NOW, 1), seed);
        assert_eq!(
            table.admit(Some(peer), &v, NOW).unwrap(),
            AdmissionOutcome::Inserted
        );
    }
    let seed = [27u8; 32];
    let v = signed(version_data(pubkey_of(seed), NOW, 1), seed);
    assert!(matches!(
        table.admit(Some(peer), &v, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota(_)
    ));
    // Locally originated values skip peer quotas.
    assert_eq!(
        table.admit(None, &v, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );

    // Per-owner and total caps reject new labels only;
    // replacement of an existing label still works at cap.
    let config = TableConfig {
        max_entries: 1,
        max_entries_per_owner: 1,
        ..TableConfig::default()
    };
    let mut table = CrdsTableModel::new(config);
    let seed = [28u8; 32];
    let from = pubkey_of(seed);
    let v1 = signed(version_data(from, NOW, 1), seed);
    assert_eq!(
        table.admit(None, &v1, NOW).unwrap(),
        AdmissionOutcome::Inserted
    );
    let other_label = signed(legacy_version_data(from, NOW, None), seed);
    assert!(matches!(
        table.admit(None, &other_label, NOW).unwrap(),
        AdmissionOutcome::RejectedQuota(_)
    ));
    let v2 = signed(version_data(from, NOW + 1, 2), seed);
    assert_eq!(
        table.admit(None, &v2, NOW + 1).unwrap(),
        AdmissionOutcome::Replaced
    );
}

#[test]
fn table_purge_stale_entries() {
    let seed = [29u8; 32];
    let from = pubkey_of(seed);
    let mut table = CrdsTableModel::new(TableConfig::default());
    let v = signed(version_data(from, NOW, 1), seed);
    table.admit(None, &v, NOW).unwrap();
    assert_eq!(table.purge_stale_entries(NOW + 15_000), 0);
    assert_eq!(table.purge_stale_entries(NOW + 15_001), 1);
    assert!(table.is_empty());
    let hash = parse_any_crds_value(&v).unwrap().identity_hash;
    assert!(table.retained_failed_hashes(NOW + 15_001).contains(&hash));
}

#[test]
fn public_constants_and_accessors() {
    assert!(GOSSIP_CRDS_LABEL.contains("no peer contacted"));
    assert_eq!(MAX_CRDS_OBJECT_SIZE, 928);
    assert_eq!(RESTART_OFFSETS_MAX_BYTES, 824);
    assert_eq!(MAX_LABELS_PER_OWNER, 810);
    let seed = [31u8; 32];
    let from = pubkey_of(seed);
    let header = parse_crds_value_header(&signed(version_data(from, NOW, 1), seed)).unwrap();
    assert_eq!(header.info().name, "Version");
    assert_eq!(header.label().discriminant(), 7);
    assert_eq!(CrdsLabel::EpochSlots(3, from).discriminant(), 5);
    assert_eq!(CrdsLabel::AccountsHashes(from).discriminant(), 4);
    let bits = BitVecU8 {
        blocks: vec![0b1010_0101],
        bit_len: 8,
    };
    assert_eq!(bits.count_set(), 4);
    assert!(bits.get(0) && !bits.get(1) && bits.get(7));
    assert!(!bits.get(8));
}

// ---------- mutation robustness ----------

#[test]
fn mutated_and_truncated_inputs_never_panic() {
    let seed = [30u8; 32];
    let from = pubkey_of(seed);
    let own = [0x99u8; 32];
    let mut pull = Vec::new();
    pull.extend_from_slice(&0u32.to_le_bytes());
    pull.extend(bloom_filter_for(&[[0x33u8; 32]], &[1, 2], 128, 0, 0));
    pull.extend(signed(contact_info_data(from, NOW, 1), seed));
    let corpus: Vec<Vec<u8>> = vec![
        signed(version_data(from, NOW, 1), seed),
        signed(legacy_version_data(from, NOW, Some(3)), seed),
        signed(
            epoch_slots_data(
                3,
                from,
                vec![
                    uncompressed_entry(100, 10, &[0xff, 0xff], 16),
                    flate_entry(200, 5, &[9, 9, 9]),
                ],
                NOW,
            ),
            seed,
        ),
        signed(dup_shred_data(7, from, NOW, 555, 3, 1, b"chunk"), seed),
        signed(restart_last_rle_data(from, NOW, &[1, 4, 1], 53), seed),
        signed(restart_heaviest_data(from, NOW), seed),
        signed(contact_info_data(from, NOW, 1), seed),
        signed(vote_data(0, from), seed),
        pull,
        prune_datagram(seed, &[[1u8; 32], [2u8; 32]], own, NOW, true),
        bloom_filter_for(&[[0x44u8; 32]], &[1, 2, 3], 256, 1, 2),
    ];
    // Every truncation of every corpus item.
    let mut table = CrdsTableModel::new(TableConfig::default());
    let mut prune_state = PruneState::new(own);
    for item in &corpus {
        for len in 0..item.len() {
            let slice = &item[..len];
            let _ = parse_any_crds_value(slice);
            let _ = parse_any_crds_value_prefix(slice);
            let _ = parse_crds_value_header(slice);
            let _ = parse_pull_request(slice);
            let _ = parse_crds_filter_prefix(slice);
            if let Ok(prune) = parse_prune_message(slice) {
                let _ = prune_state.apply(&prune, NOW);
            }
            let _ = table.admit(Some([0xdd_u8; 32]), slice, NOW);
        }
    }
    // Deterministic pseudo-random mutations.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..3_000 {
        let item = &corpus[(next() as usize) % corpus.len()];
        let mut mutated = item.clone();
        let flips = 1 + (next() % 4) as usize;
        for _ in 0..flips {
            let pos = (next() as usize) % mutated.len();
            mutated[pos] ^= (next() % 255 + 1) as u8;
        }
        if round % 7 == 0 && mutated.len() > 1 {
            let keep = 1 + (next() as usize) % mutated.len();
            mutated.truncate(keep);
        }
        let _ = parse_any_crds_value(&mutated);
        let _ = parse_crds_value_header(&mutated);
        let _ = parse_pull_request(&mutated);
        let _ = parse_crds_filter_prefix(&mutated);
        if let Ok(prune) = parse_prune_message(&mutated) {
            let _ = prune_state.apply(&prune, NOW);
            let _ = verify_prune_signature(&prune);
        }
        if let Ok(value) = parse_any_crds_value(&mutated) {
            let _ = verify_any_crds_value_signature(&mutated, &value);
            if let AnyCrdsData::Remaining(RemainingCrdsData::EpochSlots { value: es, .. }) =
                &value.data
            {
                let _ = es.uncompressed_slots();
            }
            if let AnyCrdsData::Remaining(RemainingCrdsData::RestartLastVotedForkSlots(v)) =
                &value.data
            {
                let _ = v.to_slots(0);
            }
        }
        let _ = table.admit(Some([0xdd_u8; 32]), &mutated, NOW);
    }
    // The table stayed within its configured bounds throughout.
    assert!(table.len() <= TableConfig::default().max_entries);
    assert!(prune_state.len() <= 256 * 1_024);
}

#[test]
fn hand_built_header_try_accessors_fail_closed() {
    // Public fields let a caller hand-build a header the parser
    // would reject. try_info/try_label must return None instead
    // of panicking (info/label) or truncating an out-of-range
    // index into a label.
    let owner = [7u8; 32];
    let header = |discriminant: u32, index: Option<u32>| CrdsValueHeader {
        signature: [0u8; 64],
        discriminant,
        index,
        owner,
    };
    // Unknown discriminant.
    assert!(header(999, None).try_info().is_none());
    assert!(header(999, None).try_label().is_none());
    // Indexed variant (Vote) with missing / out-of-range index:
    // 256 would truncate to label index 0 if unchecked.
    assert!(header(1, None).try_label().is_none());
    assert!(header(1, Some(256)).try_label().is_none());
    assert_eq!(
        header(1, Some(31)).try_label(),
        Some(CrdsLabel::Vote(31, owner))
    );
    // Non-indexed variant (Version) with a stray index.
    assert!(header(7, Some(0)).try_label().is_none());
    assert_eq!(header(7, None).try_label(), Some(CrdsLabel::Version(owner)));
    assert_eq!(header(7, None).try_info().unwrap().name, "Version");
}
