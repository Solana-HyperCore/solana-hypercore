//! Track snap10: snapshot root-match / tamper / resume hardening
//! for `snapshot_bootstrap`.
//!
//! Regressions pinned here:
//! * a hash-only first stage followed by a byte-complete final
//!   stage must NOT become SnapshotVerified or advance the
//!   high-water mark (earlier stage bytes were never held);
//! * chunk hashes bind state root, kind/base, account count, and
//!   epoch context, so root/context-tampered manifest copies do
//!   not verify original chunks, and resumed claims against a
//!   root-tampered copy demote to missing;
//! * forged resume counters (inconsistent with any honest export)
//!   are refused on encode, v1 decode, v2 decode even with a
//!   recomputed integrity trailer, and ledger apply (atomically);
//! * resumed claims never carry held-bytes credit across restart;
//! * the combined content+root gate refuses either half failing.

use shc_core::persist::Sha256DomainHasher;
use shc_core::snapshot_bootstrap::{
    BootstrapError, BootstrapMachine, BootstrapManifest, ChunkAccounting, ChunkLedger, ChunkOffer,
    GenesisObservation, GenesisPin, MANIFEST_VERSION, ObservationSource, Phase, ResumeState,
    SnapshotHasher, SnapshotKind, ZERO_HASH, derive_chunk_hash, verify_assembled_content_and_root,
};

const SLOTS_PER_EPOCH: u64 = 100;

fn hash(seed: u8) -> [u8; 32] {
    let mut value = [seed; 32];
    value[0] = seed.wrapping_add(1);
    value
}
fn genesis() -> [u8; 32] {
    hash(0xA1)
}
fn pin() -> GenesisPin {
    GenesisPin {
        genesis_hash: genesis(),
        shred_version: Some(42),
        slots_per_epoch: SLOTS_PER_EPOCH,
    }
}
fn hasher() -> Sha256DomainHasher {
    Sha256DomainHasher
}
fn payload(len: usize, mul: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| ((i * mul + 7) % 251) as u8)
        .collect()
}

fn manifest_over(
    slot: u64,
    kind: SnapshotKind,
    bytes: &[u8],
    chunk_size: u32,
    state_root: [u8; 32],
) -> BootstrapManifest {
    let chunk_count = (bytes.len() as u64).div_ceil(chunk_size as u64) as usize;
    let mut manifest = BootstrapManifest {
        version: MANIFEST_VERSION,
        genesis_hash: genesis(),
        slot,
        epoch: slot / SLOTS_PER_EPOCH,
        slots_per_epoch: SLOTS_PER_EPOCH,
        kind,
        total_len: bytes.len() as u64,
        chunk_size,
        chunk_hashes: (0..chunk_count)
            .map(|i| {
                let mut h = [1; 32];
                h[..8].copy_from_slice(&(i as u64).to_le_bytes());
                h
            })
            .collect(),
        content_hash: [2; 32],
        state_root,
        account_count: 3,
    };
    for index in 0..chunk_count {
        let start = index * chunk_size as usize;
        let end = (start + chunk_size as usize).min(bytes.len());
        manifest.chunk_hashes[index] =
            derive_chunk_hash(&hasher(), &manifest, index as u32, &bytes[start..end]).unwrap();
    }
    manifest.finalize_content_hash(&hasher()).unwrap();
    manifest
}

/// Full@100 (128B, 2 chunks) + incremental@140 (64B, 1 chunk).
fn chain() -> (Vec<BootstrapManifest>, Vec<u8>, Vec<u8>) {
    let payload0 = payload(128, 31);
    let payload1 = payload(64, 17);
    let stage0 = manifest_over(100, SnapshotKind::Full, &payload0, 64, hash(0x51));
    let stage1 = manifest_over(
        140,
        SnapshotKind::Incremental {
            base_slot: stage0.slot,
            base_content_hash: stage0.content_hash,
        },
        &payload1,
        64,
        hash(0x52),
    );
    (vec![stage0, stage1], payload0, payload1)
}

fn machine_at_genesis() -> BootstrapMachine {
    let mut machine = BootstrapMachine::new(pin()).unwrap();
    machine
        .observe_genesis(GenesisObservation {
            genesis_hash: genesis(),
            shred_version: 42,
            observed_head_slot: 150,
            source: ObservationSource::OperatorConfig,
        })
        .unwrap();
    machine
}

fn hash_offer(manifest: &BootstrapManifest, index: u32) -> ChunkOffer {
    ChunkOffer {
        identity: manifest.identity(),
        index,
        observed_len: manifest.expected_chunk_len(index).unwrap(),
        observed_hash: manifest.chunk_hashes[index as usize],
    }
}

#[test]
fn hash_only_first_stage_cannot_be_laundered_by_byte_complete_final() {
    let (chain, _payload0, payload1) = chain();
    let mut machine = machine_at_genesis();
    machine.begin_snapshot(chain.clone()).unwrap();
    // Stage 0: hash-only offers copying manifest hashes (no bytes).
    for index in 0..chain[0].chunk_count() {
        machine.accept_chunk(hash_offer(&chain[0], index)).unwrap();
    }
    // Stage 1: real bytes, content-complete on its own.
    let outcome = machine.accept_chunk_bytes(0, &payload1, &hasher()).unwrap();
    assert!(!outcome.snapshot_verified, "must not verify: {outcome:?}");
    assert!(outcome.snapshot_hash_claimed);
    assert!(matches!(
        machine.phase(),
        Phase::SnapshotHashClaimed { slot: 140, .. }
    ));
    assert_eq!(machine.high_water(), None, "high-water must not advance");
    assert!(machine.begin_replay(140, hash(0x52)).is_err());
    assert!(!machine.is_observer_ready());
}

#[test]
fn bytes_held_for_every_stage_verifies_and_advances_high_water() {
    let (chain, payload0, payload1) = chain();
    let mut machine = machine_at_genesis();
    machine.begin_snapshot(chain.clone()).unwrap();
    for index in 0..chain[0].chunk_count() {
        let start = index as usize * 64;
        machine
            .accept_chunk_bytes(index, &payload0[start..start + 64], &hasher())
            .unwrap();
    }
    let outcome = machine.accept_chunk_bytes(0, &payload1, &hasher()).unwrap();
    assert!(outcome.snapshot_verified);
    assert!(matches!(
        machine.phase(),
        Phase::SnapshotVerified { slot: 140, .. }
    ));
    let mark = machine.high_water().expect("high-water advanced");
    assert_eq!(mark.slot, 140);
    assert_eq!(mark.state_root, hash(0x52));
}

#[test]
fn chunk_hash_binds_root_base_account_and_epoch_context() {
    let bytes = payload(64, 31);
    let manifest = manifest_over(100, SnapshotKind::Full, &bytes, 64, hash(0x51));
    let base = derive_chunk_hash(&hasher(), &manifest, 0, &bytes).unwrap();

    let mut root_tampered = manifest.clone();
    root_tampered.state_root = hash(0x99);
    assert_ne!(
        derive_chunk_hash(&hasher(), &root_tampered, 0, &bytes).unwrap(),
        base,
        "state root must be bound"
    );

    let mut account_tampered = manifest.clone();
    account_tampered.account_count += 1;
    assert_ne!(
        derive_chunk_hash(&hasher(), &account_tampered, 0, &bytes).unwrap(),
        base,
        "account count must be bound"
    );

    let mut kind_tampered = manifest.clone();
    kind_tampered.kind = SnapshotKind::Incremental {
        base_slot: 50,
        base_content_hash: hash(0x77),
    };
    assert_ne!(
        derive_chunk_hash(&hasher(), &kind_tampered, 0, &bytes).unwrap(),
        base,
        "kind/base must be bound"
    );

    let mut epoch_context = manifest.clone();
    epoch_context.slots_per_epoch = 50;
    epoch_context.epoch = 2; // 100 / 50, still internally consistent
    assert_ne!(
        derive_chunk_hash(&hasher(), &epoch_context, 0, &bytes).unwrap(),
        base,
        "epoch context must be bound"
    );
}

#[test]
fn resumed_claim_against_root_tampered_manifest_demotes_to_missing() {
    let bytes = payload(128, 31);
    let manifest = manifest_over(100, SnapshotKind::Full, &bytes, 64, hash(0x51));
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    ledger.accept_bytes(0, &bytes[..64], &hasher()).unwrap();
    let resume = ledger.export_resume();

    // Same identity (genesis/slot/content_hash untouched), root swapped.
    let mut tampered = manifest.clone();
    tampered.state_root = hash(0x99);
    assert_eq!(tampered.identity(), manifest.identity());
    let mut resumed = ChunkLedger::resume(tampered, resume).unwrap();
    assert_eq!(resumed.claimed_count(), 1);
    // Refused even earlier — the tampered root breaks the
    // content-hash derivation, so bytes are never accepted against
    // this manifest at all (previously CorruptChunk per chunk).
    assert!(matches!(
        resumed.accept_bytes(0, &bytes[..64], &hasher()),
        Err(BootstrapError::ContentHashMismatch)
    ));
    assert_eq!(resumed.claimed_count(), 0, "claim demoted");
    assert_eq!(resumed.missing_indices(), vec![0, 1]);
    assert_eq!(resumed.verified_count(), 0);
    assert!(!resumed.is_content_complete());
}

#[test]
fn forged_resume_counters_rejected_atomically() {
    let bytes = payload(128, 31);
    let manifest = manifest_over(100, SnapshotKind::Full, &bytes, 64, hash(0x51));
    let honest = ChunkAccounting {
        offers: 2,
        offered_bytes: 128,
        ..ChunkAccounting::default()
    };
    let forged_variants = [
        // Outcome counter exceeds total offers.
        ChunkAccounting {
            duplicate_offers: 3,
            ..honest
        },
        // Byte counter exceeds what 2 offers could have carried
        // even at the global 1 MiB chunk bound.
        ChunkAccounting {
            offered_bytes: 3 * 1024 * 1024,
            ..honest
        },
        // Corrupt bytes with no corrupt offers.
        ChunkAccounting {
            corrupt_bytes: 64,
            ..honest
        },
        // Reverified more chunks than offers made.
        ChunkAccounting {
            reverified_chunks: 3,
            ..honest
        },
        // Saturating offer count with impossible byte history is
        // caught by the per-outcome bounds below; a bare huge
        // duplicate count must not merge either.
        ChunkAccounting {
            offers: u64::MAX,
            duplicate_offers: u64::MAX,
            duplicate_bytes: u64::MAX,
            offered_bytes: 0,
            ..ChunkAccounting::default()
        },
    ];
    for accounting in forged_variants {
        let forged = ResumeState {
            identity: manifest.identity(),
            claimed_indices: vec![0],
            accounting,
        };
        assert!(forged.encode().is_err(), "encode: {accounting:?}");
        assert!(
            forged.encode_v2(&hasher()).is_err(),
            "encode_v2: {accounting:?}"
        );

        let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
        ledger.accept_bytes(1, &bytes[64..], &hasher()).unwrap();
        let before = ledger.accounting();
        assert!(matches!(
            ledger.apply_resume_claims(forged.clone()),
            Err(BootstrapError::ResumeMismatch(_))
        ));
        assert_eq!(ledger.accounting(), before, "no counter merge on reject");
        assert_eq!(ledger.claimed_count(), 0, "no claim merge on reject");
        assert_eq!(ledger.verified_count(), 1, "verified chunk untouched");
        assert!(ChunkLedger::resume(manifest.clone(), forged).is_err());
    }

    // Zero identity hashes are not a resumable state.
    let zero_identity = ResumeState {
        identity: shc_core::snapshot_bootstrap::ManifestIdentity {
            genesis_hash: ZERO_HASH,
            slot: 100,
            content_hash: manifest.content_hash,
        },
        claimed_indices: vec![],
        accounting: ChunkAccounting::default(),
    };
    assert!(zero_identity.encode().is_err());
}

#[test]
fn tampered_resume_bytes_rejected_even_with_recomputed_v2_trailer() {
    let bytes = payload(128, 31);
    let manifest = manifest_over(100, SnapshotKind::Full, &bytes, 64, hash(0x51));
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    ledger.accept_bytes(0, &bytes[..64], &hasher()).unwrap();
    let resume = ledger.export_resume();

    // v1: flip duplicate_offers counter (offset: 8 magic + 32 genesis
    // + 8 slot + 32 content + 8 offers + 8 offered_bytes = 96).
    let mut v1 = resume.encode().unwrap();
    v1[96] = 99; // duplicate_offers=99 > offers=1
    assert!(ResumeState::decode(&v1).is_err());

    // v2: same tamper, then recompute the unkeyed trailer so the
    // integrity check passes; consistency validation must refuse.
    let mut v2 = resume.encode_v2(&hasher()).unwrap();
    let body_len = v2.len() - 32;
    v2[96] = 99;
    let trailer = hasher().hash_domain(b"shc/bootstrap-resume/v2", &[&v2[..body_len]]);
    v2[body_len..].copy_from_slice(&trailer);
    assert!(ResumeState::decode_v2(&v2, &hasher()).is_err());

    // Honest roundtrips still work.
    assert_eq!(
        ResumeState::decode(&resume.encode().unwrap()).unwrap(),
        resume
    );
    assert_eq!(
        ResumeState::decode_v2(&resume.encode_v2(&hasher()).unwrap(), &hasher()).unwrap(),
        resume
    );
}

#[test]
fn resume_transplanted_to_smaller_chunk_geometry_rejected() {
    let bytes = payload(128, 31);
    let wide = manifest_over(100, SnapshotKind::Full, &bytes, 64, hash(0x51));
    // Same identity fields, half the chunk size.
    let mut narrow = manifest_over(100, SnapshotKind::Full, &bytes, 32, hash(0x51));
    narrow.content_hash = wide.content_hash;
    assert_eq!(narrow.identity(), wide.identity());

    let resume = ResumeState {
        identity: wide.identity(),
        claimed_indices: vec![0, 1],
        accounting: ChunkAccounting {
            offers: 2,
            offered_bytes: 128, // possible at 64B chunks, impossible at 32B
            ..ChunkAccounting::default()
        },
    };
    let mut ledger = ChunkLedger::new(narrow).unwrap();
    assert!(ledger.apply_resume_claims(resume).is_err());
    assert_eq!(ledger.claimed_count(), 0);
}

#[test]
fn resumed_claims_never_carry_held_bytes_credit() {
    let bytes = payload(128, 31);
    let manifest = manifest_over(100, SnapshotKind::Full, &bytes, 64, hash(0x51));
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    ledger.accept_bytes(0, &bytes[..64], &hasher()).unwrap();
    ledger.accept_bytes(1, &bytes[64..], &hasher()).unwrap();
    assert!(ledger.is_content_complete());

    let mut resumed = ChunkLedger::resume(manifest.clone(), ledger.export_resume()).unwrap();
    assert_eq!(resumed.held_count(), 0);
    // Hash-only re-verification completes hashes, not content.
    for index in 0..2 {
        resumed.accept(hash_offer(&manifest, index)).unwrap();
    }
    assert!(resumed.is_complete());
    assert!(!resumed.is_content_complete());
    // Re-offering the actual bytes upgrades held credit.
    resumed.accept_bytes(0, &bytes[..64], &hasher()).unwrap();
    resumed.accept_bytes(1, &bytes[64..], &hasher()).unwrap();
    assert!(resumed.is_content_complete());
    // Export after all this still encodes (honest counters validate).
    assert!(resumed.export_resume().encode().is_ok());
    assert!(resumed.export_resume().encode_v2(&hasher()).is_ok());
}

#[test]
fn combined_content_and_root_gate_refuses_either_half_failing() {
    let bytes = payload(128, 31);
    let manifest = manifest_over(100, SnapshotKind::Full, &bytes, 64, hash(0x51));
    verify_assembled_content_and_root(&manifest, &bytes, hash(0x51), &hasher()).unwrap();

    // Right bytes, wrong/zero derived root.
    assert!(matches!(
        verify_assembled_content_and_root(&manifest, &bytes, hash(0x99), &hasher()),
        Err(BootstrapError::StateRootMismatch)
    ));
    assert!(matches!(
        verify_assembled_content_and_root(&manifest, &bytes, ZERO_HASH, &hasher()),
        Err(BootstrapError::StateRootMismatch)
    ));

    // Right root, corrupt bytes.
    let mut corrupt = bytes.clone();
    corrupt[10] ^= 0xff;
    assert!(verify_assembled_content_and_root(&manifest, &corrupt, hash(0x51), &hasher()).is_err());

    // Root-tampered manifest copy: original derived root refused,
    // and original bytes do not verify under the tampered root.
    let mut tampered = manifest.clone();
    tampered.state_root = hash(0x99);
    assert!(matches!(
        verify_assembled_content_and_root(&tampered, &bytes, hash(0x51), &hasher()),
        Err(BootstrapError::StateRootMismatch)
    ));
    assert!(verify_assembled_content_and_root(&tampered, &bytes, hash(0x99), &hasher()).is_err());
}
