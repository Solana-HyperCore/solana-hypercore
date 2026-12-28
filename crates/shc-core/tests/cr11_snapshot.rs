//! Track 11/20: authenticated snapshot integrity,
//! restore-to-root-match proof, and fail-closed rejection of
//! corrupt / truncated / forged snapshots, mutating real bytes.
//!
//! Trust labels pinned by these tests:
//! * Hash chain / Merkle root / content derivation is integrity
//!   relative to a manifest, **not authentication**: an attacker
//!   chain with recomputed links and derivations passes plain
//!   content verification and assembles under its own manifest.
//! * Authentication is only the operator-pinned signer's strict
//!   Ed25519 signature (`auth::sign_message` +
//!   `persist::PinnedSigner`, SHA-256 via
//!   `persist::Sha256DomainHasher` — real primitives, no fakes).
//! * `verify_authenticated_restore` binds chain authentication,
//!   every stage's exact bytes, and a root recomputed from those
//!   bytes; the decoder closure is never invoked on any failure
//!   before the root step.

use std::cell::Cell;

use shc_core::auth::sign_message;
use shc_core::persist::{PinnedSigner, Sha256DomainHasher};
use shc_core::snapshot_bootstrap::{
    AuthenticatedManifest, BootstrapError, BootstrapManifest, GenesisPin, HighWaterMark,
    MANIFEST_VERSION, SnapshotKind, ZERO_HASH, derive_chunk_hash, verify_assembled_content,
    verify_authenticated_restore,
};
#[allow(deprecated)]
use shc_core::snapshot_sync::encode_partial;
use shc_core::snapshot_sync::{
    SnapshotReceiver, SnapshotSource, SyncError, decode_partial, try_encode_partial,
};

const SLOTS_PER_EPOCH: u64 = 100;
const OPERATOR_SEED: [u8; 32] = *b"cr11-operator-seed-fixture-01234";
const ATTACKER_SEED: [u8; 32] = *b"cr11-attacker-seed-fixture-98765";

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
fn operator_anchor() -> PinnedSigner {
    let (_, pubkey) = sign_message(&OPERATOR_SEED, b"anchor");
    PinnedSigner::new(pubkey).unwrap()
}
fn operator_pubkey() -> [u8; 32] {
    sign_message(&OPERATOR_SEED, b"anchor").1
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
        manifest.chunk_hashes[index] = derive_chunk_hash(
            &Sha256DomainHasher,
            &manifest,
            index as u32,
            &bytes[start..end],
        )
        .unwrap();
    }
    manifest.finalize_content_hash(&Sha256DomainHasher).unwrap();
    manifest
}

fn sign_manifest(
    seed: &[u8; 32],
    manifest: BootstrapManifest,
    prev_manifest_hash: [u8; 32],
) -> AuthenticatedManifest {
    let mut authenticated = AuthenticatedManifest {
        manifest,
        prev_manifest_hash,
        signer: ZERO_HASH,
        signature: [0; 64],
    };
    let (signature, signer) = sign_message(seed, &authenticated.signing_bytes().unwrap());
    authenticated.signature = signature;
    authenticated.signer = signer;
    authenticated
}

/// Chain full@100 (250B) + incremental@140 (120B), signed by `seed`.
fn chain_signed_by(
    seed: &[u8; 32],
    payload0: &[u8],
    payload1: &[u8],
    root1: [u8; 32],
) -> Vec<AuthenticatedManifest> {
    let stage0 = manifest_over(100, SnapshotKind::Full, payload0, 64, hash(0x51));
    let stage1 = manifest_over(
        140,
        SnapshotKind::Incremental {
            base_slot: stage0.slot,
            base_content_hash: stage0.content_hash,
        },
        payload1,
        64,
        root1,
    );
    let auth0 = sign_manifest(seed, stage0, ZERO_HASH);
    let prev = auth0.manifest_hash(&Sha256DomainHasher).unwrap();
    let auth1 = sign_manifest(seed, stage1, prev);
    vec![auth0, auth1]
}

fn honest() -> (Vec<AuthenticatedManifest>, Vec<u8>, Vec<u8>) {
    let payload0 = payload(250, 31);
    let payload1 = payload(120, 17);
    let chain = chain_signed_by(&OPERATOR_SEED, &payload0, &payload1, hash(0x52));
    (chain, payload0, payload1)
}

/// Restore attempt returning (result, decoder call count).
fn attempt(
    chain: &[AuthenticatedManifest],
    slices: &[&[u8]],
    high_water: Option<&HighWaterMark>,
    derived_root: Option<[u8; 32]>,
) -> (
    Result<shc_core::snapshot_bootstrap::AuthenticatedRestoreProof, BootstrapError>,
    usize,
) {
    let calls = Cell::new(0usize);
    let result = verify_authenticated_restore(
        chain,
        &pin(),
        slices,
        &Sha256DomainHasher,
        &operator_anchor(),
        high_water,
        |_| {
            calls.set(calls.get() + 1);
            derived_root
        },
    );
    (result, calls.get())
}

#[test]
fn restore_proof_binds_auth_bytes_and_recomputed_root() {
    let (chain, payload0, payload1) = honest();
    let calls = Cell::new(0usize);
    let proof = verify_authenticated_restore(
        &chain,
        &pin(),
        &[&payload0, &payload1],
        &Sha256DomainHasher,
        &operator_anchor(),
        None,
        |slices| {
            calls.set(calls.get() + 1);
            // Decoder receives exactly the verified stage bytes.
            assert_eq!(slices.len(), 2);
            assert_eq!(slices[0], payload0.as_slice());
            assert_eq!(slices[1], payload1.as_slice());
            Some(hash(0x52))
        },
    )
    .unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(proof.genesis_hash(), genesis());
    assert_eq!(proof.final_slot(), 140);
    assert_eq!(proof.state_root(), hash(0x52));
    assert_eq!(proof.signer(), operator_pubkey());
    assert_eq!(proof.stages(), 2);
    assert_eq!(proof.final_content_hash(), chain[1].manifest.content_hash);
    assert_eq!(
        proof.final_manifest_hash(),
        chain[1].manifest_hash(&Sha256DomainHasher).unwrap()
    );

    // High-water at/below the final slot with matching root passes.
    for mark_slot in [100, 140] {
        let mark = HighWaterMark {
            genesis_hash: genesis(),
            slot: mark_slot,
            state_root: if mark_slot == 140 {
                hash(0x52)
            } else {
                hash(0x51)
            },
            manifest_hash: if mark_slot == 140 {
                proof.final_manifest_hash()
            } else {
                ZERO_HASH
            },
        };
        let (result, calls) = attempt(
            &chain,
            &[&payload0, &payload1],
            Some(&mark),
            Some(hash(0x52)),
        );
        assert!(result.is_ok(), "mark at {mark_slot}");
        assert_eq!(calls, 1);
    }
}

#[test]
fn forged_attacker_chain_hash_links_recomputed_still_rejected() {
    // Attacker builds a fully self-consistent chain: chunk hashes,
    // content derivations, and prev-manifest hash links all
    // recompute correctly over attacker bytes/root. Plain content
    // verification accepts it — integrity, not authentication.
    let payload0 = payload(250, 13);
    let payload1 = payload(120, 29);
    let attacker = chain_signed_by(&ATTACKER_SEED, &payload0, &payload1, hash(0x66));
    verify_assembled_content(&attacker[0].manifest, &payload0, &Sha256DomainHasher).unwrap();
    verify_assembled_content(&attacker[1].manifest, &payload1, &Sha256DomainHasher).unwrap();

    // Authenticated restore under the operator pin refuses it
    // before any decode/restore work.
    let (result, calls) = attempt(&attacker, &[&payload0, &payload1], None, Some(hash(0x66)));
    assert_eq!(result.unwrap_err(), BootstrapError::SignerNotPinned);
    assert_eq!(calls, 0);

    // Spoofing the signer field to the operator key does not help:
    // the signature was made by the attacker key.
    let mut spoofed = attacker.clone();
    spoofed[0].signer = operator_pubkey();
    spoofed[1].signer = operator_pubkey();
    let (result, calls) = attempt(&spoofed, &[&payload0, &payload1], None, Some(hash(0x66)));
    assert!(matches!(
        result.unwrap_err(),
        BootstrapError::Unauthenticated(_)
    ));
    assert_eq!(calls, 0);

    // Tampering the attested root after signing is refused even
    // when the decoder would happily return the tampered root.
    let (chain, honest0, honest1) = honest();
    let mut tampered = chain.clone();
    tampered[1].manifest.state_root = hash(0x99);
    let (result, calls) = attempt(&tampered, &[&honest0, &honest1], None, Some(hash(0x99)));
    assert!(result.is_err());
    assert_eq!(calls, 0);
}

#[test]
fn corrupt_truncated_extended_swapped_stage_bytes_rejected_pre_decode() {
    let (chain, payload0, payload1) = honest();

    let mut flipped0 = payload0.clone();
    flipped0[0] ^= 0xff;
    let (result, calls) = attempt(&chain, &[&flipped0, &payload1], None, Some(hash(0x52)));
    assert_eq!(
        result.unwrap_err(),
        BootstrapError::CorruptChunk { index: 0 }
    );
    assert_eq!(calls, 0);

    let mut flipped1 = payload1.clone();
    let last = flipped1.len() - 1;
    flipped1[last] ^= 0x01;
    let (result, calls) = attempt(&chain, &[&payload0, &flipped1], None, Some(hash(0x52)));
    assert!(matches!(
        result.unwrap_err(),
        BootstrapError::CorruptChunk { .. }
    ));
    assert_eq!(calls, 0);

    // Truncated, extended, swapped, missing, extra, and empty
    // stage bytes: all refused, decoder never invoked.
    let truncated = &payload1[..payload1.len() - 1];
    let mut extended = payload1.clone();
    extended.push(0);
    let cases: Vec<Vec<&[u8]>> = vec![
        vec![&payload0, truncated],
        vec![&payload0, &extended],
        vec![&payload1, &payload0],
        vec![&payload0],
        vec![&payload0, &payload1, &payload1],
        vec![&[], &payload1],
        vec![],
    ];
    for slices in cases {
        let (result, calls) = attempt(&chain, &slices, None, Some(hash(0x52)));
        assert!(result.is_err(), "{} slices must fail", slices.len());
        assert_eq!(calls, 0);
    }
}

#[test]
fn root_mismatch_zero_and_decode_failure_rejected() {
    let (chain, payload0, payload1) = honest();
    for derived in [Some(hash(0x99)), Some(ZERO_HASH), None] {
        let (result, calls) = attempt(&chain, &[&payload0, &payload1], None, derived);
        assert!(result.is_err(), "derived {derived:?} must fail");
        assert_eq!(calls, 1, "decoder runs only after bytes verify");
    }
    let (result, _) = attempt(&chain, &[&payload0, &payload1], None, Some(hash(0x99)));
    assert_eq!(result.unwrap_err(), BootstrapError::StateRootMismatch);
}

#[test]
fn rollback_and_fork_at_high_water_rejected_pre_decode() {
    let (chain, payload0, payload1) = honest();
    let newer = HighWaterMark {
        genesis_hash: genesis(),
        slot: 200,
        state_root: hash(0x70),
        manifest_hash: ZERO_HASH,
    };
    let (result, calls) = attempt(
        &chain,
        &[&payload0, &payload1],
        Some(&newer),
        Some(hash(0x52)),
    );
    assert!(matches!(
        result.unwrap_err(),
        BootstrapError::RollbackDetected { .. }
    ));
    assert_eq!(calls, 0);

    let forked = HighWaterMark {
        genesis_hash: genesis(),
        slot: 140,
        state_root: hash(0x71),
        manifest_hash: ZERO_HASH,
    };
    let (result, calls) = attempt(
        &chain,
        &[&payload0, &payload1],
        Some(&forked),
        Some(hash(0x52)),
    );
    assert_eq!(
        result.unwrap_err(),
        BootstrapError::ForkAtHighWater { slot: 140 }
    );
    assert_eq!(calls, 0);
}

#[test]
fn authenticated_envelope_byte_mutations_and_truncation_rejected() {
    let (chain, payload0, payload1) = honest();
    let encoded = chain[0].encode().unwrap();
    assert_eq!(AuthenticatedManifest::decode(&encoded).unwrap(), chain[0]);

    // Envelope: magic8 prev32 signer32 signature64 len8 manifest…
    // Manifest header: content_hash at +132, state_root +164,
    // first chunk hash +196 (relative to manifest start at 144).
    let offsets = [
        0,         // magic
        8,         // prev_manifest_hash
        40,        // signer
        72,        // signature first byte
        135,       // signature last byte
        136,       // inner manifest length
        144,       // inner magic
        144 + 12,  // genesis
        144 + 44,  // slot
        144 + 132, // content_hash
        144 + 164, // state_root
        144 + 196, // chunk hash 0
        encoded.len() - 1,
    ];
    for offset in offsets {
        let mut mutated = encoded.clone();
        mutated[offset] ^= 0xff;
        match AuthenticatedManifest::decode(&mutated) {
            Err(_) => {}
            Ok(decoded) => {
                // Parses, but must not authenticate/restore.
                let mutated_chain = vec![decoded, chain[1].clone()];
                let (result, calls) = attempt(
                    &mutated_chain,
                    &[&payload0, &payload1],
                    None,
                    Some(hash(0x52)),
                );
                assert!(result.is_err(), "offset {offset} mutation accepted");
                assert_eq!(calls, 0, "offset {offset}");
            }
        }
    }

    for cut in [0, 7, 8, 40, 100, 143, 144, encoded.len() - 1] {
        assert!(
            AuthenticatedManifest::decode(&encoded[..cut]).is_err(),
            "truncated to {cut}"
        );
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(AuthenticatedManifest::decode(&trailing).is_err());

    // Zero signer / zero signature envelopes are malformed as
    // authenticated manifests, refused at decode (fail-closed).
    let mut zero_signer = encoded.clone();
    zero_signer[40..72].fill(0);
    assert!(AuthenticatedManifest::decode(&zero_signer).is_err());
    let mut zero_signature = encoded;
    zero_signature[72..136].fill(0);
    assert!(AuthenticatedManifest::decode(&zero_signature).is_err());
}

#[test]
fn sync_merkle_integrity_is_not_authentication_pinned_assemble() {
    let honest_bytes = payload(2_500, 31);
    let honest_source = SnapshotSource::new(honest_bytes.clone(), 256).unwrap();
    let honest_manifest = honest_source.manifest();

    // Attacker snapshot is fully self-consistent: a receiver built
    // from the attacker manifest assembles attacker bytes. That is
    // integrity relative to that manifest, not authentication.
    let attacker_bytes = payload(2_500, 13);
    let attacker_source = SnapshotSource::new(attacker_bytes.clone(), 256).unwrap();
    let mut attacker_receiver = SnapshotReceiver::new(attacker_source.manifest()).unwrap();
    for index in 0..attacker_source.manifest().chunk_count {
        attacker_receiver
            .accept(attacker_source.chunk(index).unwrap())
            .unwrap();
    }
    assert_eq!(attacker_receiver.assemble().unwrap(), attacker_bytes);
    // …but pinned assembly refuses it outright.
    assert!(matches!(
        attacker_receiver.assemble_with_pinned_manifest(&honest_manifest),
        Err(SyncError::InvalidManifest(_))
    ));

    // Honest pinned receiver rejects attacker chunks as foreign,
    // then assembles exactly the honest bytes under the pin.
    let mut receiver = SnapshotReceiver::new(honest_manifest).unwrap();
    assert!(matches!(
        receiver.accept(attacker_source.chunk(0).unwrap()),
        Err(SyncError::ForeignChunk { .. })
    ));
    for index in 0..honest_manifest.chunk_count {
        receiver
            .accept(honest_source.chunk(index).unwrap())
            .unwrap();
    }
    assert_eq!(
        receiver
            .assemble_with_pinned_manifest(&honest_manifest)
            .unwrap(),
        honest_bytes
    );
}

#[test]
fn sync_chunk_byte_mutations_rejected_and_not_stored() {
    let bytes = payload(4_000, 31);
    let source = SnapshotSource::new(bytes, 1_000).unwrap();
    let manifest = source.manifest();

    let mut mutations: Vec<shc_core::snapshot_sync::SnapshotChunk> = Vec::new();
    let mut data_flip = source.chunk(1).unwrap();
    data_flip.data[0] ^= 0xff;
    mutations.push(data_flip);
    let mut hash_flip = source.chunk(1).unwrap();
    hash_flip.chunk_hash[0] ^= 0xff;
    mutations.push(hash_flip);
    let mut sibling_flip = source.chunk(1).unwrap();
    sibling_flip.proof[0].sibling[0] ^= 0xff;
    mutations.push(sibling_flip);
    let mut side_flip = source.chunk(1).unwrap();
    side_flip.proof[0].sibling_is_left = !side_flip.proof[0].sibling_is_left;
    mutations.push(side_flip);
    let mut truncated = source.chunk(1).unwrap();
    truncated.data.pop();
    mutations.push(truncated);
    let mut extended = source.chunk(1).unwrap();
    extended.data.push(0);
    mutations.push(extended);
    let mut root_flip = source.chunk(1).unwrap();
    root_flip.root_hash[0] ^= 0xff;
    mutations.push(root_flip);

    for chunk in mutations {
        let mut receiver = SnapshotReceiver::new(manifest).unwrap();
        assert!(receiver.accept(chunk).is_err());
        assert_eq!(receiver.received_count(), 0);
        assert_eq!(receiver.missing(), vec![0, 1, 2, 3]);
        assert!(!receiver.is_complete());
        assert!(receiver.assemble().is_err());
    }
}

#[test]
fn sync_partial_codec_mutations_truncation_and_forged_counters_rejected() {
    let bytes = payload(3_000, 31);
    let source = SnapshotSource::new(bytes, 1_000).unwrap();
    let mut receiver = SnapshotReceiver::new(source.manifest()).unwrap();
    receiver.accept(source.chunk(0).unwrap()).unwrap();
    receiver.accept(source.chunk(2).unwrap()).unwrap();
    let partial = receiver.export_partial();
    let encoded = try_encode_partial(&partial).unwrap();
    assert_eq!(decode_partial(&encoded).unwrap().chunks.len(), 2);

    for offset in [
        0,
        10,
        50,
        encoded.len() / 2,
        encoded.len() - 33,
        encoded.len() - 1,
    ] {
        let mut mutated = encoded.clone();
        mutated[offset] ^= 0xff;
        assert!(decode_partial(&mutated).is_err(), "offset {offset}");
    }
    for cut in [0, 10, 31, encoded.len() - 1] {
        assert!(decode_partial(&encoded[..cut]).is_err(), "cut {cut}");
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decode_partial(&trailing).is_err());

    // Forged accounting with a recomputed (unkeyed) integrity
    // trailer — via the legacy unchecked encoder — must still be
    // refused by decode, and by the checked encoder up front.
    let mut variants = Vec::new();
    let mut v = partial.clone();
    v.accounting.duplicate_chunks = v.accounting.chunks_transferred + 1;
    variants.push(v);
    let mut v = partial.clone();
    v.accounting.corrupt_rejected = v.accounting.chunks_transferred + 1;
    variants.push(v);
    let mut v = partial.clone();
    v.accounting.payload_bytes_transferred = v.accounting.wire_bytes_transferred + 1;
    variants.push(v);
    let mut v = partial.clone();
    v.accounting.duplicate_wire_bytes = v.accounting.wire_bytes_transferred + 1;
    variants.push(v);
    let mut v = partial.clone();
    v.accounting.chunks_transferred = 2;
    v.accounting.wire_bytes_transferred = 100; // < 2 * header
    v.accounting.payload_bytes_transferred = 50;
    v.accounting.duplicate_chunks = 0;
    v.accounting.duplicate_wire_bytes = 0;
    variants.push(v);
    let mut v = partial.clone();
    v.accounting.chunks_transferred = 5;
    v.accounting.wire_bytes_transferred = 1_000;
    v.accounting.payload_bytes_transferred = 500;
    v.accounting.duplicate_chunks = 1;
    v.accounting.duplicate_wire_bytes = 10; // < one chunk header
    variants.push(v);

    for forged in variants {
        assert!(try_encode_partial(&forged).is_err());
        #[allow(deprecated)]
        let forged_bytes = encode_partial(&forged);
        assert!(!forged_bytes.is_empty());
        assert!(decode_partial(&forged_bytes).is_err());
    }
}
