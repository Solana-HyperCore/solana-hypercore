#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Authenticated snapshot bootstrap + persistence (
//! Authentication, restart completeness, binding,
//! Bootstrap freshness/root derivation).
//!
//! Real primitives throughout: Ed25519 strict verification via
//! `auth::verify_signature`, SHA-256 domain hashing via
//! `persist::Sha256DomainHasher`. No stub anchor: a signature from
//! any key other than the pinned one must fail, and a forged but
//! self-consistent snapshot must fail checkpoint verification even
//! though its unkeyed hashes verify.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use shc_core::auth::sign_message;
use shc_core::blockhash_nonce::BlockhashQueue;
use shc_core::persist::{
    Checkpoint, GENESIS_HASH, Journal, PinnedSigner, RestartState, Sha256DomainHasher,
    SignedCheckpoint, check_checkpoint_not_rolled_back, checkpoint_of_restart,
    decode_restart_state, decode_snapshot, encode_restart_state, encode_snapshot,
    load_restart_state, load_restart_state_or_previous, pipeline_from_restart, read_journal,
    restart_state_of, restore_and_replay, salvage_journal, save_restart_state, sign_checkpoint,
    truncate_journal_to_valid, validate_restart_state, verify_checkpoint_chain,
    verify_restart_against_checkpoint, verify_restart_journal_binding, verify_signed_checkpoint,
};
use shc_core::pipeline::Pipeline;
use shc_core::snapshot_bootstrap::{
    AuthenticatedManifest, BootstrapError, BootstrapMachine, BootstrapManifest, ChunkLedger,
    ChunkOffer, GenesisObservation, GenesisPin, HighWaterMark, MANIFEST_VERSION, ObservationSource,
    Phase, ResumeState, SnapshotKind, ZERO_HASH, check_derived_state_root, derive_chunk_hash,
    verify_assembled_content, verify_authenticated_chain,
};
use shc_core::state::{AccountState, State};
use shc_core::system_program::RentParams;
use shc_core::types::{account_id, tx_id};

const SLOTS_PER_EPOCH: u64 = 100;
const OPERATOR_SEED: [u8; 32] = *b"operator-seed-fixture-0123456789";
const ATTACKER_SEED: [u8; 32] = *b"attacker-seed-fixture-9876543210";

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

fn operator_anchor() -> PinnedSigner {
    let (_, pubkey) = sign_message(&OPERATOR_SEED, b"anchor");
    PinnedSigner::new(pubkey).unwrap()
}

/// Manifest over `payload` with derived chunk/content hashes.
fn manifest_over(
    slot: u64,
    kind: SnapshotKind,
    payload: &[u8],
    chunk_size: u32,
    state_root: [u8; 32],
) -> BootstrapManifest {
    let chunk_count = (payload.len() as u64).div_ceil(chunk_size as u64) as usize;
    let mut manifest = BootstrapManifest {
        version: MANIFEST_VERSION,
        genesis_hash: genesis(),
        slot,
        epoch: slot / SLOTS_PER_EPOCH,
        slots_per_epoch: SLOTS_PER_EPOCH,
        kind,
        total_len: payload.len() as u64,
        chunk_size,
        // Distinct placeholders: validate() rejects duplicate chunk
        // hashes even before derivation replaces them.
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
        let end = (start + chunk_size as usize).min(payload.len());
        manifest.chunk_hashes[index] =
            derive_chunk_hash(&hasher(), &manifest, index as u32, &payload[start..end]).unwrap();
    }
    manifest.finalize_content_hash(&hasher()).unwrap();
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

/// Two-stage authenticated chain: full@100, incremental@140.
fn authenticated_chain() -> (Vec<AuthenticatedManifest>, Vec<u8>, Vec<u8>) {
    let payload0: Vec<u8> = (0..250u32).map(|i| (i % 251) as u8).collect();
    let payload1: Vec<u8> = (0..120u32).map(|i| (255 - (i % 251)) as u8).collect();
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
    let auth0 = sign_manifest(&OPERATOR_SEED, stage0, ZERO_HASH);
    let prev = auth0.manifest_hash(&hasher()).unwrap();
    let auth1 = sign_manifest(&OPERATOR_SEED, stage1, prev);
    (vec![auth0, auth1], payload0, payload1)
}

fn machine_at_genesis(head_slot: u64) -> BootstrapMachine {
    let mut machine = BootstrapMachine::new(pin()).unwrap();
    machine
        .observe_genesis(GenesisObservation {
            genesis_hash: genesis(),
            shred_version: 42,
            observed_head_slot: head_slot,
            source: ObservationSource::PublicRpcReadOnly,
        })
        .unwrap();
    machine
}

fn chunk_slice<'a>(manifest: &BootstrapManifest, index: u32, payload: &'a [u8]) -> &'a [u8] {
    let start = index as usize * manifest.chunk_size as usize;
    let len = manifest.expected_chunk_len(index).unwrap() as usize;
    &payload[start..start + len]
}

fn offer_bytes(machine_manifest: &BootstrapManifest, index: u32, payload: &[u8]) -> ChunkOffer {
    let start = index as usize * machine_manifest.chunk_size as usize;
    let len = machine_manifest.expected_chunk_len(index).unwrap() as usize;
    ChunkOffer {
        identity: machine_manifest.identity(),
        index,
        observed_len: len as u64,
        observed_hash: derive_chunk_hash(
            &hasher(),
            machine_manifest,
            index,
            &payload[start..start + len],
        )
        .unwrap(),
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "shc-validator-snapshot2-{}-{unique}-{tag}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_state() -> State {
    let mut state = State::new();
    state.insert(
        account_id(1),
        AccountState {
            lamports: 1_000_000,
            owner: account_id(99),
            data: vec![],
            nonce: 5,
            version: 12,
        },
    );
    state.insert(
        account_id(2),
        AccountState {
            lamports: 500,
            owner: account_id(99),
            data: vec![42; 40],
            nonce: 0,
            version: 1,
        },
    );
    state
}

fn sample_tables() -> BTreeMap<[u8; 32], Vec<[u8; 32]>> {
    let mut tables = BTreeMap::new();
    tables.insert(account_id(50), vec![account_id(1), account_id(2)]);
    tables
}

fn sample_restart(slot: u64) -> RestartState {
    let mut pipeline = Pipeline::with_lookup_tables(sample_state(), sample_tables());
    let mut queue = BlockhashQueue::new(90, 0);
    queue.register_block(90, hash(0x31)).unwrap();
    queue.register_block(95, hash(0x32)).unwrap();
    queue.advance_clock_to(100).unwrap();
    pipeline.set_blockhash_queue(Some(queue));
    pipeline.set_rent_params(RentParams {
        lamports_per_byte_year: 6_960,
        exemption_years: 1,
        account_overhead_bytes: 128,
    });
    pipeline.engine_mut().restore_seen([tx_id(10), tx_id(20)]);
    pipeline.set_next_seq(77);
    restart_state_of(&pipeline, sample_tables(), slot, GENESIS_HASH, 0)
}

// ---------------------------------------------------------------------------
// Authenticated manifest chain
// ---------------------------------------------------------------------------

#[test]
fn authenticated_chain_verifies_and_forgery_is_rejected() {
    let (chain, _, _) = authenticated_chain();
    let anchor = operator_anchor();
    let summary = verify_authenticated_chain(&chain, &pin(), &hasher(), &anchor).unwrap();
    assert_eq!(summary.stages, 2);
    assert_eq!(summary.final_slot, 140);

    // Tamper after signing: state root swapped.
    let mut forged = chain.clone();
    forged[1].manifest.state_root = hash(0xEE);
    assert_eq!(
        verify_authenticated_chain(&forged, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::Unauthenticated("signature does not verify under pinned signer")
    );

    // Valid signature, wrong signer: refused by pinning.
    let attacker_chain = vec![sign_manifest(
        &ATTACKER_SEED,
        chain[0].manifest.clone(),
        ZERO_HASH,
    )];
    assert_eq!(
        verify_authenticated_chain(&attacker_chain, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::SignerNotPinned
    );

    // Broken hash-chain link, even re-signed by the operator.
    let mut spliced = chain.clone();
    spliced[1] = sign_manifest(&OPERATOR_SEED, chain[1].manifest.clone(), hash(0x77));
    assert_eq!(
        verify_authenticated_chain(&spliced, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::Unauthenticated("manifest hash-chain link broken")
    );

    // Content hash that does not derive, even when signed.
    let mut bad_content = chain[0].manifest.clone();
    bad_content.content_hash = hash(0x66);
    let bad_chain = vec![sign_manifest(&OPERATOR_SEED, bad_content, ZERO_HASH)];
    assert_eq!(
        verify_authenticated_chain(&bad_chain, &pin(), &hasher(), &anchor).unwrap_err(),
        BootstrapError::ContentHashMismatch
    );

    // Envelope codec: roundtrip, truncation, trailing, corruption.
    let encoded = chain[0].encode().unwrap();
    assert_eq!(AuthenticatedManifest::decode(&encoded).unwrap(), chain[0]);
    assert!(AuthenticatedManifest::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(AuthenticatedManifest::decode(&trailing).is_err());
    let mut corrupt = encoded;
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xff;
    // Corrupt inner manifest either fails decode or fails auth;
    // it must never verify.
    if let Ok(decoded) = AuthenticatedManifest::decode(&corrupt) {
        assert!(decoded.verify(&anchor).is_err());
    }
}

#[test]
fn chunk_derivation_binds_position_and_assembled_content() {
    let payload: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
    let manifest = manifest_over(100, SnapshotKind::Full, &payload, 64, hash(0x51));
    verify_assembled_content(&manifest, &payload, &hasher()).unwrap();

    // Swapped chunks are corrupt at their new position.
    let mut swapped = payload.clone();
    swapped[0..64].copy_from_slice(&payload[64..128]);
    swapped[64..128].copy_from_slice(&payload[0..64]);
    assert_eq!(
        verify_assembled_content(&manifest, &swapped, &hasher()).unwrap_err(),
        BootstrapError::CorruptChunk { index: 0 }
    );
    // Truncated assembled bytes refused.
    assert!(verify_assembled_content(&manifest, &payload[..199], &hasher()).is_err());

    // Same bytes at a different slot derive a different chunk hash
    // (no cross-slot transplant).
    let other_slot = manifest_over(101, SnapshotKind::Full, &payload, 64, hash(0x51));
    assert_ne!(
        derive_chunk_hash(&hasher(), &manifest, 0, &payload[..64]).unwrap(),
        derive_chunk_hash(&hasher(), &other_slot, 0, &payload[..64]).unwrap()
    );

    // Ledger accepts bytes directly; corrupt bytes rejected+counted.
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    ledger.accept_bytes(0, &payload[..64], &hasher()).unwrap();
    let mut bad = payload[64..128].to_vec();
    bad[0] ^= 0xff;
    assert_eq!(
        ledger.accept_bytes(1, &bad, &hasher()).unwrap_err(),
        BootstrapError::CorruptChunk { index: 1 }
    );
    assert_eq!(ledger.accounting().corrupt_rejected, 1);
    assert_eq!(ledger.verified_count(), 1);
}

#[test]
fn restore_to_root_end_to_end_from_authenticated_snapshot() {
    // Real snapshot bytes are the snapshot payload.
    let restart = sample_restart(100);
    let snapshot_bytes = encode_snapshot(&restart.snapshot);
    let root = restart.state_root();
    let manifest = manifest_over(100, SnapshotKind::Full, &snapshot_bytes, 64, root);
    let authenticated = sign_manifest(&OPERATOR_SEED, manifest.clone(), ZERO_HASH);

    let mut machine = machine_at_genesis(150);
    machine
        .begin_authenticated_snapshot(vec![authenticated], &hasher(), &operator_anchor())
        .unwrap();
    for index in 0..manifest.chunk_count() {
        machine
            .accept_chunk_bytes(
                index,
                chunk_slice(&manifest, index, &snapshot_bytes),
                &hasher(),
            )
            .unwrap();
    }
    assert_eq!(
        machine.phase(),
        &Phase::SnapshotVerified {
            slot: 100,
            state_root: root
        }
    );
    // Assembled bytes verify, decode, and reproduce the root.
    verify_assembled_content(&manifest, &snapshot_bytes, &hasher()).unwrap();
    let decoded = decode_snapshot(&snapshot_bytes).unwrap();
    check_derived_state_root(&manifest, decoded.state_root()).unwrap();
    assert_eq!(decoded.state_root(), root);

    // A signer-attested root that the bytes do not reproduce is
    // caught at the decode gate, not trusted.
    let lying = manifest_over(100, SnapshotKind::Full, &snapshot_bytes, 64, hash(0xEE));
    assert_eq!(
        check_derived_state_root(&lying, decoded.state_root()).unwrap_err(),
        BootstrapError::StateRootMismatch
    );
}

#[test]
fn high_water_refuses_rollback_and_fork_across_reset_and_restart() {
    let (chain, payload0, payload1) = authenticated_chain();
    let mut machine = machine_at_genesis(150);
    machine
        .begin_authenticated_snapshot(chain.clone(), &hasher(), &operator_anchor())
        .unwrap();
    for index in 0..chain[0].manifest.chunk_count() {
        machine
            .accept_chunk_bytes(
                index,
                chunk_slice(&chain[0].manifest, index, &payload0),
                &hasher(),
            )
            .unwrap();
    }
    for index in 0..chain[1].manifest.chunk_count() {
        machine
            .accept_chunk_bytes(
                index,
                chunk_slice(&chain[1].manifest, index, &payload1),
                &hasher(),
            )
            .unwrap();
    }
    let mark = machine.export_high_water().expect("mark after verify");
    assert_eq!(mark.slot, 140);
    assert_eq!(mark.state_root, hash(0x52));
    assert_ne!(mark.manifest_hash, ZERO_HASH);
    // Persisted form roundtrips; corrupt/truncated refused.
    assert_eq!(
        HighWaterMark::decode(&mark.encode().unwrap()).unwrap(),
        mark
    );
    assert!(HighWaterMark::decode(&mark.encode().unwrap()[..111]).is_err());

    // Restart with the mark: older snapshot is a rollback.
    let older = vec![chain[0].clone()];
    let mut restarted = BootstrapMachine::with_high_water(pin(), mark).unwrap();
    restarted
        .observe_genesis(GenesisObservation {
            genesis_hash: genesis(),
            shred_version: 42,
            observed_head_slot: 150,
            source: ObservationSource::PublicRpcReadOnly,
        })
        .unwrap();
    assert_eq!(
        restarted
            .begin_authenticated_snapshot(older, &hasher(), &operator_anchor())
            .unwrap_err(),
        BootstrapError::RollbackDetected {
            slot: 100,
            high_water_slot: 140
        }
    );

    // Same slot, different root: fork at the high-water tip.
    let fork_manifest = manifest_over(140, SnapshotKind::Full, &payload1, 64, hash(0x99));
    let fork = vec![sign_manifest(&OPERATOR_SEED, fork_manifest, ZERO_HASH)];
    assert_eq!(
        restarted
            .begin_authenticated_snapshot(fork, &hasher(), &operator_anchor())
            .unwrap_err(),
        BootstrapError::ForkAtHighWater { slot: 140 }
    );

    // Reset does not clear the mark on the original machine.
    machine.reset();
    machine
        .observe_genesis(GenesisObservation {
            genesis_hash: genesis(),
            shred_version: 42,
            observed_head_slot: 150,
            source: ObservationSource::PublicRpcReadOnly,
        })
        .unwrap();
    assert!(matches!(
        machine.begin_snapshot(vec![chain[0].manifest.clone()]),
        Err(BootstrapError::RollbackDetected { .. })
    ));
}

#[test]
fn resume_v2_integrity_and_merge_preserves_verified() {
    let payload: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
    let manifest = manifest_over(100, SnapshotKind::Full, &payload, 64, hash(0x51));
    let mut ledger = ChunkLedger::new(manifest.clone()).unwrap();
    ledger.accept_bytes(0, &payload[..64], &hasher()).unwrap();
    // One out-of-range offer so the counter v1 dropped is non-zero.
    let _ = ledger.accept(ChunkOffer {
        identity: manifest.identity(),
        index: 99,
        observed_len: 64,
        observed_hash: hash(0xEE),
    });
    let resume = ledger.export_resume();
    let encoded = resume.encode_v2(&hasher()).unwrap();
    let decoded = ResumeState::decode_v2(&encoded, &hasher()).unwrap();
    assert_eq!(decoded, resume);
    assert_eq!(decoded.accounting.out_of_range_rejected, 1);
    let mut corrupt = encoded.clone();
    corrupt[20] ^= 0xff;
    assert!(ResumeState::decode_v2(&corrupt, &hasher()).is_err());
    assert!(ResumeState::decode_v2(&encoded[..encoded.len() - 1], &hasher()).is_err());

    // Machine merge: verified chunk survives a resume claiming
    // another chunk; the claim still needs re-verification.
    let (chain, payload0, _) = authenticated_chain();
    let mut machine = machine_at_genesis(150);
    machine
        .begin_authenticated_snapshot(chain.clone(), &hasher(), &operator_anchor())
        .unwrap();
    machine
        .accept_chunk_bytes(0, chunk_slice(&chain[0].manifest, 0, &payload0), &hasher())
        .unwrap();
    let claim = ResumeState {
        identity: chain[0].manifest.identity(),
        claimed_indices: vec![1],
        // Honest export: at least as many offers as claimed chunks.
        accounting: shc_core::snapshot_bootstrap::ChunkAccounting {
            offers: 1,
            ..Default::default()
        },
    };
    machine.resume_current_stage(claim).unwrap();
    let ledger = machine.current_ledger().unwrap();
    assert_eq!(ledger.verified_count(), 1, "verified chunk not discarded");
    assert_eq!(ledger.claimed_count(), 1);
    machine
        .accept_chunk_bytes(1, chunk_slice(&chain[0].manifest, 1, &payload0), &hasher())
        .unwrap();
    assert_eq!(machine.current_ledger().unwrap().verified_count(), 2);
}

#[test]
fn begin_replay_ahead_of_observed_head_is_refused() {
    let (chain, payload0, payload1) = authenticated_chain();
    let mut machine = machine_at_genesis(150);
    machine
        .begin_authenticated_snapshot(chain.clone(), &hasher(), &operator_anchor())
        .unwrap();
    for index in 0..chain[0].manifest.chunk_count() {
        machine
            .accept_chunk_bytes(
                index,
                chunk_slice(&chain[0].manifest, index, &payload0),
                &hasher(),
            )
            .unwrap();
    }
    for index in 0..chain[1].manifest.chunk_count() {
        machine
            .accept_chunk_bytes(
                index,
                chunk_slice(&chain[1].manifest, index, &payload1),
                &hasher(),
            )
            .unwrap();
    }
    assert!(machine.begin_replay(151, hash(0x77)).is_err());
    machine.begin_replay(150, hash(0x77)).unwrap();
}

// ---------------------------------------------------------------------------
// Complete restart state
// ---------------------------------------------------------------------------

#[test]
fn restart_envelope_roundtrips_complete_state() {
    let restart = sample_restart(100);
    let encoded = encode_restart_state(&restart).unwrap();
    let decoded = decode_restart_state(&encoded).unwrap();
    assert_eq!(decoded, restart);
    assert_eq!(decoded.config_hash(), restart.config_hash());
    assert_eq!(decoded.seen_hash(), restart.seen_hash());

    // Restore: queue (lifetime on), rent, seen, next_seq all back.
    let pipeline = pipeline_from_restart(decoded).unwrap();
    let queue = pipeline.blockhash_queue().expect("lifetime restored");
    assert_eq!(queue.current_slot(), 100);
    assert_eq!(queue.len(), 2);
    assert_eq!(pipeline.rent_params().lamports_per_byte_year, 6_960);
    assert_eq!(pipeline.next_seq(), 77);
    assert_eq!(pipeline.engine().seen_ids().len(), 2);
    assert_eq!(pipeline.engine().state.state_root(), restart.state_root());

    // Config hash binds configuration: different rent, different hash.
    let mut other = restart.clone();
    other.rent_params = RentParams::CLASSIC;
    assert_ne!(other.config_hash(), restart.config_hash());
}

#[test]
fn restart_corrupt_truncated_rejected_and_previous_generation_kept() {
    let dir = TempDir::new("restart");
    let path = dir.0.join("restart.bin");
    let first = sample_restart(100);
    let second = sample_restart(101);
    save_restart_state(&path, &first).unwrap();
    save_restart_state(&path, &second).unwrap();
    assert_eq!(load_restart_state(&path).unwrap().slot, 101);

    // Corrupt the primary: load refuses, previous generation is
    // the explicit reported fallback.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[40] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    assert!(load_restart_state(&path).is_err());
    let loaded = load_restart_state_or_previous(&path).unwrap();
    assert!(loaded.used_previous);
    assert_eq!(loaded.restart.slot, 100);
    assert!(loaded.primary_error.is_some());

    // Truncation and trailing bytes refused at decode.
    let encoded = encode_restart_state(&first).unwrap();
    assert!(decode_restart_state(&encoded[..encoded.len() / 2]).is_err());
    assert!(decode_restart_state(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decode_restart_state(&trailing).is_err());

    // Oversize lookup table refused, never silently truncated.
    let mut oversize = first.clone();
    oversize
        .lookup_tables
        .insert(account_id(51), vec![account_id(1); 257]);
    assert!(validate_restart_state(&oversize).is_err());
    assert!(encode_restart_state(&oversize).is_err());
}

// ---------------------------------------------------------------------------
// Signed checkpoints
// ---------------------------------------------------------------------------

#[test]
fn signed_checkpoint_chain_forgery_and_rollback() {
    let anchor = operator_anchor();
    let first = sample_restart(100);
    let second = sample_restart(101);
    let signed1 = sign_checkpoint(
        &OPERATOR_SEED,
        checkpoint_of_restart(&first, genesis(), GENESIS_HASH),
    )
    .unwrap();
    let signed2 = sign_checkpoint(
        &OPERATOR_SEED,
        checkpoint_of_restart(&second, genesis(), signed1.checkpoint.checkpoint_hash()),
    )
    .unwrap();
    assert_eq!(
        verify_signed_checkpoint(&anchor, &signed1).unwrap(),
        signed1.checkpoint
    );
    let tip = verify_checkpoint_chain(&anchor, &[signed1, signed2]).unwrap();
    assert_eq!(tip.slot, 101);

    // Envelope codec roundtrip; truncated/trailing refused.
    let encoded = signed1.encode();
    assert_eq!(SignedCheckpoint::decode(&encoded).unwrap(), signed1);
    assert!(SignedCheckpoint::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(SignedCheckpoint::decode(&trailing).is_err());

    // Tampered field breaks the signature.
    let mut tampered = signed1;
    tampered.checkpoint.slot = 999;
    assert!(verify_signed_checkpoint(&anchor, &tampered).is_err());

    // Attacker-signed checkpoint refused by pinning.
    let attacker = sign_checkpoint(
        &ATTACKER_SEED,
        checkpoint_of_restart(&first, genesis(), GENESIS_HASH),
    )
    .unwrap();
    assert!(verify_signed_checkpoint(&anchor, &attacker).is_err());

    // Dropped first / reordered chain breaks the link.
    assert!(verify_checkpoint_chain(&anchor, &[signed2]).is_err());
    assert!(verify_checkpoint_chain(&anchor, &[signed2, signed1]).is_err());
    assert!(verify_checkpoint_chain(&anchor, &[]).is_err());

    // Rollback gate against the tip as high-water.
    assert!(check_checkpoint_not_rolled_back(&tip, &signed1.checkpoint).is_err());
    check_checkpoint_not_rolled_back(&tip, &tip).unwrap();
    let mut fork = tip;
    fork.state_root = hash(0xEE);
    assert!(check_checkpoint_not_rolled_back(&tip, &fork).is_err());
}

#[test]
fn checkpoint_catches_forged_self_consistent_restart() {
    let anchor = operator_anchor();
    let restart = sample_restart(100);
    let signed = sign_checkpoint(
        &OPERATOR_SEED,
        checkpoint_of_restart(&restart, genesis(), GENESIS_HASH),
    )
    .unwrap();
    verify_restart_against_checkpoint(&anchor, &signed, &restart).unwrap();

    // Pruned seen-set: same accounts/root/next_seq, self-consistent
    // unkeyed hashes (envelope decodes fine) — checkpoint refuses.
    let mut pruned = restart.clone();
    pruned.snapshot.seen.clear();
    assert!(decode_restart_state(&encode_restart_state(&pruned).unwrap()).is_ok());
    let err = verify_restart_against_checkpoint(&anchor, &signed, &pruned).unwrap_err();
    assert!(err.contains("seen_hash"), "unexpected: {err}");

    // Substituted configuration (rent) refused.
    let mut reconfigured = restart.clone();
    reconfigured.rent_params = RentParams::CLASSIC;
    let err = verify_restart_against_checkpoint(&anchor, &signed, &reconfigured).unwrap_err();
    assert!(err.contains("config_hash"), "unexpected: {err}");

    // Substituted balances refused via root/snapshot hash.
    let mut forged = restart.clone();
    forged.snapshot.state.insert(
        account_id(1),
        AccountState {
            lamports: 999_000_000,
            owner: account_id(99),
            data: vec![],
            nonce: 5,
            version: 12,
        },
    );
    assert!(verify_restart_against_checkpoint(&anchor, &signed, &forged).is_err());
}

// ---------------------------------------------------------------------------
// Journal binding + crash recovery
// ---------------------------------------------------------------------------

#[test]
fn journal_binding_and_restore_replay() {
    let dir = TempDir::new("journal");
    let journal_path = dir.0.join("journal.bin");
    let mut restart = sample_restart(100);
    let root = restart.state_root();
    let mut journal = Journal::open(&journal_path).unwrap();
    let head = journal
        .append_batch_with_next_seq(77, 77, &[vec![0xde, 0xad]], root)
        .unwrap();
    drop(journal);
    let records = read_journal(&journal_path).unwrap();
    restart.journal_head = head;
    restart.journal_records = 1;

    verify_restart_journal_binding(&restart, &records).unwrap();
    let (pipeline, report) = restore_and_replay(restart.clone(), &records, 2).unwrap();
    assert_eq!(report.final_root, root);
    assert_eq!(report.batches, 1);
    assert!(pipeline.blockhash_queue().is_some(), "lifetime restored");

    // Truncated journal (empty) does not pair with this restart.
    assert!(verify_restart_journal_binding(&restart, &[]).is_err());
    assert!(restore_and_replay(restart, &[], 2).is_err());
}

#[test]
fn crash_recovery_torn_journal_tail_with_restart_state() {
    let dir = TempDir::new("crash");
    let journal_path = dir.0.join("journal.bin");
    let restart_path = dir.0.join("restart.bin");
    let mut restart = sample_restart(100);
    let root = restart.state_root();
    let mut journal = Journal::open(&journal_path).unwrap();
    let head = journal
        .append_batch_with_next_seq(77, 77, &[vec![0xde, 0xad]], root)
        .unwrap();
    drop(journal);
    restart.journal_head = head;
    restart.journal_records = 1;
    save_restart_state(&restart_path, &restart).unwrap();
    let signed = sign_checkpoint(
        &OPERATOR_SEED,
        checkpoint_of_restart(&restart, genesis(), GENESIS_HASH),
    )
    .unwrap();

    // Simulate crash mid-append: torn tail bytes.
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&journal_path)
            .unwrap();
        file.write_all(&[0xAA; 37]).unwrap();
        file.sync_all().unwrap();
    }
    assert!(read_journal(&journal_path).is_err());
    let salvage = salvage_journal(&journal_path).unwrap();
    assert_eq!(salvage.records.len(), 1);
    assert_eq!(salvage.dropped_bytes, 37);
    let truncation = truncate_journal_to_valid(&journal_path).unwrap();
    assert_eq!(truncation.kept_records, 1);
    assert!(truncation.backup_path.expect("torn backup").exists());

    // Full recovery: authenticated restart + salvaged journal.
    let loaded = load_restart_state(&restart_path).unwrap();
    verify_restart_against_checkpoint(&operator_anchor(), &signed, &loaded).unwrap();
    let records = read_journal(&journal_path).unwrap();
    let (_, report) = restore_and_replay(loaded, &records, 2).unwrap();
    assert_eq!(report.final_root, root);
}

#[test]
fn checkpoint_fields_are_all_bound() {
    // Every checkpoint field mutation breaks verification.
    let anchor = operator_anchor();
    let restart = sample_restart(100);
    let signed = sign_checkpoint(
        &OPERATOR_SEED,
        checkpoint_of_restart(&restart, genesis(), GENESIS_HASH),
    )
    .unwrap();
    let mutations: Vec<Box<dyn Fn(&mut Checkpoint)>> = vec![
        Box::new(|c| c.genesis_hash = hash(0x01)),
        Box::new(|c| c.slot += 1),
        Box::new(|c| c.state_root = hash(0x02)),
        Box::new(|c| c.snapshot_hash = hash(0x03)),
        Box::new(|c| c.config_hash = hash(0x04)),
        Box::new(|c| c.seen_hash = hash(0x05)),
        Box::new(|c| c.next_seq += 1),
        Box::new(|c| c.prev_checkpoint_hash = hash(0x06)),
    ];
    for mutate in mutations {
        let mut forged: SignedCheckpoint = signed;
        mutate(&mut forged.checkpoint);
        assert!(verify_signed_checkpoint(&anchor, &forged).is_err());
    }
}
