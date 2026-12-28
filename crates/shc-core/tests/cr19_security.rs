//! Security hardening fault injection: keyguard
//! record-before-sign under clean and partial persist failure,
//! withdrawer refusal on every path, bound-signer ceilings, and
//! admission caps under flood. Every failure must produce no
//! signature, charge nothing, and leave honest traffic able to
//! proceed; a conflicting second signature must stay impossible
//! even when the store reports failure after applying the write.

use shc_core::admission_control::*;
use shc_core::auth::sign_message;
use shc_core::key_isolation::*;
use shc_core::keyguard::*;
use shc_core::types::AccountId;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

const GENESIS: [u8; 32] = [0xA5; 32];
const IDENTITY_SEED: [u8; 32] = [0x11; 32];
const VOTE_SEED: [u8; 32] = [0x22; 32];

fn pubkey(seed: &[u8; 32]) -> AccountId {
    sign_message(seed, b"").1
}

fn policy() -> KeyguardPolicy {
    KeyguardPolicy::new(GENESIS, pubkey(&IDENTITY_SEED), pubkey(&[0x33; 32]))
}

fn vote_request(slot: u64, nonce: u64, block: u8) -> KeyguardRequest {
    KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        pubkey(&[0x33; 32]),
        slot,
        slot.saturating_add(100),
        nonce,
        [block; 32],
    )
}

/// Store with fault-injected persist: 0 = healthy, 1 = fail
/// without applying, 2 = apply the write and *then* fail (the
/// rename-succeeded, directory-fsync-failed case).
struct FaultStore {
    inner: InMemoryStateStore,
    mode: Arc<AtomicU8>,
}

impl KeyguardStateStore for FaultStore {
    fn load(&mut self, fresh: KeyguardState) -> Result<KeyguardState, KeyguardError> {
        self.inner.load(fresh)
    }
    fn persist(&mut self, state: &KeyguardState) -> Result<(), KeyguardError> {
        match self.mode.load(Ordering::SeqCst) {
            1 => Err(KeyguardError::StatePersistFailed),
            2 => {
                self.inner.persist(state)?;
                Err(KeyguardError::StatePersistFailed)
            }
            _ => self.inner.persist(state),
        }
    }
}

fn fault_server(mode: Arc<AtomicU8>) -> KeyguardServer<FaultStore> {
    KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        FaultStore {
            inner: InMemoryStateStore::new(),
            mode,
        },
    )
    .unwrap()
}

#[test]
fn partial_persist_failure_blocks_conflicting_sign() {
    // The record may already be on disk even though persist
    // reported failure. Signing a conflicting block now, then
    // restarting onto the partially applied record and answering
    // its exact repeat, would produce two conflicting signatures.
    // The withheld record must block the conflict in-process.
    let mode = Arc::new(AtomicU8::new(2));
    let mut server = fault_server(mode.clone());
    let first = vote_request(100, 1, 0xB1);
    assert_eq!(
        server.handle_request(&first),
        Err(KeyguardError::StatePersistFailed)
    );
    assert_eq!(server.counts().approved, 0);
    assert!(server.state().last_vote.is_none(), "not durable yet");
    let pending = server.pending_record(KeyPurpose::Vote).expect("withheld");
    assert_eq!(pending.slot, 100);
    assert_eq!(pending.block_hash, [0xB1; 32]);

    // Disk healthy again, but the withheld record still governs.
    mode.store(0, Ordering::SeqCst);
    assert_eq!(
        server.handle_request(&vote_request(100, 2, 0xB2)),
        Err(KeyguardError::DoubleSignRefused {
            purpose: KeyPurpose::Vote,
            slot: 100
        })
    );
    assert_eq!(
        server.handle_request(&vote_request(99, 2, 0xB1)),
        Err(KeyguardError::SlotRollback {
            last_slot: 100,
            supplied_slot: 99
        })
    );
    assert!(matches!(
        server.handle_request(&vote_request(101, 1, 0xB3)),
        Err(KeyguardError::NonceRefused { .. })
    ));
    assert_eq!(server.counts().approved, 0);

    // Exact repeat re-persists first, then signs exactly once.
    let sig = server.handle_request(&first).unwrap();
    assert!(verify_keyguard_signature(&pubkey(&VOTE_SEED), &first, &sig));
    assert!(server.pending_record(KeyPurpose::Vote).is_none());
    assert_eq!(server.state().last_vote, Some(pending));
    assert_eq!(server.counts().approved, 1);
    // And the conflict stays refused afterwards.
    assert!(matches!(
        server.handle_request(&vote_request(100, 2, 0xB2)),
        Err(KeyguardError::DoubleSignRefused { .. })
    ));
}

#[test]
fn clean_persist_failure_withheld_until_superseded() {
    let mode = Arc::new(AtomicU8::new(1));
    let mut server = fault_server(mode.clone());
    assert_eq!(
        server.handle_request(&vote_request(100, 1, 0xB1)),
        Err(KeyguardError::StatePersistFailed)
    );
    // While the store is still failing, a conflict is refused as
    // a double-sign, not waved through to another persist attempt.
    assert!(matches!(
        server.handle_request(&vote_request(100, 2, 0xB2)),
        Err(KeyguardError::DoubleSignRefused { .. })
    ));
    // Exact repeat while still failing: still no signature.
    assert_eq!(
        server.handle_request(&vote_request(100, 1, 0xB1)),
        Err(KeyguardError::StatePersistFailed)
    );
    assert_eq!(server.counts().approved, 0);
    assert_eq!(server.counts().persist_failures, 2);

    // A later request whose record persists supersedes the
    // withheld one; the withheld exact repeat is then a rollback.
    mode.store(0, Ordering::SeqCst);
    assert!(server.handle_request(&vote_request(101, 2, 0xB3)).is_ok());
    assert!(server.pending_record(KeyPurpose::Vote).is_none());
    assert!(matches!(
        server.handle_request(&vote_request(100, 1, 0xB1)),
        Err(KeyguardError::SlotRollback { .. })
    ));
}

#[test]
fn first_request_slot_ceiling_prevents_lockout() {
    let mut server = KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        InMemoryStateStore::new(),
    )
    .unwrap();
    // A fresh keyguard has no last slot for the jump cap to
    // measure from; the absolute ceiling is what refuses these.
    for slot in [MAX_SIGNABLE_SLOT + 1, u64::MAX - 100] {
        assert_eq!(
            server.handle_request(&vote_request(slot, 1, 0xB1)),
            Err(KeyguardError::SlotJumpTooLarge {
                last_slot: 0,
                supplied_slot: slot
            })
        );
    }
    assert_eq!(server.counts().approved, 0);
    assert!(server.state().last_vote.is_none());
    // Refusals consumed nothing: an honest first vote still signs.
    assert!(server.handle_request(&vote_request(100, 1, 0xB1)).is_ok());

    // Boundary: the ceiling slot itself is signable.
    let mut server = KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        InMemoryStateStore::new(),
    )
    .unwrap();
    assert!(
        server
            .handle_request(&vote_request(MAX_SIGNABLE_SLOT, 1, 0xB1))
            .is_ok()
    );
}

#[test]
fn withdrawer_refused_on_every_keyguard_path() {
    let mut server = KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        InMemoryStateStore::new(),
    )
    .unwrap();
    for purpose in [
        KeyPurpose::Withdraw,
        KeyPurpose::StakeStaker,
        KeyPurpose::StakeWithdrawer,
        KeyPurpose::Work,
    ] {
        let request = KeyguardRequest::new(
            purpose,
            GENESIS,
            pubkey(&IDENTITY_SEED),
            pubkey(&[0x33; 32]),
            100,
            200,
            1,
            [0xB1; 32],
        );
        assert_eq!(
            server.handle_request(&request),
            Err(KeyguardError::PurposeRefused { purpose })
        );
        assert!(server.metadata(purpose).is_none());
        assert!(server.pending_record(purpose).is_none());
        // No signature verifies for a cold purpose through the
        // keyguard verifier, whatever bytes are presented.
        assert!(!verify_keyguard_signature(
            &pubkey(&VOTE_SEED),
            &request,
            &[7u8; 64]
        ));
    }
    assert_eq!(server.counts().approved, 0);
    assert_eq!(server.counts().refused_purpose, 4);

    // A client pinned to a cold purpose is refused before the wire.
    let (client_stream, _server_stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let config = KeyguardClientConfig {
        purpose: KeyPurpose::StakeWithdrawer,
        expected_public_key: pubkey(&VOTE_SEED),
        genesis_hash: GENESIS,
        validator_identity: pubkey(&IDENTITY_SEED),
        vote_account: pubkey(&[0x33; 32]),
    };
    assert_eq!(
        KeyguardClient::connect(client_stream, config).map(|_| ()),
        Err(KeyguardError::InvalidPolicy)
    );

    // Crafted raw wire frames naming withdraw (3) and
    // stake-withdrawer (5), bypassing the client API.
    let (mut client_stream, mut server_stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let serve = std::thread::spawn(move || {
        let mut server = KeyguardServer::new(
            policy(),
            IDENTITY_SEED,
            VOTE_SEED,
            InMemoryStateStore::new(),
        )
        .unwrap();
        let handled = serve_connection(&mut server, &mut server_stream);
        (handled, server.counts())
    });
    for (code, purpose) in [
        (3u8, KeyPurpose::Withdraw),
        (5u8, KeyPurpose::StakeWithdrawer),
    ] {
        let mut frame = [0u8; KEYGUARD_REQUEST_LEN];
        frame[..6].copy_from_slice(KEYGUARD_MAGIC);
        frame[6] = KEYGUARD_WIRE_VERSION;
        frame[7] = 2; // sign
        frame[8] = code;
        client_stream.write_all(&frame).unwrap();
        let mut response = [0u8; KEYGUARD_RESPONSE_LEN];
        client_stream.read_exact(&mut response).unwrap();
        assert_eq!(response[7], 1, "status must be refused");
        assert_eq!(
            u16::from_le_bytes(response[10..12].try_into().unwrap()),
            KeyguardError::PurposeRefused { purpose }.code()
        );
        assert_eq!(&response[108..172], &[0u8; 64], "no signature bytes");
    }
    drop(client_stream);
    let (handled, counts) = serve.join().unwrap();
    assert_eq!(handled, 2);
    assert_eq!(counts.approved, 0);
    assert_eq!(counts.refused_purpose, 2);
}

/// Store that loads a caller-crafted state verbatim.
struct CraftedStore(KeyguardState);

impl KeyguardStateStore for CraftedStore {
    fn load(&mut self, _fresh: KeyguardState) -> Result<KeyguardState, KeyguardError> {
        Ok(self.0)
    }
    fn persist(&mut self, _state: &KeyguardState) -> Result<(), KeyguardError> {
        Ok(())
    }
}

#[test]
fn crafted_loaded_state_refused_whatever_the_store() {
    let base = KeyguardState {
        genesis_hash: GENESIS,
        validator_identity: pubkey(&IDENTITY_SEED),
        identity_public_key: pubkey(&IDENTITY_SEED),
        vote_public_key: pubkey(&VOTE_SEED),
        vote_account: pubkey(&[0x33; 32]),
        last_identity: None,
        last_vote: None,
    };
    let digest_for = |slot: u64, expiry_slot: u64| {
        structured_digest(
            KeyPurpose::Vote,
            &GENESIS,
            &pubkey(&IDENTITY_SEED),
            &pubkey(&[0x33; 32]),
            slot,
            expiry_slot,
            1,
            &[0xB1; 32],
        )
    };
    let cases = [
        // Digest that does not recompute from the declared fields.
        LastSigned {
            slot: 100,
            expiry_slot: 200,
            nonce: 1,
            block_hash: [0xB1; 32],
            digest: [4u8; 32],
        },
        // Slot-ceiling lockout record, digest self-consistent.
        LastSigned {
            slot: MAX_SIGNABLE_SLOT + 1_000,
            expiry_slot: MAX_SIGNABLE_SLOT + 1_100,
            nonce: 1,
            block_hash: [0xB1; 32],
            digest: digest_for(MAX_SIGNABLE_SLOT + 1_000, MAX_SIGNABLE_SLOT + 1_100),
        },
        // Forever window, digest self-consistent.
        LastSigned {
            slot: 100,
            expiry_slot: 100 + MAX_SLOT_WINDOW + 1,
            nonce: 1,
            block_hash: [0xB1; 32],
            digest: digest_for(100, 100 + MAX_SLOT_WINDOW + 1),
        },
    ];
    for last_vote in cases {
        let mut state = base;
        state.last_vote = Some(last_vote);
        assert!(matches!(
            KeyguardServer::new(policy(), IDENTITY_SEED, VOTE_SEED, CraftedStore(state)),
            Err(KeyguardError::StateUnavailable)
        ));
    }
    // The honest version of the same record loads fine.
    let mut state = base;
    state.last_vote = Some(LastSigned {
        slot: 100,
        expiry_slot: 200,
        nonce: 1,
        block_hash: [0xB1; 32],
        digest: digest_for(100, 200),
    });
    assert!(KeyguardServer::new(policy(), IDENTITY_SEED, VOTE_SEED, CraftedStore(state)).is_ok());
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let unique = format!(
            "shc-cr19-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn planted_temp_files_do_not_block_state_persist() {
    let dir = TempDir::new("planted-tmp");
    let state_path = dir.0.join("keyguard.state");
    // Planted files at the predictable temp names, including the
    // old pid-only name and a run of counter names.
    let mut planted = vec![
        dir.0
            .join(format!(".keyguard.state.tmp-{}", std::process::id())),
    ];
    for counter in 0..16 {
        planted.push(dir.0.join(format!(
            ".keyguard.state.tmp-{}-{counter}",
            std::process::id()
        )));
    }
    for path in &planted {
        std::fs::write(path, b"planted").unwrap();
    }
    let mut server = KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        FileStateStore::new(&state_path, StateInit::InitializeNew),
    )
    .unwrap();
    assert!(server.handle_request(&vote_request(100, 1, 0xB1)).is_ok());
    drop(server);
    // Planted files were neither followed nor deleted, and the
    // real state survives a restart with double-sign memory.
    for path in &planted {
        assert_eq!(std::fs::read(path).unwrap(), b"planted");
    }
    let mut server = KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        FileStateStore::new(&state_path, StateInit::RequireExisting),
    )
    .unwrap();
    assert!(matches!(
        server.handle_request(&vote_request(100, 2, 0xB2)),
        Err(KeyguardError::DoubleSignRefused { .. })
    ));
}

#[test]
fn trickling_peer_cannot_hold_the_serve_loop() {
    let dir = TempDir::new("trickle");
    let socket_path = dir.0.join("keyguard.sock");
    let listener = bind_keyguard_unix(&socket_path, SocketAccess::OwnerOnly).unwrap();
    let mut server = KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        InMemoryStateStore::new(),
    )
    .unwrap();
    // Out-of-range deadlines serve nobody, fail closed.
    assert_eq!(
        serve_unix_listener_with_io_timeout(&listener, &mut server, Some(1), Duration::ZERO),
        0
    );
    assert_eq!(
        serve_unix_listener_with_io_timeout(
            &listener,
            &mut server,
            Some(1),
            DEFAULT_IO_TIMEOUT + Duration::from_secs(1)
        ),
        0
    );
    let serve = std::thread::spawn(move || {
        let served = serve_unix_listener_with_io_timeout(
            &listener,
            &mut server,
            Some(2),
            Duration::from_millis(100),
        );
        (served, server.counts())
    });

    // Trickle: one byte, then silence past the frame deadline.
    let mut raw = std::os::unix::net::UnixStream::connect(&socket_path).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    raw.write_all(b"S").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let _ = raw.write_all(&[0u8; KEYGUARD_REQUEST_LEN - 1]);
    let mut response = [0u8; KEYGUARD_RESPONSE_LEN];
    let read = raw.read(&mut response).unwrap_or(0);
    assert_eq!(read, 0, "trickled frame must get no response");
    drop(raw);

    // The next, honest connection is served normally.
    let config = KeyguardClientConfig {
        purpose: KeyPurpose::Vote,
        expected_public_key: pubkey(&VOTE_SEED),
        genesis_hash: GENESIS,
        validator_identity: pubkey(&IDENTITY_SEED),
        vote_account: pubkey(&[0x33; 32]),
    };
    let mut client = connect_keyguard_unix(&socket_path, config).unwrap();
    assert!(client.sign_vote([0xB1; 32], 100, 200, 1).is_ok());
    drop(client);

    let (served, counts) = serve.join().unwrap();
    assert_eq!(served, 2);
    assert_eq!(counts.approved, 1);
}

fn fake_response(error_code: u16, ok: bool) -> [u8; KEYGUARD_RESPONSE_LEN] {
    let mut response = [0u8; KEYGUARD_RESPONSE_LEN];
    response[..6].copy_from_slice(KEYGUARD_MAGIC);
    response[6] = KEYGUARD_WIRE_VERSION;
    response[7] = if ok { 0 } else { 1 }; // STATUS_OK=0, STATUS_REFUSED=1
    response[8] = 2; // vote
    response[10..12].copy_from_slice(&error_code.to_le_bytes());
    response[12..44].copy_from_slice(&pubkey(&VOTE_SEED));
    response[44..76].copy_from_slice(&GENESIS);
    response[76..108].copy_from_slice(&pubkey(&IDENTITY_SEED));
    response
}

fn vote_client_config() -> KeyguardClientConfig {
    KeyguardClientConfig {
        purpose: KeyPurpose::Vote,
        expected_public_key: pubkey(&VOTE_SEED),
        genesis_hash: GENESIS,
        validator_identity: pubkey(&IDENTITY_SEED),
        vote_account: pubkey(&[0x33; 32]),
    }
}

#[test]
fn client_poisons_on_unknown_refusal_code_and_bad_hello() {
    // Hello that claims ok but carries an error code.
    let (client_stream, mut fake) = std::os::unix::net::UnixStream::pair().unwrap();
    let fake_thread = std::thread::spawn(move || {
        let mut frame = [0u8; KEYGUARD_REQUEST_LEN];
        fake.read_exact(&mut frame).unwrap();
        fake.write_all(&fake_response(7, true)).unwrap();
    });
    assert_eq!(
        KeyguardClient::connect(client_stream, vote_client_config()).map(|_| ()),
        Err(KeyguardError::ChannelUnavailable)
    );
    fake_thread.join().unwrap();

    // Refusal with an unknown error code: poison, do not guess.
    let (client_stream, mut fake) = std::os::unix::net::UnixStream::pair().unwrap();
    let fake_thread = std::thread::spawn(move || {
        let mut frame = [0u8; KEYGUARD_REQUEST_LEN];
        fake.read_exact(&mut frame).unwrap(); // hello
        fake.write_all(&fake_response(0, true)).unwrap();
        fake.read_exact(&mut frame).unwrap(); // sign
        fake.write_all(&fake_response(99, false)).unwrap();
    });
    let mut client = KeyguardClient::connect(client_stream, vote_client_config()).unwrap();
    assert_eq!(
        client.sign_vote([0xB1; 32], 100, 200, 1),
        Err(KeyguardError::ChannelUnavailable)
    );
    assert!(client.is_poisoned());
    fake_thread.join().unwrap();
}

// ---- Key isolation -------------------------------------------------

fn guard_config(allow_unbound_signing: bool) -> GuardConfig {
    GuardConfig {
        max_signatures_per_window: 100,
        window_ms: 1_000,
        max_total_signatures: None,
        audit_capacity: 64,
        allow_unbound_signing,
        authorized_validator: None,
    }
}

fn bound_ctx(
    signer: &InProcessTestSigner,
    slot: u64,
    expiry_slot: u64,
    nonce: u64,
) -> BoundContext {
    BoundContext {
        genesis_hash: GENESIS,
        validator: signer.metadata().public_key,
        slot,
        expiry_slot,
        nonce,
    }
}

#[test]
fn bound_window_and_slot_ceilings_enforced_everywhere() {
    let signer = InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote);
    let mut guarded = GuardedSigner::new(signer, guard_config(false)).unwrap();
    let signer = InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote);

    // Forever window and ceiling-busting slot, through the guard.
    for ctx in [
        bound_ctx(&signer, 100, 100 + MAX_BOUND_SLOT_WINDOW + 1, 1),
        bound_ctx(&signer, MAX_BOUND_SLOT + 1, MAX_BOUND_SLOT + 11, 1),
        bound_ctx(&signer, 100, u64::MAX, 1),
    ] {
        assert!(matches!(
            guarded.sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx, 0),
            Err(SignError::InvalidSlotWindow { .. })
        ));
    }
    assert_eq!(guarded.counts().approved, 0);
    // Rejections consumed no nonce: nonce 1 still signs, at the
    // exact window boundary.
    let ctx = bound_ctx(&signer, 100, 100 + MAX_BOUND_SLOT_WINDOW, 1);
    let sig = guarded
        .sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx, 0)
        .unwrap();
    assert!(verify_purpose_signature_bound(
        &signer.metadata().public_key,
        KeyPurpose::Vote,
        &[1u8; 32],
        &GENESIS,
        &signer.metadata().public_key,
        ctx.slot,
        ctx.expiry_slot,
        ctx.nonce,
        &sig
    ));
    // The same signature does not verify under an over-wide window.
    assert!(!verify_purpose_signature_bound(
        &signer.metadata().public_key,
        KeyPurpose::Vote,
        &[1u8; 32],
        &GENESIS,
        &signer.metadata().public_key,
        ctx.slot,
        ctx.expiry_slot + 1,
        ctx.nonce,
        &sig
    ));

    // Direct signers enforce the same ceilings, including the
    // withdraw stub (window checked before channel refusal).
    let mut direct = InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote);
    let ctx = bound_ctx(&direct, 100, u64::MAX, 1);
    assert!(matches!(
        direct.sign_digest_bound(KeyPurpose::Vote, &[1u8; 32], &ctx),
        Err(SignError::InvalidSlotWindow { .. })
    ));
    let mut stub = IsolatedSignerStub::without_channel(pubkey(&[0x44; 32]), KeyPurpose::Withdraw);
    let ctx = BoundContext {
        genesis_hash: GENESIS,
        validator: pubkey(&[0x44; 32]),
        slot: 100,
        expiry_slot: u64::MAX,
        nonce: 1,
    };
    assert!(matches!(
        stub.sign_digest_bound(KeyPurpose::Withdraw, &[1u8; 32], &ctx),
        Err(SignError::InvalidSlotWindow { .. })
    ));
}

#[test]
fn bound_nonce_jump_cannot_lock_out_context() {
    let signer = InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote);
    let mut guarded = GuardedSigner::new(signer, guard_config(false)).unwrap();
    let signer = InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote);
    for nonce in [u64::MAX, MAX_BOUND_NONCE_JUMP + 1] {
        let ctx = bound_ctx(&signer, 100, 200, nonce);
        assert_eq!(
            guarded.sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx, 0),
            Err(SignError::NonceReplay {
                last_nonce: 0,
                supplied_nonce: nonce
            })
        );
    }
    let ctx = bound_ctx(&signer, 100, 200, 1);
    guarded
        .sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx, 0)
        .unwrap();
    // A jump to u64::MAX from a live context is refused the same way.
    let ctx = bound_ctx(&signer, 101, 201, u64::MAX);
    assert!(matches!(
        guarded.sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx, 1),
        Err(SignError::NonceReplay { last_nonce: 1, .. })
    ));
    let ctx = bound_ctx(&signer, 101, 201, 2);
    guarded
        .sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx, 1)
        .unwrap();
    assert_eq!(guarded.counts().approved, 2);
}

#[test]
fn signer_timestamp_ceiling_prevents_clock_poisoning() {
    let mut guarded = GuardedSigner::new(
        InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote),
        guard_config(true),
    )
    .unwrap();
    // Purpose mismatch is still reported as one, even absurdly dated.
    assert!(matches!(
        guarded.sign_digest_at(KeyPurpose::Withdraw, &[1u8; 32], u64::MAX),
        Err(SignError::PurposeMismatch { .. })
    ));
    for now_ms in [u64::MAX, MAX_SIGNER_NOW_MS + 1] {
        assert_eq!(
            guarded.sign_digest_at(KeyPurpose::Vote, &[1u8; 32], now_ms),
            Err(SignError::InvalidTimestamp {
                supplied_ms: now_ms
            })
        );
    }
    assert_eq!(guarded.counts().approved, 0);
    // The clock was not poisoned: real time still signs.
    guarded
        .sign_digest_at(KeyPurpose::Vote, &[1u8; 32], 100)
        .unwrap();
    guarded
        .sign_digest_at(KeyPurpose::Vote, &[2u8; 32], 101)
        .unwrap();

    // Rotation at an absurd timestamp is refused, key unchanged.
    let before = guarded.metadata().public_key;
    assert!(matches!(
        guarded.rotate_inner(
            InProcessTestSigner::new([0x55; 32], KeyPurpose::Vote),
            u64::MAX
        ),
        Err(SignError::InvalidTimestamp { .. })
    ));
    assert_eq!(guarded.metadata().public_key, before);
    assert_eq!(guarded.counts().key_rotations, 0);
}

#[test]
fn cold_purpose_separation_under_guard() {
    // A vote guard cannot be talked into withdraw signatures,
    // bound or unbound, and the probes consume no quota.
    let signer = InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote);
    let mut guarded = GuardedSigner::new(signer, guard_config(true)).unwrap();
    let signer = InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote);
    assert!(matches!(
        guarded.sign_digest_at(KeyPurpose::Withdraw, &[1u8; 32], 0),
        Err(SignError::PurposeMismatch { .. })
    ));
    let ctx = bound_ctx(&signer, 100, 200, 1);
    assert!(matches!(
        guarded.sign_digest_bound_at(KeyPurpose::StakeWithdrawer, &[1u8; 32], &ctx, 0),
        Err(SignError::PurposeMismatch { .. })
    ));
    guarded
        .sign_digest_at(KeyPurpose::Vote, &[1u8; 32], 0)
        .unwrap();

    // A withdraw guard signs only withdraw, bound to its context,
    // and the signature verifies for no other purpose.
    let withdraw_signer = InProcessTestSigner::new([0x66; 32], KeyPurpose::Withdraw);
    let withdraw_key = withdraw_signer.metadata().public_key;
    let mut guarded = GuardedSigner::new(withdraw_signer, guard_config(false)).unwrap();
    let ctx = BoundContext {
        genesis_hash: GENESIS,
        validator: withdraw_key,
        slot: 100,
        expiry_slot: 200,
        nonce: 1,
    };
    let sig = guarded
        .sign_digest_bound_at(KeyPurpose::Withdraw, &[9u8; 32], &ctx, 0)
        .unwrap();
    assert!(verify_purpose_signature_bound(
        &withdraw_key,
        KeyPurpose::Withdraw,
        &[9u8; 32],
        &GENESIS,
        &withdraw_key,
        100,
        200,
        1,
        &sig
    ));
    assert!(!verify_purpose_signature_bound(
        &withdraw_key,
        KeyPurpose::Vote,
        &[9u8; 32],
        &GENESIS,
        &withdraw_key,
        100,
        200,
        1,
        &sig
    ));

    // Production set: a stub withdraw key is not production
    // isolation, and reusing the withdraw key as stake-withdrawer
    // defeats separation even when both claim isolation.
    let meta = |seed: u8, purpose: KeyPurpose, isolation: IsolationLevel| KeyMetadata {
        public_key: pubkey(&[seed; 32]),
        purpose,
        isolation,
    };
    let keys = [
        meta(1, KeyPurpose::Identity, IsolationLevel::IsolatedExternal),
        meta(2, KeyPurpose::Vote, IsolationLevel::IsolatedExternal),
        meta(3, KeyPurpose::Withdraw, IsolationLevel::StubNonFunctional),
    ];
    assert_eq!(
        validate_production_key_set(&keys),
        Err(SignError::NotProductionIsolated {
            purpose: KeyPurpose::Withdraw
        })
    );
    let keys = [
        meta(1, KeyPurpose::Identity, IsolationLevel::IsolatedExternal),
        meta(2, KeyPurpose::Vote, IsolationLevel::IsolatedExternal),
        meta(3, KeyPurpose::Withdraw, IsolationLevel::IsolatedExternal),
        meta(
            3,
            KeyPurpose::StakeWithdrawer,
            IsolationLevel::IsolatedExternal,
        ),
    ];
    assert!(matches!(
        validate_production_key_set(&keys),
        Err(SignError::KeyReusedAcrossPurposes { .. })
    ));
}

// ---- Admission -----------------------------------------------------

fn admission_config() -> AdmissionConfig {
    AdmissionConfig {
        per_source: BucketConfig {
            capacity_tokens: 70,
            refill_tokens_per_sec: 7,
        },
        global: BucketConfig {
            capacity_tokens: 700,
            refill_tokens_per_sec: 70,
        },
        weights: CostWeights::default(),
        max_queue_count: 20,
        max_queue_bytes: 2_000,
        max_request_bytes: 1_000,
        max_tracked_sources: 4,
        unknown_reserve_count: 5,
        unknown_reserve_bytes: 500,
        max_consecutive_priority: 4,
    }
}

fn request(source: u64, class: PriorityClass, payload_id: u64) -> AdmissionRequest {
    AdmissionRequest {
        source,
        class,
        bytes: 100,
        signatures: 1,
        cu_estimate: 0,
        payload_id,
    }
}

#[test]
fn admission_request_bytes_has_hard_ceiling() {
    let mut config = admission_config();
    config.max_queue_bytes = 4 * 1024 * 1024;
    config.unknown_reserve_bytes = 1024 * 1024;
    config.max_request_bytes = MAX_REQUEST_BYTES + 1;
    assert_eq!(
        AdmissionController::new(config).unwrap_err(),
        ConfigError::ConfigTooLarge
    );
    config.max_request_bytes = MAX_REQUEST_BYTES;
    assert!(AdmissionController::new(config).is_ok());
}

#[test]
fn admission_first_call_absurd_clock_does_not_poison() {
    let mut c = AdmissionController::new(admission_config()).unwrap();
    for now_ms in [u64::MAX, MAX_INITIAL_NOW_MS + 1] {
        assert_eq!(
            c.admit(request(1, PriorityClass::Unknown, 0), now_ms),
            AdmissionDecision::Rejected(RejectionReason::InvalidRequest)
        );
    }
    assert_eq!(c.tracked_sources(), 0);
    assert_eq!(c.queue_count(), 0);
    // Real time establishes the baseline and refill still works:
    // drain the 70-token source bucket (10 x 7-token requests),
    // then one second of refill admits exactly one more.
    for i in 0..10 {
        assert!(matches!(
            c.admit(request(1, PriorityClass::Unknown, i), 1_000),
            AdmissionDecision::Admitted { .. }
        ));
        c.pop_next(1_000);
    }
    assert!(matches!(
        c.admit(request(1, PriorityClass::Unknown, 99), 1_000),
        AdmissionDecision::Rejected(RejectionReason::SourceRateLimited { .. })
    ));
    assert!(matches!(
        c.admit(request(1, PriorityClass::Unknown, 100), 2_000),
        AdmissionDecision::Admitted { .. }
    ));

    // An epoch-millisecond first call is a legitimate baseline.
    let mut c = AdmissionController::new(admission_config()).unwrap();
    assert!(matches!(
        c.admit(request(1, PriorityClass::Unknown, 0), 1_700_000_000_000),
        AdmissionDecision::Admitted { .. }
    ));
}

#[test]
fn admission_forged_source_flood_scan_is_bounded() {
    let mut config = admission_config();
    config.per_source.refill_tokens_per_sec = 0;
    config.global.capacity_tokens = 100_000;
    config.global.refill_tokens_per_sec = 0;
    config.max_tracked_sources = 2;
    let mut c = AdmissionController::new(config).unwrap();
    // Two tracked sources with partly drained, never-refilling
    // buckets: nothing can ever be pruned.
    assert!(matches!(
        c.admit(request(1, PriorityClass::Unknown, 0), 0),
        AdmissionDecision::Admitted { .. }
    ));
    assert!(matches!(
        c.admit(request(2, PriorityClass::Unknown, 1), 0),
        AdmissionDecision::Admitted { .. }
    ));
    // A forged-source flood is rejected without rescanning the
    // table per attempt once the negative prune proof exists.
    for source in 100..200u64 {
        assert_eq!(
            c.admit(request(source, PriorityClass::Unknown, source), 0),
            AdmissionDecision::Rejected(RejectionReason::SourceTableFull)
        );
    }
    assert_eq!(c.tracked_sources(), 2);
    assert_eq!(c.metrics().prune_scans_total, 1);
    assert_eq!(c.metrics().prune_entries_scanned_total, 2);
    assert_eq!(c.metrics().rejected_source_table_full, 100);
    // Queued honest entries are untouched by the flood.
    assert_eq!(c.queue_count(), 2);
    assert!(c.pop_next(0).is_some());
}

#[test]
fn admission_reserve_honest_bound() {
    // The byte reserve guarantees room for unknown requests up to
    // the reserve size, not for a maximum-size unknown request.
    let mut config = admission_config();
    config.per_source.capacity_tokens = 1_000_000;
    config.global.capacity_tokens = 1_000_000;
    config.max_queue_count = 100;
    config.max_queue_bytes = 1_000;
    config.max_tracked_sources = 100;
    config.unknown_reserve_count = 10;
    config.unknown_reserve_bytes = 100;
    let mut c = AdmissionController::new(config).unwrap();
    // Fee-paying fills everything outside the 100-byte reserve.
    for i in 0..9u64 {
        assert!(matches!(
            c.admit(request(i + 1, PriorityClass::FeePaying, i), 0),
            AdmissionDecision::Admitted { .. }
        ));
    }
    assert_eq!(c.queue_bytes(), 900);
    assert_eq!(
        c.admit(request(50, PriorityClass::FeePaying, 50), 0),
        AdmissionDecision::Rejected(RejectionReason::QueueFullBytes)
    );
    let mut big_unknown = request(51, PriorityClass::Unknown, 51);
    big_unknown.bytes = 200;
    assert_eq!(
        c.admit(big_unknown, 0),
        AdmissionDecision::Rejected(RejectionReason::QueueFullBytes)
    );
    // An unknown request that fits the reserve still enters.
    assert!(matches!(
        c.admit(request(51, PriorityClass::Unknown, 52), 0),
        AdmissionDecision::Admitted { .. }
    ));
    assert_eq!(c.queue_bytes(), 1_000);
}

#[test]
fn admission_flood_invariants_hold() {
    let config = admission_config();
    let mut c = AdmissionController::new(config).unwrap();
    // Deterministic pseudo-random fault injection: forged source
    // ids, both classes, malformed shapes, forged cancels, clock
    // regressions and future jumps, pops and expiries.
    let mut state = 0xC019_5EEDu64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut admit_calls = 0u64;
    for i in 0..5_000u64 {
        let roll = next();
        let now_ms = match roll % 16 {
            0 => u64::MAX,
            1 => 0,
            _ => i * 3,
        };
        match roll % 8 {
            0..=4 => {
                admit_calls += 1;
                let mut req = request(
                    roll % 64,
                    if roll % 3 == 0 {
                        PriorityClass::FeePaying
                    } else {
                        PriorityClass::Unknown
                    },
                    i,
                );
                match roll % 32 {
                    0 => req.bytes = 0,
                    1 => req.bytes = config.max_request_bytes + 1,
                    2 => req.signatures = MAX_SIGNATURES_PER_REQUEST + 1,
                    3 => req.cu_estimate = MAX_CU_ESTIMATE + 1,
                    4 => req.bytes = config.max_request_bytes,
                    _ => {}
                }
                let _ = c.admit(req, now_ms);
            }
            5 => {
                let _ = c.pop_next(now_ms);
            }
            6 => {
                // Forged / stale cancels free nothing and charge nothing.
                let _ = c.cancel(roll);
            }
            _ => {
                let _ = c.expire_older_than(now_ms, roll % 1_000);
            }
        }
        assert!(c.queue_count() <= config.max_queue_count);
        assert!(c.queue_bytes() <= config.max_queue_bytes);
        assert!(c.tracked_sources() <= config.max_tracked_sources);
        for source in 0..64u64 {
            let (count, bytes) = c.queued_for_source(source);
            assert!(count <= config.max_queue_count - config.unknown_reserve_count);
            assert!(
                bytes
                    <= (config.max_queue_bytes - config.unknown_reserve_bytes)
                        .max(u64::from(config.max_request_bytes))
            );
        }
    }
    let m = c.metrics();
    assert_eq!(m.admitted_fee_paying + m.admitted_unknown, m.admitted_total);
    assert_eq!(m.admitted_total + m.rejected_total, admit_calls);
    assert_eq!(
        m.rejected_invalid
            + m.rejected_oversized
            + m.rejected_cost_overflow
            + m.rejected_cost_exceeds_capacity
            + m.rejected_source_rate_limited
            + m.rejected_global_rate_limited
            + m.rejected_queue_full_count
            + m.rejected_queue_full_bytes
            + m.rejected_source_table_full
            + m.rejected_sequence_exhausted,
        m.rejected_total
    );
    assert!(m.peak_queue_count <= config.max_queue_count);
    assert!(m.peak_queue_bytes <= config.max_queue_bytes);
}
