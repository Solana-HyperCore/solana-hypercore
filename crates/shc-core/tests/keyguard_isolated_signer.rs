//! Keyguard fault-injection suite: double-sign, withdrawer refusal,
//! restart/state corruption, persist failure, wire tampering, and
//! Unix-socket isolation. Exit proof for the Keyguard track:
//! a conflicting second signature must be impossible through every
//! path tried here, and every failure must produce no signature.

use shc_core::auth::sign_message;
use shc_core::key_isolation::KeyPurpose;
use shc_core::keyguard::*;
use shc_core::types::AccountId;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const GENESIS: [u8; 32] = [0xA5; 32];
const IDENTITY_SEED: [u8; 32] = [0x11; 32];
const VOTE_SEED: [u8; 32] = [0x22; 32];

fn pubkey(seed: &[u8; 32]) -> AccountId {
    sign_message(seed, b"").1
}

fn policy() -> KeyguardPolicy {
    KeyguardPolicy::new(GENESIS, pubkey(&IDENTITY_SEED), pubkey(&[0x33; 32]))
}

fn server() -> KeyguardServer<InMemoryStateStore> {
    KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        InMemoryStateStore::new(),
    )
    .unwrap()
}

fn vote_request(slot: u64, nonce: u64, block: u8) -> KeyguardRequest {
    KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        pubkey(&[0x33; 32]),
        slot,
        slot + 100,
        nonce,
        [block; 32],
    )
}

fn identity_request(slot: u64, nonce: u64, block: u8) -> KeyguardRequest {
    KeyguardRequest::new(
        KeyPurpose::Identity,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        pubkey(&IDENTITY_SEED),
        slot,
        slot + 100,
        nonce,
        [block; 32],
    )
}

#[test]
fn vote_and_identity_sign_and_verify() {
    let mut server = server();
    let vote = vote_request(100, 1, 0xB1);
    let sig = server.handle_request(&vote).unwrap();
    assert!(verify_keyguard_signature(&pubkey(&VOTE_SEED), &vote, &sig));
    assert!(verify_keyguard_signature_at_slot(
        &pubkey(&VOTE_SEED),
        &vote,
        150,
        &sig
    ));
    assert!(!verify_keyguard_signature_at_slot(
        &pubkey(&VOTE_SEED),
        &vote,
        201,
        &sig
    ));
    // A vote signature is not an identity signature.
    assert!(!verify_keyguard_signature(
        &pubkey(&IDENTITY_SEED),
        &vote,
        &sig
    ));

    let identity = identity_request(100, 1, 0xC1);
    let sig = server.handle_request(&identity).unwrap();
    assert!(verify_keyguard_signature(
        &pubkey(&IDENTITY_SEED),
        &identity,
        &sig
    ));
    assert_eq!(server.counts().approved, 2);
    assert_eq!(server.counts().refused, 0);
    // Metadata: isolated, production-ready, and no withdraw key held.
    assert!(
        server
            .metadata(KeyPurpose::Vote)
            .unwrap()
            .is_production_ready()
    );
    assert!(server.metadata(KeyPurpose::Withdraw).is_none());
}

#[test]
fn withdrawer_and_other_cold_purposes_always_refused() {
    let mut server = server();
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
    }
    assert_eq!(server.counts().approved, 0);
    assert_eq!(server.counts().refused_purpose, 4);
    // Refusals consumed nothing: a real vote still signs.
    assert!(server.handle_request(&vote_request(100, 1, 0xB1)).is_ok());
}

#[test]
fn double_sign_rollback_and_replay_refused() {
    let mut server = server();
    let first = vote_request(100, 1, 0xB1);
    let sig = server.handle_request(&first).unwrap();

    // Exact repeat: idempotent, same signature.
    assert_eq!(server.handle_request(&first).unwrap(), sig);
    assert_eq!(server.counts().approved_idempotent_repeat, 1);

    // Same slot, different block: equivocation, refused even with a
    // fresh nonce and a self-consistent digest.
    assert_eq!(
        server.handle_request(&vote_request(100, 2, 0xB2)),
        Err(KeyguardError::DoubleSignRefused {
            purpose: KeyPurpose::Vote,
            slot: 100
        })
    );
    // Same slot and block, fresh nonce: same vote, allowed.
    assert!(server.handle_request(&vote_request(100, 2, 0xB1)).is_ok());
    // Rollback to a lower slot: refused.
    assert_eq!(
        server.handle_request(&vote_request(99, 3, 0xB1)),
        Err(KeyguardError::SlotRollback {
            last_slot: 100,
            supplied_slot: 99
        })
    );
    // Nonce replay at a higher slot: refused.
    assert!(matches!(
        server.handle_request(&vote_request(101, 2, 0xB3)),
        Err(KeyguardError::NonceRefused { .. })
    ));
    // None of the refusals consumed state: the next honest vote signs.
    assert!(server.handle_request(&vote_request(101, 3, 0xB3)).is_ok());
    assert_eq!(server.counts().refused_double_sign, 2);

    // Identity has its own double-sign memory, independent of vote.
    assert!(
        server
            .handle_request(&identity_request(100, 1, 0xC1))
            .is_ok()
    );
    assert_eq!(
        server.handle_request(&identity_request(100, 2, 0xC2)),
        Err(KeyguardError::DoubleSignRefused {
            purpose: KeyPurpose::Identity,
            slot: 100
        })
    );
}

#[test]
fn policy_mismatches_and_opaque_digest_refused() {
    let mut server = server();
    let mut wrong_genesis = vote_request(100, 1, 0xB1);
    wrong_genesis.genesis_hash = [0x5A; 32];
    assert_eq!(
        server.handle_request(&wrong_genesis),
        Err(KeyguardError::GenesisMismatch)
    );

    let wrong_validator = KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&[0x44; 32]),
        pubkey(&[0x33; 32]),
        100,
        200,
        1,
        [0xB1; 32],
    );
    assert_eq!(
        server.handle_request(&wrong_validator),
        Err(KeyguardError::ValidatorMismatch)
    );

    // Vote naming a different vote account.
    let wrong_subject = KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        pubkey(&[0x44; 32]),
        100,
        200,
        1,
        [0xB1; 32],
    );
    assert_eq!(
        server.handle_request(&wrong_subject),
        Err(KeyguardError::SubjectMismatch)
    );

    // Opaque digest: declared fields fine, digest arbitrary.
    let mut opaque = vote_request(100, 1, 0xB1);
    opaque.digest = [0x77; 32];
    assert_eq!(
        server.handle_request(&opaque),
        Err(KeyguardError::DigestMismatch)
    );

    // Zero block hash, inverted window, over-wide window.
    let zero_block = KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        pubkey(&[0x33; 32]),
        100,
        200,
        1,
        [0u8; 32],
    );
    assert_eq!(
        server.handle_request(&zero_block),
        Err(KeyguardError::ZeroBlockHash)
    );
    let inverted = KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        pubkey(&[0x33; 32]),
        200,
        100,
        1,
        [0xB1; 32],
    );
    assert!(matches!(
        server.handle_request(&inverted),
        Err(KeyguardError::InvalidSlotWindow { .. })
    ));
    let wide = KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        pubkey(&[0x33; 32]),
        100,
        100 + MAX_SLOT_WINDOW + 1,
        1,
        [0xB1; 32],
    );
    assert!(matches!(
        server.handle_request(&wide),
        Err(KeyguardError::InvalidSlotWindow { .. })
    ));

    // Lockout attempts: slot/nonce jumps to u64::MAX.
    assert!(server.handle_request(&vote_request(100, 1, 0xB1)).is_ok());
    let slot_jump = KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        pubkey(&[0x33; 32]),
        u64::MAX - 100,
        u64::MAX,
        2,
        [0xB2; 32],
    );
    assert!(matches!(
        server.handle_request(&slot_jump),
        Err(KeyguardError::SlotJumpTooLarge { .. })
    ));
    assert!(matches!(
        server.handle_request(&vote_request(101, u64::MAX, 0xB2)),
        Err(KeyguardError::NonceRefused { .. })
    ));
    assert!(server.handle_request(&vote_request(101, 2, 0xB2)).is_ok());
}

#[test]
fn server_construction_refuses_bad_key_sets() {
    // Voter == identity: purpose separation is mandatory.
    assert!(matches!(
        KeyguardServer::new(
            policy(),
            IDENTITY_SEED,
            IDENTITY_SEED,
            InMemoryStateStore::new()
        ),
        Err(KeyguardError::InvalidPolicy)
    ));
    // Identity key is not the policy validator.
    assert!(matches!(
        KeyguardServer::new(policy(), [0x44; 32], VOTE_SEED, InMemoryStateStore::new()),
        Err(KeyguardError::InvalidPolicy)
    ));
    // Zero seed / zero genesis.
    assert!(matches!(
        KeyguardServer::new(policy(), [0u8; 32], VOTE_SEED, InMemoryStateStore::new()),
        Err(KeyguardError::InvalidPolicy)
    ));
    let mut bad_policy = policy();
    bad_policy.genesis_hash = [0u8; 32];
    assert!(matches!(
        KeyguardServer::new(
            bad_policy,
            IDENTITY_SEED,
            VOTE_SEED,
            InMemoryStateStore::new()
        ),
        Err(KeyguardError::InvalidPolicy)
    ));
}

/// Store whose persist can be fault-injected from the test.
struct FaultStore {
    inner: InMemoryStateStore,
    fail_persist: Arc<AtomicBool>,
}

impl KeyguardStateStore for FaultStore {
    fn load(&mut self, fresh: KeyguardState) -> Result<KeyguardState, KeyguardError> {
        self.inner.load(fresh)
    }
    fn persist(&mut self, state: &KeyguardState) -> Result<(), KeyguardError> {
        if self.fail_persist.load(Ordering::SeqCst) {
            return Err(KeyguardError::StatePersistFailed);
        }
        self.inner.persist(state)
    }
}

#[test]
fn persist_failure_withholds_signature_and_consumes_nothing() {
    let fail = Arc::new(AtomicBool::new(true));
    let mut server = KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        FaultStore {
            inner: InMemoryStateStore::new(),
            fail_persist: fail.clone(),
        },
    )
    .unwrap();
    let request = vote_request(100, 1, 0xB1);
    assert_eq!(
        server.handle_request(&request),
        Err(KeyguardError::StatePersistFailed)
    );
    assert_eq!(server.counts().approved, 0);
    assert_eq!(server.counts().persist_failures, 1);
    assert!(server.state().last_vote.is_none());
    // Disk healthy again: the identical request signs (nonce intact).
    fail.store(false, Ordering::SeqCst);
    let sig = server.handle_request(&request).unwrap();
    assert!(verify_keyguard_signature(
        &pubkey(&VOTE_SEED),
        &request,
        &sig
    ));
}

// ---- Filesystem helpers -------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let unique = format!(
            "shc-keyguard-test-{label}-{}-{}",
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
fn state_survives_restart_and_corruption_fails_closed() {
    let dir = TempDir::new("state");
    let state_path = dir.0.join("keyguard.state");

    // Missing state under RequireExisting: refuse, never reset.
    assert!(matches!(
        KeyguardServer::new(
            policy(),
            IDENTITY_SEED,
            VOTE_SEED,
            FileStateStore::new(&state_path, StateInit::RequireExisting)
        ),
        Err(KeyguardError::StateUnavailable)
    ));

    let first_sig;
    {
        let mut server = KeyguardServer::new(
            policy(),
            IDENTITY_SEED,
            VOTE_SEED,
            FileStateStore::new(&state_path, StateInit::InitializeNew),
        )
        .unwrap();
        first_sig = server.handle_request(&vote_request(100, 1, 0xB1)).unwrap();
    }
    // Re-running first-start initialization must not erase memory.
    assert!(matches!(
        KeyguardServer::new(
            policy(),
            IDENTITY_SEED,
            VOTE_SEED,
            FileStateStore::new(&state_path, StateInit::InitializeNew)
        ),
        Err(KeyguardError::StateUnavailable)
    ));

    // Restart: double-sign still refused, exact repeat idempotent.
    {
        let mut server = KeyguardServer::new(
            policy(),
            IDENTITY_SEED,
            VOTE_SEED,
            FileStateStore::new(&state_path, StateInit::RequireExisting),
        )
        .unwrap();
        assert_eq!(
            server.handle_request(&vote_request(100, 1, 0xB1)).unwrap(),
            first_sig
        );
        assert_eq!(
            server.handle_request(&vote_request(100, 2, 0xB2)),
            Err(KeyguardError::DoubleSignRefused {
                purpose: KeyPurpose::Vote,
                slot: 100
            })
        );
        assert!(server.handle_request(&vote_request(101, 2, 0xB2)).is_ok());
    }

    // State bound to this key set: another genesis refuses to start.
    let mut other_policy = policy();
    other_policy.genesis_hash = [0x5A; 32];
    assert!(matches!(
        KeyguardServer::new(
            other_policy,
            IDENTITY_SEED,
            VOTE_SEED,
            FileStateStore::new(&state_path, StateInit::RequireExisting)
        ),
        Err(KeyguardError::StateUnavailable)
    ));

    // Corrupted state file: refuse to start.
    let mut bytes = std::fs::read(&state_path).unwrap();
    bytes[40] ^= 1;
    std::fs::write(&state_path, &bytes).unwrap();
    assert!(matches!(
        KeyguardServer::new(
            policy(),
            IDENTITY_SEED,
            VOTE_SEED,
            FileStateStore::new(&state_path, StateInit::RequireExisting)
        ),
        Err(KeyguardError::StateUnavailable)
    ));
    // Truncated state file: refuse to start.
    std::fs::write(&state_path, &bytes[..20]).unwrap();
    assert!(matches!(
        KeyguardServer::new(
            policy(),
            IDENTITY_SEED,
            VOTE_SEED,
            FileStateStore::new(&state_path, StateInit::RequireExisting)
        ),
        Err(KeyguardError::StateUnavailable)
    ));
}

#[test]
fn unix_socket_end_to_end_vote_and_identity() {
    let dir = TempDir::new("socket");
    let socket_path = dir.0.join("keyguard.sock");
    let listener = bind_keyguard_unix(&socket_path, SocketAccess::OwnerOnly).unwrap();

    // Socket is owner-only, and rebinding the live path is refused.
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(&socket_path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert!(bind_keyguard_unix(&socket_path, SocketAccess::OwnerOnly).is_err());

    let serve = std::thread::spawn(move || {
        let mut server = server();
        let served = serve_unix_listener(&listener, &mut server, Some(3));
        (served, server.counts())
    });

    let vote_config = KeyguardClientConfig {
        purpose: KeyPurpose::Vote,
        expected_public_key: pubkey(&VOTE_SEED),
        genesis_hash: GENESIS,
        validator_identity: pubkey(&IDENTITY_SEED),
        vote_account: pubkey(&[0x33; 32]),
    };
    let mut client = connect_keyguard_unix(&socket_path, vote_config).unwrap();
    assert!(client.metadata().is_production_ready());
    let sig = client.sign_vote([0xB1; 32], 100, 200, 1).unwrap();
    let request = vote_request(100, 1, 0xB1);
    // vote_request expiry is slot+100 = 200, matching the client call.
    assert!(verify_keyguard_signature(
        &pubkey(&VOTE_SEED),
        &request,
        &sig
    ));
    // Double-sign over the wire: refused, client not poisoned.
    assert!(matches!(
        client.sign_vote([0xB2; 32], 100, 200, 2),
        Err(KeyguardError::DoubleSignRefused { .. })
    ));
    assert!(!client.is_poisoned());
    assert!(client.sign_vote([0xB2; 32], 101, 201, 2).is_ok());
    drop(client);

    // Identity client on a second connection.
    let identity_config = KeyguardClientConfig {
        purpose: KeyPurpose::Identity,
        expected_public_key: pubkey(&IDENTITY_SEED),
        genesis_hash: GENESIS,
        validator_identity: pubkey(&IDENTITY_SEED),
        vote_account: pubkey(&[0x33; 32]),
    };
    let mut client = connect_keyguard_unix(&socket_path, identity_config).unwrap();
    assert!(client.sign_identity([0xC1; 32], 100, 200, 1).is_ok());
    // A vote call on an identity client is refused locally.
    assert!(matches!(
        client.sign_vote([0xB1; 32], 101, 201, 2),
        Err(KeyguardError::PurposeRefused { .. })
    ));
    drop(client);

    // Wrong pinned key: hello handshake refuses.
    let mut wrong_config = vote_config;
    wrong_config.expected_public_key = pubkey(&[0x44; 32]);
    assert_eq!(
        connect_keyguard_unix(&socket_path, wrong_config).map(|_| ()),
        Err(KeyguardError::ChannelUnavailable)
    );

    let (served, counts) = serve.join().unwrap();
    assert_eq!(served, 3);
    assert_eq!(counts.approved, 3);
    assert_eq!(counts.refused_double_sign, 1);
}

#[test]
fn socket_in_open_directory_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("open-dir");
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    let socket_path = dir.0.join("keyguard.sock");
    assert!(bind_keyguard_unix(&socket_path, SocketAccess::OwnerOnly).is_err());
    assert!(bind_keyguard_unix(&socket_path, SocketAccess::GroupShared).is_err());
}

#[test]
fn crafted_raw_withdraw_frame_refused_over_wire() {
    // Hand-build a sign frame naming the withdraw purpose (code 3),
    // bypassing the client API entirely.
    let (mut client_stream, mut server_stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let serve = std::thread::spawn(move || {
        let mut server = server();
        let handled = serve_connection(&mut server, &mut server_stream);
        (handled, server.counts())
    });

    let mut frame = [0u8; KEYGUARD_REQUEST_LEN];
    frame[..6].copy_from_slice(KEYGUARD_MAGIC);
    frame[6] = KEYGUARD_WIRE_VERSION;
    frame[7] = 2; // sign
    frame[8] = 3; // withdraw
    client_stream.write_all(&frame).unwrap();
    let mut response = [0u8; KEYGUARD_RESPONSE_LEN];
    client_stream.read_exact(&mut response).unwrap();
    assert_eq!(response[7], 1, "status must be refused");
    assert_eq!(
        u16::from_le_bytes(response[10..12].try_into().unwrap()),
        KeyguardError::PurposeRefused {
            purpose: KeyPurpose::Withdraw
        }
        .code()
    );
    assert_eq!(&response[108..172], &[0u8; 64], "no signature bytes");
    drop(client_stream);

    let (handled, counts) = serve.join().unwrap();
    assert_eq!(handled, 1);
    assert_eq!(counts.approved, 0);
    assert_eq!(counts.refused_purpose, 1);
}

#[test]
fn garbage_response_poisons_client() {
    let (client_stream, mut fake_server) = std::os::unix::net::UnixStream::pair().unwrap();
    // Fake server: answer hello correctly by echoing pins, then
    // answer the sign request with garbage.
    let fake = std::thread::spawn(move || {
        let mut frame = [0u8; KEYGUARD_REQUEST_LEN];
        fake_server.read_exact(&mut frame).unwrap(); // hello
        let mut response = [0u8; KEYGUARD_RESPONSE_LEN];
        response[..6].copy_from_slice(KEYGUARD_MAGIC);
        response[6] = KEYGUARD_WIRE_VERSION;
        response[7] = 0; // ok
        response[8] = 2; // vote
        response[12..44].copy_from_slice(&pubkey(&VOTE_SEED));
        response[44..76].copy_from_slice(&GENESIS);
        response[76..108].copy_from_slice(&pubkey(&IDENTITY_SEED));
        fake_server.write_all(&response).unwrap();
        fake_server.read_exact(&mut frame).unwrap(); // sign
        fake_server
            .write_all(&[0xFFu8; KEYGUARD_RESPONSE_LEN])
            .unwrap();
    });

    let config = KeyguardClientConfig {
        purpose: KeyPurpose::Vote,
        expected_public_key: pubkey(&VOTE_SEED),
        genesis_hash: GENESIS,
        validator_identity: pubkey(&IDENTITY_SEED),
        vote_account: pubkey(&[0x33; 32]),
    };
    let mut client = KeyguardClient::connect(client_stream, config).unwrap();
    assert_eq!(
        client.sign_vote([0xB1; 32], 100, 200, 1),
        Err(KeyguardError::ChannelUnavailable)
    );
    assert!(client.is_poisoned());
    // Poisoned: further requests refused without touching the wire.
    assert_eq!(
        client.sign_vote([0xB1; 32], 101, 201, 2),
        Err(KeyguardError::ChannelUnavailable)
    );
    fake.join().unwrap();
}

#[test]
fn keypair_seed_file_loading_is_fail_closed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("keyfile");
    let path = dir.0.join("identity.json");
    let public = pubkey(&IDENTITY_SEED);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&IDENTITY_SEED);
    bytes.extend_from_slice(&public);
    let json = format!(
        "[{}]",
        bytes
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    std::fs::write(&path, &json).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        load_keypair_seed_file(&path, Some(public)).unwrap(),
        IDENTITY_SEED
    );
    // Wrong expected public key.
    assert_eq!(
        load_keypair_seed_file(&path, Some(pubkey(&VOTE_SEED))),
        Err(KeyguardError::KeyFileRefused)
    );
    // Group/world-readable key file.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        load_keypair_seed_file(&path, Some(public)),
        Err(KeyguardError::KeyFileRefused)
    );
    // Malformed contents at 0600.
    std::fs::write(&path, "[1,2,3]").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        load_keypair_seed_file(&path, None),
        Err(KeyguardError::KeyFileRefused)
    );
    // Missing file.
    assert_eq!(
        load_keypair_seed_file(&dir.0.join("nope.json"), None),
        Err(KeyguardError::KeyFileRefused)
    );
}
