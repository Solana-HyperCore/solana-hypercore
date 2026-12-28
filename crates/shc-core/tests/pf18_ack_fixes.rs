//! Acknowledged burn-down (stake-first) + Keyguard
//! adversarial retest.
//!
//! Stake at risk first: the cold stake-withdrawer/withdraw/stake
//! purposes must be refused by the keyguard on every path (API and
//! crafted raw wire), double-signing must stay impossible across
//! crash/restart/partial-persist/rollback attempts, and the
//! production key-set gate must require the stake authorities.
//! Then the remaining code-fixable acknowledged items:
//! guard-state snapshot/restore, admission queue TTL +
//! source-bound cancel, and invariant-report
//! completeness/vacuous-pass hardening.

use shc_core::admission_control::{
    AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionRequest, BucketConfig,
    CostWeights, PriorityClass,
};
use shc_core::auth::sign_message;
use shc_core::invariants::{Invariant, InvariantReport, InvariantResult};
use shc_core::key_isolation::{
    BoundContext, GuardConfig, GuardedSigner, InProcessTestSigner, IsolationLevel, KeyMetadata,
    KeyPurpose, SignError, validate_production_key_set, validate_production_key_set_with_stake,
    verify_purpose_signature,
};
use shc_core::keyguard::*;
use shc_core::types::AccountId;
use std::cell::RefCell;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::rc::Rc;

const GENESIS: [u8; 32] = [0xA5; 32];
const IDENTITY_SEED: [u8; 32] = [0x11; 32];
const VOTE_SEED: [u8; 32] = [0x22; 32];

fn pubkey(seed: &[u8; 32]) -> AccountId {
    sign_message(seed, b"").1
}

fn vote_account() -> AccountId {
    pubkey(&[0x33; 32])
}

fn policy() -> KeyguardPolicy {
    KeyguardPolicy::new(GENESIS, pubkey(&IDENTITY_SEED), vote_account())
}

fn make_server() -> KeyguardServer<InMemoryStateStore> {
    KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        InMemoryStateStore::new(),
    )
    .unwrap()
}

fn vote_request(slot: u64, expiry: u64, nonce: u64, block: u8) -> KeyguardRequest {
    KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        vote_account(),
        slot,
        expiry,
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

// ---- Stake-first: cold purposes refused on every path ------------

#[test]
fn pf18_stake_withdrawer_and_cold_purposes_refused_every_path() {
    let mut server = make_server();
    let before = server.state();
    for purpose in [
        KeyPurpose::Withdraw,
        KeyPurpose::StakeStaker,
        KeyPurpose::StakeWithdrawer,
        KeyPurpose::Work,
    ] {
        // Correctly structured request, both plausible subjects:
        // refusal is by purpose, before any other check can pass.
        for subject in [pubkey(&IDENTITY_SEED), vote_account()] {
            let request = KeyguardRequest::new(
                purpose,
                GENESIS,
                pubkey(&IDENTITY_SEED),
                subject,
                100,
                200,
                1,
                [0xB1; 32],
            );
            assert_eq!(
                server.handle_request(&request),
                Err(KeyguardError::PurposeRefused { purpose }),
                "{purpose} must never sign in the keyguard"
            );
        }
        assert!(server.metadata(purpose).is_none());
        assert!(server.pending_record(purpose).is_none());
    }
    assert_eq!(server.state(), before, "cold refusals move no state");
    assert_eq!(server.counts().approved, 0);
    assert_eq!(server.counts().refused_purpose, 8);

    // A genuine vote signature must not verify as any cold
    // purpose, and an identity signature must not verify as vote.
    let vote_sig = server
        .handle_request(&vote_request(100, 200, 1, 0xB1))
        .unwrap();
    let digest = vote_request(100, 200, 1, 0xB1).digest;
    for purpose in [
        KeyPurpose::Withdraw,
        KeyPurpose::StakeWithdrawer,
        KeyPurpose::StakeStaker,
    ] {
        assert!(!verify_purpose_signature(
            &pubkey(&VOTE_SEED),
            purpose,
            &digest,
            &vote_sig
        ));
    }
}

#[test]
fn pf18_crafted_raw_cold_frames_refused_over_wire() {
    // Bypass the client API: hand-build hello + sign frames naming
    // each cold purpose code (3=withdraw, 4=stake-staker,
    // 5=stake-withdrawer, 6=work).
    for (code, purpose) in [
        (3u8, KeyPurpose::Withdraw),
        (4, KeyPurpose::StakeStaker),
        (5, KeyPurpose::StakeWithdrawer),
        (6, KeyPurpose::Work),
    ] {
        let (mut client_stream, mut server_stream) =
            std::os::unix::net::UnixStream::pair().unwrap();
        let serve = std::thread::spawn(move || {
            let mut server = make_server();
            let handled = serve_connection(&mut server, &mut server_stream);
            (handled, server.counts())
        });
        for kind in [1u8, 2] {
            // hello, then sign
            let mut frame = [0u8; KEYGUARD_REQUEST_LEN];
            frame[..6].copy_from_slice(KEYGUARD_MAGIC);
            frame[6] = KEYGUARD_WIRE_VERSION;
            frame[7] = kind;
            frame[8] = code;
            client_stream.write_all(&frame).unwrap();
            let mut response = [0u8; KEYGUARD_RESPONSE_LEN];
            client_stream.read_exact(&mut response).unwrap();
            assert_eq!(response[7], 1, "kind {kind} purpose {purpose} refused");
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
}

// ---- Double-sign matrix -------------------------------------------

#[test]
fn pf18_double_sign_matrix() {
    let mut server = make_server();
    let sig = server
        .handle_request(&vote_request(100, 200, 1, 0xA1))
        .unwrap();
    // Exact repeat: idempotent, same signature.
    assert_eq!(
        server.handle_request(&vote_request(100, 200, 1, 0xA1)),
        Ok(sig)
    );
    // Same slot, different block: equivocation, refused however
    // the nonce/expiry are dressed up.
    for request in [
        vote_request(100, 200, 2, 0xA2),
        vote_request(100, 300, 2, 0xA2),
        vote_request(100, 200, 1, 0xA2),
    ] {
        assert!(matches!(
            server.handle_request(&request),
            Err(KeyguardError::DoubleSignRefused { .. }) | Err(KeyguardError::NonceRefused { .. })
        ));
    }
    // Rollback to an earlier slot, even for the same block.
    assert!(matches!(
        server.handle_request(&vote_request(99, 199, 2, 0xA1)),
        Err(KeyguardError::SlotRollback { .. })
    ));
    // Same slot + same block under a fresh nonce is the same vote.
    assert!(
        server
            .handle_request(&vote_request(100, 200, 2, 0xA1))
            .is_ok()
    );
    // Nonce replay at a later slot.
    assert!(matches!(
        server.handle_request(&vote_request(101, 201, 2, 0xA2)),
        Err(KeyguardError::NonceRefused { .. })
    ));
    // Slot jump beyond policy (one epoch) cannot lock out / skip.
    assert!(matches!(
        server.handle_request(&vote_request(
            100 + MAX_SLOT_WINDOW + 1,
            100 + MAX_SLOT_WINDOW + 101,
            3,
            0xA2
        )),
        Err(KeyguardError::SlotJumpTooLarge { .. })
    ));
    // Identity memory is independent of vote memory.
    assert!(
        server
            .handle_request(&identity_request(100, 1, 0xC1))
            .is_ok()
    );
    assert!(matches!(
        server.handle_request(&identity_request(100, 2, 0xC2)),
        Err(KeyguardError::DoubleSignRefused { .. })
    ));
    // First-ever request above the absolute slot ceiling.
    let mut fresh = make_server();
    assert!(matches!(
        fresh.handle_request(&vote_request(
            MAX_SIGNABLE_SLOT + 1,
            MAX_SIGNABLE_SLOT + 101,
            1,
            0xA1
        )),
        Err(KeyguardError::SlotJumpTooLarge { .. })
    ));
    assert_eq!(fresh.counts().approved, 0);
}

// ---- Crash between record and sign --------------------------------

/// Store whose persist can partially apply then fail (rename done,
/// directory fsync failed) or fail without applying.
struct FlakyStore {
    durable: Rc<RefCell<Option<KeyguardState>>>,
    fail_mode: Rc<RefCell<Option<bool>>>, // Some(apply?) once
}

impl KeyguardStateStore for FlakyStore {
    fn load(&mut self, fresh: KeyguardState) -> Result<KeyguardState, KeyguardError> {
        Ok(self.durable.borrow().unwrap_or(fresh))
    }
    fn persist(&mut self, state: &KeyguardState) -> Result<(), KeyguardError> {
        match self.fail_mode.borrow_mut().take() {
            Some(true) => {
                *self.durable.borrow_mut() = Some(*state);
                Err(KeyguardError::StatePersistFailed)
            }
            Some(false) => Err(KeyguardError::StatePersistFailed),
            None => {
                *self.durable.borrow_mut() = Some(*state);
                Ok(())
            }
        }
    }
}

fn flaky_server(
    durable: &Rc<RefCell<Option<KeyguardState>>>,
    fail_mode: &Rc<RefCell<Option<bool>>>,
) -> KeyguardServer<FlakyStore> {
    KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        FlakyStore {
            durable: Rc::clone(durable),
            fail_mode: Rc::clone(fail_mode),
        },
    )
    .unwrap()
}

#[test]
fn pf18_crash_record_sign_partial_apply_still_blocks_double_sign() {
    // Persist partially applies, then fails: no signature exists,
    // the withheld record blocks conflicts in-process, and after
    // a crash/restart the applied record blocks them durably.
    let durable = Rc::new(RefCell::new(None));
    let fail = Rc::new(RefCell::new(Some(true)));
    let mut server = flaky_server(&durable, &fail);
    assert_eq!(
        server.handle_request(&vote_request(100, 200, 1, 0xA1)),
        Err(KeyguardError::StatePersistFailed)
    );
    assert_eq!(server.counts().approved, 0, "no signature was computed");
    assert!(server.pending_record(KeyPurpose::Vote).is_some());
    assert!(matches!(
        server.handle_request(&vote_request(100, 200, 2, 0xA2)),
        Err(KeyguardError::DoubleSignRefused { .. })
    ));
    drop(server); // crash

    let mut restarted = flaky_server(&durable, &fail);
    assert!(matches!(
        restarted.handle_request(&vote_request(100, 200, 2, 0xA2)),
        Err(KeyguardError::DoubleSignRefused { .. })
    ));
    // Exact repeat is answered idempotently from the record and
    // verifies — crash between record and delivery is retryable.
    let request = vote_request(100, 200, 1, 0xA1);
    let sig = restarted.handle_request(&request).unwrap();
    assert!(verify_keyguard_signature(
        &pubkey(&VOTE_SEED),
        &request,
        &sig
    ));

    // Persist fails without applying: no signature ever existed,
    // so after restart a conflicting request is the *first*
    // signature for the slot, not a double-sign.
    let durable = Rc::new(RefCell::new(None));
    let fail = Rc::new(RefCell::new(Some(false)));
    let mut server = flaky_server(&durable, &fail);
    assert_eq!(
        server.handle_request(&vote_request(100, 200, 1, 0xA1)),
        Err(KeyguardError::StatePersistFailed)
    );
    assert_eq!(server.counts().approved, 0);
    drop(server);
    let mut restarted = flaky_server(&durable, &fail);
    assert!(
        restarted
            .handle_request(&vote_request(100, 200, 1, 0xA2))
            .is_ok()
    );
    assert!(matches!(
        restarted.handle_request(&vote_request(100, 200, 2, 0xA1)),
        Err(KeyguardError::DoubleSignRefused { .. })
    ));
}

// ---- File state: restart, rollback, ownership ----------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let unique = format!(
            "shc-pf18-{label}-{}-{}",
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

fn file_server(
    path: &std::path::Path,
    init: StateInit,
) -> Result<KeyguardServer<FileStateStore>, KeyguardError> {
    KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        FileStateStore::new(path, init),
    )
}

#[test]
fn pf18_file_state_restart_rollback_and_tamper_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("state");
    let path = dir.0.join("keyguard.state");

    // Missing state is never silently reset.
    assert!(file_server(&path, StateInit::RequireExisting).is_err());
    let mut server = file_server(&path, StateInit::InitializeNew).unwrap();
    let sig = server
        .handle_request(&vote_request(100, 200, 1, 0xA1))
        .unwrap();
    drop(server);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Re-running first-start setup cannot erase double-sign memory.
    assert!(file_server(&path, StateInit::InitializeNew).is_err());

    // Restart: conflict refused, exact repeat idempotent.
    let mut restarted = file_server(&path, StateInit::RequireExisting).unwrap();
    assert!(matches!(
        restarted.handle_request(&vote_request(100, 200, 2, 0xA2)),
        Err(KeyguardError::DoubleSignRefused { .. })
    ));
    assert_eq!(
        restarted.handle_request(&vote_request(100, 200, 1, 0xA1)),
        Ok(sig)
    );
    drop(restarted);

    let good = std::fs::read(&path).unwrap();
    // Corrupted, truncated, and symlinked state all fail closed.
    let mut corrupt = good.clone();
    corrupt[40] ^= 1;
    std::fs::write(&path, &corrupt).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(file_server(&path, StateInit::RequireExisting).is_err());
    std::fs::write(&path, &good[..good.len() - 1]).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(file_server(&path, StateInit::RequireExisting).is_err());
    std::fs::remove_file(&path).unwrap();
    let elsewhere = dir.0.join("elsewhere.state");
    std::fs::write(&elsewhere, &good).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert!(file_server(&path, StateInit::RequireExisting).is_err());
    std::fs::remove_file(&path).unwrap();
    // Hard-linked state refused (another path names the record).
    std::fs::hard_link(&elsewhere, &path).unwrap();
    assert!(file_server(&path, StateInit::RequireExisting).is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(&elsewhere).unwrap();

    // Group-writable state directory refused; so is a clean state
    // directory under a group-writable ancestor (rename swap).
    std::fs::write(&path, &good).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(file_server(&path, StateInit::RequireExisting).is_err());
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let inner = dir.0.join("inner");
    std::fs::create_dir(&inner).unwrap();
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700)).unwrap();
    let inner_path = inner.join("keyguard.state");
    std::fs::write(&inner_path, &good).unwrap();
    std::fs::set_permissions(&inner_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(
        file_server(&inner_path, StateInit::RequireExisting).is_err(),
        "group-writable ancestor must refuse"
    );
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(file_server(&inner_path, StateInit::RequireExisting).is_ok());
}

// ---- Production key set: stake authorities required ----------------

fn isolated(seed: u8, purpose: KeyPurpose) -> KeyMetadata {
    KeyMetadata {
        public_key: pubkey(&[seed; 32]),
        purpose,
        isolation: IsolationLevel::IsolatedExternal,
    }
}

#[test]
fn pf18_production_key_set_with_stake_requires_stake_authorities() {
    let full = [
        isolated(1, KeyPurpose::Identity),
        isolated(2, KeyPurpose::Vote),
        isolated(3, KeyPurpose::Withdraw),
        isolated(4, KeyPurpose::StakeStaker),
        isolated(5, KeyPurpose::StakeWithdrawer),
    ];
    assert_eq!(validate_production_key_set_with_stake(&full), Ok(()));

    // The base gate passes a stake-less set; the stake gate must
    // name the missing cold stake-withdrawer authority.
    assert_eq!(validate_production_key_set(&full[..3]), Ok(()));
    assert_eq!(
        validate_production_key_set_with_stake(&full[..4]),
        Err(SignError::MissingPurpose {
            purpose: KeyPurpose::StakeWithdrawer
        })
    );
    assert_eq!(
        validate_production_key_set_with_stake(&full[..3]),
        Err(SignError::MissingPurpose {
            purpose: KeyPurpose::StakeStaker
        })
    );

    // Collapsing stake-withdrawer into the withdraw key, or
    // holding the stake-staker key in-process, both refuse.
    let mut collapsed = full;
    collapsed[4].public_key = collapsed[2].public_key;
    assert!(matches!(
        validate_production_key_set_with_stake(&collapsed),
        Err(SignError::KeyReusedAcrossPurposes { .. })
    ));
    let mut in_process = full;
    in_process[3].isolation = IsolationLevel::InProcessTestOnly;
    assert_eq!(
        validate_production_key_set_with_stake(&in_process),
        Err(SignError::NotProductionIsolated {
            purpose: KeyPurpose::StakeStaker
        })
    );
}

// ---- Guard snapshot/restore (M8 remainder) -------------------------

fn guard_config() -> GuardConfig {
    GuardConfig {
        max_signatures_per_window: 2,
        window_ms: 1_000,
        max_total_signatures: Some(3),
        audit_capacity: 16,
        allow_unbound_signing: false,
        authorized_validator: Some(pubkey(&IDENTITY_SEED)),
    }
}

fn bound_context(nonce: u64) -> BoundContext {
    BoundContext {
        genesis_hash: GENESIS,
        validator: pubkey(&IDENTITY_SEED),
        slot: 100,
        expiry_slot: 200,
        nonce,
    }
}

#[test]
fn pf18_guard_snapshot_restore_preserves_replay_rate_and_cap() {
    let mut guard = GuardedSigner::new(
        InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote),
        guard_config(),
    )
    .unwrap();
    guard
        .sign_digest_bound_at(KeyPurpose::Vote, &[1; 32], &bound_context(1), 100)
        .unwrap();
    let snapshot = guard.snapshot_guard_state();
    drop(guard); // restart / rewrap

    let mut restored = GuardedSigner::restore(
        InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote),
        guard_config(),
        snapshot.clone(),
    )
    .unwrap();
    // Replay of the pre-restart nonce is refused, not reset.
    assert!(matches!(
        restored.sign_digest_bound_at(KeyPurpose::Vote, &[1; 32], &bound_context(1), 200),
        Err(SignError::NonceReplay { .. })
    ));
    // Rate window carried over: one more approval fills 2/window.
    restored
        .sign_digest_bound_at(KeyPurpose::Vote, &[2; 32], &bound_context(2), 200)
        .unwrap();
    assert!(matches!(
        restored.sign_digest_bound_at(KeyPurpose::Vote, &[3; 32], &bound_context(3), 300),
        Err(SignError::RateLimitExceeded { .. })
    ));
    // Lifetime cap carried over: third approval after the window
    // slides, fourth refused by the cap of 3.
    restored
        .sign_digest_bound_at(KeyPurpose::Vote, &[3; 32], &bound_context(3), 1_300)
        .unwrap();
    assert!(matches!(
        restored.sign_digest_bound_at(KeyPurpose::Vote, &[4; 32], &bound_context(4), 2_400),
        Err(SignError::TotalCapExceeded { .. })
    ));
    assert_eq!(restored.counts().approved, 3);

    // Tampered / mismatched snapshots fail closed.
    let mut wrong_signer = snapshot.clone();
    wrong_signer.signer_public_key = pubkey(&[0x44; 32]);
    assert!(
        GuardedSigner::restore(
            InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote),
            guard_config(),
            wrong_signer,
        )
        .is_err()
    );
    let mut dup_context = snapshot.clone();
    dup_context.bound_nonces.push(dup_context.bound_nonces[0]);
    assert!(
        GuardedSigner::restore(
            InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote),
            guard_config(),
            dup_context,
        )
        .is_err()
    );
    let mut bad_counts = snapshot;
    bad_counts.counts.approved = 0;
    assert!(
        GuardedSigner::restore(
            InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote),
            guard_config(),
            bad_counts,
        )
        .is_err()
    );

    // Weak authorized validator refused at config time.
    let mut weak = guard_config();
    weak.authorized_validator = Some([0u8; 32]);
    assert!(
        GuardedSigner::new(InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote), weak,).is_err()
    );
}

// ---- Admission TTL + source-bound cancel -------------------

fn admission_config() -> AdmissionConfig {
    AdmissionConfig {
        per_source: BucketConfig {
            capacity_tokens: 70_000,
            refill_tokens_per_sec: 70_000,
        },
        global: BucketConfig {
            capacity_tokens: 700_000,
            refill_tokens_per_sec: 700_000,
        },
        weights: CostWeights::default(),
        max_queue_count: 4,
        max_queue_bytes: 10_000,
        max_request_bytes: 1_232,
        max_tracked_sources: 16,
        unknown_reserve_count: 1,
        unknown_reserve_bytes: 1_000,
        max_consecutive_priority: 4,
    }
}

fn admit_req(source: u64, payload_id: u64) -> AdmissionRequest {
    AdmissionRequest {
        source,
        class: PriorityClass::Unknown,
        bytes: 100,
        signatures: 1,
        cu_estimate: 0,
        payload_id,
    }
}

fn admitted_seq(decision: AdmissionDecision) -> u64 {
    match decision {
        AdmissionDecision::Admitted { seq, .. } => seq,
        other => panic!("expected admission, got {other:?}"),
    }
}

#[test]
fn pf18_admission_queue_ttl_expires_inside_admit_and_pop() {
    let mut controller = AdmissionController::new(admission_config()).unwrap();
    controller.set_queue_ttl_ms(Some(100));
    assert_eq!(controller.queue_ttl_ms(), Some(100));
    admitted_seq(controller.admit(admit_req(1, 10), 0));
    admitted_seq(controller.admit(admit_req(2, 11), 0));
    // Inside TTL: served normally.
    assert_eq!(controller.pop_next(50).unwrap().payload_id, 10);
    // Past TTL: expired inside pop, never served.
    assert!(controller.pop_next(200).is_none());
    assert_eq!(controller.metrics().expired_total, 1);
    assert_eq!(controller.queue_count(), 0);

    // A queue full of expired entries does not block admission:
    // expiry is planned and applied on success. Per-source share
    // is max_queue_count - reserve = 3, so use three sources.
    let mut controller = AdmissionController::new(admission_config()).unwrap();
    controller.set_queue_ttl_ms(Some(100));
    for source in 1..=3 {
        admitted_seq(controller.admit(admit_req(source, source), 0));
    }
    admitted_seq(controller.admit(admit_req(4, 44), 0));
    assert_eq!(controller.queue_count(), 4);
    admitted_seq(controller.admit(admit_req(5, 55), 200));
    assert_eq!(controller.queue_count(), 1, "expired entries dropped");
    assert_eq!(controller.metrics().expired_total, 4);
    assert_eq!(controller.pop_next(200).unwrap().payload_id, 55);

    // A rejected future-dated request drops nothing: expiry is
    // applied only when admission succeeds.
    let mut controller = AdmissionController::new(admission_config()).unwrap();
    controller.set_queue_ttl_ms(Some(100));
    admitted_seq(controller.admit(admit_req(1, 10), 0));
    let oversized = AdmissionRequest {
        bytes: 99_999,
        ..admit_req(2, 11)
    };
    assert!(matches!(
        controller.admit(oversized, 10_000),
        AdmissionDecision::Rejected(_)
    ));
    assert_eq!(controller.queue_count(), 1);
    assert_eq!(controller.metrics().expired_total, 0);
    assert_eq!(controller.pop_next(50).unwrap().payload_id, 10);
}

#[test]
fn pf18_admission_cancel_for_source_binds_owner() {
    let mut controller = AdmissionController::new(admission_config()).unwrap();
    let seq = admitted_seq(controller.admit(admit_req(7, 70), 0));
    // Predictable seq, wrong source: nothing removed.
    assert!(controller.cancel_for_source(seq, 8).is_none());
    assert_eq!(controller.queue_count(), 1);
    assert_eq!(controller.metrics().cancelled_total, 0);
    // Owning source cancels.
    assert_eq!(controller.cancel_for_source(seq, 7).unwrap().payload_id, 70);
    assert_eq!(controller.queue_count(), 0);
    assert!(controller.cancel_for_source(seq, 7).is_none());
}

// ---- Invariant report completeness -----------------------------------

fn result(invariant: Invariant, checked: u64, violations: u64) -> InvariantResult {
    InvariantResult {
        invariant,
        passed: violations == 0,
        checked,
        violations,
        evidence: "checked".to_string(),
    }
}

#[test]
fn pf18_invariant_report_vacuous_and_incomplete_never_pass() {
    // One genuine result cannot carry a vacuous sibling.
    let mixed = InvariantReport::from_results(vec![
        result(Invariant::LamportConservation, 5, 0),
        result(Invariant::NoDoubleCommit, 0, 0),
    ]);
    assert!(!mixed.passed());
    assert_eq!(mixed.failed(), vec![Invariant::NoDoubleCommit]);
    assert!(mixed.summary().contains("no_double_commit: FAIL"));

    // Subset report passes `passed` but is not complete evidence.
    let subset = InvariantReport::from_results(vec![result(Invariant::LamportConservation, 5, 0)]);
    assert!(subset.passed());
    assert!(!subset.passed_complete());
    assert_eq!(subset.missing().len(), Invariant::ALL.len() - 1);

    // Full suite, every invariant examined: complete pass.
    let full = InvariantReport::from_results(
        Invariant::ALL
            .into_iter()
            .map(|invariant| result(invariant, 3, 0))
            .collect(),
    );
    assert!(full.passed());
    assert!(full.passed_complete());
    assert!(full.missing().is_empty());

    // Empty report renders an explicit FAIL line, never "".
    let empty = InvariantReport::default();
    assert!(!empty.passed());
    assert!(!empty.passed_complete());
    assert!(empty.summary().starts_with("invariant_report: FAIL"));
}
