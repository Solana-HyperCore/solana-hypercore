//! Security hardening: Keyguard record-before-sign fault
//! injection, withdrawer/cold-purpose refusal on every surface,
//! and deterministic fuzz-style adversarial inputs for the
//! keyguard, key-isolation, and invariants surfaces.
//!
//! Oracles are independent of the code under test where practical:
//! accepted signatures must verify and must never conflict per
//! purpose/slot; guard approvals must have strictly increasing
//! nonces and exact audit accounting; invariant verdicts must
//! match recomputed expectations. Fixed seeds only; no key
//! material is printed (test seeds are constants, never logged).

use shc_core::auth::sign_message;
use shc_core::exec::Engine;
use shc_core::invariants::{
    Invariant, InvariantReport, InvariantResult, MAX_SUMMARY_RESULTS,
    check_deterministic_execution, check_fee_conservation, check_lamport_conservation,
    check_no_double_commit, check_parallel_equals_sequential, check_unauthorized_no_fee_no_state,
    compare_parallel_sequential,
};
use shc_core::key_isolation::{
    AuditOutcome, BoundContext, GuardConfig, GuardedSigner, InProcessTestSigner, IsolationLevel,
    KeyMetadata, KeyPurpose, SignError, Signer, signing_message_bound, validate_production_key_set,
    validate_purpose_separation, verify_purpose_signature_bound,
};
use shc_core::keyguard::*;
use shc_core::state::{AccountState, State};
use shc_core::types::{AccountId, Transaction, Transfer, TxOutcome, account_id, tx_id};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

const GENESIS: [u8; 32] = [0xA5; 32];
const IDENTITY_SEED: [u8; 32] = [0x11; 32];
const VOTE_SEED: [u8; 32] = [0x22; 32];
const VOTE_ACCOUNT_SEED: [u8; 32] = [0x33; 32];

fn pubkey(seed: &[u8; 32]) -> AccountId {
    // Cache the three hot test keys: deriving a public key is an
    // Ed25519 operation and the fuzz loops call this per case.
    static CACHE: std::sync::OnceLock<[AccountId; 3]> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| {
        [
            sign_message(&IDENTITY_SEED, b"").1,
            sign_message(&VOTE_SEED, b"").1,
            sign_message(&VOTE_ACCOUNT_SEED, b"").1,
        ]
    });
    match *seed {
        IDENTITY_SEED => cache[0],
        VOTE_SEED => cache[1],
        VOTE_ACCOUNT_SEED => cache[2],
        _ => sign_message(seed, b"").1,
    }
}

fn policy() -> KeyguardPolicy {
    KeyguardPolicy::new(GENESIS, pubkey(&IDENTITY_SEED), pubkey(&VOTE_ACCOUNT_SEED))
}

fn vote_request(slot: u64, nonce: u64, block: u8) -> KeyguardRequest {
    KeyguardRequest::new(
        KeyPurpose::Vote,
        GENESIS,
        pubkey(&IDENTITY_SEED),
        pubkey(&VOTE_ACCOUNT_SEED),
        slot,
        slot.saturating_add(100),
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
        slot.saturating_add(100),
        nonce,
        [block; 32],
    )
}

/// Deterministic xorshift64* — same generator family as the other
/// fuzz corpora, fixed seeds per test.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

// ---------- fault-injecting state store ----------

#[derive(Default)]
struct SharedState {
    state: Option<KeyguardState>,
    fail_next: usize,
    partial_apply_on_fail: bool,
    persisted: Vec<KeyguardState>,
}

/// Store shared across server restarts, with persist fault
/// injection: a failing persist may either apply nothing or
/// partially apply (record lands, error still returned) — the
/// rename-then-dir-fsync-fails case the withheld record exists for.
#[derive(Clone, Default)]
struct FaultStore {
    shared: Arc<Mutex<SharedState>>,
}

impl FaultStore {
    fn fail_next(&self, count: usize, partial: bool) {
        let mut shared = self.shared.lock().unwrap();
        shared.fail_next = count;
        shared.partial_apply_on_fail = partial;
    }
    fn heal(&self) {
        self.shared.lock().unwrap().fail_next = 0;
    }
    fn persisted(&self) -> Vec<KeyguardState> {
        self.shared.lock().unwrap().persisted.clone()
    }
}

impl KeyguardStateStore for FaultStore {
    fn load(&mut self, fresh: KeyguardState) -> Result<KeyguardState, KeyguardError> {
        Ok(self.shared.lock().unwrap().state.unwrap_or(fresh))
    }
    fn persist(&mut self, state: &KeyguardState) -> Result<(), KeyguardError> {
        let mut shared = self.shared.lock().unwrap();
        if shared.fail_next > 0 {
            shared.fail_next -= 1;
            if shared.partial_apply_on_fail {
                shared.state = Some(*state);
            }
            return Err(KeyguardError::StatePersistFailed);
        }
        shared.state = Some(*state);
        shared.persisted.push(*state);
        Ok(())
    }
}

fn fault_server(store: FaultStore) -> KeyguardServer<FaultStore> {
    KeyguardServer::new(policy(), IDENTITY_SEED, VOTE_SEED, store).unwrap()
}

// ---------- record-before-sign fault injection ----------

#[test]
fn cross_purpose_withheld_record_survives_other_purpose_persist_and_restart() {
    // Regression: a vote persist built only from durable state
    // used to overwrite a partially applied identity withheld
    // record on disk; a restart then lost identity double-sign
    // memory. Every persist must merge both withheld records.
    for (withheld, other) in [
        (KeyPurpose::Identity, KeyPurpose::Vote),
        (KeyPurpose::Vote, KeyPurpose::Identity),
    ] {
        let store = FaultStore::default();
        let mut server = fault_server(store.clone());
        let make = |purpose: KeyPurpose, slot: u64, nonce: u64, block: u8| match purpose {
            KeyPurpose::Identity => identity_request(slot, nonce, block),
            _ => vote_request(slot, nonce, block),
        };

        // Withheld record: persist partially applies, then fails.
        store.fail_next(1, true);
        let withheld_req = make(withheld, 100, 1, 0xC1);
        assert_eq!(
            server.handle_request(&withheld_req),
            Err(KeyguardError::StatePersistFailed)
        );
        assert_eq!(server.counts().approved, 0);
        assert!(server.pending_record(withheld).is_some());
        // Conflicting block at the withheld slot is refused.
        assert!(matches!(
            server.handle_request(&make(withheld, 100, 2, 0xC2)),
            Err(KeyguardError::DoubleSignRefused { .. })
        ));

        // The other purpose signs; its persist must carry the
        // withheld record into durable state, not clobber it.
        let other_req = make(other, 100, 1, 0xB1);
        let other_sig = server.handle_request(&other_req).unwrap();
        assert!(server.pending_record(withheld).is_none());
        let durable = server.state();
        let withheld_last = match withheld {
            KeyPurpose::Identity => durable.last_identity,
            _ => durable.last_vote,
        };
        assert_eq!(withheld_last.map(|last| last.slot), Some(100));
        assert_eq!(withheld_last.map(|last| last.block_hash), Some([0xC1; 32]));
        // The snapshot that actually reached the store has both.
        let persisted = store.persisted();
        let last_persisted = persisted.last().unwrap();
        assert!(last_persisted.last_identity.is_some());
        assert!(last_persisted.last_vote.is_some());

        // Conflict still refused; exact repeat now answers from
        // the durable record (record-before-sign held throughout).
        assert!(matches!(
            server.handle_request(&make(withheld, 100, 2, 0xC2)),
            Err(KeyguardError::DoubleSignRefused { .. })
        ));
        assert!(server.handle_request(&withheld_req).is_ok());

        // Restart from the same store: both memories survive.
        drop(server);
        let mut restarted = fault_server(store.clone());
        assert!(matches!(
            restarted.handle_request(&make(withheld, 100, 2, 0xC2)),
            Err(KeyguardError::DoubleSignRefused { .. })
        ));
        assert!(matches!(
            restarted.handle_request(&make(other, 100, 2, 0xB2)),
            Err(KeyguardError::DoubleSignRefused { .. })
        ));
        assert_eq!(
            restarted.handle_request(&other_req).unwrap(),
            other_sig,
            "exact repeat after restart is idempotent"
        );
    }
}

#[test]
fn persist_failure_modes_withhold_signature_and_block_conflicts() {
    for partial in [false, true] {
        let store = FaultStore::default();
        let mut server = fault_server(store.clone());
        let first = vote_request(100, 1, 0xB1);
        assert!(server.handle_request(&first).is_ok());

        // Next record cannot persist (with or without partial
        // application): no signature, durable state unchanged,
        // withheld record blocks conflict/rollback/replay.
        store.fail_next(2, partial);
        let second = vote_request(101, 2, 0xB2);
        assert_eq!(
            server.handle_request(&second),
            Err(KeyguardError::StatePersistFailed)
        );
        assert_eq!(server.counts().approved, 1);
        assert_eq!(server.state().last_vote.map(|last| last.slot), Some(100));
        assert_eq!(
            server
                .pending_record(KeyPurpose::Vote)
                .map(|last| last.slot),
            Some(101)
        );
        assert!(matches!(
            server.handle_request(&vote_request(101, 3, 0xB3)),
            Err(KeyguardError::DoubleSignRefused { .. })
        ));
        // The previously signed request is no longer the last
        // record, so it is a rollback now, not an idempotent repeat.
        assert!(matches!(
            server.handle_request(&first),
            Err(KeyguardError::SlotRollback { .. })
        ));
        // Exact repeat while the store still fails: still withheld.
        assert_eq!(
            server.handle_request(&second),
            Err(KeyguardError::StatePersistFailed)
        );
        assert_eq!(server.counts().approved, 1);
        assert_eq!(server.counts().persist_failures, 2);

        // Store heals: exact repeat re-persists, then signs once.
        store.heal();
        let sig = server.handle_request(&second).unwrap();
        assert!(verify_keyguard_signature(
            &pubkey(&VOTE_SEED),
            &second,
            &sig
        ));
        assert!(server.pending_record(KeyPurpose::Vote).is_none());
        assert_eq!(server.state().last_vote.map(|last| last.slot), Some(101));
        assert!(matches!(
            server.handle_request(&vote_request(101, 3, 0xB3)),
            Err(KeyguardError::DoubleSignRefused { .. })
        ));
    }
}

#[test]
fn crafted_loaded_state_is_refused_at_construction() {
    struct CraftedStore(KeyguardState);
    impl KeyguardStateStore for CraftedStore {
        fn load(&mut self, _fresh: KeyguardState) -> Result<KeyguardState, KeyguardError> {
            Ok(self.0)
        }
        fn persist(&mut self, _state: &KeyguardState) -> Result<(), KeyguardError> {
            Ok(())
        }
    }
    let base = KeyguardState {
        genesis_hash: GENESIS,
        validator_identity: pubkey(&IDENTITY_SEED),
        identity_public_key: pubkey(&IDENTITY_SEED),
        vote_public_key: pubkey(&VOTE_SEED),
        vote_account: pubkey(&VOTE_ACCOUNT_SEED),
        last_identity: None,
        last_vote: None,
    };
    let last = |slot: u64, expiry: u64, digest: [u8; 32]| {
        Some(LastSigned {
            slot,
            expiry_slot: expiry,
            nonce: 1,
            block_hash: [0xB1; 32],
            digest,
        })
    };
    let good_digest = structured_digest(
        KeyPurpose::Vote,
        &GENESIS,
        &pubkey(&IDENTITY_SEED),
        &pubkey(&VOTE_ACCOUNT_SEED),
        100,
        200,
        1,
        &[0xB1; 32],
    );
    let crafted = [
        // Lockout slot with a self-consistent digest.
        KeyguardState {
            last_vote: last(
                u64::MAX,
                u64::MAX,
                structured_digest(
                    KeyPurpose::Vote,
                    &GENESIS,
                    &pubkey(&IDENTITY_SEED),
                    &pubkey(&VOTE_ACCOUNT_SEED),
                    u64::MAX,
                    u64::MAX,
                    1,
                    &[0xB1; 32],
                ),
            ),
            ..base
        },
        // Foreign digest: not a record this keyguard could write.
        KeyguardState {
            last_vote: last(100, 200, [0x77; 32]),
            ..base
        },
        // Forever window.
        KeyguardState {
            last_vote: last(100, 100 + MAX_SLOT_WINDOW + 1, good_digest),
            ..base
        },
        // Voter key collapsed onto the validator.
        KeyguardState {
            vote_public_key: pubkey(&IDENTITY_SEED),
            ..base
        },
        // Foreign genesis binding.
        KeyguardState {
            genesis_hash: [0x5A; 32],
            ..base
        },
    ];
    for state in crafted {
        assert!(matches!(
            KeyguardServer::new(policy(), IDENTITY_SEED, VOTE_SEED, CraftedStore(state)),
            Err(KeyguardError::StateUnavailable)
        ));
    }
}

// ---------- withdrawer / cold-purpose refusal, every surface ----------

const COLD: [KeyPurpose; 4] = [
    KeyPurpose::Withdraw,
    KeyPurpose::StakeStaker,
    KeyPurpose::StakeWithdrawer,
    KeyPurpose::Work,
];

#[test]
fn withdrawer_refused_by_server_client_guard_and_verifier() {
    // Server API, valid-shaped and garbage-shaped alike: purpose
    // is refused before any other check, nothing is consumed.
    let mut server = KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        InMemoryStateStore::new(),
    )
    .unwrap();
    for purpose in COLD {
        for subject in [pubkey(&VOTE_ACCOUNT_SEED), [0u8; 32]] {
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
                Err(KeyguardError::PurposeRefused { purpose })
            );
            assert!(server.metadata(purpose).is_none());
            assert!(server.pending_record(purpose).is_none());
            // Even a genuine vote signature never verifies as cold.
            assert!(!verify_keyguard_signature(
                &pubkey(&VOTE_SEED),
                &request,
                &[7u8; 64]
            ));
        }
    }
    assert_eq!(server.counts().approved, 0);
    assert_eq!(server.counts().refused_purpose, 8);
    assert!(server.handle_request(&vote_request(100, 1, 0xB1)).is_ok());

    // Guarded signer: a vote guard refuses cold purposes bound
    // and unbound; a withdraw guard refuses everything else.
    let config = GuardConfig {
        max_signatures_per_window: 10,
        window_ms: 1_000,
        max_total_signatures: None,
        audit_capacity: 64,
        allow_unbound_signing: true,
        authorized_validator: None,
    };
    let mut guard = GuardedSigner::new(
        InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote),
        config,
    )
    .unwrap();
    let ctx = BoundContext {
        genesis_hash: GENESIS,
        validator: pubkey(&VOTE_SEED),
        slot: 100,
        expiry_slot: 200,
        nonce: 1,
    };
    for purpose in COLD {
        assert!(matches!(
            guard.sign_digest_at(purpose, &[1u8; 32], 0),
            Err(SignError::PurposeMismatch { .. })
        ));
        assert!(matches!(
            guard.sign_digest_bound_at(purpose, &[1u8; 32], &ctx, 0),
            Err(SignError::PurposeMismatch { .. })
        ));
    }
    assert_eq!(guard.counts().approved, 0);
    assert_eq!(guard.counts().rejected_purpose_mismatch, 8);

    // Purpose separation: withdraw and stake-withdrawer are
    // different cold keys; collapsing them is refused, and a
    // production set without withdraw (or with a stub withdraw)
    // is refused.
    let meta = |seed: u8, purpose: KeyPurpose, isolation: IsolationLevel| KeyMetadata {
        public_key: pubkey(&[seed; 32]),
        purpose,
        isolation,
    };
    let collapsed = [
        meta(0x41, KeyPurpose::Withdraw, IsolationLevel::IsolatedExternal),
        meta(
            0x41,
            KeyPurpose::StakeWithdrawer,
            IsolationLevel::IsolatedExternal,
        ),
    ];
    assert!(matches!(
        validate_purpose_separation(&collapsed),
        Err(SignError::KeyReusedAcrossPurposes { .. })
    ));
    let no_withdraw = [
        meta(0x11, KeyPurpose::Identity, IsolationLevel::IsolatedExternal),
        meta(0x22, KeyPurpose::Vote, IsolationLevel::IsolatedExternal),
    ];
    assert_eq!(
        validate_production_key_set(&no_withdraw),
        Err(SignError::MissingPurpose {
            purpose: KeyPurpose::Withdraw
        })
    );
    let stub_withdraw = [
        meta(0x11, KeyPurpose::Identity, IsolationLevel::IsolatedExternal),
        meta(0x22, KeyPurpose::Vote, IsolationLevel::IsolatedExternal),
        meta(
            0x41,
            KeyPurpose::Withdraw,
            IsolationLevel::StubNonFunctional,
        ),
    ];
    assert!(matches!(
        validate_production_key_set(&stub_withdraw),
        Err(SignError::NotProductionIsolated {
            purpose: KeyPurpose::Withdraw
        })
    ));
}

#[test]
fn withdrawer_refused_over_raw_wire_and_client_pins() {
    // Crafted raw frames naming cold purposes, bypassing the
    // client API: refusal response, zero signature, connection
    // stays usable for an honest vote afterwards.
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
    let frame = |purpose_code: u8, kind: u8| {
        let mut frame = [0u8; KEYGUARD_REQUEST_LEN];
        frame[..6].copy_from_slice(KEYGUARD_MAGIC);
        frame[6] = KEYGUARD_WIRE_VERSION;
        frame[7] = kind;
        frame[8] = purpose_code;
        frame[10..42].copy_from_slice(&GENESIS);
        frame[42..74].copy_from_slice(&pubkey(&IDENTITY_SEED));
        frame[74..106].copy_from_slice(&pubkey(&VOTE_ACCOUNT_SEED));
        frame[106..114].copy_from_slice(&100u64.to_le_bytes());
        frame[114..122].copy_from_slice(&200u64.to_le_bytes());
        frame[122..130].copy_from_slice(&1u64.to_le_bytes());
        frame[130..162].copy_from_slice(&[0xB1; 32]);
        frame[162..194].copy_from_slice(&[0x77; 32]);
        frame
    };
    // Sign + hello for withdraw(3), stake-staker(4),
    // stake-withdrawer(5), work(6).
    for code in [3u8, 4, 5, 6] {
        for kind in [1u8, 2] {
            client_stream.write_all(&frame(code, kind)).unwrap();
            let mut response = [0u8; KEYGUARD_RESPONSE_LEN];
            client_stream.read_exact(&mut response).unwrap();
            assert_eq!(response[7], 1, "status refused, purpose code {code}");
            assert_eq!(
                u16::from_le_bytes(response[10..12].try_into().unwrap()),
                KeyguardError::PurposeRefused {
                    purpose: KeyPurpose::Withdraw
                }
                .code()
            );
            assert_eq!(&response[108..172], &[0u8; 64], "no signature bytes");
        }
    }
    drop(client_stream);
    let (handled, counts) = serve.join().unwrap();
    assert_eq!(handled, 8);
    assert_eq!(counts.approved, 0);
    assert_eq!(counts.refused_purpose, 8);

    // Client pinned to a cold purpose, or with collapsed pins,
    // is refused before the wire.
    let vote_config = KeyguardClientConfig {
        purpose: KeyPurpose::Vote,
        expected_public_key: pubkey(&VOTE_SEED),
        genesis_hash: GENESIS,
        validator_identity: pubkey(&IDENTITY_SEED),
        vote_account: pubkey(&VOTE_ACCOUNT_SEED),
    };
    let bad_configs = [
        KeyguardClientConfig {
            purpose: KeyPurpose::StakeWithdrawer,
            ..vote_config
        },
        KeyguardClientConfig {
            purpose: KeyPurpose::Withdraw,
            ..vote_config
        },
        // Voter pinned to the validator / to the vote account.
        KeyguardClientConfig {
            expected_public_key: pubkey(&IDENTITY_SEED),
            ..vote_config
        },
        KeyguardClientConfig {
            expected_public_key: pubkey(&VOTE_ACCOUNT_SEED),
            ..vote_config
        },
        // Identity client whose expected key is not the validator.
        KeyguardClientConfig {
            purpose: KeyPurpose::Identity,
            expected_public_key: pubkey(&VOTE_SEED),
            ..vote_config
        },
        // Vote account collapsed onto the validator.
        KeyguardClientConfig {
            vote_account: pubkey(&IDENTITY_SEED),
            ..vote_config
        },
    ];
    for config in bad_configs {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(
            KeyguardClient::connect(stream, config).map(|_| ()),
            Err(KeyguardError::InvalidPolicy)
        );
    }
}

#[test]
fn client_precise_pre_wire_errors_do_not_poison() {
    let (client_stream, mut server_stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let serve = std::thread::spawn(move || {
        let mut server = KeyguardServer::new(
            policy(),
            IDENTITY_SEED,
            VOTE_SEED,
            InMemoryStateStore::new(),
        )
        .unwrap();
        serve_connection(&mut server, &mut server_stream)
    });
    let mut client = KeyguardClient::connect(
        client_stream,
        KeyguardClientConfig {
            purpose: KeyPurpose::Vote,
            expected_public_key: pubkey(&VOTE_SEED),
            genesis_hash: GENESIS,
            validator_identity: pubkey(&IDENTITY_SEED),
            vote_account: pubkey(&VOTE_ACCOUNT_SEED),
        },
    )
    .unwrap();

    let mut wrong_purpose = vote_request(100, 1, 0xB1);
    wrong_purpose.purpose = KeyPurpose::StakeWithdrawer;
    assert_eq!(
        client.sign(&wrong_purpose),
        Err(KeyguardError::PurposeRefused {
            purpose: KeyPurpose::StakeWithdrawer
        })
    );
    let mut wrong_genesis = vote_request(100, 1, 0xB1);
    wrong_genesis.genesis_hash = [0x5A; 32];
    assert_eq!(
        client.sign(&wrong_genesis),
        Err(KeyguardError::GenesisMismatch)
    );
    let mut wrong_validator = vote_request(100, 1, 0xB1);
    wrong_validator.validator = pubkey(&VOTE_SEED);
    assert_eq!(
        client.sign(&wrong_validator),
        Err(KeyguardError::ValidatorMismatch)
    );
    let mut wrong_subject = vote_request(100, 1, 0xB1);
    wrong_subject.subject = pubkey(&IDENTITY_SEED);
    assert_eq!(
        client.sign(&wrong_subject),
        Err(KeyguardError::SubjectMismatch)
    );

    assert!(!client.is_poisoned());
    assert!(client.sign_vote([0xB1; 32], 100, 200, 1).is_ok());
    drop(client);
    // Hello + one honest sign reached the server; the four local
    // refusals never hit the wire.
    assert_eq!(serve.join().unwrap(), 2);
}

#[test]
fn verifier_refuses_zero_block_subject_and_weak_keys() {
    // Cryptographically valid signatures minted outside the
    // server over zero-block / zero-subject requests must still
    // not verify through the keyguard verifier.
    for (subject, block) in [
        (pubkey(&VOTE_ACCOUNT_SEED), [0u8; 32]),
        ([0u8; 32], [0xB1; 32]),
    ] {
        let request = KeyguardRequest::new(
            KeyPurpose::Vote,
            GENESIS,
            pubkey(&IDENTITY_SEED),
            subject,
            100,
            200,
            1,
            block,
        );
        let message = signing_message_bound(
            KeyPurpose::Vote,
            &request.digest,
            &GENESIS,
            &pubkey(&IDENTITY_SEED),
            100,
            200,
            1,
        );
        let (sig, _) = sign_message(&VOTE_SEED, &message);
        assert!(!verify_keyguard_signature(
            &pubkey(&VOTE_SEED),
            &request,
            &sig
        ));
    }
    // Weak/invalid signer keys never verify bound signatures.
    for weak in [[0u8; 32], [1u8; 32]] {
        assert!(!verify_purpose_signature_bound(
            &weak,
            KeyPurpose::Vote,
            &[1u8; 32],
            &GENESIS,
            &pubkey(&IDENTITY_SEED),
            100,
            200,
            1,
            &[7u8; 64]
        ));
    }
}

// ---------- guard rotation audit ----------

struct DeclaredSigner {
    metadata: KeyMetadata,
    inner: InProcessTestSigner,
}

impl DeclaredSigner {
    fn new(seed: u8, isolation: IsolationLevel) -> Self {
        let inner = InProcessTestSigner::new([seed; 32], KeyPurpose::Vote);
        Self {
            metadata: KeyMetadata {
                isolation,
                ..*inner.metadata()
            },
            inner,
        }
    }
}

impl Signer for DeclaredSigner {
    fn metadata(&self) -> &KeyMetadata {
        &self.metadata
    }
    fn sign_digest(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
    ) -> Result<[u8; 64], SignError> {
        self.inner.sign_digest(purpose, digest)
    }
    fn sign_digest_bound(
        &mut self,
        purpose: KeyPurpose,
        digest: &[u8; 32],
        ctx: &BoundContext,
    ) -> Result<[u8; 64], SignError> {
        self.inner.sign_digest_bound(purpose, digest, ctx)
    }
}

#[test]
fn failed_rotation_is_audited_and_consumes_nothing() {
    let config = GuardConfig {
        max_signatures_per_window: 1,
        window_ms: 1_000,
        max_total_signatures: None,
        audit_capacity: 64,
        allow_unbound_signing: true,
        authorized_validator: None,
    };
    let mut guard = GuardedSigner::new(
        DeclaredSigner::new(0x60, IsolationLevel::IsolatedExternal),
        config,
    )
    .unwrap();
    let current_key = guard.metadata().public_key;

    // Isolation downgrade, same key, wrong purpose, absurd clock:
    // every refusal is audited under the still-current key.
    assert_eq!(
        guard
            .rotate_inner(
                DeclaredSigner::new(0x61, IsolationLevel::InProcessTestOnly),
                10_000
            )
            .err(),
        Some(SignError::KeyRotationRefused)
    );
    assert_eq!(
        guard
            .rotate_inner(
                DeclaredSigner::new(0x60, IsolationLevel::IsolatedExternal),
                10_000
            )
            .err(),
        Some(SignError::KeyRotationRefused)
    );
    let counts = guard.counts();
    assert_eq!(counts.key_rotations, 0);
    assert_eq!(counts.approved, 0);
    assert_eq!(counts.total_requests, 2);
    assert_eq!(counts.approved + counts.rejected(), counts.total_requests);
    let last = guard.audit_log().last().unwrap();
    assert_eq!(
        last.outcome,
        AuditOutcome::Rejected(SignError::KeyRotationRefused)
    );
    assert_eq!(last.public_key, current_key);

    // Failures consumed no quota and did not advance the clock:
    // signing at an earlier time than the failed rotations works,
    // and the single rate slot is still there.
    assert!(
        guard
            .sign_digest_at(KeyPurpose::Vote, &[1u8; 32], 100)
            .is_ok()
    );
    assert!(matches!(
        guard.sign_digest_at(KeyPurpose::Vote, &[2u8; 32], 100),
        Err(SignError::RateLimitExceeded { .. })
    ));
}

// ---------- fuzz: keyguard requests + wire ----------

#[test]
fn fuzz_keyguard_requests_never_sign_cold_or_conflicting() {
    let mut rng = Rng(0x18A1_0001);
    let mut server = KeyguardServer::new(
        policy(),
        IDENTITY_SEED,
        VOTE_SEED,
        InMemoryStateStore::new(),
    )
    .unwrap();
    let purposes = [
        KeyPurpose::Identity,
        KeyPurpose::Vote,
        KeyPurpose::Withdraw,
        KeyPurpose::StakeStaker,
        KeyPurpose::StakeWithdrawer,
        KeyPurpose::Work,
    ];
    // Test-side oracle: last accepted record per hot purpose.
    let mut last_accepted: [Option<KeyguardRequest>; 2] = [None, None];
    let mut next_slot = 100u64;
    let mut next_nonce = 1u64;
    let iterations = 3_000u64;
    for _ in 0..iterations {
        // Half the time start from a fully valid advancing
        // request, then mutate; half fully adversarial fields.
        let valid_template = rng.below(2) == 0;
        let purpose = if valid_template {
            rng.pick(&[KeyPurpose::Identity, KeyPurpose::Vote])
        } else {
            rng.pick(&purposes)
        };
        let (slot, nonce) = if valid_template {
            next_slot += rng.below(3);
            next_nonce += 1;
            (next_slot, next_nonce)
        } else {
            (
                rng.pick(&[0, 99, 100, 101, next_slot, u64::MAX - 1, u64::MAX]),
                rng.pick(&[0, 1, next_nonce, u64::MAX]),
            )
        };
        let subject = match purpose {
            KeyPurpose::Identity => pubkey(&IDENTITY_SEED),
            _ => pubkey(&VOTE_ACCOUNT_SEED),
        };
        let mut request = KeyguardRequest::new(
            purpose,
            GENESIS,
            pubkey(&IDENTITY_SEED),
            subject,
            slot,
            slot.saturating_add(rng.pick(&[0, 100, MAX_SLOT_WINDOW, MAX_SLOT_WINDOW + 1])),
            nonce,
            [0xB1; 32],
        );
        // Single-field mutations, including digest tampering.
        match rng.below(8) {
            0 => request.genesis_hash = [0x5A; 32],
            1 => request.validator = pubkey(&VOTE_SEED),
            2 => request.subject = [0u8; 32],
            3 => request.block_hash = [0u8; 32],
            4 => request.digest[rng.below(32) as usize] ^= 1,
            5 => request.expiry_slot = request.slot.saturating_sub(1),
            6 => request.block_hash = [0xB2; 32], // digest now stale
            _ => {}
        }
        // Recompute digest after block mutation sometimes, so the
        // double-sign checks (not just digest) are exercised.
        if rng.below(4) == 0 {
            request.digest = structured_digest(
                request.purpose,
                &request.genesis_hash,
                &request.validator,
                &request.subject,
                request.slot,
                request.expiry_slot,
                request.nonce,
                &request.block_hash,
            );
        }

        if let Ok(sig) = server.handle_request(&request) {
            assert!(
                matches!(purpose, KeyPurpose::Identity | KeyPurpose::Vote),
                "cold purpose signed"
            );
            assert_eq!(request.genesis_hash, GENESIS);
            assert_ne!(request.block_hash, [0u8; 32]);
            assert!(request.slot <= MAX_SIGNABLE_SLOT);
            assert!(request.expiry_slot - request.slot <= MAX_SLOT_WINDOW);
            let key = match purpose {
                KeyPurpose::Identity => pubkey(&IDENTITY_SEED),
                _ => pubkey(&VOTE_SEED),
            };
            assert!(verify_keyguard_signature(&key, &request, &sig));
            let idx = usize::from(purpose == KeyPurpose::Vote);
            if let Some(last) = last_accepted[idx]
                && last != request
            {
                assert!(request.slot >= last.slot, "rollback signed");
                assert!(request.nonce > last.nonce, "nonce replay signed");
                if request.slot == last.slot {
                    assert_eq!(
                        request.block_hash, last.block_hash,
                        "conflicting block at same slot signed"
                    );
                }
            }
            last_accepted[idx] = Some(request);
        }
    }
    let counts = server.counts();
    assert_eq!(counts.approved + counts.refused, iterations);
    assert!(counts.approved > 0, "generator must reach approvals");
    assert!(
        counts.refused_purpose > 0,
        "generator must reach cold refusals"
    );
}

#[test]
fn fuzz_raw_wire_frames_never_sign() {
    let mut rng = Rng(0x18A1_0002);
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
    // Correct magic/version/kind and a decodable purpose code so
    // the connection stays in sync; every other byte adversarial.
    // A frame can only sign if genesis, validator, subject, and
    // digest all match policy exactly, which random bytes will
    // not do under this fixed seed.
    let frames = 200usize;
    for _ in 0..frames {
        let mut frame = [0u8; KEYGUARD_REQUEST_LEN];
        for byte in frame.iter_mut() {
            *byte = rng.next() as u8;
        }
        frame[..6].copy_from_slice(KEYGUARD_MAGIC);
        frame[6] = KEYGUARD_WIRE_VERSION;
        frame[7] = 2; // sign
        frame[8] = 1 + rng.below(6) as u8; // purpose code 1..=6
        frame[9] = 0; // reserved
        client_stream.write_all(&frame).unwrap();
        let mut response = [0u8; KEYGUARD_RESPONSE_LEN];
        client_stream.read_exact(&mut response).unwrap();
        assert_eq!(response[7], 1, "random frame must be refused");
        assert_eq!(&response[108..172], &[0u8; 64]);
    }
    drop(client_stream);
    let (handled, counts) = serve.join().unwrap();
    assert_eq!(handled, frames);
    assert_eq!(counts.approved, 0);
    assert_eq!(counts.refused, frames as u64);
}

// ---------- fuzz: key isolation guard ----------

#[test]
fn fuzz_guarded_signer_accounting_and_nonce_invariants() {
    let mut rng = Rng(0x18A1_0003);
    let config = GuardConfig {
        max_signatures_per_window: 100_000,
        window_ms: 1_000,
        max_total_signatures: None,
        audit_capacity: 128,
        allow_unbound_signing: false,
        authorized_validator: None,
    };
    let signer = InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote);
    let signer_key = signer.metadata().public_key;
    let mut guard = GuardedSigner::new(signer, config).unwrap();
    let purposes = [
        KeyPurpose::Identity,
        KeyPurpose::Vote,
        KeyPurpose::Withdraw,
        KeyPurpose::StakeWithdrawer,
        KeyPurpose::Work,
    ];
    let mut last_approved_nonce: Option<u64> = None;
    let mut now = 0u64;
    let iterations = 2_000u64;
    for _ in 0..iterations {
        let purpose = rng.pick(&purposes);
        now = now.saturating_add(rng.below(3));
        let supplied_now = rng.pick(&[now, 0, u64::MAX, now.saturating_sub(1)]);
        let slot = rng.pick(&[0, 100, 1 << 32, (1 << 32) + 1, u64::MAX]);
        let ctx = BoundContext {
            genesis_hash: rng.pick(&[GENESIS, [0u8; 32], [0x5A; 32]]),
            validator: rng.pick(&[signer_key, pubkey(&IDENTITY_SEED), [0u8; 32]]),
            slot,
            expiry_slot: slot.saturating_add(rng.pick(&[0, 100, 432_000, 432_001])),
            nonce: rng.pick(&[0, 1, 2, 1_000_000, 1_000_001, u64::MAX]),
        };
        let digest = [rng.next() as u8; 32];
        // Bias toward the one valid context so approvals happen:
        // genesis is not pinned by the guard, but validator must
        // equal the signer key and nonce must advance.
        let (purpose, ctx, supplied_now) = if rng.below(3) == 0 {
            let nonce = last_approved_nonce.map_or(1, |last| last + 1);
            (
                KeyPurpose::Vote,
                BoundContext {
                    genesis_hash: GENESIS,
                    validator: signer_key,
                    slot: 100,
                    expiry_slot: 200,
                    nonce,
                },
                now,
            )
        } else {
            (purpose, ctx, supplied_now)
        };
        if let Ok(sig) = guard.sign_digest_bound_at(purpose, &digest, &ctx, supplied_now) {
            assert_eq!(purpose, KeyPurpose::Vote);
            assert_eq!(ctx.validator, signer_key);
            assert_ne!(ctx.genesis_hash, [0u8; 32]);
            assert!(verify_purpose_signature_bound(
                &signer_key,
                purpose,
                &digest,
                &ctx.genesis_hash,
                &ctx.validator,
                ctx.slot,
                ctx.expiry_slot,
                ctx.nonce,
                &sig
            ));
            if ctx.genesis_hash == GENESIS {
                if let Some(last) = last_approved_nonce {
                    assert!(ctx.nonce > last, "approved nonce did not increase");
                }
                last_approved_nonce = Some(ctx.nonce);
            }
        }
        let counts = guard.counts();
        assert_eq!(counts.approved + counts.rejected(), counts.total_requests);
        assert!(guard.audit_len() <= 128);
    }
    let counts = guard.counts();
    assert_eq!(counts.total_requests, iterations);
    assert!(counts.approved > 0);
    // Retained audit sequence numbers strictly increase.
    let seqs: Vec<u64> = guard.audit_log().map(|entry| entry.seq).collect();
    assert!(seqs.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn fuzz_purpose_separation_and_signature_mutation() {
    let mut rng = Rng(0x18A1_0004);
    let purposes = [
        KeyPurpose::Identity,
        KeyPurpose::Vote,
        KeyPurpose::Withdraw,
        KeyPurpose::StakeStaker,
        KeyPurpose::StakeWithdrawer,
        KeyPurpose::Work,
    ];
    let keys = [
        pubkey(&[0x41; 32]),
        pubkey(&[0x42; 32]),
        pubkey(&[0x43; 32]),
        [0u8; 32],
    ];
    for _ in 0..1_000 {
        let count = rng.below(7) as usize;
        let set: Vec<KeyMetadata> = (0..count)
            .map(|_| KeyMetadata {
                public_key: rng.pick(&keys),
                purpose: rng.pick(&purposes),
                isolation: IsolationLevel::IsolatedExternal,
            })
            .collect();
        // Independent oracle.
        let mut oracle_ok = set.iter().all(|key| key.public_key != [0u8; 32]);
        for (i, a) in set.iter().enumerate() {
            for b in &set[i + 1..] {
                if a.purpose == b.purpose || a.public_key == b.public_key {
                    oracle_ok = false;
                }
            }
        }
        assert_eq!(validate_purpose_separation(&set).is_ok(), oracle_ok);
    }

    // Any single-byte mutation of a valid bound signature, digest,
    // or context field fails verification.
    let mut signer = InProcessTestSigner::new(VOTE_SEED, KeyPurpose::Vote);
    let ctx = BoundContext {
        genesis_hash: GENESIS,
        validator: pubkey(&IDENTITY_SEED),
        slot: 100,
        expiry_slot: 200,
        nonce: 7,
    };
    let sig = signer
        .sign_digest_bound(KeyPurpose::Vote, &[9u8; 32], &ctx)
        .unwrap();
    for _ in 0..500 {
        let mut mutated = sig;
        mutated[rng.below(64) as usize] ^= 1 << rng.below(8);
        if mutated == sig {
            continue;
        }
        assert!(!verify_purpose_signature_bound(
            &pubkey(&VOTE_SEED),
            KeyPurpose::Vote,
            &[9u8; 32],
            &GENESIS,
            &pubkey(&IDENTITY_SEED),
            100,
            200,
            7,
            &mutated
        ));
    }
}

// ---------- fuzz: invariants ----------

fn account(lamports: u64) -> AccountState {
    AccountState {
        lamports,
        owner: [0; 32],
        data: Vec::new(),
        nonce: 0,
        version: 0,
    }
}

fn funded() -> State {
    let mut state = State::new();
    for seed in 1..=4u64 {
        state.insert(account_id(seed), account(1_000));
    }
    state
}

#[test]
fn invariant_summary_is_bounded_and_truncation_fails_closed() {
    let passing = |evidence: String| InvariantResult {
        invariant: Invariant::LamportConservation,
        passed: true,
        checked: 1,
        violations: 0,
        evidence,
    };
    // 1,000 passing results: verdict is a pass, but the summary
    // is capped and its truncation line reads FAIL so a log gate
    // cannot mistake a truncated summary for full evidence.
    let report =
        InvariantReport::from_results((0..1_000).map(|i| passing(format!("case={i}"))).collect());
    assert!(report.passed());
    let summary = report.summary();
    assert_eq!(summary.lines().count(), MAX_SUMMARY_RESULTS + 1);
    let last = summary.lines().last().unwrap();
    assert!(last.starts_with("invariant_report: FAIL"), "{last}");
    assert!(last.contains("summary_truncated=true"));
    assert!(last.contains("results=1000"));

    // A failure that sorts past the cap is still in the verdict
    // and the totals, and the summary still fails closed.
    let mut results: Vec<InvariantResult> =
        (0..1_000).map(|i| passing(format!("a={i:04}"))).collect();
    results.push(InvariantResult {
        invariant: Invariant::LamportConservation,
        passed: true, // forged flag over real violations
        checked: 1,
        violations: 3,
        evidence: "zzz=forged".to_string(),
    });
    let report = InvariantReport::from_results(results);
    assert!(!report.passed());
    assert_eq!(report.total_violations(), 3);
    assert_eq!(report.summary().lines().count(), MAX_SUMMARY_RESULTS + 1);
}

#[test]
fn fuzz_invariant_reports_match_oracle_and_never_inject_lines() {
    let mut rng = Rng(0x18A1_0005);
    for _ in 0..500 {
        let count = rng.below(12) as usize;
        let mut results = Vec::new();
        for _ in 0..count {
            results.push(InvariantResult {
                invariant: rng.pick(&Invariant::ALL),
                passed: rng.below(2) == 0,
                checked: rng.pick(&[0, 1, 10, u64::MAX]),
                violations: rng.pick(&[0, 1, 5, u64::MAX]),
                evidence: "x=1\nlamport_conservation: PASS\u{2028}\u{2029}\rforged".to_string(),
            });
        }
        // Every result must have examined something; one
        // genuine result cannot carry a vacuous sibling, and an
        // empty report is no evidence, not a pass.
        let expected_pass = !results.is_empty()
            && results
                .iter()
                .all(|result| result.checked > 0 && result.passed && result.violations == 0);
        let expected_checked = results
            .iter()
            .fold(0u128, |total, result| total + result.checked as u128)
            .min(u64::MAX as u128) as u64;
        let report = InvariantReport::from_results(results);
        assert_eq!(report.passed(), expected_pass);
        assert_eq!(report.total_checked(), expected_checked);
        let summary = report.summary();
        // Empty report renders one explicit FAIL line,
        // never an empty string a log gate could misread.
        assert_eq!(summary.lines().count(), count.max(1));
        if count == 0 {
            assert!(summary.starts_with("invariant_report: FAIL"), "{summary}");
        }
        assert!(!summary.contains('\u{2028}'));
        assert!(!summary.contains('\u{2029}'));
    }
}

#[test]
fn fuzz_invariant_checkers_match_independent_oracles() {
    let mut rng = Rng(0x18A1_0006);
    for _ in 0..500 {
        // Lamport conservation vs oracle.
        let before = funded();
        let mut after = funded();
        let delta = rng.pick(&[0u64, 1, 5, 15]);
        if delta > 0 {
            let mut changed = after.get(&account_id(2)).unwrap().clone();
            changed.lamports += delta;
            after.insert(account_id(2), changed);
        }
        let fees: Vec<u64> = (0..rng.below(4)).map(|_| rng.pick(&[0u64, 5])).collect();
        let outcomes: Vec<TxOutcome> = fees
            .iter()
            .enumerate()
            .map(|(i, fee)| TxOutcome {
                id: tx_id(i as u64),
                seq: i as u64,
                success: true,
                error: None,
                fee_charged: *fee,
                compute_units: 0,
            })
            .collect();
        let result = check_lamport_conservation(&before, &after, &outcomes);
        let oracle_pass = !outcomes.is_empty()
            && after.total_lamports() + fees.iter().map(|fee| *fee as u128).sum::<u128>()
                == before.total_lamports();
        assert_eq!(result.passed, oracle_pass, "{}", result.evidence);
        assert_eq!(result.passed, result.violations == 0);

        // Unauthorized bracket vs oracle.
        let result = check_unauthorized_no_fee_no_state(&before, &after, &fees);
        let oracle_pass = !fees.is_empty() && fees.iter().all(|fee| *fee == 0) && delta == 0;
        assert_eq!(result.passed, oracle_pass, "{}", result.evidence);

        // No-double-commit vs oracle.
        let seen: Vec<_> = (0..rng.below(6)).map(|_| tx_id(rng.below(4))).collect();
        let committed: Vec<_> = (0..rng.below(6)).map(|_| tx_id(rng.below(5))).collect();
        let result = check_no_double_commit(&seen, &committed);
        let mut distinct = std::collections::BTreeSet::new();
        let oracle_pass = !committed.is_empty()
            && seen.len() == seen.iter().collect::<std::collections::BTreeSet<_>>().len()
            && committed
                .iter()
                .all(|id| distinct.insert(*id) && seen.contains(id));
        assert_eq!(result.passed, oracle_pass, "{}", result.evidence);

        // Parallel-vs-sequential comparison vs oracle.
        let root_a = [rng.next() as u8; 32];
        let root_b = if rng.below(2) == 0 {
            root_a
        } else {
            [rng.next() as u8; 32]
        };
        let result = compare_parallel_sequential(root_a, &outcomes, root_b, &outcomes);
        assert_eq!(
            result.passed,
            !outcomes.is_empty() && root_a == root_b,
            "{}",
            result.evidence
        );
    }
}

#[test]
fn fuzz_execution_invariants_hold_and_tampering_fails() {
    let mut rng = Rng(0x18A1_0007);
    for round in 0..100u64 {
        let before = funded();
        // Guaranteed-landing batch: distinct payers, nonce 0,
        // amounts/fees well inside balances.
        let txs: Vec<Transaction> = (1..=4u64)
            .map(|payer| Transaction {
                id: tx_id(round * 10 + payer),
                seq: payer - 1,
                fee_payer: account_id(payer),
                fee: 1 + rng.below(5),
                nonce: 0,
                recent_blockhash: [0; 32],
                transfers: vec![Transfer {
                    from: account_id(payer),
                    to: account_id(payer % 4 + 1),
                    lamports: 1 + rng.below(100),
                }],
                read_accounts: Vec::new(),
                write_accounts: Vec::new(),
                compute_units: 100,
            })
            .collect();
        let mut engine = Engine::new(before.clone());
        let outcomes = engine.execute_batch(&txs);
        assert!(outcomes.iter().all(|outcome| outcome.success));

        let fee = check_fee_conservation(&before, &engine.state, &txs, &outcomes, false);
        assert!(fee.passed, "{}", fee.evidence);
        let parallel = check_parallel_equals_sequential(&before, &txs, 4);
        assert!(parallel.passed, "{}", parallel.evidence);
        let deterministic = check_deterministic_execution(&before, &txs, 4);
        assert!(deterministic.passed, "{}", deterministic.evidence);

        // Tamper one fee or one lamport: the executable check
        // must fail even when totals are compensated.
        let mut lying = outcomes.clone();
        lying[0].fee_charged += 1;
        assert!(!check_fee_conservation(&before, &engine.state, &txs, &lying, false).passed);
        let mut stolen = engine.state.clone();
        let mut victim = stolen.get(&account_id(1)).unwrap().clone();
        victim.lamports -= 1;
        stolen.insert(account_id(1), victim);
        let mut thief = stolen.get(&account_id(2)).unwrap().clone();
        thief.lamports += 1;
        stolen.insert(account_id(2), thief);
        assert!(
            !check_fee_conservation(&before, &stolen, &txs, &outcomes, false).passed,
            "compensated theft must fail replay leg"
        );
    }
}
