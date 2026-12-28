//! Identity / keypair-management safety.
//!
//! No real keys or secrets anywhere here: pubkeys are dummy byte
//! patterns, keypair "files" contain a non-key placeholder whose
//! contents the code under test must never read, and test-signer
//! seeds are synthetic repeated bytes for the insecure-for-production
//! test signer only.

use shc_core::identity_workflow::*;
use shc_core::key_isolation::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn key(n: u8) -> Pubkey {
    [n; 32]
}

struct TempDir {
    dir: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("shc-track12-{name}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { dir }
    }

    fn key_file(&self, name: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = self.dir.join(name);
        std::fs::write(&path, b"not-a-key-placeholder").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn chmod(path: &PathBuf, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn key_set() -> KeySet {
    KeySet {
        identity: key(1),
        vote_account: key(2),
        authorized_voter: key(3),
        withdraw_authority: key(4),
        stake_account: key(5),
        stake_staker: key(6),
        stake_withdrawer: key(7),
        voter_equals_identity_acknowledged: false,
    }
}

fn economics() -> Economics {
    Economics {
        vote_account_rent_lamports: 2_000_000,
        stake_account_rent_lamports: 2_300_000,
        min_delegation_lamports: 1_000_000_000,
        identity_fee_buffer_lamports: 500_000_000,
        commission_percent: 5,
        identity_balance_lamports: 600_000_000,
        delegation_lamports: 2_000_000_000,
        stake_funding_balance_lamports: 3_000_000_000,
    }
}

fn workflow() -> IdentityWorkflow {
    IdentityWorkflow::new(Cluster::Devnet, key_set(), economics()).unwrap()
}

#[test]
fn mode_verdict_passes_only_0400_and_0600() {
    for mode in 0..=0o7777u32 {
        let passed = mode_verdict(mode).passed();
        assert_eq!(passed, mode == 0o400 || mode == 0o600, "mode {mode:04o}");
    }
}

#[test]
fn hard_link_and_dangling_git_symlink_refused() {
    let tmp = TempDir::new("hardlink");
    let path = tmp.key_file("identity.json", 0o600);
    assert!(check_keypair_file(&path).passed());
    std::fs::hard_link(&path, tmp.dir.join("alias.json")).unwrap();
    assert_eq!(check_keypair_file(&path), FileVerdict::HardLinkRefused);

    let tmp2 = TempDir::new("gitlink");
    let path2 = tmp2.key_file("identity.json", 0o600);
    std::os::unix::fs::symlink(tmp2.dir.join("nowhere"), tmp2.dir.join(".git")).unwrap();
    assert_eq!(check_keypair_file(&path2), FileVerdict::InsideGitWorktree);
}

#[test]
fn log_line_sanitizes_hostile_basename() {
    let path = PathBuf::from("/keys/evil\nforged-log-line\r.json");
    let line = keypair_check_log_line(KeyRole::Identity, &path, &FileVerdict::Missing);
    assert!(!line.contains('\n') && !line.contains('\r'), "{line}");
    assert!(line.contains("evil?forged-log-line?.json"), "{line}");
    assert!(!line.contains("/keys/"), "full path must not leak: {line}");
}

#[test]
fn bound_check_detects_chmod_and_replacement() {
    let tmp = TempDir::new("bound");
    let path = tmp.key_file("identity.json", 0o600);
    let bound = check_keypair_file_bound(&path).unwrap();
    bound.recheck().unwrap();

    // chmod away and back: ctime moved, so the binding is stale even
    // though the mode looks right again. Fail closed.
    chmod(&path, 0o400);
    assert_eq!(bound.recheck(), Err(FileVerdict::ChangedSinceCheck));
    chmod(&path, 0o600);
    assert_eq!(bound.recheck(), Err(FileVerdict::ChangedSinceCheck));

    // Replacement by rename (same length/mode/owner) is also caught.
    let bound2 = check_keypair_file_bound(&path).unwrap();
    let staging = tmp.key_file("staging.json", 0o600);
    std::fs::rename(&staging, &path).unwrap();
    assert_eq!(bound2.recheck(), Err(FileVerdict::ChangedSinceCheck));
}

#[test]
fn same_file_for_identity_and_voter_rejected_atomically() {
    let tmp = TempDir::new("samefile");
    let identity = tmp.key_file("identity.json", 0o600);
    let voter = tmp.key_file("voter.json", 0o600);
    let mut wf = workflow();
    // Distinct planned keys, one file presented for both.
    assert!(matches!(
        wf.record_identity_ready(&identity, Some(&identity)),
        Err(WorkflowError::KeyReuse { .. })
    ));
    // No stale checklist marks from the failed attempt.
    assert!(
        !wf.checklist()
            .is_passed(ChecklistItem::IdentityKeyFileChecked)
    );
    assert_eq!(wf.phase(), Phase::NotStarted);
    // Retry with the real second file works.
    wf.record_identity_ready(&identity, Some(&voter)).unwrap();
    assert_eq!(wf.phase(), Phase::IdentityReady);
}

#[test]
fn key_file_changed_after_identity_ready_blocks_later_gates() {
    let tmp = TempDir::new("latergate");
    let identity = tmp.key_file("identity.json", 0o600);
    let voter = tmp.key_file("voter.json", 0o600);
    let mut wf = workflow();
    wf.record_owner_approval();
    wf.record_identity_ready(&identity, Some(&voter)).unwrap();
    chmod(&voter, 0o644);
    let evidence = TxEvidence {
        signature: [9u8; 64],
        slot: 100,
        finalized: true,
    };
    assert!(matches!(
        wf.record_vote_account_created(evidence, key(4), 5),
        Err(WorkflowError::KeypairFileRejected {
            role: KeyRole::AuthorizedVoter,
            ..
        })
    ));
    assert_eq!(wf.phase(), Phase::IdentityReady);
}

#[test]
fn owner_approval_after_abort_is_noop() {
    let mut wf = workflow();
    wf.abort("operator stop");
    wf.record_owner_approval();
    assert!(
        !wf.checklist()
            .is_passed(ChecklistItem::OwnerApprovalDevnetJoin)
    );
}

#[test]
fn rotation_plan_rejects_vote_account_key_reuse() {
    // current voter == vote account; withdraw == vote account.
    assert!(RotationPlan::new(key(2), key(2), key(8), key(4), 10, 11).is_err());
    assert!(RotationPlan::new(key(2), key(3), key(8), key(2), 10, 11).is_err());
    assert!(RotationPlan::new(key(2), key(3), key(8), key(4), 10, 11).is_ok());
}

#[test]
fn rotation_rechecks_new_key_file_at_activation() {
    let tmp = TempDir::new("rotation");
    let new_key = tmp.key_file("new-voter.json", 0o600);
    let plan = RotationPlan::new(key(2), key(3), key(8), key(4), 10, 11).unwrap();
    let mut rotation = Rotation::try_new(plan).unwrap();
    rotation.record_new_key_file(&new_key).unwrap();
    rotation
        .record_authorize_tx(TxEvidence {
            signature: [7u8; 64],
            slot: 100,
            finalized: true,
        })
        .unwrap();
    chmod(&new_key, 0o644);
    assert!(matches!(
        rotation.record_new_voter_active(key(8), true),
        Err(WorkflowError::KeypairFileRejected { .. })
    ));
    assert_eq!(rotation.phase(), RotationPhase::AuthorizeTxConfirmed);
}

// ---- key isolation ----

fn guard_config() -> GuardConfig {
    GuardConfig {
        max_signatures_per_window: 2,
        window_ms: 1_000,
        max_total_signatures: None,
        audit_capacity: 16,
        allow_unbound_signing: true,
        authorized_validator: Some([42u8; 32]),
    }
}

#[test]
#[should_panic(expected = "must not be all-zero")]
fn zero_seed_test_signer_refused() {
    let _ = InProcessTestSigner::new([0u8; 32], KeyPurpose::Vote);
}

#[test]
fn weak_and_off_curve_public_keys_rejected() {
    // Small-order identity encoding and an off-curve pattern.
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;
    for public_key in [identity_point, [8u8; 32], [0u8; 32]] {
        let meta = KeyMetadata {
            public_key,
            purpose: KeyPurpose::Vote,
            isolation: IsolationLevel::IsolatedExternal,
        };
        assert_eq!(
            validate_purpose_separation(&[meta]),
            Err(SignError::InvalidPublicKey)
        );
        // A guard must not wrap such a key either.
        let stub = IsolatedSignerStub::without_channel(public_key, KeyPurpose::Vote);
        assert!(matches!(
            GuardedSigner::new(stub, guard_config()),
            Err(SignError::InvalidPublicKey)
        ));
        assert!(!verify_purpose_signature(
            &public_key,
            KeyPurpose::Vote,
            &[1u8; 32],
            &[0u8; 64]
        ));
    }
}

#[test]
fn zero_authorized_validator_config_rejected() {
    let mut cfg = guard_config();
    cfg.authorized_validator = Some([0u8; 32]);
    let signer = InProcessTestSigner::new([0x54u8; 32], KeyPurpose::Vote);
    assert!(matches!(
        GuardedSigner::new(signer, cfg),
        Err(SignError::InvalidConfig)
    ));
}

#[test]
fn direct_bound_signing_validates_context() {
    let mut signer = InProcessTestSigner::new([0x54u8; 32], KeyPurpose::Vote);
    let ctx = BoundContext {
        genesis_hash: [0u8; 32],
        validator: [42u8; 32],
        slot: 10,
        expiry_slot: 20,
        nonce: 1,
    };
    assert_eq!(
        signer.sign_digest_bound(KeyPurpose::Vote, &[1u8; 32], &ctx),
        Err(SignError::InvalidBoundContext)
    );
    let mut stub = IsolatedSignerStub::without_channel([9u8; 32], KeyPurpose::Vote);
    let bad_window = BoundContext {
        genesis_hash: [3u8; 32],
        slot: 20,
        expiry_slot: 10,
        ..ctx
    };
    assert!(matches!(
        stub.sign_digest_bound(KeyPurpose::Vote, &[1u8; 32], &bad_window),
        Err(SignError::InvalidSlotWindow { .. })
    ));
}

#[test]
fn rotation_preserves_rate_nonce_and_counts() {
    let mut cfg = guard_config();
    cfg.max_total_signatures = Some(10);
    let mut guarded = GuardedSigner::new(
        InProcessTestSigner::new([0x54u8; 32], KeyPurpose::Vote),
        cfg,
    )
    .unwrap();
    let ctx = BoundContext {
        genesis_hash: [3u8; 32],
        validator: [42u8; 32],
        slot: 10,
        expiry_slot: 20,
        nonce: 5,
    };
    guarded
        .sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx, 100)
        .unwrap();
    guarded
        .sign_digest_at(KeyPurpose::Vote, &[2u8; 32], 100)
        .unwrap();
    // Rate window (2) now full.
    assert!(matches!(
        guarded.sign_digest_at(KeyPurpose::Vote, &[3u8; 32], 100),
        Err(SignError::RateLimitExceeded { .. })
    ));

    let old = guarded
        .rotate_inner(
            InProcessTestSigner::new([0x55u8; 32], KeyPurpose::Vote),
            100,
        )
        .unwrap();
    drop(old);
    let counts = guarded.counts();
    assert_eq!(counts.key_rotations, 1);
    assert_eq!(counts.approved, 2);
    assert_eq!(counts.approved + counts.rejected(), counts.total_requests);
    assert_eq!(
        guarded.audit_log().last().unwrap().outcome,
        AuditOutcome::KeyRotated
    );

    // Rotation reset nothing: rate window still full, nonce replay
    // still refused even after the window slides.
    assert!(matches!(
        guarded.sign_digest_at(KeyPurpose::Vote, &[3u8; 32], 100),
        Err(SignError::RateLimitExceeded { .. })
    ));
    assert!(matches!(
        guarded.sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx, 2_000),
        Err(SignError::NonceReplay { .. })
    ));
    // Fresh nonce with the new key signs and verifies.
    let ctx2 = BoundContext { nonce: 6, ..ctx };
    let sig = guarded
        .sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx2, 2_000)
        .unwrap();
    assert!(verify_purpose_signature_bound(
        &guarded.metadata().public_key,
        KeyPurpose::Vote,
        &[1u8; 32],
        &ctx2.genesis_hash,
        &ctx2.validator,
        ctx2.slot,
        ctx2.expiry_slot,
        ctx2.nonce,
        &sig
    ));
}

#[test]
fn rotation_refuses_same_key_and_wrong_purpose() {
    let mut guarded = GuardedSigner::new(
        InProcessTestSigner::new([0x54u8; 32], KeyPurpose::Vote),
        guard_config(),
    )
    .unwrap();
    assert_eq!(
        guarded
            .rotate_inner(InProcessTestSigner::new([0x54u8; 32], KeyPurpose::Vote), 0)
            .err(),
        Some(SignError::KeyRotationRefused)
    );
    assert!(matches!(
        guarded.rotate_inner(
            InProcessTestSigner::new([0x55u8; 32], KeyPurpose::Withdraw),
            0
        ),
        Err(SignError::PurposeMismatch { .. })
    ));
    assert_eq!(guarded.counts().key_rotations, 0);
}

/// Signer whose declared isolation can be set by the test, delegating
/// to a synthetic test signer. Models an external channel boundary.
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
fn rotation_refuses_isolation_downgrade() {
    let mut guarded = GuardedSigner::new(
        DeclaredSigner::new(0x60, IsolationLevel::IsolatedExternal),
        guard_config(),
    )
    .unwrap();
    // External -> in-process test key: refused, old key stays.
    assert_eq!(
        guarded
            .rotate_inner(
                DeclaredSigner::new(0x61, IsolationLevel::InProcessTestOnly),
                0
            )
            .err(),
        Some(SignError::KeyRotationRefused)
    );
    // External -> external: allowed.
    guarded
        .rotate_inner(
            DeclaredSigner::new(0x61, IsolationLevel::IsolatedExternal),
            0,
        )
        .unwrap();
    // External -> stub is the kill switch: allowed, exposes nothing.
    guarded
        .rotate_inner(
            DeclaredSigner::new(0x62, IsolationLevel::StubNonFunctional),
            0,
        )
        .unwrap();
    // Stub -> in-process would silently enable in-process signing.
    assert_eq!(
        guarded
            .rotate_inner(
                DeclaredSigner::new(0x63, IsolationLevel::InProcessTestOnly),
                0
            )
            .err(),
        Some(SignError::KeyRotationRefused)
    );
    assert_eq!(guarded.counts().key_rotations, 2);
}

#[test]
fn bound_context_capacity_is_bounded() {
    let mut cfg = guard_config();
    cfg.max_signatures_per_window = 100_000;
    let mut guarded = GuardedSigner::new(
        InProcessTestSigner::new([0x54u8; 32], KeyPurpose::Vote),
        cfg,
    )
    .unwrap();
    let ctx_for = |i: u64, nonce: u64| {
        let mut genesis_hash = [0u8; 32];
        genesis_hash[..8].copy_from_slice(&(i + 1).to_le_bytes());
        BoundContext {
            genesis_hash,
            validator: [42u8; 32],
            slot: 10,
            expiry_slot: 20,
            nonce,
        }
    };
    for i in 0..MAX_BOUND_CONTEXTS as u64 {
        guarded
            .sign_digest_bound_at(KeyPurpose::Vote, &[1u8; 32], &ctx_for(i, 1), i)
            .unwrap();
    }
    // One more distinct context: refused, no signature.
    assert_eq!(
        guarded.sign_digest_bound_at(
            KeyPurpose::Vote,
            &[1u8; 32],
            &ctx_for(MAX_BOUND_CONTEXTS as u64, 1),
            MAX_BOUND_CONTEXTS as u64
        ),
        Err(SignError::BoundContextCapacityExceeded)
    );
    // An already-tracked context still signs with a fresh nonce.
    guarded
        .sign_digest_bound_at(
            KeyPurpose::Vote,
            &[1u8; 32],
            &ctx_for(0, 2),
            MAX_BOUND_CONTEXTS as u64 + 1,
        )
        .unwrap();
}
