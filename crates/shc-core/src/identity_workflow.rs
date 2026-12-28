//! Devnet validator identity / vote-account / stake workflow model.
//!
//! In simple words: this is the checklist-and-gates machine an operator
//! must walk through *before* Hypercore may hold devnet keys or devnet
//! stake. Example: the identity key file must be `0600` and outside any
//! git worktree, the cold withdraw authority must be a different key
//! from every hot key, and the workflow cannot reach
//! [`Phase::ReadyForDevnetJoinReview`] until the membership checklist,
//! the Level A peer-observer gate, the private mixed-client cluster
//! gate, and explicit owner approval are all recorded.
//!
//! # What this is and is not
//!
//! This module is a deterministic, offline **state machine and plan**.
//! It generates no keys, stores no keys, reads no keypair file
//! *contents* (permission checks use filesystem metadata only), signs
//! nothing, sends no transaction, contacts no RPC endpoint, and moves
//! no funds. Every on-chain fact (rent-exempt minimum, minimum stake
//! delegation, effective stake after warmup, the authorized voter
//! recorded on-chain) enters as caller-supplied evidence that a real
//! operator must have queried from the cluster; this module checks
//! that the evidence is present, consistent, and in the right order —
//! it cannot check that the evidence is true. Reference-client CLI
//! operation names in step plans must be re-verified against the
//! pinned client version before use; they are plan labels, not proof
//! of wire compatibility.
//!
//! Cluster scope is fail-closed: only [`Cluster::Devnet`] is accepted.
//! Testnet and mainnet-beta are refused at construction, because the
//! devnet-ready checklist gates mainnet behind evidence that does not
//! exist yet. Reaching the terminal phase means "ready for a human
//! join review", never "joined", "voting", or "mainnet-ready".
//!
//! Self-contained (std only, no `crate::` imports) so it can be
//! verified standalone via `#[path]` inclusion in
//! `tests/devnet_identity.rs` before any `lib.rs` wiring.

use std::fmt;
use std::path::{Path, PathBuf};

/// A Solana public key. Public material only; safe to log.
pub type Pubkey = [u8; 32];

/// The all-zero pubkey, rejected everywhere a real key is required.
pub const ZERO_PUBKEY: Pubkey = [0u8; 32];

/// Required keypair-file permission bits: owner read/write, nothing
/// for group or other (`0600`). Owner-read-only (`0400`) is also
/// accepted as strictly tighter; see [`check_keypair_file`].
pub const REQUIRED_KEYPAIR_MODE: u32 = 0o600;

/// Which cluster the workflow targets. Only devnet is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cluster {
    Devnet,
    Testnet,
    MainnetBeta,
}

impl fmt::Display for Cluster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cluster::Devnet => write!(f, "devnet"),
            Cluster::Testnet => write!(f, "testnet"),
            Cluster::MainnetBeta => write!(f, "mainnet-beta"),
        }
    }
}

/// Role of a key in the validator key set. One key, one role; the
/// withdraw authority is cold and must differ from every hot key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyRole {
    /// Validator identity. Hot, online; pays vote fees.
    Identity,
    /// Vote account address keypair. Signs account creation; after
    /// that the account is controlled by its authorities.
    VoteAccount,
    /// Authorized voter. Hot, online; signs votes. May equal the
    /// identity (the reference-client default) only with explicit
    /// acknowledgement; a distinct key is the recommended posture.
    AuthorizedVoter,
    /// Vote-account withdraw authority. Cold, offline; can move
    /// vote-account funds and rotate the authorized voter.
    WithdrawAuthority,
    /// Stake account withdrawer. Cold, offline.
    StakeWithdrawer,
    /// Stake account staker (delegation authority). Warm at most.
    StakeStaker,
    /// Stake account address itself (not an authority).
    StakeAccount,
}

impl KeyRole {
    /// Hot keys live on the online validator host.
    pub fn is_hot(self) -> bool {
        matches!(self, KeyRole::Identity | KeyRole::AuthorizedVoter)
    }
    /// Cold keys must never live on the validator host.
    pub fn is_cold(self) -> bool {
        matches!(self, KeyRole::WithdrawAuthority | KeyRole::StakeWithdrawer)
    }
}

impl fmt::Display for KeyRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            KeyRole::Identity => "identity",
            KeyRole::VoteAccount => "vote-account",
            KeyRole::AuthorizedVoter => "authorized-voter",
            KeyRole::WithdrawAuthority => "withdraw-authority",
            KeyRole::StakeWithdrawer => "stake-withdrawer",
            KeyRole::StakeStaker => "stake-staker",
            KeyRole::StakeAccount => "stake-account",
        };
        write!(f, "{s}")
    }
}

/// Every way a gate can refuse. Messages name the exact missing or
/// violated condition; none of them can contain secret material,
/// because this module never reads any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkflowError {
    /// Only devnet is in scope for this workflow.
    ClusterNotDevnet { cluster: Cluster },
    /// A required pubkey was the all-zero key.
    ZeroPubkey { role: KeyRole },
    /// Two roles that must be separate keys share one pubkey.
    KeyReuse { a: KeyRole, b: KeyRole },
    /// Authorized voter equals identity without acknowledgement.
    VoterEqualsIdentityUnacknowledged,
    /// Commission outside `0..=100`.
    CommissionOutOfRange { commission_percent: u8 },
    /// A lamport amount that must be positive was zero, or below a
    /// caller-supplied cluster minimum.
    AmountTooSmall {
        what: &'static str,
        amount_lamports: u64,
        minimum_lamports: u64,
    },
    /// Declared funding does not cover rent + fees / rent + stake.
    FundingShortfall {
        what: &'static str,
        declared_lamports: u64,
        required_lamports: u64,
    },
    /// Transition attempted from the wrong phase.
    WrongPhase {
        action: &'static str,
        expected: &'static str,
        actual: Phase,
    },
    /// Evidence transaction was not finalized.
    EvidenceNotFinalized { what: &'static str },
    /// Evidence transaction signature was all zero.
    EvidenceSignatureZero { what: &'static str },
    /// Stake claimed effective in or before the delegation epoch;
    /// warmup takes at least until a later epoch, and the exact
    /// effective amount must come from cluster evidence.
    StakeEffectiveTooEarly {
        delegation_epoch: u64,
        claimed_epoch: u64,
    },
    /// Effective stake evidence exceeds the delegated amount.
    EffectiveExceedsDelegated {
        delegated_lamports: u64,
        effective_lamports: u64,
    },
    /// Explicit owner approval for devnet keys/funds not recorded.
    OwnerApprovalMissing { action: &'static str },
    /// Membership checklist has unpassed required items.
    ChecklistIncomplete { missing: Vec<ChecklistItem> },
    /// A named external gate (Level A, private cluster, …) is unmet.
    ExternalGateUnmet { gate: &'static str },
    /// Keypair file check failed; carries the exact verdict.
    KeypairFileRejected { role: KeyRole, verdict: FileVerdict },
    /// Rotation plan/transition violation.
    Rotation { reason: &'static str },
    /// Workflow was aborted; no further transitions.
    Aborted,
}

impl fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorkflowError::ClusterNotDevnet { cluster } => write!(
                f,
                "cluster {cluster} refused: this workflow is devnet-only; \
                 mainnet/testnet require gates that are not met"
            ),
            WorkflowError::ZeroPubkey { role } => {
                write!(f, "{role} pubkey is all-zero; a real key is required")
            }
            WorkflowError::KeyReuse { a, b } => write!(
                f,
                "{a} and {b} share one pubkey; purpose separation requires distinct keys"
            ),
            WorkflowError::VoterEqualsIdentityUnacknowledged => write!(
                f,
                "authorized voter equals identity without explicit acknowledgement; \
                 use a distinct voter key or acknowledge the shared-key risk"
            ),
            WorkflowError::CommissionOutOfRange { commission_percent } => {
                write!(f, "commission {commission_percent}% out of range 0..=100")
            }
            WorkflowError::AmountTooSmall {
                what,
                amount_lamports,
                minimum_lamports,
            } => write!(
                f,
                "{what} amount {amount_lamports} lamports is below the required minimum {minimum_lamports}"
            ),
            WorkflowError::FundingShortfall {
                what,
                declared_lamports,
                required_lamports,
            } => write!(
                f,
                "{what}: declared {declared_lamports} lamports does not cover required {required_lamports} (rent + fees/amount)"
            ),
            WorkflowError::WrongPhase {
                action,
                expected,
                actual,
            } => write!(
                f,
                "{action} requires phase {expected}, workflow is in {actual}"
            ),
            WorkflowError::EvidenceNotFinalized { what } => {
                write!(f, "{what} evidence transaction is not finalized")
            }
            WorkflowError::EvidenceSignatureZero { what } => {
                write!(f, "{what} evidence signature is all-zero")
            }
            WorkflowError::StakeEffectiveTooEarly {
                delegation_epoch,
                claimed_epoch,
            } => write!(
                f,
                "stake delegated in epoch {delegation_epoch} cannot be effective in epoch {claimed_epoch}; warmup requires a later epoch and cluster evidence"
            ),
            WorkflowError::EffectiveExceedsDelegated {
                delegated_lamports,
                effective_lamports,
            } => write!(
                f,
                "effective stake {effective_lamports} exceeds delegated {delegated_lamports} lamports"
            ),
            WorkflowError::OwnerApprovalMissing { action } => write!(
                f,
                "{action} blocked: explicit owner approval to hold devnet keys/funds is not recorded"
            ),
            WorkflowError::ChecklistIncomplete { missing } => {
                write!(f, "membership checklist incomplete, missing:")?;
                for item in missing {
                    write!(f, " [{item}]")?;
                }
                Ok(())
            }
            WorkflowError::ExternalGateUnmet { gate } => {
                write!(f, "external gate unmet: {gate}")
            }
            WorkflowError::KeypairFileRejected { role, verdict } => {
                write!(f, "{role} keypair file rejected: {verdict}")
            }
            WorkflowError::Rotation { reason } => {
                write!(f, "authorized-voter rotation refused: {reason}")
            }
            WorkflowError::Aborted => write!(f, "workflow aborted"),
        }
    }
}

impl std::error::Error for WorkflowError {}

/// Result of inspecting one keypair *file's metadata*. The file is
/// never opened, so no variant can leak secret bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileVerdict {
    /// Mode is `0600` (or tighter `0400`), regular file, not a
    /// symlink, outside any git worktree, parent directory not
    /// group/world-writable, owner matches the effective uid where
    /// that could be determined.
    Pass {
        mode: u32,
    },
    /// Path does not exist.
    Missing,
    /// Path exists but is not a regular file.
    NotRegularFile,
    /// Path is a symlink; refused so a key cannot silently point
    /// into a shared or version-controlled location.
    SymlinkRefused,
    /// Group or other permission bits are set (includes
    /// world-readable). Carries the exact mode for the operator.
    PermissionsTooOpen {
        mode: u32,
    },
    /// Owner has no read bit; the validator could not load the key.
    OwnerCannotRead {
        mode: u32,
    },
    /// An ancestor directory contains `.git`: the keypair would sit
    /// inside a git worktree and could be committed by accident.
    InsideGitWorktree,
    /// Parent directory is group- or world-writable, so another
    /// local user could replace the keypair file.
    ParentDirWritableByOthers {
        parent_mode: u32,
    },
    /// File owner differs from this process's effective uid.
    OwnerMismatch {
        file_uid: u32,
        effective_uid: u32,
    },
    AncestorOwnerMismatch {
        ancestor_uid: u32,
        effective_uid: u32,
    },
    EmptyFile,
    /// More than one hard link names the file: another path (possibly
    /// inside a repo or shared directory) reaches the same key bytes.
    HardLinkRefused,
    /// File identity/metadata changed since it was bound by
    /// [`check_keypair_file_bound`] (replaced, rewritten, or chmodded).
    ChangedSinceCheck,
    OwnerUnknown,
    /// Permission semantics unavailable on this platform; fail closed.
    UnsupportedPlatform,
    /// Metadata could not be read for another reason. The OS error
    /// kind only — never file contents.
    MetadataUnreadable {
        kind: std::io::ErrorKind,
    },
}

impl FileVerdict {
    pub fn passed(&self) -> bool {
        matches!(self, FileVerdict::Pass { .. })
    }
}

impl fmt::Display for FileVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileVerdict::Pass { mode } => write!(f, "pass (mode {mode:04o})"),
            FileVerdict::Missing => write!(f, "file does not exist"),
            FileVerdict::NotRegularFile => write!(f, "not a regular file"),
            FileVerdict::SymlinkRefused => {
                write!(f, "symlink refused; use the real path outside any repo")
            }
            FileVerdict::PermissionsTooOpen { mode } => write!(
                f,
                "mode {mode:04o} grants group/other access; required 0600 (or 0400) — \
                 fix with: chmod 600 <keypair-file> (never paste key contents anywhere)"
            ),
            FileVerdict::OwnerCannotRead { mode } => write!(
                f,
                "mode {mode:04o} gives the owner no read access; required 0600 (or 0400)"
            ),
            FileVerdict::InsideGitWorktree => write!(
                f,
                "keypair is inside a git worktree; move it outside the repo before use"
            ),
            FileVerdict::ParentDirWritableByOthers { parent_mode } => write!(
                f,
                "parent directory mode {parent_mode:04o} is group/world-writable; \
                 another local user could replace the keypair"
            ),
            FileVerdict::OwnerMismatch {
                file_uid,
                effective_uid,
            } => write!(
                f,
                "file owner uid {file_uid} != effective uid {effective_uid}"
            ),
            FileVerdict::AncestorOwnerMismatch {
                ancestor_uid,
                effective_uid,
            } => write!(
                f,
                "ancestor directory owner uid {ancestor_uid} is neither effective uid {effective_uid} nor root; owner could replace keypair"
            ),
            FileVerdict::EmptyFile => write!(f, "keypair file is empty"),
            FileVerdict::HardLinkRefused => write!(
                f,
                "keypair file has multiple hard links; another path names the same key bytes"
            ),
            FileVerdict::ChangedSinceCheck => write!(
                f,
                "keypair file changed since it was checked; re-check before use"
            ),
            FileVerdict::OwnerUnknown => {
                write!(f, "effective uid unavailable; refusing (fail closed)")
            }
            FileVerdict::UnsupportedPlatform => write!(
                f,
                "unix permission checks unavailable on this platform; refusing (fail closed)"
            ),
            FileVerdict::MetadataUnreadable { kind } => {
                write!(f, "metadata unreadable: {kind:?}")
            }
        }
    }
}

/// Pure permission decision, separated from the filesystem so it is
/// exhaustively testable. Pass iff owner can read and no group/other
/// bit is set (`0400`/`0600` pass; `0644`, `0660`, `0604`, `0700`,
/// `0000`, setuid/setgid/sticky variants all fail).
pub fn mode_verdict(mode: u32) -> FileVerdict {
    let mode = mode & 0o7777;
    if mode & 0o077 != 0 || mode & 0o7000 != 0 {
        return FileVerdict::PermissionsTooOpen { mode };
    }
    if mode & 0o400 == 0 {
        return FileVerdict::OwnerCannotRead { mode };
    }
    if mode & 0o100 != 0 {
        // Owner-execute on a keypair file is never needed.
        return FileVerdict::PermissionsTooOpen { mode };
    }
    FileVerdict::Pass { mode }
}

/// Inspect a keypair file's metadata only. **Never opens the file**,
/// so secret bytes cannot enter this process, a log, or an error.
pub fn check_keypair_file(path: &Path) -> FileVerdict {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return FileVerdict::Missing;
            }
            Err(e) => return FileVerdict::MetadataUnreadable { kind: e.kind() },
        };
        if meta.file_type().is_symlink() {
            return FileVerdict::SymlinkRefused;
        }
        if !meta.is_file() {
            return FileVerdict::NotRegularFile;
        }
        if meta.len() == 0 {
            return FileVerdict::EmptyFile;
        }
        let Some(euid) = effective_uid() else {
            return FileVerdict::OwnerUnknown;
        };
        if meta.uid() != euid {
            return FileVerdict::OwnerMismatch {
                file_uid: meta.uid(),
                effective_uid: euid,
            };
        }
        let verdict = mode_verdict(meta.mode());
        if !verdict.passed() {
            return verdict;
        }
        // Canonicalize so relative paths and symlinked
        // parent directories cannot hide a git worktree; fail closed
        // on metadata errors; every ancestor (not just the parent)
        // must not be group/world-writable, else the key file can be
        // replaced via that ancestor. Hard links (nlink > 1) are
        // refused: another path (possibly in a repo) names the key.
        if meta.nlink() > 1 {
            return FileVerdict::HardLinkRefused;
        }
        let canonical = match std::fs::canonicalize(path) {
            Ok(c) => c,
            Err(e) => return FileVerdict::MetadataUnreadable { kind: e.kind() },
        };
        let mut dir = canonical.parent().map(Path::to_path_buf);
        while let Some(d) = dir {
            // symlink_metadata, not exists(): a dangling `.git`
            // symlink still marks a worktree root.
            if std::fs::symlink_metadata(d.join(".git")).is_ok() {
                return FileVerdict::InsideGitWorktree;
            }
            match std::fs::metadata(&d) {
                Ok(pmeta) => {
                    let pmode = pmeta.mode() & 0o7777;
                    // Sticky-bit directories (e.g. /tmp, 0o1777) do
                    // not let others replace files they do not own.
                    if pmode & 0o022 != 0 && pmode & 0o1000 == 0 {
                        return FileVerdict::ParentDirWritableByOthers { parent_mode: pmode };
                    }
                    // Ancestor owned by another user can replace file.
                    if pmeta.uid() != euid && pmeta.uid() != 0 {
                        return FileVerdict::AncestorOwnerMismatch {
                            ancestor_uid: pmeta.uid(),
                            effective_uid: euid,
                        };
                    }
                }
                Err(e) => {
                    return FileVerdict::MetadataUnreadable { kind: e.kind() };
                }
            }
            dir = d.parent().map(Path::to_path_buf);
        }
        verdict
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        FileVerdict::UnsupportedPlatform
    }
}

/// Identity of a checked key file, rechecked at use time so
/// replacement after the check is detected. Contents never read;
/// pubkey binding is by caller-supplied expected pubkey comparison
/// in workflow gates (file contents remain unread by design).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedKeyFile {
    pub canonical_path: PathBuf,
    pub device: u64,
    pub inode: u64,
    pub len: u64,
    pub mode: u32,
    pub uid: u32,
    /// Modification/change timestamps (sec, nsec). Binding these
    /// catches an in-place rewrite that reuses the same inode, path,
    /// length, mode, and owner — inode identity alone would not.
    pub mtime: (i64, i64),
    pub ctime: (i64, i64),
}
pub fn check_keypair_file_bound(path: &Path) -> Result<CheckedKeyFile, FileVerdict> {
    // Check-then-capture is a race window: capture twice and require
    // the two bindings to be identical, so a file swapped mid-check
    // is refused rather than bound under the first check's verdict.
    let first = check_keypair_file_bound_once(path)?;
    let second = check_keypair_file_bound_once(path)?;
    if first != second {
        return Err(FileVerdict::ChangedSinceCheck);
    }
    Ok(first)
}

fn check_keypair_file_bound_once(path: &Path) -> Result<CheckedKeyFile, FileVerdict> {
    let verdict = check_keypair_file(path);
    if !verdict.passed() {
        return Err(verdict);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let canonical = std::fs::canonicalize(path)
            .map_err(|e| FileVerdict::MetadataUnreadable { kind: e.kind() })?;
        let meta = std::fs::symlink_metadata(&canonical)
            .map_err(|e| FileVerdict::MetadataUnreadable { kind: e.kind() })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(FileVerdict::ChangedSinceCheck);
        }
        Ok(CheckedKeyFile {
            canonical_path: canonical,
            device: meta.dev(),
            inode: meta.ino(),
            len: meta.len(),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        })
    }
    #[cfg(not(unix))]
    {
        Err(FileVerdict::UnsupportedPlatform)
    }
}
impl CheckedKeyFile {
    pub fn recheck(&self) -> Result<(), FileVerdict> {
        let now = check_keypair_file_bound(&self.canonical_path)?;
        if now != *self {
            return Err(FileVerdict::ChangedSinceCheck);
        }
        Ok(())
    }
}

/// Effective uid from `/proc/self/status` (Linux). `None` where
/// unavailable; the owner check is then skipped, never assumed.
#[cfg(unix)]
fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Real, effective, saved, fs — effective is second.
            let mut fields = rest.split_whitespace();
            let _real = fields.next()?;
            return fields.next()?.parse().ok();
        }
    }
    None
}

/// Log-safe one-line summary of a keypair-file check: role, file
/// *basename* only (never contents, never full path), verdict.
pub fn keypair_check_log_line(role: KeyRole, path: &Path, verdict: &FileVerdict) -> String {
    // Basename only, control characters neutralised and length
    // capped: a hostile filename must not forge extra log lines.
    let base: String = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "<unnamed>".to_string())
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(96)
        .collect();
    format!("keypair-check role={role} file={base} verdict={verdict}")
}

/// Evidence that an on-chain step landed. Caller-supplied from a
/// cluster query; this module checks shape and finality flag only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxEvidence {
    pub signature: [u8; 64],
    pub slot: u64,
    pub finalized: bool,
}

impl TxEvidence {
    fn validate(&self, what: &'static str) -> Result<(), WorkflowError> {
        if self.signature == [0u8; 64] {
            return Err(WorkflowError::EvidenceSignatureZero { what });
        }
        if !self.finalized {
            return Err(WorkflowError::EvidenceNotFinalized { what });
        }
        Ok(())
    }
}

/// Workflow phases, in order. Terminal phase is a review gate, not a
/// join: nothing here joins a cluster or casts a vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    NotStarted,
    IdentityReady,
    VoteAccountCreated,
    AuthorizedVoterSet,
    StakeFunded,
    StakeDelegated,
    StakeEffective,
    ReadyForDevnetJoinReview,
    Aborted,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Phase::NotStarted => "not-started",
            Phase::IdentityReady => "identity-ready",
            Phase::VoteAccountCreated => "vote-account-created",
            Phase::AuthorizedVoterSet => "authorized-voter-set",
            Phase::StakeFunded => "stake-funded",
            Phase::StakeDelegated => "stake-delegated",
            Phase::StakeEffective => "stake-effective",
            Phase::ReadyForDevnetJoinReview => "ready-for-devnet-join-review",
            Phase::Aborted => "aborted",
        };
        write!(f, "{s}")
    }
}

/// The planned key set. Pubkeys only — no secret material exists in
/// this struct, so `Debug` is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySet {
    pub identity: Pubkey,
    pub vote_account: Pubkey,
    pub authorized_voter: Pubkey,
    pub withdraw_authority: Pubkey,
    pub stake_account: Pubkey,
    pub stake_staker: Pubkey,
    pub stake_withdrawer: Pubkey,
    /// Explicit acknowledgement that authorized voter == identity
    /// (shared hot key). Required iff the two pubkeys are equal.
    pub voter_equals_identity_acknowledged: bool,
}

impl KeySet {
    fn validate(&self) -> Result<(), WorkflowError> {
        // Full pairwise distinctness over all seven
        // pubkeys (incl. warm stake_staker vs cold withdraw keys and
        // withdraw_authority vs stake_withdrawer). Sole exception:
        // authorized_voter == identity with explicit acknowledgement.
        let roles = [
            (KeyRole::Identity, self.identity),
            (KeyRole::VoteAccount, self.vote_account),
            (KeyRole::AuthorizedVoter, self.authorized_voter),
            (KeyRole::WithdrawAuthority, self.withdraw_authority),
            (KeyRole::StakeAccount, self.stake_account),
            (KeyRole::StakeStaker, self.stake_staker),
            (KeyRole::StakeWithdrawer, self.stake_withdrawer),
        ];
        for (role, key) in roles {
            if key == ZERO_PUBKEY {
                return Err(WorkflowError::ZeroPubkey { role });
            }
        }
        for (i, (a_role, a_key)) in roles.iter().enumerate() {
            for (b_role, b_key) in &roles[i + 1..] {
                if a_key == b_key {
                    let acknowledged_pair = matches!(
                        (a_role, b_role),
                        (KeyRole::Identity, KeyRole::AuthorizedVoter)
                    );
                    if acknowledged_pair {
                        if !self.voter_equals_identity_acknowledged {
                            return Err(WorkflowError::VoterEqualsIdentityUnacknowledged);
                        }
                        continue;
                    }
                    return Err(WorkflowError::KeyReuse {
                        a: *a_role,
                        b: *b_role,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Caller-supplied cluster economics. Every number must have been
/// queried from devnet at plan time; nothing is hardcoded here
/// because rent and minimum-delegation values can change by cluster
/// configuration and feature activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Economics {
    /// Rent-exempt minimum for a vote account, queried from cluster.
    pub vote_account_rent_lamports: u64,
    /// Rent-exempt minimum for a stake account, queried from cluster.
    pub stake_account_rent_lamports: u64,
    /// Minimum stake delegation, queried from cluster.
    pub min_delegation_lamports: u64,
    /// Fee buffer the identity must hold beyond vote-account rent
    /// (creation + ongoing vote fees until first rewards).
    pub identity_fee_buffer_lamports: u64,
    pub commission_percent: u8,
    /// Lamports the operator declares the identity account holds.
    pub identity_balance_lamports: u64,
    /// Lamports to delegate (excluding stake-account rent).
    pub delegation_lamports: u64,
    /// Separate stake-funding balance (not identity balance,
    /// so vote rent/fee and stake funding cannot double-count).
    pub stake_funding_balance_lamports: u64,
}

impl Economics {
    fn validate(&self) -> Result<(), WorkflowError> {
        if self.commission_percent > 100 {
            return Err(WorkflowError::CommissionOutOfRange {
                commission_percent: self.commission_percent,
            });
        }
        for (what, amount) in [
            ("vote-account rent", self.vote_account_rent_lamports),
            ("stake-account rent", self.stake_account_rent_lamports),
            ("minimum delegation", self.min_delegation_lamports),
            ("identity fee buffer", self.identity_fee_buffer_lamports),
        ] {
            if amount == 0 {
                return Err(WorkflowError::AmountTooSmall {
                    what,
                    amount_lamports: 0,
                    minimum_lamports: 1,
                });
            }
        }
        if self.delegation_lamports < self.min_delegation_lamports {
            return Err(WorkflowError::AmountTooSmall {
                what: "delegation",
                amount_lamports: self.delegation_lamports,
                minimum_lamports: self.min_delegation_lamports,
            });
        }
        let identity_required = match self
            .vote_account_rent_lamports
            .checked_add(self.identity_fee_buffer_lamports)
        {
            Some(v) => v,
            None => {
                return Err(WorkflowError::FundingShortfall {
                    what: "identity funding (rent + fee buffer overflows u64)",
                    declared_lamports: self.identity_balance_lamports,
                    required_lamports: u64::MAX,
                });
            }
        };
        if self
            .stake_account_rent_lamports
            .checked_add(self.delegation_lamports)
            .is_none()
        {
            return Err(WorkflowError::FundingShortfall {
                what: "stake funding (rent + delegation overflows u64)",
                declared_lamports: 0,
                required_lamports: u64::MAX,
            });
        }
        let stake_required = self.stake_account_total_lamports();
        if self.stake_funding_balance_lamports < stake_required {
            return Err(WorkflowError::FundingShortfall {
                what: "stake funding balance (separate from identity balance)",
                declared_lamports: self.stake_funding_balance_lamports,
                required_lamports: stake_required,
            });
        }
        if self.identity_balance_lamports < identity_required {
            return Err(WorkflowError::FundingShortfall {
                what: "identity funding",
                declared_lamports: self.identity_balance_lamports,
                required_lamports: identity_required,
            });
        }
        Ok(())
    }

    /// Total lamports that must land in the stake account:
    /// rent-exempt minimum + delegation amount.
    pub fn stake_account_total_lamports(&self) -> u64 {
        self.stake_account_rent_lamports
            .saturating_add(self.delegation_lamports)
    }
}

/// One required cluster-membership checklist item. All items are
/// required; there is no "not applicable" shortcut for devnet join.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChecklistItem {
    /// Level A peer-observer gate passed (gossip/shred/repair
    /// observation evidence, not RPC-only replay).
    LevelAPeerObserver,
    /// Private multi-machine cluster with reference clients mixed in:
    /// Hypercore votes/blocks accepted, identical roots.
    PrivateMixedClientCluster,
    /// Identity keypair file passed [`check_keypair_file`].
    IdentityKeyFileChecked,
    /// Authorized-voter keypair file passed [`check_keypair_file`]
    /// (or voter == identity, acknowledged).
    AuthorizedVoterKeyFileChecked,
    /// Withdraw authority key is cold/offline and its backup was
    /// restore-tested; it is not on the validator host.
    WithdrawKeyColdAndBackupTested,
    /// On-chain vote account shows the planned authorized voter,
    /// withdraw authority, and commission (queried evidence).
    VoteAccountOnChainMatchesPlan,
    /// Vote account is rent-exempt and identity holds the fee buffer.
    VoteAccountRentExempt,
    /// Stake is effective (post-warmup) per cluster evidence.
    StakeEffectiveOnChain,
    /// No other node is running this identity / voting for this
    /// vote account (duplicate-identity / double-vote guard).
    DuplicateIdentityAbsent,
    /// Delinquency / vote-lag monitoring and alerts are live.
    MonitoringAndAlertsLive,
    /// Key-compromise and recovery runbook tested by a non-author.
    RecoveryRunbookTestedByNonAuthor,
    /// Independent security review scoped to devnet risk completed.
    IndependentSecurityReviewScoped,
    /// Explicit owner approval to join devnet and hold devnet
    /// keys/funds.
    OwnerApprovalDevnetJoin,
}

impl fmt::Display for ChecklistItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ChecklistItem::LevelAPeerObserver => "level-a-peer-observer",
            ChecklistItem::PrivateMixedClientCluster => "private-mixed-client-cluster",
            ChecklistItem::IdentityKeyFileChecked => "identity-key-file-checked",
            ChecklistItem::AuthorizedVoterKeyFileChecked => "authorized-voter-key-file-checked",
            ChecklistItem::WithdrawKeyColdAndBackupTested => "withdraw-key-cold-and-backup-tested",
            ChecklistItem::VoteAccountOnChainMatchesPlan => "vote-account-on-chain-matches-plan",
            ChecklistItem::VoteAccountRentExempt => "vote-account-rent-exempt",
            ChecklistItem::StakeEffectiveOnChain => "stake-effective-on-chain",
            ChecklistItem::DuplicateIdentityAbsent => "duplicate-identity-absent",
            ChecklistItem::MonitoringAndAlertsLive => "monitoring-and-alerts-live",
            ChecklistItem::RecoveryRunbookTestedByNonAuthor => {
                "recovery-runbook-tested-by-non-author"
            }
            ChecklistItem::IndependentSecurityReviewScoped => "independent-security-review-scoped",
            ChecklistItem::OwnerApprovalDevnetJoin => "owner-approval-devnet-join",
        };
        write!(f, "{s}")
    }
}

/// All checklist items, in evaluation order.
pub const ALL_CHECKLIST_ITEMS: [ChecklistItem; 13] = [
    ChecklistItem::LevelAPeerObserver,
    ChecklistItem::PrivateMixedClientCluster,
    ChecklistItem::IdentityKeyFileChecked,
    ChecklistItem::AuthorizedVoterKeyFileChecked,
    ChecklistItem::WithdrawKeyColdAndBackupTested,
    ChecklistItem::VoteAccountOnChainMatchesPlan,
    ChecklistItem::VoteAccountRentExempt,
    ChecklistItem::StakeEffectiveOnChain,
    ChecklistItem::DuplicateIdentityAbsent,
    ChecklistItem::MonitoringAndAlertsLive,
    ChecklistItem::RecoveryRunbookTestedByNonAuthor,
    ChecklistItem::IndependentSecurityReviewScoped,
    ChecklistItem::OwnerApprovalDevnetJoin,
];

/// Membership checklist state. Items start unchecked; recording a
/// pass is an operator attestation backed by evidence kept outside
/// this module. A complete checklist is necessary, never sufficient:
/// the workflow phase and external gates must also line up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MembershipChecklist {
    passed: Vec<ChecklistItem>,
}

impl MembershipChecklist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_passed(&mut self, item: ChecklistItem) {
        if !self.passed.contains(&item) {
            self.passed.push(item);
        }
    }

    pub fn is_passed(&self, item: ChecklistItem) -> bool {
        self.passed.contains(&item)
    }

    /// Required items not yet passed, in checklist order.
    pub fn missing(&self) -> Vec<ChecklistItem> {
        ALL_CHECKLIST_ITEMS
            .iter()
            .copied()
            .filter(|item| !self.is_passed(*item))
            .collect()
    }

    pub fn is_complete(&self) -> bool {
        self.missing().is_empty()
    }
}

/// One ordered step in a human-executed plan. `gate` is the exact
/// condition that must hold before the step; `evidence` is what the
/// operator records to prove it happened. Steps are executed by the
/// operator with reference tooling — never by this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanStep {
    pub action: &'static str,
    pub signer: Option<KeyRole>,
    pub gate: &'static str,
    pub evidence: &'static str,
}

/// Stake delegation workflow steps, including the exit path. Exact
/// gates are stated per step; amounts come from [`Economics`]
/// (cluster-queried), never from constants in this file.
pub fn stake_delegation_steps() -> Vec<PlanStep> {
    vec![
        PlanStep {
            action: "create-stake-account (initialize staker + withdrawer authorities)",
            signer: Some(KeyRole::StakeStaker),
            gate: "stake account pubkey distinct from identity/vote/withdraw keys; \
                   withdrawer is cold and distinct from every hot key",
            evidence: "finalized creation tx signature + slot",
        },
        PlanStep {
            action: "fund-stake-account to rent-exempt minimum + delegation amount",
            signer: None,
            gate: "funded total >= stake rent (cluster-queried) + delegation; \
                   delegation >= cluster minimum delegation; owner approval for devnet funds recorded",
            evidence: "finalized funding tx + queried stake-account balance",
        },
        PlanStep {
            action: "delegate-stake to the vote account",
            signer: Some(KeyRole::StakeStaker),
            gate: "vote account exists on-chain with planned authorized voter, \
                   withdraw authority, and commission; stake account not already delegated",
            evidence: "finalized delegation tx + delegation epoch from cluster query",
        },
        PlanStep {
            action: "wait for warmup (activation across epochs)",
            signer: None,
            gate: "at least one epoch boundary crossed since delegation epoch; \
                   effective stake is whatever the cluster reports, not a local computation",
            evidence: "cluster query showing effective stake > 0 and <= delegated amount",
        },
        PlanStep {
            action: "verify validator is voting and not delinquent",
            signer: Some(KeyRole::AuthorizedVoter),
            gate: "vote account last vote advancing; no duplicate identity voting elsewhere",
            evidence: "queried vote-account state over a full epoch boundary",
        },
        PlanStep {
            action: "exit: deactivate-stake",
            signer: Some(KeyRole::StakeStaker),
            gate: "operator decision recorded; deactivation starts cooldown, funds not yet withdrawable",
            evidence: "finalized deactivation tx + epoch",
        },
        PlanStep {
            action: "exit: wait for cooldown to fully inactive",
            signer: None,
            gate: "cluster reports stake fully inactive (effective stake 0) in a later epoch",
            evidence: "cluster query showing inactive stake",
        },
        PlanStep {
            action: "exit: withdraw-stake to the withdrawer-controlled destination",
            signer: Some(KeyRole::StakeWithdrawer),
            gate: "stake fully inactive; cold withdrawer signs offline; destination verified out-of-band",
            evidence: "finalized withdrawal tx + destination balance query",
        },
    ]
}

/// Authorized-voter rotation plan. Rotating the hot voter key is
/// authorized by the cold withdraw authority; the old key keeps
/// voting until the new voter is confirmed on-chain for the target
/// epoch, and the two keys must never vote concurrently from two
/// nodes (double-vote / duplicate-identity risk).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationPlan {
    vote_account: Pubkey,
    current_voter: Pubkey,
    new_voter: Pubkey,
    withdraw_authority: Pubkey,
    current_epoch: u64,
    target_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationPhase {
    Planned,
    NewKeyFileChecked,
    AuthorizeTxConfirmed,
    NewVoterActive,
    OldKeyRetired,
}

impl RotationPlan {
    pub fn new(
        vote_account: Pubkey,
        current_voter: Pubkey,
        new_voter: Pubkey,
        withdraw_authority: Pubkey,
        current_epoch: u64,
        target_epoch: u64,
    ) -> Result<Self, WorkflowError> {
        for (role, key) in [
            (KeyRole::VoteAccount, vote_account),
            (KeyRole::AuthorizedVoter, current_voter),
            (KeyRole::AuthorizedVoter, new_voter),
            (KeyRole::WithdrawAuthority, withdraw_authority),
        ] {
            if key == ZERO_PUBKEY {
                return Err(WorkflowError::ZeroPubkey { role });
            }
        }
        if new_voter == current_voter {
            return Err(WorkflowError::Rotation {
                reason: "new authorized voter equals current voter; nothing to rotate",
            });
        }
        if withdraw_authority == current_voter || withdraw_authority == new_voter {
            return Err(WorkflowError::KeyReuse {
                a: KeyRole::WithdrawAuthority,
                b: KeyRole::AuthorizedVoter,
            });
        }
        if new_voter == vote_account || current_voter == vote_account {
            return Err(WorkflowError::KeyReuse {
                a: KeyRole::AuthorizedVoter,
                b: KeyRole::VoteAccount,
            });
        }
        if withdraw_authority == vote_account {
            return Err(WorkflowError::KeyReuse {
                a: KeyRole::WithdrawAuthority,
                b: KeyRole::VoteAccount,
            });
        }
        if target_epoch < current_epoch {
            return Err(WorkflowError::Rotation {
                reason: "target epoch is in the past",
            });
        }
        Ok(Self {
            vote_account,
            current_voter,
            new_voter,
            withdraw_authority,
            current_epoch,
            target_epoch,
        })
    }

    pub fn vote_account(&self) -> Pubkey {
        self.vote_account
    }
    pub fn current_voter(&self) -> Pubkey {
        self.current_voter
    }
    pub fn new_voter(&self) -> Pubkey {
        self.new_voter
    }
    pub fn withdraw_authority(&self) -> Pubkey {
        self.withdraw_authority
    }
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }
    pub fn target_epoch(&self) -> u64 {
        self.target_epoch
    }
    pub fn validate(&self) -> Result<(), WorkflowError> {
        Self::new(
            self.vote_account,
            self.current_voter,
            self.new_voter,
            self.withdraw_authority,
            self.current_epoch,
            self.target_epoch,
        )
        .map(|_| ())
    }

    /// Ordered rotation steps with exact gates.
    pub fn steps(&self) -> Vec<PlanStep> {
        vec![
            PlanStep {
                action: "generate new authorized-voter keypair outside the repo, offline where possible",
                signer: None,
                gate: "keypair file passes check_keypair_file (0600, no symlink, outside git worktree); \
                       pubkey recorded, secret never logged or pasted anywhere",
                evidence: "keypair-check log line (role, basename, verdict) + new voter pubkey",
            },
            PlanStep {
                action: "authorize new voter on the vote account (vote-authorize-voter)",
                signer: Some(KeyRole::WithdrawAuthority),
                gate: "cold withdraw authority signs; target epoch >= current epoch; \
                       old voter keeps voting until confirmation",
                evidence: "finalized authorize tx signature + slot",
            },
            PlanStep {
                action: "verify on-chain authorized voter for the target epoch",
                signer: None,
                gate: "cluster query of the vote account shows the new voter for the target epoch; \
                       mismatch means stop and investigate, do not switch keys",
                evidence: "queried vote-account authorized-voter entry for target epoch",
            },
            PlanStep {
                action: "stop the old voter, then start the new voter (never both)",
                signer: Some(KeyRole::AuthorizedVoter),
                gate: "old node process stopped and confirmed not voting before the new key starts; \
                       exactly one voter for the vote account at any time",
                evidence: "operator attestation of old-node stop + first vote by new voter observed",
            },
            PlanStep {
                action: "retire the old voter key",
                signer: None,
                gate: "new voter voting through an epoch boundary without delinquency; \
                       old key file securely deleted or moved to cold storage per runbook",
                evidence: "epoch-boundary vote record + retirement attestation",
            },
        ]
    }
}

/// Rotation state machine enforcing the step order above.
#[derive(Debug, Clone)]
pub struct Rotation {
    plan: RotationPlan,
    phase: RotationPhase,
    checked_new_key: Option<CheckedKeyFile>,
}

impl Rotation {
    pub fn new(plan: RotationPlan) -> Self {
        Self {
            plan,
            phase: RotationPhase::Planned,
            checked_new_key: None,
        }
    }
    pub fn try_new(plan: RotationPlan) -> Result<Self, WorkflowError> {
        plan.validate()?;
        Ok(Self::new(plan))
    }
    pub fn plan(&self) -> &RotationPlan {
        &self.plan
    }

    pub fn phase(&self) -> RotationPhase {
        self.phase
    }

    /// Gate 1: new keypair file metadata passes. Contents unread.
    pub fn record_new_key_file(&mut self, path: &Path) -> Result<FileVerdict, WorkflowError> {
        self.record_new_key_file_bound(path, self.plan.new_voter)
    }
    /// Checked file bound to plan.new_voter and file identity.
    pub fn record_new_key_file_bound(
        &mut self,
        path: &Path,
        expected_new_voter: Pubkey,
    ) -> Result<FileVerdict, WorkflowError> {
        self.plan.validate()?;
        if expected_new_voter != self.plan.new_voter {
            return Err(WorkflowError::Rotation {
                reason: "checked key file pubkey does not match plan new_voter",
            });
        }
        if self.phase != RotationPhase::Planned {
            return Err(WorkflowError::Rotation {
                reason: "new-key file check out of order",
            });
        }
        let checked = check_keypair_file_bound(path).map_err(|verdict| {
            WorkflowError::KeypairFileRejected {
                role: KeyRole::AuthorizedVoter,
                verdict,
            }
        })?;
        self.checked_new_key = Some(checked);
        self.phase = RotationPhase::NewKeyFileChecked;
        Ok(FileVerdict::Pass {
            mode: self
                .checked_new_key
                .as_ref()
                .map(|c| c.mode)
                .unwrap_or(0o600),
        })
    }

    /// Gate 2: authorize transaction finalized (signed by the cold
    /// withdraw authority, executed by the operator outside here).
    pub fn record_authorize_tx(&mut self, evidence: TxEvidence) -> Result<(), WorkflowError> {
        self.plan.validate()?;
        if let Some(checked) = &self.checked_new_key {
            checked
                .recheck()
                .map_err(|verdict| WorkflowError::KeypairFileRejected {
                    role: KeyRole::AuthorizedVoter,
                    verdict,
                })?;
        }
        if self.phase != RotationPhase::NewKeyFileChecked {
            return Err(WorkflowError::Rotation {
                reason: "authorize tx recorded before new-key file check passed",
            });
        }
        evidence.validate("authorize-voter")?;
        self.phase = RotationPhase::AuthorizeTxConfirmed;
        Ok(())
    }

    /// Gate 3: on-chain voter for the target epoch matches the plan
    /// and the old voter has been stopped before the new one starts.
    fn recheck_new_key_file(&self) -> Result<(), WorkflowError> {
        self.plan.validate()?;
        match &self.checked_new_key {
            Some(checked) => {
                checked
                    .recheck()
                    .map_err(|verdict| WorkflowError::KeypairFileRejected {
                        role: KeyRole::AuthorizedVoter,
                        verdict,
                    })
            }
            None => Err(WorkflowError::Rotation {
                reason: "new-key file was never checked",
            }),
        }
    }

    pub fn record_new_voter_active(
        &mut self,
        on_chain_voter_for_target_epoch: Pubkey,
        old_voter_stopped_attested: bool,
    ) -> Result<(), WorkflowError> {
        self.recheck_new_key_file()?;
        if self.phase != RotationPhase::AuthorizeTxConfirmed {
            return Err(WorkflowError::Rotation {
                reason: "new voter activated before authorize tx confirmed",
            });
        }
        if on_chain_voter_for_target_epoch != self.plan.new_voter {
            return Err(WorkflowError::Rotation {
                reason: "on-chain authorized voter for target epoch does not match the plan; do not switch keys",
            });
        }
        if !old_voter_stopped_attested {
            return Err(WorkflowError::Rotation {
                reason: "old voter not attested stopped; concurrent voting risks double-vote",
            });
        }
        self.phase = RotationPhase::NewVoterActive;
        Ok(())
    }

    /// Gate 4: retire the old key only after the new voter has voted
    /// through an epoch boundary.
    pub fn record_old_key_retired(
        &mut self,
        new_voter_voted_through_epoch_boundary: bool,
    ) -> Result<(), WorkflowError> {
        self.recheck_new_key_file()?;
        if self.phase != RotationPhase::NewVoterActive {
            return Err(WorkflowError::Rotation {
                reason: "old key retired before new voter is active",
            });
        }
        if !new_voter_voted_through_epoch_boundary {
            return Err(WorkflowError::Rotation {
                reason: "new voter has not yet voted through an epoch boundary",
            });
        }
        self.phase = RotationPhase::OldKeyRetired;
        Ok(())
    }
}

/// The identity/vote/stake workflow state machine. Transitions check
/// phase order, key separation, funding arithmetic, evidence shape,
/// and recorded approvals. Nothing here executes on-chain actions.
#[derive(Debug, Clone)]
pub struct IdentityWorkflow {
    cluster: Cluster,
    keys: KeySet,
    economics: Economics,
    phase: Phase,
    owner_approval_devnet_keys_and_funds: bool,
    delegation_epoch: Option<u64>,
    /// (signature, slot) of evidence already consumed;
    /// reuse or slot regression across gates is refused.
    evidence_seen: Vec<([u8; 64], u64)>,
    effective_stake_lamports: Option<u64>,
    /// Epoch at which effective stake was claimed (the
    /// amount alone cannot be cross-checked against the stake
    /// workflow ramp without the epoch it was observed at).
    effective_epoch: Option<u64>,
    checklist: MembershipChecklist,
    /// Bound identity/voter key files from `record_identity_ready`,
    /// rechecked at later gates so a file replaced or chmodded after
    /// the first check cannot carry the workflow to join review.
    checked_identity_key: Option<CheckedKeyFile>,
    checked_voter_key: Option<CheckedKeyFile>,
    /// Log-safe lines recorded as gates pass (roles, basenames,
    /// verdicts, phases — never secret material or full paths).
    audit_log: Vec<String>,
}

impl IdentityWorkflow {
    /// Construct in [`Phase::NotStarted`]. Devnet only; key set and
    /// economics are validated up front so a bad plan fails before
    /// any operator action.
    pub fn new(
        cluster: Cluster,
        keys: KeySet,
        economics: Economics,
    ) -> Result<Self, WorkflowError> {
        if cluster != Cluster::Devnet {
            return Err(WorkflowError::ClusterNotDevnet { cluster });
        }
        keys.validate()?;
        economics.validate()?;
        Ok(Self {
            cluster,
            keys,
            economics,
            phase: Phase::NotStarted,
            owner_approval_devnet_keys_and_funds: false,
            delegation_epoch: None,
            evidence_seen: Vec::new(),
            effective_stake_lamports: None,
            effective_epoch: None,
            checklist: MembershipChecklist::new(),
            checked_identity_key: None,
            checked_voter_key: None,
            audit_log: vec![format!(
                "workflow created cluster={cluster} phase={}",
                Phase::NotStarted
            )],
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn audit_log(&self) -> &[String] {
        &self.audit_log
    }
    fn log(&mut self, line: String) {
        // Bounded, sanitized append.
        let clean: String = line
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(512)
            .collect();
        if self.audit_log.len() >= 1_024 {
            self.audit_log.remove(0);
        }
        self.audit_log.push(clean);
    }

    pub fn cluster(&self) -> Cluster {
        self.cluster
    }

    pub fn checklist(&self) -> &MembershipChecklist {
        &self.checklist
    }

    /// Planned key set (pubkeys only). Without this,
    /// no other module could cross-check signer metadata or the
    /// stake account against the plan this workflow gated on.
    pub fn keys(&self) -> KeySet {
        self.keys
    }

    /// Planned cluster economics (caller-supplied evidence values).
    pub fn economics(&self) -> Economics {
        self.economics
    }

    /// Whether explicit owner approval for devnet keys/funds was
    /// recorded (attestation input, not proof of approval).
    pub fn owner_approval_recorded(&self) -> bool {
        self.owner_approval_devnet_keys_and_funds
    }

    /// Epoch the delegation transaction was recorded in, if any.
    pub fn delegation_epoch(&self) -> Option<u64> {
        self.delegation_epoch
    }

    /// Effective stake claimed from cluster evidence, if recorded.
    pub fn effective_stake_lamports(&self) -> Option<u64> {
        self.effective_stake_lamports
    }

    /// Epoch at which effective stake was claimed, if recorded.
    pub fn effective_epoch(&self) -> Option<u64> {
        self.effective_epoch
    }

    /// Record an operator attestation for an *external* checklist
    /// item (Level A, private cluster, monitoring, ...). Gate-owned
    /// items (key files, vote/stake on-chain, owner approval) can
    /// only be marked by their gates (no public
    /// `checklist_mut` bypass).
    pub fn record_checklist_attestation(
        &mut self,
        item: ChecklistItem,
    ) -> Result<(), WorkflowError> {
        // Terminal workflows take no new attestations.
        // Without this, an aborted workflow's checklist could still
        // be completed after the abort (and a ready-for-review
        // workflow's record mutated after the final gate), so the
        // recorded checklist would no longer describe the state
        // that was actually gated.
        if self.phase == Phase::Aborted {
            return Err(WorkflowError::Aborted);
        }
        if self.phase == Phase::ReadyForDevnetJoinReview {
            return Err(WorkflowError::WrongPhase {
                action: "record_checklist_attestation",
                expected: "before ready-for-devnet-join-review",
                actual: self.phase,
            });
        }
        match item {
            ChecklistItem::LevelAPeerObserver
            | ChecklistItem::PrivateMixedClientCluster
            | ChecklistItem::WithdrawKeyColdAndBackupTested
            | ChecklistItem::DuplicateIdentityAbsent
            | ChecklistItem::MonitoringAndAlertsLive
            | ChecklistItem::RecoveryRunbookTestedByNonAuthor
            | ChecklistItem::IndependentSecurityReviewScoped => {
                self.checklist.mark_passed(item);
                self.log(format!("checklist attestation recorded item={item}"));
                Ok(())
            }
            gate_owned => Err(WorkflowError::ExternalGateUnmet {
                gate: match gate_owned {
                    ChecklistItem::IdentityKeyFileChecked => {
                        "identity-key-file-checked is gate-owned; run record_identity_ready"
                    }
                    ChecklistItem::AuthorizedVoterKeyFileChecked => {
                        "authorized-voter-key-file-checked is gate-owned; run record_identity_ready"
                    }
                    ChecklistItem::VoteAccountOnChainMatchesPlan => {
                        "vote-account-on-chain-matches-plan is gate-owned; run record_authorized_voter_set"
                    }
                    ChecklistItem::VoteAccountRentExempt => {
                        "vote-account-rent-exempt is gate-owned; run record_vote_account_created"
                    }
                    ChecklistItem::StakeEffectiveOnChain => {
                        "stake-effective-on-chain is gate-owned; run record_stake_effective"
                    }
                    _ => "owner-approval-devnet-join is gate-owned; run record_owner_approval",
                },
            }),
        }
    }

    fn check_evidence_fresh(
        &self,
        evidence: &TxEvidence,
        what: &'static str,
    ) -> Result<(), WorkflowError> {
        if self
            .evidence_seen
            .iter()
            .any(|(sig, _)| *sig == evidence.signature)
        {
            return Err(WorkflowError::ExternalGateUnmet {
                gate: "evidence signature reused across workflow gates",
            });
        }
        if let Some((_, last_slot)) = self.evidence_seen.last()
            && evidence.slot < *last_slot
        {
            let _ = what;
            return Err(WorkflowError::ExternalGateUnmet {
                gate: "evidence slot regresses versus earlier gate evidence",
            });
        }
        Ok(())
    }

    /// Record explicit owner approval to hold devnet keys/funds.
    /// Required before vote-account creation and stake funding are
    /// recorded as done. This is an attestation input; the approval
    /// itself happens outside this module.
    pub fn record_owner_approval(&mut self) {
        if matches!(self.phase, Phase::Aborted | Phase::ReadyForDevnetJoinReview) {
            return;
        }
        self.owner_approval_devnet_keys_and_funds = true;
        self.checklist
            .mark_passed(ChecklistItem::OwnerApprovalDevnetJoin);
        self.log("owner approval for devnet keys/funds recorded".to_string());
    }

    fn expect(&self, action: &'static str, expected: Phase) -> Result<(), WorkflowError> {
        if self.phase == Phase::Aborted {
            return Err(WorkflowError::Aborted);
        }
        if self.phase != expected {
            return Err(WorkflowError::WrongPhase {
                action,
                expected: match expected {
                    Phase::NotStarted => "not-started",
                    Phase::IdentityReady => "identity-ready",
                    Phase::VoteAccountCreated => "vote-account-created",
                    Phase::AuthorizedVoterSet => "authorized-voter-set",
                    Phase::StakeFunded => "stake-funded",
                    Phase::StakeDelegated => "stake-delegated",
                    Phase::StakeEffective => "stake-effective",
                    Phase::ReadyForDevnetJoinReview => "ready-for-devnet-join-review",
                    Phase::Aborted => "aborted",
                },
                actual: self.phase,
            });
        }
        Ok(())
    }

    fn advance(&mut self, to: Phase, note: &str) {
        self.phase = to;
        self.log(format!("phase={to} {note}"));
    }

    /// Gate: identity (and, when distinct, authorized-voter) keypair
    /// files pass metadata checks. File contents are never read.
    /// When voter == identity (acknowledged), only the identity file
    /// is checked and `voter_keypair_path` may be `None`.
    pub fn record_identity_ready(
        &mut self,
        identity_keypair_path: &Path,
        voter_keypair_path: Option<&Path>,
    ) -> Result<(), WorkflowError> {
        self.expect("record_identity_ready", Phase::NotStarted)?;
        // Validate everything before marking any checklist item: a
        // half-passed attempt must not leave stale "checked" marks
        // behind for a retry with different files.
        let identity_checked = match check_keypair_file_bound(identity_keypair_path) {
            Ok(checked) => {
                self.log(keypair_check_log_line(
                    KeyRole::Identity,
                    identity_keypair_path,
                    &FileVerdict::Pass { mode: checked.mode },
                ));
                checked
            }
            Err(verdict) => {
                self.log(keypair_check_log_line(
                    KeyRole::Identity,
                    identity_keypair_path,
                    &verdict,
                ));
                return Err(WorkflowError::KeypairFileRejected {
                    role: KeyRole::Identity,
                    verdict,
                });
            }
        };
        let voter_checked = if self.keys.authorized_voter == self.keys.identity {
            None
        } else {
            let path = voter_keypair_path.ok_or(WorkflowError::KeypairFileRejected {
                role: KeyRole::AuthorizedVoter,
                verdict: FileVerdict::Missing,
            })?;
            let checked = match check_keypair_file_bound(path) {
                Ok(checked) => {
                    self.log(keypair_check_log_line(
                        KeyRole::AuthorizedVoter,
                        path,
                        &FileVerdict::Pass { mode: checked.mode },
                    ));
                    checked
                }
                Err(verdict) => {
                    self.log(keypair_check_log_line(
                        KeyRole::AuthorizedVoter,
                        path,
                        &verdict,
                    ));
                    return Err(WorkflowError::KeypairFileRejected {
                        role: KeyRole::AuthorizedVoter,
                        verdict,
                    });
                }
            };
            // One file cannot hold two distinct planned keys: the
            // same file presented for identity and voter proves
            // neither pubkey binding.
            if checked.canonical_path == identity_checked.canonical_path
                || (checked.device, checked.inode)
                    == (identity_checked.device, identity_checked.inode)
            {
                return Err(WorkflowError::KeyReuse {
                    a: KeyRole::Identity,
                    b: KeyRole::AuthorizedVoter,
                });
            }
            Some(checked)
        };
        self.checked_identity_key = Some(identity_checked);
        self.checked_voter_key = voter_checked;
        self.checklist
            .mark_passed(ChecklistItem::IdentityKeyFileChecked);
        self.checklist
            .mark_passed(ChecklistItem::AuthorizedVoterKeyFileChecked);
        self.advance(Phase::IdentityReady, "identity/voter key files checked");
        Ok(())
    }

    fn recheck_key_files(&self) -> Result<(), WorkflowError> {
        if let Some(checked) = &self.checked_identity_key {
            checked
                .recheck()
                .map_err(|verdict| WorkflowError::KeypairFileRejected {
                    role: KeyRole::Identity,
                    verdict,
                })?;
        }
        if let Some(checked) = &self.checked_voter_key {
            checked
                .recheck()
                .map_err(|verdict| WorkflowError::KeypairFileRejected {
                    role: KeyRole::AuthorizedVoter,
                    verdict,
                })?;
        }
        Ok(())
    }

    /// Gate: vote account created on devnet (operator-executed),
    /// evidence finalized, owner approval recorded, and the on-chain
    /// authorities/commission match the plan exactly.
    pub fn record_vote_account_created(
        &mut self,
        evidence: TxEvidence,
        on_chain_withdraw_authority: Pubkey,
        on_chain_commission_percent: u8,
    ) -> Result<(), WorkflowError> {
        self.expect("record_vote_account_created", Phase::IdentityReady)?;
        self.recheck_key_files()?;
        if !self.owner_approval_devnet_keys_and_funds {
            return Err(WorkflowError::OwnerApprovalMissing {
                action: "vote-account creation",
            });
        }
        evidence.validate("create-vote-account")?;
        self.check_evidence_fresh(&evidence, "create-vote-account")?;
        if on_chain_withdraw_authority != self.keys.withdraw_authority {
            return Err(WorkflowError::ExternalGateUnmet {
                gate: "on-chain vote-account withdraw authority does not match the planned cold key",
            });
        }
        if on_chain_commission_percent != self.economics.commission_percent {
            return Err(WorkflowError::ExternalGateUnmet {
                gate: "on-chain vote-account commission does not match the plan",
            });
        }
        self.evidence_seen.push((evidence.signature, evidence.slot));
        self.checklist
            .mark_passed(ChecklistItem::VoteAccountRentExempt);
        self.advance(Phase::VoteAccountCreated, "vote account evidence finalized");
        Ok(())
    }

    /// Gate: on-chain authorized voter matches the plan. (At creation
    /// the authorized voter is typically the identity; if the plan
    /// uses a distinct voter, the operator authorizes it with the
    /// withdraw authority — see [`RotationPlan`] — and this gate
    /// records the verified result.)
    pub fn record_authorized_voter_set(
        &mut self,
        on_chain_authorized_voter: Pubkey,
    ) -> Result<(), WorkflowError> {
        self.expect("record_authorized_voter_set", Phase::VoteAccountCreated)?;
        self.recheck_key_files()?;
        if on_chain_authorized_voter != self.keys.authorized_voter {
            return Err(WorkflowError::ExternalGateUnmet {
                gate: "on-chain authorized voter does not match the plan",
            });
        }
        self.checklist
            .mark_passed(ChecklistItem::VoteAccountOnChainMatchesPlan);
        self.advance(
            Phase::AuthorizedVoterSet,
            "authorized voter verified on-chain",
        );
        Ok(())
    }

    /// Gate: stake account funded to rent + delegation, evidence
    /// finalized, owner approval recorded.
    pub fn record_stake_funded(
        &mut self,
        evidence: TxEvidence,
        queried_stake_balance_lamports: u64,
    ) -> Result<(), WorkflowError> {
        self.expect("record_stake_funded", Phase::AuthorizedVoterSet)?;
        self.recheck_key_files()?;
        if !self.owner_approval_devnet_keys_and_funds {
            return Err(WorkflowError::OwnerApprovalMissing {
                action: "stake funding",
            });
        }
        evidence.validate("fund-stake-account")?;
        self.check_evidence_fresh(&evidence, "fund-stake-account")?;
        let required = self.economics.stake_account_total_lamports();
        if queried_stake_balance_lamports < required {
            return Err(WorkflowError::FundingShortfall {
                what: "stake account funding",
                declared_lamports: queried_stake_balance_lamports,
                required_lamports: required,
            });
        }
        self.evidence_seen.push((evidence.signature, evidence.slot));
        self.advance(
            Phase::StakeFunded,
            "stake account funded to rent + delegation",
        );
        Ok(())
    }

    /// Gate: delegation transaction finalized; record its epoch so
    /// warmup claims can be checked against it.
    pub fn record_stake_delegated(
        &mut self,
        evidence: TxEvidence,
        delegation_epoch: u64,
    ) -> Result<(), WorkflowError> {
        self.expect("record_stake_delegated", Phase::StakeFunded)?;
        self.recheck_key_files()?;
        evidence.validate("delegate-stake")?;
        self.check_evidence_fresh(&evidence, "delegate-stake")?;
        self.evidence_seen.push((evidence.signature, evidence.slot));
        self.delegation_epoch = Some(delegation_epoch);
        self.advance(
            Phase::StakeDelegated,
            &format!("stake delegated in epoch {delegation_epoch}; warmup pending"),
        );
        Ok(())
    }

    /// Gate: cluster evidence shows effective stake in a later epoch
    /// than delegation, positive and not exceeding the delegation.
    /// The amount is trusted as queried evidence, never computed here.
    pub fn record_stake_effective(
        &mut self,
        claimed_epoch: u64,
        effective_stake_lamports: u64,
    ) -> Result<(), WorkflowError> {
        self.expect("record_stake_effective", Phase::StakeDelegated)?;
        self.recheck_key_files()?;
        let delegation_epoch = self.delegation_epoch.unwrap_or(0);
        if claimed_epoch <= delegation_epoch {
            return Err(WorkflowError::StakeEffectiveTooEarly {
                delegation_epoch,
                claimed_epoch,
            });
        }
        if effective_stake_lamports == 0 {
            return Err(WorkflowError::AmountTooSmall {
                what: "effective stake",
                amount_lamports: 0,
                minimum_lamports: 1,
            });
        }
        if effective_stake_lamports > self.economics.delegation_lamports {
            return Err(WorkflowError::EffectiveExceedsDelegated {
                delegated_lamports: self.economics.delegation_lamports,
                effective_lamports: effective_stake_lamports,
            });
        }
        self.effective_stake_lamports = Some(effective_stake_lamports);
        self.effective_epoch = Some(claimed_epoch);
        self.checklist
            .mark_passed(ChecklistItem::StakeEffectiveOnChain);
        self.advance(
            Phase::StakeEffective,
            &format!(
                "effective stake {effective_stake_lamports} lamports in epoch {claimed_epoch}"
            ),
        );
        Ok(())
    }

    /// Final gate: stake effective **and** every membership
    /// checklist item passed. Terminal phase is a human review gate;
    /// joining, voting, and leader production remain separate,
    /// separately-approved actions outside this module.
    pub fn record_ready_for_join_review(&mut self) -> Result<(), WorkflowError> {
        self.expect("record_ready_for_join_review", Phase::StakeEffective)?;
        self.recheck_key_files()?;
        if !self.owner_approval_devnet_keys_and_funds {
            return Err(WorkflowError::OwnerApprovalMissing {
                action: "ready-for-devnet-join-review",
            });
        }
        let missing = self.checklist.missing();
        if !missing.is_empty() {
            return Err(WorkflowError::ChecklistIncomplete { missing });
        }
        self.advance(
            Phase::ReadyForDevnetJoinReview,
            "all gates recorded; awaiting human join review (not joined, not voting)",
        );
        Ok(())
    }

    /// Abort from any non-terminal phase. Aborted workflows accept
    /// no further transitions.
    pub fn abort(&mut self, reason: &str) {
        if self.phase != Phase::ReadyForDevnetJoinReview {
            self.phase = Phase::Aborted;
            let clean: String = reason
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            self.log(format!("aborted: {clean}"));
        }
    }

    /// Path the operator is expected to keep keypair files under is
    /// deliberately not stored: only basenames enter the audit log.
    pub fn audit_log_text(&self) -> String {
        self.audit_log.join("\n")
    }
}

/// Honest blockers: what this module does not do and what must still
/// be proven elsewhere before any devnet join. Surfaced verbatim in
/// reports so a green workflow is never read as "devnet-ready".
pub fn blockers() -> Vec<&'static str> {
    vec![
        "no key generation, storage, signing, RPC, or transaction submission exists here; \
         every on-chain step is operator-executed with reference tooling and recorded as evidence",
        "evidence truth is not verified: rent, minimum delegation, on-chain authorities, \
         and effective stake are caller-supplied query results, checked for shape/order only",
        "reference-client CLI operation names in plans must be re-verified against the pinned \
         client version before use",
        "BLS key registration (if Alpenglow/Votor is active on devnet) is not modelled; \
         verify current devnet feature activation before joining",
        "Level A peer-observer and private mixed-client cluster gates are checklist \
         attestations here; their underlying evidence must exist and be reviewed separately",
        "keypair permission checks are unix metadata checks; they do not prove the file \
         contains the planned pubkey, nor that backups exist or restore correctly",
        "POSIX ACLs, capabilities, and mount options are not inspected: a 0600 file with \
         a permissive ACL would pass here, so ACL state must be checked by the operator",
        "reaching ready-for-devnet-join-review is not joining, voting, or producing blocks, \
         and says nothing about mainnet readiness",
    ]
}

/// Convenience: directory an operator might use, as a path value
/// only. This module creates no directories and writes no files.
pub fn suggested_keypair_dir(home: &Path) -> PathBuf {
    home.join(".config").join("solana").join("hypercore-devnet")
}
