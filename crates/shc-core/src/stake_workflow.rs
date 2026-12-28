//! Stake-account lifecycle / delegation / activation model.
//!
//! In simple words: a stake account is a pot of lamports with two
//! bosses (a *staker* who delegates and a *withdrawer* who takes money
//! out). Delegating does not switch the stake on instantly: it
//! *warms up* over epochs, and undelegating *cools down* over epochs.
//! Only the warmed-up ("effective") part counts as voting weight, and
//! only the fully cooled-down part can be withdrawn. Example: delegate
//! in epoch 10, and in epoch 10 the effective stake is still zero; it
//! ramps up in epochs 11, 12, ... at a rate limited by how much stake
//! the whole cluster already has effective versus how much is trying
//! to activate at the same time.
//!
//! # What this is and is not
//!
//! This module is a deterministic, offline **state machine**. It holds
//! no keys, signs nothing, sends no transaction, contacts no RPC
//! endpoint, and moves no funds: "signer" arguments are bare pubkeys
//! compared against the recorded authorities, which proves the
//! *authorization rule*, not that anyone actually signed. Every
//! cluster fact (rent-exempt reserve, minimum delegation, the
//! warmup/cooldown rate, per-epoch cluster stake history, reward
//! amounts, lockup timestamps) enters as caller-supplied evidence that
//! a real operator must have queried from the cluster; this module
//! checks presence, consistency, and ordering — it cannot check that
//! the evidence is true.
//!
//! The warmup/cooldown ramp follows the canonical shape (each epoch,
//! the fraction of remaining activating stake that becomes effective
//! is `rate * prev_epoch_cluster_effective / prev_epoch_cluster_
//! activating`, capped at 100%, and symmetrically for cooldown), but
//! computed in integer basis points instead of the reference client's
//! `f64`, with a documented 1-lamport minimum-progress rule so dust
//! cannot stall forever. It is therefore a faithful *model*, not a
//! bit-identical reimplementation, and must be differentially tested
//! against a pinned reference client before any number from it is
//! used for a real delegation decision. Missing stake history fails
//! closed ([`StakeError::UnknownStakeHistory`]) rather than assuming
//! instant activation. `consensus_model::StakeDelegation` currently
//! uses a labelled epoch-window simplification with no ramp; this
//! module is the ramp that simplification omits, and the two are not
//! yet wired together.
//!
//! Self-contained (std only, no `crate::` imports) so it can be
//! verified standalone via `#[path]` inclusion in
//! `tests/devnet_stake.rs` before any `lib.rs` wiring.

use std::collections::BTreeMap;
use std::fmt;

/// A Solana public key. Public material only; safe to log.
pub type Pubkey = [u8; 32];

/// The all-zero pubkey, rejected everywhere a real key is required.
pub const ZERO_PUBKEY: Pubkey = [0u8; 32];

/// Sentinel `deactivation_epoch` meaning "not deactivating", matching
/// the canonical on-chain encoding (`u64::MAX`).
pub const NO_DEACTIVATION_EPOCH: u64 = u64::MAX;

/// Reference warmup/cooldown rate: 25% of cluster effective stake per
/// epoch, the long-standing cluster parameter. A *reference* only —
/// callers must pass the rate the target cluster actually runs, since
/// the parameter is governance-controlled and has been proposed for
/// change; nothing here asserts the current value on any cluster.
pub const REFERENCE_WARMUP_COOLDOWN_RATE_BPS: u32 = 2_500;

/// Basis-point denominator.
pub const BPS_DENOMINATOR: u128 = 10_000;

/// Upper bound on epochs iterated in one ramp computation, so a
/// hostile or corrupt epoch value cannot make status queries loop
/// (nearly) forever. Real ramps finish in a handful of epochs; a span
/// beyond this is treated as bad evidence, not computed.
pub const MAX_RAMP_EPOCHS: u64 = 10_000;

/// Upper bound on recorded lifecycle events kept per account.
pub const MAX_EVENTS: usize = 1_024;

/// Cluster-wide stake totals for one epoch, as recorded in the stake
/// history sysvar. Caller-supplied evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClusterStakeHistory {
    /// Total effective (warmed-up) stake in the cluster that epoch.
    pub effective_lamports: u64,
    /// Total stake still warming up that epoch.
    pub activating_lamports: u64,
    /// Total stake cooling down that epoch.
    pub deactivating_lamports: u64,
}

/// Per-epoch cluster stake history, keyed by epoch.
pub type StakeHistory = BTreeMap<u64, ClusterStakeHistory>;

/// Lockup terms recorded at initialization. The account is locked
/// while *either* bound is unmet (canonical rule); the custodian, if
/// set, may authorize withdrawals despite an active lockup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lockup {
    /// Unix timestamp before which withdrawals are locked (0 = none).
    pub unix_timestamp: i64,
    /// Epoch before which withdrawals are locked (0 = none).
    pub epoch: u64,
    /// Optional custodian pubkey that can bypass the lockup.
    pub custodian: Option<Pubkey>,
}

impl Lockup {
    pub const NONE: Lockup = Lockup {
        unix_timestamp: 0,
        epoch: 0,
        custodian: None,
    };

    /// Whether the lockup is in force at `epoch` / `now_unix`.
    pub fn in_force(&self, epoch: u64, now_unix: i64) -> bool {
        epoch < self.epoch || now_unix < self.unix_timestamp
    }
}

/// The two authorities on a stake account. They may be the same key
/// (common for self-stake) but the roles stay distinct: the staker
/// delegates/deactivates/splits, the withdrawer withdraws and rotates
/// authorities. Keeping a cold withdrawer separate from a hot staker
/// is an operator policy this model permits but does not enforce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authorized {
    pub staker: Pubkey,
    pub withdrawer: Pubkey,
}

/// Which authority role an operation requires / rotates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorityRole {
    Staker,
    Withdrawer,
}

/// Caller-supplied cluster parameters. All values are evidence, not
/// constants this module asserts about any live cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakeConfig {
    /// Minimum lamports that may be delegated (canonical
    /// `getMinimumDelegation`); must be non-zero.
    pub min_delegation_lamports: u64,
    /// Warmup/cooldown rate in basis points, `1..=10_000`.
    pub warmup_cooldown_rate_bps: u32,
}

impl StakeConfig {
    pub fn validate(&self) -> Result<(), StakeError> {
        if self.min_delegation_lamports == 0 {
            return Err(StakeError::InvalidConfig("minimum delegation is zero"));
        }
        if self.warmup_cooldown_rate_bps == 0 || self.warmup_cooldown_rate_bps > 10_000 {
            return Err(StakeError::InvalidConfig(
                "warmup/cooldown rate outside 1..=10000 bps",
            ));
        }
        Ok(())
    }
}

/// One delegation record, mirroring the canonical fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delegation {
    /// Vote account delegated to (not the node identity).
    pub voter_pubkey: Pubkey,
    /// Lamports delegated (excludes the rent-exempt reserve and any
    /// undelegated excess balance).
    pub stake_lamports: u64,
    /// Epoch the delegation was made. Effective stake is zero during
    /// this epoch; warmup applies from the next epoch.
    pub activation_epoch: u64,
    /// Epoch deactivation was requested, or
    /// [`NO_DEACTIVATION_EPOCH`]. Stake stays fully effective during
    /// this epoch; cooldown applies from the next epoch.
    pub deactivation_epoch: u64,
    /// Reward lamports included in stake_lamports, tracked
    /// separately so they do not ramp retroactively from activation.
    pub reward_lamports: u64,
    pub reward_epoch: u64,
}

impl Delegation {
    pub fn is_deactivating(&self) -> bool {
        self.deactivation_epoch != NO_DEACTIVATION_EPOCH
    }
}

/// Lifecycle phase of the account at a queried epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// Created in the model but not yet initialized.
    Uninitialized,
    /// Initialized, no delegation (or delegation fully cooled and
    /// cleared by withdrawal/merge rules — see account state).
    Initialized,
    /// Delegated, effective stake still ramping up (includes the
    /// activation epoch itself, where effective is zero).
    Activating,
    /// Delegated and fully effective, not deactivating.
    Active,
    /// Deactivation requested, effective stake ramping down.
    Deactivating,
    /// Delegated on paper but effective and activating are both zero
    /// (fully cooled, or activated and deactivated in one epoch).
    /// Withdrawable and re-delegatable.
    Inactive,
    /// Fully withdrawn including the reserve. Terminal.
    Closed,
}

/// Effective-stake breakdown of the delegated lamports at an epoch.
/// Invariant: `effective + activating + inactive == delegated`, and
/// `deactivating <= effective` (deactivating stake still counts as
/// effective until it cools; it is reported as a subset, not added).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ActivationStatus {
    pub effective_lamports: u64,
    pub activating_lamports: u64,
    pub deactivating_lamports: u64,
    pub inactive_lamports: u64,
}

/// Full status snapshot at an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakeStatus {
    pub phase: Phase,
    pub balance_lamports: u64,
    pub rent_exempt_reserve_lamports: u64,
    pub delegated_lamports: u64,
    pub activation: ActivationStatus,
    /// Lamports withdrawable right now ignoring lockup:
    /// `balance - reserve - effective - activating`. The reserve
    /// itself is only released by a full close of an inactive
    /// account (see [`StakeAccount::withdraw`]).
    pub withdrawable_lamports: u64,
    pub lockup_in_force: bool,
}

/// Actions currently permitted, for operator checklists. Advisory:
/// each mutating method re-checks its own preconditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NextAction {
    Initialize,
    Delegate,
    Deactivate,
    Withdraw,
    Close,
    Split,
    Merge,
    Authorize,
    SetLockup,
}

/// One recorded lifecycle transition. Amounts are lamports moved or
/// affected; `counterparty` is a vote account (delegate), recipient
/// (withdraw), or new authority (authorize) where applicable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StakeEvent {
    pub epoch: u64,
    pub kind: StakeEventKind,
    pub amount_lamports: u64,
    pub counterparty: Option<Pubkey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StakeEventKind {
    Initialized,
    Funded,
    Delegated,
    DeactivationRequested,
    Withdrawn,
    Closed,
    SplitOut,
    MergedIn,
    AuthorityChanged,
    LockupChanged,
    RewardsCredited,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StakeError {
    InvalidConfig(&'static str),
    ZeroPubkey(&'static str),
    /// Transition attempted from a phase that does not allow it.
    WrongPhase {
        action: &'static str,
        phase: Phase,
    },
    /// Signer pubkey does not match the required authority.
    Unauthorized {
        role: AuthorityRole,
    },
    /// Epoch moved backwards relative to the last transition.
    EpochRegression {
        last_epoch: u64,
        epoch: u64,
    },
    AmountZero(&'static str),
    /// Balance (minus reserve) below the minimum delegation.
    BelowMinimumDelegation {
        available: u64,
        minimum: u64,
    },
    /// Withdrawal/split exceeds what is currently available.
    InsufficientWithdrawable {
        requested: u64,
        available: u64,
    },
    /// Withdrawal blocked by an in-force lockup without custodian.
    LockupInForce {
        lockup_epoch: u64,
        lockup_unix_timestamp: i64,
    },
    /// Ramp computation needs a history epoch that was not supplied.
    /// Fail-closed: unknown history is never treated as instant
    /// activation or instant cooldown.
    UnknownStakeHistory {
        epoch: u64,
    },
    /// Epoch span too large to iterate; treated as bad evidence.
    RampSpanTooLarge {
        span_epochs: u64,
    },
    /// Split/merge would leave a delegated remainder below the
    /// minimum delegation, or merge partners are incompatible.
    IncompatibleMerge(&'static str),
    Overflow(&'static str),
    EventLogFull,
}

impl fmt::Display for StakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StakeError::InvalidConfig(m) => write!(f, "invalid stake config: {m}"),
            StakeError::ZeroPubkey(m) => write!(f, "zero pubkey not allowed for {m}"),
            StakeError::WrongPhase { action, phase } => {
                write!(f, "cannot {action} while account is {phase:?}")
            }
            StakeError::Unauthorized { role } => {
                write!(f, "signer is not the authorized {role:?}")
            }
            StakeError::EpochRegression { last_epoch, epoch } => write!(
                f,
                "epoch {epoch} is before last transition epoch {last_epoch}"
            ),
            StakeError::AmountZero(m) => write!(f, "amount must be non-zero: {m}"),
            StakeError::BelowMinimumDelegation { available, minimum } => write!(
                f,
                "available {available} lamports below minimum delegation {minimum}"
            ),
            StakeError::InsufficientWithdrawable {
                requested,
                available,
            } => write!(
                f,
                "requested {requested} lamports, only {available} withdrawable"
            ),
            StakeError::LockupInForce {
                lockup_epoch,
                lockup_unix_timestamp,
            } => write!(
                f,
                "lockup in force until epoch {lockup_epoch} / unix {lockup_unix_timestamp}"
            ),
            StakeError::UnknownStakeHistory { epoch } => {
                write!(f, "no cluster stake history supplied for epoch {epoch}")
            }
            StakeError::RampSpanTooLarge { span_epochs } => {
                write!(f, "ramp span {span_epochs} epochs exceeds model bound")
            }
            StakeError::IncompatibleMerge(m) => write!(f, "incompatible split/merge: {m}"),
            StakeError::Overflow(m) => write!(f, "lamport arithmetic overflow: {m}"),
            StakeError::EventLogFull => write!(f, "stake event log full"),
        }
    }
}

impl std::error::Error for StakeError {}

fn require_nonzero(key: &Pubkey, what: &'static str) -> Result<(), StakeError> {
    if *key == ZERO_PUBKEY {
        Err(StakeError::ZeroPubkey(what))
    } else {
        Ok(())
    }
}

/// One stake account. Construct with [`StakeAccount::new`], then
/// [`StakeAccount::initialize`]; every transition takes the current
/// epoch explicitly and epochs may not regress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakeAccount {
    stake_pubkey: Pubkey,
    config: StakeConfig,
    phase_floor: Phase, // Uninitialized | Initialized | Closed (delegation phases derive)
    balance_lamports: u64,
    rent_exempt_reserve_lamports: u64,
    authorized: Option<Authorized>,
    lockup: Lockup,
    delegation: Option<Delegation>,
    last_epoch: u64,
    events: Vec<StakeEvent>,
    events_dropped: u64,
    event_checkpoint: u64,
}

impl StakeAccount {
    pub fn new(stake_pubkey: Pubkey, config: StakeConfig) -> Result<Self, StakeError> {
        require_nonzero(&stake_pubkey, "stake account")?;
        config.validate()?;
        Ok(Self {
            stake_pubkey,
            config,
            phase_floor: Phase::Uninitialized,
            balance_lamports: 0,
            rent_exempt_reserve_lamports: 0,
            authorized: None,
            lockup: Lockup::NONE,
            delegation: None,
            last_epoch: 0,
            events: Vec::new(),
            events_dropped: 0,
            event_checkpoint: 0,
        })
    }

    pub fn stake_pubkey(&self) -> Pubkey {
        self.stake_pubkey
    }
    pub fn balance_lamports(&self) -> u64 {
        self.balance_lamports
    }
    pub fn authorized(&self) -> Option<Authorized> {
        self.authorized
    }
    pub fn lockup(&self) -> Lockup {
        self.lockup
    }
    pub fn delegation(&self) -> Option<Delegation> {
        self.delegation
    }
    pub fn events(&self) -> &[StakeEvent] {
        &self.events
    }
    pub fn events_dropped(&self) -> u64 {
        self.events_dropped
    }
    pub fn event_checkpoint(&self) -> u64 {
        self.event_checkpoint
    }
    pub fn last_epoch(&self) -> u64 {
        self.last_epoch
    }

    fn check_epoch(&self, epoch: u64) -> Result<(), StakeError> {
        if epoch < self.last_epoch {
            return Err(StakeError::EpochRegression {
                last_epoch: self.last_epoch,
                epoch,
            });
        }
        Ok(())
    }

    /// Every transition pre-checks event capacity (and all
    /// checked arithmetic) before mutating, so an `Err` never leaves
    /// state changed / lamports duplicated or lost.
    fn ensure_event_capacity(&self) -> Result<(), StakeError> {
        // Ring buffer; capacity never blocks transitions.
        Ok(())
    }

    fn record(
        &mut self,
        epoch: u64,
        kind: StakeEventKind,
        amount_lamports: u64,
        counterparty: Option<Pubkey>,
    ) -> Result<(), StakeError> {
        self.ensure_event_capacity()?;
        if self.events.len() >= MAX_EVENTS {
            let evicted = self.events.remove(0);
            self.events_dropped = self.events_dropped.saturating_add(1);
            // Checkpoint hash (FNV-1a style mixing; tamper-evidence only).
            let mut h = self.event_checkpoint ^ 0xcbf29ce484222325u64;
            for v in [evicted.epoch, evicted.amount_lamports, evicted.kind as u64] {
                h ^= v;
                h = h.wrapping_mul(0x100000001b3);
            }
            if let Some(cp) = evicted.counterparty {
                for b in cp {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
            }
            self.event_checkpoint = h;
        }
        self.events.push(StakeEvent {
            epoch,
            kind,
            amount_lamports,
            counterparty,
        });
        self.last_epoch = epoch;
        Ok(())
    }

    fn require_authority(&self, signer: &Pubkey, role: AuthorityRole) -> Result<(), StakeError> {
        let auth = self.authorized.ok_or(StakeError::WrongPhase {
            action: "authorize-check",
            phase: self.phase_floor,
        })?;
        let expected = match role {
            AuthorityRole::Staker => auth.staker,
            AuthorityRole::Withdrawer => auth.withdrawer,
        };
        if *signer != expected {
            return Err(StakeError::Unauthorized { role });
        }
        Ok(())
    }

    /// Initialize with authorities, lockup, the rent-exempt reserve
    /// for the account size, and the initial funding. Canonical
    /// order is create+fund then initialize; the model takes both
    /// amounts at once and requires `funding >= reserve` so the
    /// account starts rent-exempt. Extra funding above the reserve
    /// is undelegated balance until [`Self::delegate`].
    pub fn initialize(
        &mut self,
        epoch: u64,
        authorized: Authorized,
        lockup: Lockup,
        rent_exempt_reserve_lamports: u64,
        funding_lamports: u64,
    ) -> Result<(), StakeError> {
        self.check_epoch(epoch)?;
        if self.phase_floor != Phase::Uninitialized {
            return Err(StakeError::WrongPhase {
                action: "initialize",
                phase: self.phase_floor,
            });
        }
        require_nonzero(&authorized.staker, "staker authority")?;
        require_nonzero(&authorized.withdrawer, "withdrawer authority")?;
        if let Some(c) = &lockup.custodian {
            require_nonzero(c, "lockup custodian")?;
        }
        if rent_exempt_reserve_lamports == 0 {
            return Err(StakeError::AmountZero("rent-exempt reserve"));
        }
        self.ensure_event_capacity()?;
        if authorized.staker == authorized.withdrawer {
            return Err(StakeError::InvalidConfig(
                "staker and withdrawer must differ",
            ));
        }
        if lockup.custodian == Some(self.stake_pubkey) {
            return Err(StakeError::InvalidConfig(
                "lockup custodian cannot be stake account itself",
            ));
        }
        if authorized.staker == self.stake_pubkey || authorized.withdrawer == self.stake_pubkey {
            return Err(StakeError::InvalidConfig(
                "stake account itself cannot be an authority",
            ));
        }
        if funding_lamports < rent_exempt_reserve_lamports {
            return Err(StakeError::InsufficientWithdrawable {
                requested: rent_exempt_reserve_lamports,
                available: funding_lamports,
            });
        }
        self.authorized = Some(authorized);
        self.lockup = lockup;
        self.rent_exempt_reserve_lamports = rent_exempt_reserve_lamports;
        self.balance_lamports = funding_lamports;
        self.phase_floor = Phase::Initialized;
        self.record(epoch, StakeEventKind::Initialized, funding_lamports, None)
    }

    /// Add undelegated lamports (a plain transfer in). Allowed while
    /// initialized or delegated; the excess is withdrawable or joins
    /// the delegation only via a fresh delegate after full cooldown,
    /// matching canonical behaviour (transfers do not auto-delegate).
    pub fn fund(&mut self, epoch: u64, amount_lamports: u64) -> Result<(), StakeError> {
        self.check_epoch(epoch)?;
        if self.phase_floor != Phase::Initialized {
            return Err(StakeError::WrongPhase {
                action: "fund",
                phase: self.phase_floor,
            });
        }
        if amount_lamports == 0 {
            return Err(StakeError::AmountZero("funding"));
        }
        self.ensure_event_capacity()?;
        let new_balance = self
            .balance_lamports
            .checked_add(amount_lamports)
            .ok_or(StakeError::Overflow("balance"))?;
        self.balance_lamports = new_balance;
        self.record(epoch, StakeEventKind::Funded, amount_lamports, None)
    }

    /// Delegate all available lamports (`balance - reserve`) to a
    /// vote account. Canonical delegate-stake has no amount argument;
    /// partial delegation is done by splitting first. Allowed from
    /// initialized-with-no-delegation, or when a previous delegation
    /// is fully inactive at `epoch` (re-delegation). The new
    /// delegation's effective stake is zero until the next epoch.
    pub fn delegate(
        &mut self,
        epoch: u64,
        signer: &Pubkey,
        voter_pubkey: Pubkey,
        history: &StakeHistory,
    ) -> Result<Delegation, StakeError> {
        self.check_epoch(epoch)?;
        if self.phase_floor != Phase::Initialized {
            return Err(StakeError::WrongPhase {
                action: "delegate",
                phase: self.phase_floor,
            });
        }
        self.require_authority(signer, AuthorityRole::Staker)?;
        require_nonzero(&voter_pubkey, "vote account")?;
        if voter_pubkey == self.stake_pubkey {
            return Err(StakeError::InvalidConfig(
                "cannot delegate to the stake account itself",
            ));
        }
        if self.delegation.is_some() {
            let status = self.status_at(epoch, 0, history)?;
            if status.phase != Phase::Inactive {
                return Err(StakeError::WrongPhase {
                    action: "delegate over a live delegation",
                    phase: status.phase,
                });
            }
        }
        let available = self
            .balance_lamports
            .saturating_sub(self.rent_exempt_reserve_lamports);
        if available < self.config.min_delegation_lamports {
            return Err(StakeError::BelowMinimumDelegation {
                available,
                minimum: self.config.min_delegation_lamports,
            });
        }
        self.ensure_event_capacity()?;
        let delegation = Delegation {
            voter_pubkey,
            stake_lamports: available,
            activation_epoch: epoch,
            deactivation_epoch: NO_DEACTIVATION_EPOCH,
            reward_lamports: 0,
            reward_epoch: epoch,
        };
        self.delegation = Some(delegation);
        self.record(
            epoch,
            StakeEventKind::Delegated,
            available,
            Some(voter_pubkey),
        )?;
        Ok(delegation)
    }

    /// Request deactivation. Stake remains fully effective for the
    /// rest of `epoch` and cools down from the next epoch. If
    /// deactivated in the activation epoch itself, the stake never
    /// becomes effective and is inactive immediately.
    pub fn deactivate(&mut self, epoch: u64, signer: &Pubkey) -> Result<(), StakeError> {
        self.check_epoch(epoch)?;
        if self.phase_floor != Phase::Initialized {
            return Err(StakeError::WrongPhase {
                action: "deactivate",
                phase: self.phase_floor,
            });
        }
        self.require_authority(signer, AuthorityRole::Staker)?;
        self.ensure_event_capacity()?;
        let delegation = self.delegation.as_mut().ok_or(StakeError::WrongPhase {
            action: "deactivate without a delegation",
            phase: Phase::Initialized,
        })?;
        if delegation.is_deactivating() {
            return Err(StakeError::WrongPhase {
                action: "deactivate an already-deactivating delegation",
                phase: Phase::Deactivating,
            });
        }
        delegation.deactivation_epoch = epoch;
        let amount = delegation.stake_lamports;
        self.record(epoch, StakeEventKind::DeactivationRequested, amount, None)
    }

    /// Credit staking rewards (caller-supplied evidence of the
    /// amount the cluster paid). Rewards join the delegated stake
    /// canonically, so this requires a live delegation and increases
    /// both balance and delegated lamports; the warmed-up share of
    /// the reward follows the existing ramp position, which is the
    /// model's simplification of canonical reward compounding.
    pub fn credit_rewards(
        &mut self,
        epoch: u64,
        signer: &Pubkey,
        amount_lamports: u64,
    ) -> Result<(), StakeError> {
        self.check_epoch(epoch)?;
        if self.phase_floor != Phase::Initialized {
            return Err(StakeError::WrongPhase {
                action: "credit rewards",
                phase: self.phase_floor,
            });
        }
        self.require_authority(signer, AuthorityRole::Withdrawer)?;
        if amount_lamports == 0 {
            return Err(StakeError::AmountZero("rewards"));
        }
        self.ensure_event_capacity()?;
        let delegation = self.delegation.ok_or(StakeError::WrongPhase {
            action: "credit rewards without a delegation",
            phase: self.phase_floor,
        })?;
        if delegation.is_deactivating() {
            return Err(StakeError::WrongPhase {
                action: "credit rewards to a deactivating/inactive delegation",
                phase: Phase::Deactivating,
            });
        }
        let new_stake = delegation
            .stake_lamports
            .checked_add(amount_lamports)
            .ok_or(StakeError::Overflow("delegated stake"))?;
        let new_balance = self
            .balance_lamports
            .checked_add(amount_lamports)
            .ok_or(StakeError::Overflow("balance"))?;
        if let Some(d) = self.delegation.as_mut() {
            d.stake_lamports = new_stake;
            d.reward_lamports = d.reward_lamports.saturating_add(amount_lamports);
            d.reward_epoch = epoch;
        }
        self.balance_lamports = new_balance;
        self.record(
            epoch,
            StakeEventKind::RewardsCredited,
            amount_lamports,
            None,
        )
    }

    /// Withdraw inactive lamports to `recipient`. Only the withdrawer
    /// may withdraw; an in-force lockup blocks withdrawal unless the
    /// custodian also signs (`custodian_signer` matches the lockup
    /// custodian). Withdrawing the entire balance — reserve included
    /// — is allowed only when nothing is effective or activating,
    /// and closes the account (terminal).
    pub fn withdraw(
        &mut self,
        epoch: u64,
        now_unix: i64,
        signer: &Pubkey,
        custodian_signer: Option<&Pubkey>,
        recipient: Pubkey,
        amount_lamports: u64,
        history: &StakeHistory,
    ) -> Result<Phase, StakeError> {
        self.check_epoch(epoch)?;
        if self.phase_floor != Phase::Initialized {
            return Err(StakeError::WrongPhase {
                action: "withdraw",
                phase: self.phase_floor,
            });
        }
        self.require_authority(signer, AuthorityRole::Withdrawer)?;
        require_nonzero(&recipient, "withdraw recipient")?;
        if recipient == self.stake_pubkey {
            return Err(StakeError::InvalidConfig(
                "withdraw recipient cannot be stake account itself",
            ));
        }
        if amount_lamports == 0 {
            return Err(StakeError::AmountZero("withdrawal"));
        }
        if self.lockup.in_force(epoch, now_unix) {
            let custodian_ok = match (self.lockup.custodian, custodian_signer) {
                (Some(c), Some(s)) => c == *s,
                _ => false,
            };
            if !custodian_ok {
                return Err(StakeError::LockupInForce {
                    lockup_epoch: self.lockup.epoch,
                    lockup_unix_timestamp: self.lockup.unix_timestamp,
                });
            }
        }
        let status = self.status_at(epoch, now_unix, history)?;
        let fully_inactive =
            status.activation.effective_lamports == 0 && status.activation.activating_lamports == 0;
        let available = if fully_inactive {
            self.balance_lamports // reserve releasable on close-out
        } else {
            status.withdrawable_lamports
        };
        if amount_lamports > available {
            return Err(StakeError::InsufficientWithdrawable {
                requested: amount_lamports,
                available,
            });
        }
        // A partial withdrawal must not strand the account below its
        // rent-exempt reserve unless it closes the account entirely.
        let remaining = self.balance_lamports - amount_lamports;
        if remaining != 0 && remaining < self.rent_exempt_reserve_lamports {
            return Err(StakeError::InsufficientWithdrawable {
                requested: amount_lamports,
                available: self
                    .balance_lamports
                    .saturating_sub(self.rent_exempt_reserve_lamports),
            });
        }
        self.ensure_event_capacity()?;
        let phase_after = if remaining == 0 {
            Phase::Closed
        } else {
            // Status was already computed above; recomputing after
            // mutation could error post-mutation (H1), so derive the
            // phase from pre-mutation status (withdrawal of inactive
            // lamports does not change activation phase, except a
            // fully-inactive account with no delegation left reads
            // Initialized).
            match status.phase {
                Phase::Inactive
                    if remaining.saturating_sub(self.rent_exempt_reserve_lamports) == 0 =>
                {
                    Phase::Initialized
                }
                other => other,
            }
        };
        self.balance_lamports = remaining;
        if remaining == 0 {
            self.phase_floor = Phase::Closed;
            self.delegation = None;
            self.record(
                epoch,
                StakeEventKind::Closed,
                amount_lamports,
                Some(recipient),
            )?;
            Ok(Phase::Closed)
        } else {
            // L9: partial withdrawal from an inactive delegation must
            // not leave delegated > balance - reserve.
            if fully_inactive && let Some(d) = self.delegation.as_mut() {
                d.stake_lamports = d
                    .stake_lamports
                    .min(remaining.saturating_sub(self.rent_exempt_reserve_lamports));
                d.reward_lamports = d.reward_lamports.min(d.stake_lamports);
                if d.stake_lamports == 0 {
                    self.delegation = None;
                }
            }
            self.record(
                epoch,
                StakeEventKind::Withdrawn,
                amount_lamports,
                Some(recipient),
            )?;
            Ok(phase_after)
        }
    }

    /// Split `amount_lamports` of *inactive/undelegated* balance into
    /// a new stake account with the same authorities and lockup.
    /// Canonical split can also split a live delegation; this model
    /// deliberately restricts split to withdrawable lamports (the
    /// safe, common operator path: split before delegating, or after
    /// cooldown) and says so, rather than modelling delegated-split
    /// activation inheritance incorrectly. The destination must be
    /// fresh (uninitialized) and receives its own reserve requirement.
    pub fn split(
        &mut self,
        epoch: u64,
        now_unix: i64,
        signer: &Pubkey,
        amount_lamports: u64,
        destination: &mut StakeAccount,
        destination_reserve_lamports: u64,
        history: &StakeHistory,
    ) -> Result<(), StakeError> {
        self.check_epoch(epoch)?;
        if self.phase_floor != Phase::Initialized {
            return Err(StakeError::WrongPhase {
                action: "split",
                phase: self.phase_floor,
            });
        }
        self.require_authority(signer, AuthorityRole::Staker)?;
        if amount_lamports == 0 {
            return Err(StakeError::AmountZero("split"));
        }
        if destination.phase_floor != Phase::Uninitialized
            || destination.stake_pubkey == self.stake_pubkey
        {
            return Err(StakeError::IncompatibleMerge(
                "split destination must be a fresh, distinct account",
            ));
        }
        // The destination inherits this account's authorities and
        // lockup; it must also judge delegation/ramp under the
        // same cluster parameters, or split lamports would
        // silently change minimum-delegation/warmup rules.
        if destination.config != self.config {
            return Err(StakeError::IncompatibleMerge(
                "split destination config differs from source config",
            ));
        }
        if destination_reserve_lamports == 0 {
            return Err(StakeError::AmountZero("destination rent-exempt reserve"));
        }
        destination.check_epoch(epoch)?;
        self.ensure_event_capacity()?;
        destination.ensure_event_capacity()?;
        if self.lockup.in_force(epoch, now_unix) {
            return Err(StakeError::LockupInForce {
                lockup_epoch: self.lockup.epoch,
                lockup_unix_timestamp: self.lockup.unix_timestamp,
            });
        }
        if amount_lamports < destination_reserve_lamports {
            return Err(StakeError::BelowMinimumDelegation {
                available: amount_lamports,
                minimum: destination_reserve_lamports,
            });
        }
        let status = self.status_at(epoch, now_unix, history)?;
        if amount_lamports > status.withdrawable_lamports {
            return Err(StakeError::InsufficientWithdrawable {
                requested: amount_lamports,
                available: status.withdrawable_lamports,
            });
        }
        let authorized = self
            .authorized
            .expect("initialized account has authorities");
        let lockup = self.lockup;
        // H1: initialize destination first (all its failure modes
        // pre-checked above); only then debit source. Record cannot
        // fail: capacity pre-checked and arithmetic bounded by
        // withdrawable <= balance.
        destination.initialize(
            epoch,
            authorized,
            lockup,
            destination_reserve_lamports,
            amount_lamports,
        )?;
        self.balance_lamports -= amount_lamports;
        // Inactive delegation drawn on by split is reduced.
        if let Some(d) = self.delegation.as_mut() {
            let cap = self
                .balance_lamports
                .saturating_sub(self.rent_exempt_reserve_lamports);
            if d.stake_lamports > cap {
                d.stake_lamports = cap;
                d.reward_lamports = d.reward_lamports.min(cap);
                if cap == 0 {
                    self.delegation = None;
                }
            }
        }
        self.record(
            epoch,
            StakeEventKind::SplitOut,
            amount_lamports,
            Some(destination.stake_pubkey),
        )
    }

    /// Merge another stake account into this one. Canonical merge
    /// requires compatible authorities, lockup, and delegation state;
    /// this model accepts the two unambiguous cases: both
    /// undelegated/inactive, or both delegated to the same vote
    /// account with identical activation/deactivation epochs (so no
    /// ramp position is silently rewritten). The source is closed.
    pub fn merge(
        &mut self,
        epoch: u64,
        now_unix: i64,
        signer: &Pubkey,
        source: &mut StakeAccount,
        history: &StakeHistory,
    ) -> Result<(), StakeError> {
        self.check_epoch(epoch)?;
        source.check_epoch(epoch)?;
        if self.phase_floor != Phase::Initialized || source.phase_floor != Phase::Initialized {
            return Err(StakeError::IncompatibleMerge(
                "both accounts must be initialized and open",
            ));
        }
        if source.stake_pubkey == self.stake_pubkey {
            return Err(StakeError::IncompatibleMerge(
                "cannot merge an account into itself",
            ));
        }
        self.require_authority(signer, AuthorityRole::Staker)?;
        if self.config != source.config {
            return Err(StakeError::IncompatibleMerge(
                "cluster config differs between merge partners",
            ));
        }
        if self.authorized != source.authorized {
            return Err(StakeError::IncompatibleMerge("authorities differ"));
        }
        if self.lockup != source.lockup {
            return Err(StakeError::IncompatibleMerge("lockups differ"));
        }
        let self_status = self.status_at(epoch, now_unix, history)?;
        let source_status = source.status_at(epoch, now_unix, history)?;
        let both_inactive = matches!(self_status.phase, Phase::Initialized | Phase::Inactive)
            && matches!(source_status.phase, Phase::Initialized | Phase::Inactive);
        let same_delegation = match (self.delegation, source.delegation) {
            (Some(a), Some(b)) => {
                a.voter_pubkey == b.voter_pubkey
                    && a.activation_epoch == b.activation_epoch
                    && a.deactivation_epoch == b.deactivation_epoch
            }
            _ => false,
        };
        if !both_inactive && !same_delegation {
            return Err(StakeError::IncompatibleMerge(
                "delegation states are not merge-compatible",
            ));
        }
        self.ensure_event_capacity()?;
        source.ensure_event_capacity()?;
        let moved = source.balance_lamports;
        let moved_delegated = source.delegation.map(|d| d.stake_lamports).unwrap_or(0);
        let moved_rewards = source.delegation.map(|d| d.reward_lamports).unwrap_or(0);
        let new_balance = self
            .balance_lamports
            .checked_add(moved)
            .ok_or(StakeError::Overflow("balance"))?;
        let new_delegated = if both_inactive {
            None
        } else {
            match self.delegation {
                Some(d) => Some(
                    d.stake_lamports
                        .checked_add(moved_delegated)
                        .ok_or(StakeError::Overflow("delegated stake"))?,
                ),
                None => None,
            }
        };
        self.balance_lamports = new_balance;
        if both_inactive {
            self.delegation = None;
        } else if let (Some(d), Some(stake)) = (self.delegation.as_mut(), new_delegated) {
            d.stake_lamports = stake;
            d.reward_lamports = d.reward_lamports.saturating_add(moved_rewards).min(stake);
            d.reward_epoch = d
                .reward_epoch
                .max(source.delegation.map(|x| x.reward_epoch).unwrap_or(0));
        }
        source.balance_lamports = 0;
        source.delegation = None;
        source.phase_floor = Phase::Closed;
        source.record(
            epoch,
            StakeEventKind::Closed,
            moved,
            Some(self.stake_pubkey),
        )?;
        self.record(
            epoch,
            StakeEventKind::MergedIn,
            moved,
            Some(source.stake_pubkey),
        )
    }

    /// Rotate one authority. Canonical rule modelled here: changing
    /// the staker requires the current staker *or* withdrawer;
    /// changing the withdrawer requires the current withdrawer (the
    /// cold key controls itself). This asymmetry is the point of the
    /// two-authority design. Withdrawer rotation while the lockup
    /// epoch bound is still in force additionally requires the
    /// lockup custodian canonically; this API takes no custodian
    /// signer (and no wall-clock time for the timestamp bound), so
    /// it fails closed on the epoch bound rather than letting the
    /// withdrawer rotate itself out from under an active lockup.
    /// Staker rotation is not lockup-gated.
    pub fn authorize(
        &mut self,
        epoch: u64,
        signer: &Pubkey,
        role: AuthorityRole,
        new_authority: Pubkey,
    ) -> Result<(), StakeError> {
        self.check_epoch(epoch)?;
        if self.phase_floor != Phase::Initialized {
            return Err(StakeError::WrongPhase {
                action: "authorize",
                phase: self.phase_floor,
            });
        }
        require_nonzero(&new_authority, "new authority")?;
        if new_authority == self.stake_pubkey {
            return Err(StakeError::InvalidConfig(
                "stake account itself cannot be an authority",
            ));
        }
        self.ensure_event_capacity()?;
        let auth = self
            .authorized
            .expect("initialized account has authorities");
        let allowed = match role {
            AuthorityRole::Staker => *signer == auth.staker || *signer == auth.withdrawer,
            AuthorityRole::Withdrawer => *signer == auth.withdrawer,
        };
        if !allowed {
            return Err(StakeError::Unauthorized { role });
        }
        if role == AuthorityRole::Withdrawer && epoch < self.lockup.epoch {
            return Err(StakeError::LockupInForce {
                lockup_epoch: self.lockup.epoch,
                lockup_unix_timestamp: self.lockup.unix_timestamp,
            });
        }
        let mut updated = auth;
        // Cold/hot separation cannot collapse.
        let collapsed = match role {
            AuthorityRole::Staker => new_authority == auth.withdrawer,
            AuthorityRole::Withdrawer => new_authority == auth.staker,
        };
        if collapsed {
            return Err(StakeError::InvalidConfig(
                "staker and withdrawer must differ",
            ));
        }
        match role {
            AuthorityRole::Staker => updated.staker = new_authority,
            AuthorityRole::Withdrawer => updated.withdrawer = new_authority,
        }
        self.authorized = Some(updated);
        self.record(
            epoch,
            StakeEventKind::AuthorityChanged,
            0,
            Some(new_authority),
        )
    }

    /// Replace lockup terms. Requires the withdrawer, and an in-force
    /// lockup may only be changed with the current custodian's
    /// signature (canonical `SetLockup` guard), so a lockup cannot be
    /// silently shortened by the withdrawer alone.
    pub fn set_lockup(
        &mut self,
        epoch: u64,
        now_unix: i64,
        signer: &Pubkey,
        custodian_signer: Option<&Pubkey>,
        new_lockup: Lockup,
    ) -> Result<(), StakeError> {
        self.check_epoch(epoch)?;
        if self.phase_floor != Phase::Initialized {
            return Err(StakeError::WrongPhase {
                action: "set lockup",
                phase: self.phase_floor,
            });
        }
        self.require_authority(signer, AuthorityRole::Withdrawer)?;
        if let Some(c) = &new_lockup.custodian {
            require_nonzero(c, "lockup custodian")?;
            if *c == self.stake_pubkey {
                return Err(StakeError::InvalidConfig(
                    "lockup custodian cannot be stake account itself",
                ));
            }
        }
        if self.lockup.in_force(epoch, now_unix) {
            let custodian_ok = match (self.lockup.custodian, custodian_signer) {
                (Some(c), Some(s)) => c == *s,
                _ => false,
            };
            if !custodian_ok {
                return Err(StakeError::LockupInForce {
                    lockup_epoch: self.lockup.epoch,
                    lockup_unix_timestamp: self.lockup.unix_timestamp,
                });
            }
        }
        self.ensure_event_capacity()?;
        self.lockup = new_lockup;
        self.record(
            epoch,
            StakeEventKind::LockupChanged,
            0,
            new_lockup.custodian,
        )
    }

    /// Effective/activating/deactivating/inactive breakdown at
    /// `epoch`, using caller-supplied cluster stake `history`.
    ///
    /// Ramp rule (integer-bps model of the canonical formula): in
    /// each epoch after activation, the share of the *remaining*
    /// activating stake that becomes effective is
    /// `min(1, rate * prev_effective / prev_activating)` from the
    /// previous epoch's cluster totals; cooldown is symmetric with
    /// `prev_deactivating`. If the previous epoch had nothing
    /// activating (or deactivating), the ramp completes that epoch.
    /// A 1-lamport minimum-progress rule prevents floor-division
    /// dust from stalling a ramp that the cluster totals permit.
    pub fn activation_status(
        &self,
        epoch: u64,
        history: &StakeHistory,
    ) -> Result<ActivationStatus, StakeError> {
        let Some(delegation) = self.delegation else {
            return Ok(ActivationStatus::default());
        };
        if epoch < delegation.activation_epoch {
            return Err(StakeError::EpochRegression {
                last_epoch: delegation.activation_epoch,
                epoch,
            });
        }
        let stake = delegation.stake_lamports;
        let rewards = delegation.reward_lamports.min(stake);
        let base_stake = stake - rewards;
        if epoch <= delegation.activation_epoch {
            // Activation epoch (or a query before it): nothing
            // effective yet. Deactivation in the same epoch means
            // the stake never activates at all.
            if delegation.deactivation_epoch == delegation.activation_epoch
                && epoch >= delegation.deactivation_epoch
            {
                return Ok(ActivationStatus {
                    inactive_lamports: stake,
                    ..Default::default()
                });
            }
            return Ok(ActivationStatus {
                activating_lamports: stake,
                ..Default::default()
            });
        }
        if delegation.deactivation_epoch == delegation.activation_epoch {
            return Ok(ActivationStatus {
                inactive_lamports: stake,
                ..Default::default()
            });
        }

        let rate = self.config.warmup_cooldown_rate_bps as u128;
        let warmup_end = epoch.min(delegation.deactivation_epoch);
        let span = warmup_end - delegation.activation_epoch;
        if span > MAX_RAMP_EPOCHS {
            return Err(StakeError::RampSpanTooLarge { span_epochs: span });
        }
        // Warmup: epochs activation+1 ..= warmup_end.
        let mut effective: u128 = 0;
        let stake128 = base_stake as u128;
        for e in (delegation.activation_epoch + 1)..=warmup_end {
            if effective >= stake128 {
                break;
            }
            let prev = history
                .get(&(e - 1))
                .ok_or(StakeError::UnknownStakeHistory { epoch: e - 1 })?;
            let remaining = stake128 - effective;
            let delta = ramp_delta(
                remaining,
                rate,
                prev.effective_lamports as u128,
                prev.activating_lamports as u128,
            );
            effective += delta;
        }

        if epoch <= delegation.deactivation_epoch {
            let reward_effective = if epoch > delegation.reward_epoch {
                rewards
            } else {
                0
            };
            let effective = (effective.min(stake128) as u64)
                .saturating_add(reward_effective)
                .min(stake);
            let deactivating = if delegation.is_deactivating() {
                effective
            } else {
                0
            };
            return Ok(ActivationStatus {
                effective_lamports: effective,
                activating_lamports: stake - effective,
                deactivating_lamports: deactivating,
                inactive_lamports: 0,
            });
        }

        // Cooldown: epochs deactivation+1 ..= epoch. Effective at
        // deactivation time is whatever warmup had reached.
        let cool_span = epoch - delegation.deactivation_epoch;
        if cool_span > MAX_RAMP_EPOCHS {
            return Err(StakeError::RampSpanTooLarge {
                span_epochs: cool_span,
            });
        }
        let mut still_effective = effective.min(stake128)
            + if delegation.deactivation_epoch > delegation.reward_epoch {
                rewards as u128
            } else {
                0
            };
        for e in (delegation.deactivation_epoch + 1)..=epoch {
            if still_effective == 0 {
                break;
            }
            let prev = history
                .get(&(e - 1))
                .ok_or(StakeError::UnknownStakeHistory { epoch: e - 1 })?;
            let delta = ramp_delta(
                still_effective,
                rate,
                prev.effective_lamports as u128,
                prev.deactivating_lamports as u128,
            );
            still_effective -= delta;
        }
        let still_effective = still_effective as u64;
        Ok(ActivationStatus {
            effective_lamports: still_effective,
            activating_lamports: 0,
            deactivating_lamports: still_effective,
            inactive_lamports: stake - still_effective,
        })
    }

    /// Full status at `epoch` / `now_unix`.
    pub fn status_at(
        &self,
        epoch: u64,
        now_unix: i64,
        history: &StakeHistory,
    ) -> Result<StakeStatus, StakeError> {
        let activation = self.activation_status(epoch, history)?;
        let delegated = self.delegation.map(|d| d.stake_lamports).unwrap_or(0);
        let phase = match self.phase_floor {
            Phase::Uninitialized => Phase::Uninitialized,
            Phase::Closed => Phase::Closed,
            _ => match self.delegation {
                None => Phase::Initialized,
                Some(d) => {
                    if activation.effective_lamports == 0 && activation.activating_lamports == 0 {
                        Phase::Inactive
                    } else if d.is_deactivating() && epoch >= d.deactivation_epoch {
                        Phase::Deactivating
                    } else if activation.activating_lamports > 0 {
                        Phase::Activating
                    } else {
                        Phase::Active
                    }
                }
            },
        };
        let withdrawable = self
            .balance_lamports
            .saturating_sub(self.rent_exempt_reserve_lamports)
            .saturating_sub(activation.effective_lamports)
            .saturating_sub(activation.activating_lamports);
        Ok(StakeStatus {
            phase,
            balance_lamports: self.balance_lamports,
            rent_exempt_reserve_lamports: self.rent_exempt_reserve_lamports,
            delegated_lamports: delegated,
            activation,
            withdrawable_lamports: withdrawable,
            lockup_in_force: self.lockup.in_force(epoch, now_unix),
        })
    }

    /// Advisory list of actions available at `epoch`. Lockup is
    /// reported via [`StakeStatus::lockup_in_force`]; `Withdraw` is
    /// listed when lamports are withdrawable even if a custodian is
    /// still needed to release them.
    pub fn next_actions(
        &self,
        epoch: u64,
        now_unix: i64,
        history: &StakeHistory,
    ) -> Result<Vec<NextAction>, StakeError> {
        let status = self.status_at(epoch, now_unix, history)?;
        let mut actions = Vec::new();
        match status.phase {
            Phase::Uninitialized => actions.push(NextAction::Initialize),
            Phase::Closed => {}
            Phase::Initialized | Phase::Inactive => {
                actions.push(NextAction::Delegate);
                if status.withdrawable_lamports > 0 {
                    actions.push(NextAction::Withdraw);
                    actions.push(NextAction::Split);
                }
                if status.activation.effective_lamports == 0
                    && status.activation.activating_lamports == 0
                {
                    actions.push(NextAction::Close);
                }
                actions.push(NextAction::Merge);
                actions.push(NextAction::Authorize);
                actions.push(NextAction::SetLockup);
            }
            Phase::Activating | Phase::Active => {
                actions.push(NextAction::Deactivate);
                if status.withdrawable_lamports > 0 {
                    actions.push(NextAction::Withdraw);
                    actions.push(NextAction::Split);
                }
                actions.push(NextAction::Authorize);
                actions.push(NextAction::SetLockup);
            }
            Phase::Deactivating => {
                if status.withdrawable_lamports > 0 {
                    actions.push(NextAction::Withdraw);
                    actions.push(NextAction::Split);
                }
                actions.push(NextAction::Authorize);
                actions.push(NextAction::SetLockup);
            }
        }
        Ok(actions)
    }
}

/// One epoch of ramp progress: `remaining * min(1, rate * prev_
/// effective / prev_moving)`, floored, with 1-lamport minimum
/// progress when the cluster totals permit any movement. If nothing
/// was moving cluster-wide last epoch (`prev_moving == 0`), the ramp
/// completes: there is no queue ahead of this stake.
fn ramp_delta(remaining: u128, rate_bps: u128, prev_effective: u128, prev_moving: u128) -> u128 {
    if remaining == 0 {
        return 0;
    }
    if prev_moving == 0 {
        return remaining;
    }
    // weight_bps = rate_bps * prev_effective / prev_moving, capped.
    let weight_bps = (rate_bps * prev_effective / prev_moving).min(BPS_DENOMINATOR);
    if weight_bps == 0 {
        // Cluster effective stake is zero (or dust): canonical
        // bootstrap behaviour is not modelled; fail safe by making
        // no progress rather than inventing activation. Callers see
        // a stalled ramp and must supply real history.
        return 0;
    }
    let delta = remaining * weight_bps / BPS_DENOMINATOR;
    delta.max(1).min(remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> Pubkey {
        [n; 32]
    }

    fn config() -> StakeConfig {
        StakeConfig {
            min_delegation_lamports: 1_000_000_000,
            warmup_cooldown_rate_bps: REFERENCE_WARMUP_COOLDOWN_RATE_BPS,
        }
    }

    fn account() -> StakeAccount {
        let mut a = StakeAccount::new(key(1), config()).unwrap();
        a.initialize(
            10,
            Authorized {
                staker: key(2),
                withdrawer: key(3),
            },
            Lockup::NONE,
            2_282_880,
            2_282_880 + 4_000_000_000,
        )
        .unwrap();
        a
    }

    /// History where the cluster is huge relative to this account:
    /// the whole delegation activates/cools in one epoch step.
    fn roomy_history(from: u64, to: u64) -> StakeHistory {
        (from..=to)
            .map(|e| {
                (
                    e,
                    ClusterStakeHistory {
                        effective_lamports: 400_000_000_000_000_000,
                        activating_lamports: 4_000_000_000,
                        deactivating_lamports: 4_000_000_000,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn full_lifecycle_warmup_active_cooldown_close() {
        let mut a = account();
        let history = roomy_history(10, 30);
        let d = a.delegate(10, &key(2), key(9), &history).unwrap();
        assert_eq!(d.stake_lamports, 4_000_000_000);
        // Activation epoch: nothing effective yet.
        let s = a.status_at(10, 0, &history).unwrap();
        assert_eq!(s.phase, Phase::Activating);
        assert_eq!(s.activation.effective_lamports, 0);
        assert_eq!(s.activation.activating_lamports, 4_000_000_000);
        assert_eq!(s.withdrawable_lamports, 0);
        // Next epoch with a roomy cluster: fully effective.
        let s = a.status_at(11, 0, &history).unwrap();
        assert_eq!(s.phase, Phase::Active);
        assert_eq!(s.activation.effective_lamports, 4_000_000_000);
        // Deactivate at 12: still fully effective during 12.
        a.deactivate(12, &key(2)).unwrap();
        let s = a.status_at(12, 0, &history).unwrap();
        assert_eq!(s.phase, Phase::Deactivating);
        assert_eq!(s.activation.effective_lamports, 4_000_000_000);
        assert_eq!(s.activation.deactivating_lamports, 4_000_000_000);
        // Cooled by 13: inactive, everything withdrawable, close
        // releases the reserve too.
        let s = a.status_at(13, 0, &history).unwrap();
        assert_eq!(s.phase, Phase::Inactive);
        assert_eq!(s.activation.inactive_lamports, 4_000_000_000);
        let balance = a.balance_lamports();
        let phase = a
            .withdraw(13, 0, &key(3), None, key(7), balance, &history)
            .unwrap();
        assert_eq!(phase, Phase::Closed);
        assert_eq!(a.balance_lamports(), 0);
    }

    #[test]
    fn same_epoch_deactivate_never_activates() {
        let mut a = account();
        let history = roomy_history(10, 20);
        a.delegate(10, &key(2), key(9), &history).unwrap();
        a.deactivate(10, &key(2)).unwrap();
        let s = a.status_at(10, 0, &history).unwrap();
        assert_eq!(s.phase, Phase::Inactive);
        assert_eq!(s.activation.inactive_lamports, 4_000_000_000);
        assert_eq!(s.withdrawable_lamports, 4_000_000_000);
    }
}

// ---------------------------------------------------------------------
// Delegation preflight + withdraw-authority safety audit
// ---------------------------------------------------------------------
//
// In simple words: before delegating, check the *target* vote
// account, not only your own stake account. Example mistakes this
// catches: delegating to the node identity key instead of the vote
// account, delegating to a validator charging 100% commission,
// delegating on a stale snapshot of a validator that stopped voting,
// or delegating while your own stake is still live elsewhere. It
// also audits who can take money out: if the lockup custodian is the
// withdrawer, the lockup protects against nobody.
//
// Everything here is offline preflight over caller-supplied
// snapshots. No keys are held, no signatures are verified, no RPC is
// contacted, and no transaction is sent. A passing report means the
// supplied snapshot satisfied the supplied policy; it does not prove
// the snapshot is true or current on any cluster. Policy limits are
// operator safety policy, not canonical program rules.

/// Label attached to every delegation-preflight report.
pub const DELEGATION_PREFLIGHT_LABEL: &str = "stake delegation preflight only: \
    caller-supplied vote-account snapshot and policy, no keys held, no signatures \
    verified, no RPC contacted, no transaction sent, snapshot truth/currency not proven";

/// Caller-supplied snapshot of a delegation target vote account.
/// Public keys only. `observed_epoch`/`observed_slot` say when the
/// caller read it; staleness is judged against the caller's current
/// epoch/slot, never against a clock this module trusts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationTargetSnapshot {
    pub vote_account: Pubkey,
    pub node_identity: Pubkey,
    pub authorized_voter: Pubkey,
    pub authorized_withdrawer: Pubkey,
    pub commission_percent: u8,
    pub activated_stake_lamports: u64,
    pub last_vote_slot: Option<u64>,
    pub root_slot: Option<u64>,
    pub observed_epoch: u64,
    pub observed_slot: u64,
}

/// Operator safety policy for delegation preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationPreflightPolicy {
    /// Reject targets charging more than this commission percent.
    pub max_commission_percent: u8,
    /// Reject snapshots older than this many epochs.
    pub max_snapshot_age_epochs: u64,
    /// Reject targets whose last vote is more than this many slots
    /// behind the caller's current slot (delinquency guard).
    pub max_last_vote_lag_slots: u64,
    /// Target voter and withdrawer must differ, and the target
    /// withdrawer must not be its node identity.
    pub require_target_authority_separation: bool,
    /// Reject targets with less activated stake than this
    /// (0 disables the check).
    pub min_target_activated_stake_lamports: u64,
    /// Allow a target that has never voted (new validator).
    pub allow_target_with_no_votes: bool,
}

impl DelegationPreflightPolicy {
    /// Strict operator policy: commission at most 10%, snapshot at
    /// most 1 epoch old, last vote within 1,000 slots, separated
    /// target authorities, target must have voted before.
    pub fn strict() -> Self {
        DelegationPreflightPolicy {
            max_commission_percent: 10,
            max_snapshot_age_epochs: 1,
            max_last_vote_lag_slots: 1_000,
            require_target_authority_separation: true,
            min_target_activated_stake_lamports: 0,
            allow_target_with_no_votes: false,
        }
    }

    /// Permissive policy: canonical bounds only; concerns surface
    /// as warnings where the finding type allows it.
    pub fn permissive() -> Self {
        DelegationPreflightPolicy {
            max_commission_percent: 100,
            max_snapshot_age_epochs: u64::MAX,
            max_last_vote_lag_slots: u64::MAX,
            require_target_authority_separation: false,
            min_target_activated_stake_lamports: 0,
            allow_target_with_no_votes: true,
        }
    }
}

/// One delegation-preflight finding. Hard findings block delegation
/// (`passed() == false`); warnings must be surfaced to the operator
/// but do not block. All findings are collected, never short-circuited,
/// so one report shows every problem in the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationPreflightFinding {
    // Hard findings.
    StakeAccountNotInitialized {
        phase: Phase,
    },
    StakeAlreadyDelegated {
        phase: Phase,
    },
    BelowMinimumDelegation {
        available: u64,
        minimum: u64,
    },
    TargetZeroKey(&'static str),
    /// Target vote account equals the stake account, one of its
    /// authorities, or the target's own identity/authorities in a
    /// way that indicates key confusion.
    TargetKeyConfusion(&'static str),
    CommissionTooHigh {
        commission_percent: u8,
    },
    CommissionAbovePolicy {
        commission_percent: u8,
        ceiling_percent: u8,
    },
    SnapshotFromFuture {
        observed_epoch: u64,
        current_epoch: u64,
    },
    SnapshotStale {
        age_epochs: u64,
        max_age_epochs: u64,
    },
    ObservedSlotInFuture {
        observed_slot: u64,
        current_slot: u64,
    },
    LastVoteInFuture {
        last_vote_slot: u64,
        current_slot: u64,
    },
    LastVoteLagTooLarge {
        lag_slots: u64,
        max_lag_slots: u64,
    },
    RootAfterLastVote {
        root_slot: u64,
        last_vote_slot: u64,
    },
    /// Snapshot claims a root slot but no vote: inconsistent
    /// evidence (a root is a voted slot), never read as healthy.
    RootWithoutLastVote {
        root_slot: u64,
    },
    /// Last vote is after the slot the snapshot was observed at:
    /// the snapshot cannot contain that vote yet.
    LastVoteAfterObservedSlot {
        last_vote_slot: u64,
        observed_slot: u64,
    },
    TargetNeverVoted,
    TargetActivatedStakeTooLow {
        activated: u64,
        minimum: u64,
    },
    TargetAuthoritiesCollapsed(&'static str),
    // Warnings.
    CommissionIs100Percent,
    TargetVoterEqualsIdentity,
    TargetHasNoRootYet,
}

impl DelegationPreflightFinding {
    pub fn is_hard(&self) -> bool {
        !matches!(
            self,
            DelegationPreflightFinding::CommissionIs100Percent
                | DelegationPreflightFinding::TargetVoterEqualsIdentity
                | DelegationPreflightFinding::TargetHasNoRootYet
        )
    }
}

/// Delegation-preflight report. `delegatable_lamports` is what
/// [`StakeAccount::delegate`] would delegate (`balance - reserve`)
/// when the account side is otherwise ready; it is reported even on
/// failure so the operator sees the amount at stake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationPreflightReport {
    pub findings: Vec<DelegationPreflightFinding>,
    pub delegatable_lamports: u64,
    pub target_vote_account: Pubkey,
    pub label: &'static str,
}

impl DelegationPreflightReport {
    pub fn passed(&self) -> bool {
        self.findings.iter().all(|finding| !finding.is_hard())
    }

    pub fn hard_findings(&self) -> impl Iterator<Item = &DelegationPreflightFinding> {
        self.findings.iter().filter(|finding| finding.is_hard())
    }
}

/// Validates a planned delegation of `account` to `target` at
/// `current_epoch`/`current_slot` under `policy`, without mutating
/// anything. Account status uses caller-supplied stake `history`;
/// missing history fails closed as `Err(UnknownStakeHistory)`, it is
/// never treated as "probably inactive". Run this immediately before
/// [`StakeAccount::delegate`]; a pass does not replace that call's
/// own authority and minimum-delegation checks.
pub fn validate_delegation_preflight(
    account: &StakeAccount,
    target: &DelegationTargetSnapshot,
    current_epoch: u64,
    current_slot: u64,
    policy: &DelegationPreflightPolicy,
    history: &StakeHistory,
) -> Result<DelegationPreflightReport, StakeError> {
    let mut findings: Vec<DelegationPreflightFinding> = Vec::new();
    let delegatable = account
        .balance_lamports
        .saturating_sub(account.rent_exempt_reserve_lamports);

    // --- Own account side -------------------------------------------
    match account.phase_floor {
        Phase::Initialized => {
            let status = account.status_at(current_epoch, 0, history)?;
            if !matches!(status.phase, Phase::Initialized | Phase::Inactive) {
                findings.push(DelegationPreflightFinding::StakeAlreadyDelegated {
                    phase: status.phase,
                });
            }
            if delegatable < account.config.min_delegation_lamports {
                findings.push(DelegationPreflightFinding::BelowMinimumDelegation {
                    available: delegatable,
                    minimum: account.config.min_delegation_lamports,
                });
            }
        }
        phase => findings.push(DelegationPreflightFinding::StakeAccountNotInitialized { phase }),
    }

    // --- Target keys --------------------------------------------------
    for (key, what) in [
        (&target.vote_account, "target vote account"),
        (&target.node_identity, "target node identity"),
        (&target.authorized_voter, "target authorized voter"),
        (
            &target.authorized_withdrawer,
            "target authorized withdrawer",
        ),
    ] {
        if *key == ZERO_PUBKEY {
            findings.push(DelegationPreflightFinding::TargetZeroKey(what));
        }
    }
    if target.vote_account == account.stake_pubkey {
        findings.push(DelegationPreflightFinding::TargetKeyConfusion(
            "target vote account is the stake account itself",
        ));
    }
    if let Some(auth) = account.authorized
        && (target.vote_account == auth.staker || target.vote_account == auth.withdrawer)
    {
        findings.push(DelegationPreflightFinding::TargetKeyConfusion(
            "target vote account equals a stake authority (key confusion)",
        ));
    }
    if target.vote_account == target.node_identity {
        findings.push(DelegationPreflightFinding::TargetKeyConfusion(
            "target vote account equals its node identity (delegate to the vote account, not the identity)",
        ));
    }
    if target.vote_account == target.authorized_voter
        || target.vote_account == target.authorized_withdrawer
    {
        findings.push(DelegationPreflightFinding::TargetKeyConfusion(
            "target vote account equals its own voter/withdrawer authority",
        ));
    }
    if target.authorized_voter == target.authorized_withdrawer
        && policy.require_target_authority_separation
    {
        findings.push(DelegationPreflightFinding::TargetAuthoritiesCollapsed(
            "target authorized voter equals its withdrawer",
        ));
    }
    if target.authorized_withdrawer == target.node_identity
        && policy.require_target_authority_separation
    {
        findings.push(DelegationPreflightFinding::TargetAuthoritiesCollapsed(
            "target authorized withdrawer is its node identity (hot key controls funds)",
        ));
    }
    if target.authorized_voter == target.node_identity {
        findings.push(DelegationPreflightFinding::TargetVoterEqualsIdentity);
    }

    // --- Commission ---------------------------------------------------
    if target.commission_percent > 100 {
        findings.push(DelegationPreflightFinding::CommissionTooHigh {
            commission_percent: target.commission_percent,
        });
    } else {
        if target.commission_percent > policy.max_commission_percent {
            findings.push(DelegationPreflightFinding::CommissionAbovePolicy {
                commission_percent: target.commission_percent,
                ceiling_percent: policy.max_commission_percent,
            });
        }
        if target.commission_percent == 100 {
            findings.push(DelegationPreflightFinding::CommissionIs100Percent);
        }
    }

    // --- Snapshot freshness and voting liveness -----------------------
    if target.observed_epoch > current_epoch {
        findings.push(DelegationPreflightFinding::SnapshotFromFuture {
            observed_epoch: target.observed_epoch,
            current_epoch,
        });
    } else {
        let age = current_epoch - target.observed_epoch;
        if age > policy.max_snapshot_age_epochs {
            findings.push(DelegationPreflightFinding::SnapshotStale {
                age_epochs: age,
                max_age_epochs: policy.max_snapshot_age_epochs,
            });
        }
    }
    if target.observed_slot > current_slot {
        findings.push(DelegationPreflightFinding::ObservedSlotInFuture {
            observed_slot: target.observed_slot,
            current_slot,
        });
    }
    match target.last_vote_slot {
        None => {
            if !policy.allow_target_with_no_votes {
                findings.push(DelegationPreflightFinding::TargetNeverVoted);
            }
            if let Some(root_slot) = target.root_slot {
                findings.push(DelegationPreflightFinding::RootWithoutLastVote { root_slot });
            }
        }
        Some(last_vote) => {
            if last_vote > target.observed_slot {
                findings.push(DelegationPreflightFinding::LastVoteAfterObservedSlot {
                    last_vote_slot: last_vote,
                    observed_slot: target.observed_slot,
                });
            }
            if last_vote > current_slot {
                findings.push(DelegationPreflightFinding::LastVoteInFuture {
                    last_vote_slot: last_vote,
                    current_slot,
                });
            } else {
                let lag = current_slot - last_vote;
                if lag > policy.max_last_vote_lag_slots {
                    findings.push(DelegationPreflightFinding::LastVoteLagTooLarge {
                        lag_slots: lag,
                        max_lag_slots: policy.max_last_vote_lag_slots,
                    });
                }
            }
            match target.root_slot {
                None => findings.push(DelegationPreflightFinding::TargetHasNoRootYet),
                Some(root) if root > last_vote => {
                    findings.push(DelegationPreflightFinding::RootAfterLastVote {
                        root_slot: root,
                        last_vote_slot: last_vote,
                    });
                }
                Some(_) => {}
            }
        }
    }
    if target.activated_stake_lamports < policy.min_target_activated_stake_lamports {
        findings.push(DelegationPreflightFinding::TargetActivatedStakeTooLow {
            activated: target.activated_stake_lamports,
            minimum: policy.min_target_activated_stake_lamports,
        });
    }

    Ok(DelegationPreflightReport {
        findings,
        delegatable_lamports: delegatable,
        target_vote_account: target.vote_account,
        label: DELEGATION_PREFLIGHT_LABEL,
    })
}

/// Findings from auditing who can move money out of a stake account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StakeAuthorityFinding {
    /// Lockup custodian is the withdrawer: the lockup can be
    /// bypassed by the very key it is meant to restrain.
    CustodianEqualsWithdrawer,
    /// Lockup custodian is the staker (hotter key can release funds).
    CustodianEqualsStaker,
    /// Lockup is currently in force; withdrawal needs the custodian.
    LockupInForce {
        lockup_epoch: u64,
        lockup_unix_timestamp: i64,
    },
    /// No lockup at all: the withdrawer alone can drain inactive
    /// lamports at any time. Normal for many operators; surfaced so
    /// it is a decision, not a surprise.
    NoLockup,
    /// Delegation is live, so most lamports are not withdrawable
    /// until deactivation plus cooldown complete.
    DelegationLiveLimitsWithdrawal {
        phase: Phase,
        withdrawable_lamports: u64,
    },
    /// Nothing is withdrawable right now.
    NothingWithdrawable,
}

/// Audits withdraw-authority safety of an initialized stake account
/// at `epoch`/`now_unix`. Read-only. Missing stake history fails
/// closed (`Err`), matching [`StakeAccount::status_at`].
pub fn audit_stake_withdraw_authority(
    account: &StakeAccount,
    epoch: u64,
    now_unix: i64,
    history: &StakeHistory,
) -> Result<Vec<StakeAuthorityFinding>, StakeError> {
    if account.phase_floor != Phase::Initialized {
        return Err(StakeError::WrongPhase {
            action: "audit withdraw authority",
            phase: account.phase_floor,
        });
    }
    let auth = account
        .authorized
        .expect("initialized account has authorities");
    let mut findings = Vec::new();
    match account.lockup.custodian {
        Some(custodian) if custodian == auth.withdrawer => {
            findings.push(StakeAuthorityFinding::CustodianEqualsWithdrawer);
        }
        Some(custodian) if custodian == auth.staker => {
            findings.push(StakeAuthorityFinding::CustodianEqualsStaker);
        }
        _ => {}
    }
    if account.lockup == Lockup::NONE {
        findings.push(StakeAuthorityFinding::NoLockup);
    } else if account.lockup.in_force(epoch, now_unix) {
        findings.push(StakeAuthorityFinding::LockupInForce {
            lockup_epoch: account.lockup.epoch,
            lockup_unix_timestamp: account.lockup.unix_timestamp,
        });
    }
    let status = account.status_at(epoch, now_unix, history)?;
    if matches!(
        status.phase,
        Phase::Activating | Phase::Active | Phase::Deactivating
    ) {
        findings.push(StakeAuthorityFinding::DelegationLiveLimitsWithdrawal {
            phase: status.phase,
            withdrawable_lamports: status.withdrawable_lamports,
        });
    }
    if status.withdrawable_lamports == 0 {
        findings.push(StakeAuthorityFinding::NothingWithdrawable);
    }
    Ok(findings)
}

/// Errors from stake authority-rotation preflight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StakeRotationError {
    NotInitialized {
        phase: Phase,
    },
    ZeroNewAuthority,
    NewAuthorityIsStakeAccount,
    /// Rotation would collapse staker/withdrawer separation.
    WouldCollapseSeparation,
    NoOp,
    /// Signer may not rotate this role. Asymmetry is the point:
    /// the staker can be rotated by staker or withdrawer, the
    /// withdrawer only by the current withdrawer.
    Unauthorized {
        role: AuthorityRole,
    },
}

impl fmt::Display for StakeRotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StakeRotationError::NotInitialized { phase } => {
                write!(f, "cannot rotate authority while account is {phase:?}")
            }
            StakeRotationError::ZeroNewAuthority => write!(f, "new authority is the zero key"),
            StakeRotationError::NewAuthorityIsStakeAccount => {
                write!(f, "stake account itself cannot be an authority")
            }
            StakeRotationError::WouldCollapseSeparation => {
                write!(f, "rotation would make staker and withdrawer the same key")
            }
            StakeRotationError::NoOp => write!(f, "new authority equals current authority"),
            StakeRotationError::Unauthorized { role } => {
                write!(f, "signer may not rotate the {role:?} authority")
            }
        }
    }
}

impl std::error::Error for StakeRotationError {}

/// Warnings from stake authority-rotation preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StakeRotationWarning {
    /// Staker rotated by the withdrawer (allowed; note the cold key
    /// was brought online for it).
    StakerRotatedByWithdrawer,
    /// New staker equals the lockup custodian.
    NewStakerIsLockupCustodian,
    /// New withdrawer equals the lockup custodian, so the lockup
    /// would no longer restrain withdrawals.
    NewWithdrawerIsLockupCustodian,
}

/// Preflight for [`StakeAccount::authorize`] without mutating:
/// mirrors its authorization asymmetry and separation rules, rejects
/// no-ops, and warns about lockup-custodian collisions the mutating
/// call does not check. A pass does not replace the real call.
pub fn validate_stake_authority_rotation(
    account: &StakeAccount,
    signer: &Pubkey,
    role: AuthorityRole,
    new_authority: Pubkey,
) -> Result<Vec<StakeRotationWarning>, StakeRotationError> {
    if account.phase_floor != Phase::Initialized {
        return Err(StakeRotationError::NotInitialized {
            phase: account.phase_floor,
        });
    }
    if new_authority == ZERO_PUBKEY {
        return Err(StakeRotationError::ZeroNewAuthority);
    }
    if new_authority == account.stake_pubkey {
        return Err(StakeRotationError::NewAuthorityIsStakeAccount);
    }
    let auth = account
        .authorized
        .expect("initialized account has authorities");
    let current = match role {
        AuthorityRole::Staker => auth.staker,
        AuthorityRole::Withdrawer => auth.withdrawer,
    };
    if new_authority == current {
        return Err(StakeRotationError::NoOp);
    }
    let other = match role {
        AuthorityRole::Staker => auth.withdrawer,
        AuthorityRole::Withdrawer => auth.staker,
    };
    if new_authority == other {
        return Err(StakeRotationError::WouldCollapseSeparation);
    }
    let mut warnings = Vec::new();
    match role {
        AuthorityRole::Staker => {
            if *signer == auth.withdrawer {
                warnings.push(StakeRotationWarning::StakerRotatedByWithdrawer);
            } else if *signer != auth.staker {
                return Err(StakeRotationError::Unauthorized { role });
            }
            if account.lockup.custodian == Some(new_authority) {
                warnings.push(StakeRotationWarning::NewStakerIsLockupCustodian);
            }
        }
        AuthorityRole::Withdrawer => {
            if *signer != auth.withdrawer {
                return Err(StakeRotationError::Unauthorized { role });
            }
            if account.lockup.custodian == Some(new_authority) {
                warnings.push(StakeRotationWarning::NewWithdrawerIsLockupCustodian);
            }
        }
    }
    Ok(warnings)
}
