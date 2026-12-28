//! Rent-exempt minimum, legacy rent-due, and Clock/Rent sysvar models.
//!
//! Standalone, std-only module. It deliberately does not depend on the
//! crate's `types`/`state` modules (account ids are plain `[u8; 32]`,
//! matching `types::AccountId`), so it can be verified on its own with
//! `rustc --test` before it is wired into `lib.rs` and `exec`.
//!
//! # Canonical parameters (verified 2026-12-16)
//!
//! * Account storage overhead is 128 bytes and the rent-exempt minimum
//!   (today a refundable storage deposit; ongoing rent collection is
//!   disabled) is `(128 + data_len) * lamports_per_byte`
//!   (Solana developer docs, "Rent (storage deposit)").
//! * Legacy parameters (pre-SIMD-0194): `lamports_per_byte_year = 3_480`,
//!   `exemption_threshold = 2.0`, `burn_percent = 50`
//!   (Agave `sdk/rent` v2.1.13). Minimum was
//!   `(128 + data_len) * 3_480 * 2.0`.
//! * SIMD-0194 folded the threshold into the rate: the field is renamed
//!   `lamports_per_byte`, the default doubled to `6_960`, and the
//!   threshold bytes now hold `1.0f64`. The minimum amount did not
//!   change (`solana-rent` 4.5.0 `DEFAULT_LAMPORTS_PER_BYTE`,
//!   `Rent::try_minimum_balance`).
//! * SIMD-0437 then lowers `lamports_per_byte` in five feature-gated
//!   steps: 6_960 -> 6_333 -> 5_080 -> 2_575 -> 1_322 -> 696. Which step
//!   is live is a cluster/feature-gate fact, not a constant: callers must
//!   read the rate from the Rent sysvar account (or RPC
//!   `getMinimumBalanceForRentExemption`) and pass it in. Nothing here
//!   hard-codes a "current mainnet rate".
//! * Maximum permitted account data length is 10 MiB; the SDK rejects
//!   larger `data_len` in `try_minimum_balance` even at a zero rate.
//!
//! # Sysvar layouts (little-endian, exact lengths)
//!
//! * Clock, `SysvarC1ock11111111111111111111111111111111`, 40 bytes:
//!   `slot: u64`, `epoch_start_timestamp: i64`, `epoch: u64`,
//!   `leader_schedule_epoch: u64`, `unix_timestamp: i64`
//!   (`solana-clock`).
//! * Rent, `SysvarRent111111111111111111111111111111111`, 17 bytes:
//!   `lamports_per_byte: u64`, `exemption_threshold: [u8; 8]` (the
//!   little-endian `f64` bit pattern, deprecated since SIMD-0194),
//!   `burn_percent: u8` (valid range 0..=100, default 50).
//! * Sysvar accounts are owned by
//!   `Sysvar1111111111111111111111111111111111111`.
//!
//! # Checked-math policy
//!
//! The SDK's `minimum_balance` panics on overflow and its legacy
//! `calculate_burn` multiplies unchecked. Here every operation returns
//! [`RentError`] instead: no panics, no wrapping, no saturation. The two
//! canonical thresholds (1.0 and 2.0) use exact integer arithmetic. Any
//! other finite, non-negative threshold mirrors the SDK's `f64`
//! fallback (`(base as f64 * threshold) as u64`, truncating) with
//! finiteness/range checks added; such thresholds only occur in exotic
//! genesis configurations (e.g. legacy `with_slots_per_epoch` scaling).

use std::fmt;

/// Fixed per-account metadata bytes charged in the rent calculation.
pub const ACCOUNT_STORAGE_OVERHEAD: u64 = 128;

/// Maximum permitted size of account data (10 MiB).
pub const MAX_PERMITTED_DATA_LENGTH: u64 = 10 * 1024 * 1024;

/// Default (post-SIMD-0194) rental rate in lamports per byte. This is the
/// SDK default and the pre-SIMD-0437 rate, not a claim about the live
/// cluster rate; read that from the Rent sysvar.
pub const DEFAULT_LAMPORTS_PER_BYTE: u64 = 6_960;

/// Legacy (pre-SIMD-0194) rental rate in lamports per byte-year:
/// `1_000_000_000 / 100 * 365 / (1024 * 1024) = 3_480`.
pub const LEGACY_LAMPORTS_PER_BYTE_YEAR: u64 = 3_480;

/// Default percentage of collected (legacy) rent that is burned.
pub const DEFAULT_BURN_PERCENT: u8 = 50;

/// SIMD-0437 step rates for `lamports_per_byte`, in activation order.
/// Step 0 is the pre-reduction rate. Activation is feature-gated per
/// cluster; this table only names the defined values.
pub const SIMD0437_LAMPORTS_PER_BYTE_STEPS: [u64; 6] = [6_960, 6_333, 5_080, 2_575, 1_322, 696];

/// `1.0f64.to_le_bytes()`: the SIMD-0194 exemption-threshold bytes.
pub const EXEMPTION_THRESHOLD_1_0_BYTES: [u8; 8] = [0, 0, 0, 0, 0, 0, 240, 63];

/// `2.0f64.to_le_bytes()`: the legacy exemption-threshold bytes.
pub const EXEMPTION_THRESHOLD_2_0_BYTES: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 64];

/// `rent_epoch` value marking an account exempt from rent collection
/// (legacy rent collector). Current `AccountState` has no `rent_epoch`
/// field; this is recorded for the integration step.
pub const RENT_EXEMPT_RENT_EPOCH: u64 = u64::MAX;

/// Base58 address of the Clock sysvar account.
pub const CLOCK_SYSVAR_ADDRESS: &str = "SysvarC1ock11111111111111111111111111111111";
/// Base58 address of the Rent sysvar account.
pub const RENT_SYSVAR_ADDRESS: &str = "SysvarRent111111111111111111111111111111111";
/// Base58 address of the sysvar owner account.
pub const SYSVAR_OWNER_ADDRESS: &str = "Sysvar1111111111111111111111111111111111111";

/// Clock sysvar account id (base58-decoded [`CLOCK_SYSVAR_ADDRESS`]).
pub const CLOCK_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155,
    75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
];

/// Rent sysvar account id (base58-decoded [`RENT_SYSVAR_ADDRESS`]).
pub const RENT_SYSVAR_ID: [u8; 32] = [
    6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161,
    253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
];

/// Owner id of sysvar accounts (base58-decoded [`SYSVAR_OWNER_ADDRESS`]).
pub const SYSVAR_OWNER_ID: [u8; 32] = [
    6, 167, 213, 23, 24, 117, 247, 41, 199, 61, 147, 64, 143, 33, 97, 32, 6, 126, 216, 140, 118,
    224, 140, 40, 127, 193, 148, 96, 0, 0, 0, 0,
];

/// Serialized length of the Clock sysvar account data.
pub const CLOCK_SYSVAR_LEN: usize = 40;
/// Serialized length of the Rent sysvar account data.
pub const RENT_SYSVAR_LEN: usize = 17;

/// Which of the modelled sysvars an account id names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SysvarKind {
    Clock,
    Rent,
}

/// Classify an account id as a modelled sysvar, if it is one.
pub fn classify_sysvar(id: &[u8; 32]) -> Option<SysvarKind> {
    if *id == CLOCK_SYSVAR_ID {
        Some(SysvarKind::Clock)
    } else if *id == RENT_SYSVAR_ID {
        Some(SysvarKind::Rent)
    } else {
        None
    }
}

/// Whether `(id, owner)` is one of the modelled sysvar accounts: a known
/// sysvar id owned by the sysvar owner. Id alone is not proof; a user
/// account cannot occupy a sysvar address in canonical state, but
/// synthetic state in this crate can, so both halves are checked.
pub fn is_sysvar_account(id: &[u8; 32], owner: &[u8; 32]) -> Option<SysvarKind> {
    if *owner != SYSVAR_OWNER_ID {
        return None;
    }
    classify_sysvar(id)
}

/// Why a rent/sysvar operation failed. Every failure is explicit; no
/// operation in this module panics, wraps, or saturates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RentError {
    /// `data_len` exceeds the 10 MiB maximum permitted account data.
    DataTooLarge { data_len: u64, max: u64 },
    /// A checked arithmetic operation overflowed `u64`.
    Overflow,
    /// Exemption-threshold bytes are not a finite, non-negative `f64`.
    InvalidThreshold { bytes: [u8; 8] },
    /// `burn_percent` outside the canonical valid range 0..=100.
    InvalidBurnPercent(u8),
    /// Serialized sysvar data has the wrong length.
    InvalidLength { expected: usize, got: usize },
    /// `years_elapsed` / `slots_per_year` is negative, NaN, or infinite.
    InvalidElapsed,
    /// Legacy rent-due was requested for non-legacy parameters. After
    /// SIMD-0194 the rate already folds in the threshold and ongoing
    /// collection is disabled, so a per-year due amount is not defined
    /// by the canonical model.
    NotLegacyParameters,
}

impl fmt::Display for RentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RentError::DataTooLarge { data_len, max } => {
                write!(f, "account data length {data_len} exceeds maximum {max}")
            }
            RentError::Overflow => write!(f, "rent arithmetic overflow"),
            RentError::InvalidThreshold { bytes } => {
                write!(f, "invalid exemption threshold bytes {bytes:?}")
            }
            RentError::InvalidBurnPercent(p) => {
                write!(f, "invalid burn percent {p}: valid range is 0..=100")
            }
            RentError::InvalidLength { expected, got } => {
                write!(
                    f,
                    "invalid sysvar data length: expected {expected}, got {got}"
                )
            }
            RentError::InvalidElapsed => {
                write!(f, "elapsed time must be finite and non-negative")
            }
            RentError::NotLegacyParameters => {
                write!(f, "rent due is only defined for legacy rent parameters")
            }
        }
    }
}

impl std::error::Error for RentError {}

/// The Clock sysvar: cluster time as of the current slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ClockSysvar {
    /// Current slot.
    pub slot: u64,
    /// Unix timestamp of the first slot in the current epoch.
    pub epoch_start_timestamp: i64,
    /// Current epoch.
    pub epoch: u64,
    /// Future epoch for which the leader schedule was most recently
    /// calculated.
    pub leader_schedule_epoch: u64,
    /// Approximate real-world Unix timestamp of the current slot.
    pub unix_timestamp: i64,
}

impl ClockSysvar {
    pub const ID: [u8; 32] = CLOCK_SYSVAR_ID;
    pub const LEN: usize = CLOCK_SYSVAR_LEN;

    /// Serialize to the exact 40-byte little-endian account layout.
    pub fn to_bytes(&self) -> [u8; CLOCK_SYSVAR_LEN] {
        let mut out = [0u8; CLOCK_SYSVAR_LEN];
        out[0..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..16].copy_from_slice(&self.epoch_start_timestamp.to_le_bytes());
        out[16..24].copy_from_slice(&self.epoch.to_le_bytes());
        out[24..32].copy_from_slice(&self.leader_schedule_epoch.to_le_bytes());
        out[32..40].copy_from_slice(&self.unix_timestamp.to_le_bytes());
        out
    }

    /// Parse the exact 40-byte layout. Any other length is rejected;
    /// trailing bytes are never silently ignored.
    pub fn from_bytes(data: &[u8]) -> Result<Self, RentError> {
        if data.len() != CLOCK_SYSVAR_LEN {
            return Err(RentError::InvalidLength {
                expected: CLOCK_SYSVAR_LEN,
                got: data.len(),
            });
        }
        let u64_at = |i: usize| u64::from_le_bytes(data[i..i + 8].try_into().expect("8 bytes"));
        let i64_at = |i: usize| i64::from_le_bytes(data[i..i + 8].try_into().expect("8 bytes"));
        Ok(Self {
            slot: u64_at(0),
            epoch_start_timestamp: i64_at(8),
            epoch: u64_at(16),
            leader_schedule_epoch: u64_at(24),
            unix_timestamp: i64_at(32),
        })
    }
}

/// Which rent-parameter era a [`RentSysvar`] value belongs to, decided
/// solely by its threshold bytes (the rate itself is cluster state).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RentEra {
    /// Threshold 2.0: `lamports_per_byte` is really lamports per
    /// byte-year (legacy field name), canonical rate 3_480.
    Legacy,
    /// Threshold 1.0: SIMD-0194 folded the threshold into the rate.
    Simd0194,
    /// Any other threshold bytes (exotic genesis only).
    Other,
}

/// The Rent sysvar: cluster rent parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RentSysvar {
    /// Rental rate in lamports per byte (per byte-year under legacy
    /// parameters; see [`RentEra`]).
    pub lamports_per_byte: u64,
    /// Deprecated exemption threshold as raw little-endian `f64` bytes,
    /// exactly as stored in the 17-byte account layout.
    pub exemption_threshold: [u8; 8],
    /// Percentage of collected legacy rent that is burned (0..=100).
    pub burn_percent: u8,
}

impl Default for RentSysvar {
    /// SDK default: 6_960 lamports/byte, threshold 1.0, burn 50%.
    fn default() -> Self {
        Self {
            lamports_per_byte: DEFAULT_LAMPORTS_PER_BYTE,
            exemption_threshold: EXEMPTION_THRESHOLD_1_0_BYTES,
            burn_percent: DEFAULT_BURN_PERCENT,
        }
    }
}

impl RentSysvar {
    pub const ID: [u8; 32] = RENT_SYSVAR_ID;
    pub const LEN: usize = RENT_SYSVAR_LEN;

    /// Legacy pre-SIMD-0194 parameters: 3_480 lamports/byte-year,
    /// threshold 2.0, burn 50%. Yields the same minimum as
    /// [`RentSysvar::default`] for every data length.
    pub fn legacy() -> Self {
        Self {
            lamports_per_byte: LEGACY_LAMPORTS_PER_BYTE_YEAR,
            exemption_threshold: EXEMPTION_THRESHOLD_2_0_BYTES,
            burn_percent: DEFAULT_BURN_PERCENT,
        }
    }

    /// Post-SIMD-0194 parameters at an explicit rate, e.g. a SIMD-0437
    /// step read from the cluster. Burn stays at the default 50%.
    pub fn with_lamports_per_byte(lamports_per_byte: u64) -> Self {
        Self {
            lamports_per_byte,
            ..Self::default()
        }
    }

    /// Zero-rate parameters (SDK `Rent::free`, for tests): every account
    /// is exempt at any balance, including zero.
    pub fn free() -> Self {
        Self::with_lamports_per_byte(0)
    }

    /// The threshold interpreted as the `f64` its bytes encode.
    pub fn threshold_f64(&self) -> f64 {
        f64::from_le_bytes(self.exemption_threshold)
    }

    /// Parameter era implied by the threshold bytes.
    pub fn era(&self) -> RentEra {
        if self.exemption_threshold == EXEMPTION_THRESHOLD_2_0_BYTES {
            RentEra::Legacy
        } else if self.exemption_threshold == EXEMPTION_THRESHOLD_1_0_BYTES {
            RentEra::Simd0194
        } else {
            RentEra::Other
        }
    }

    /// Validate canonical field ranges: burn percent within 0..=100 and
    /// a finite, non-negative threshold.
    pub fn validate(&self) -> Result<(), RentError> {
        if self.burn_percent > 100 {
            return Err(RentError::InvalidBurnPercent(self.burn_percent));
        }
        let t = self.threshold_f64();
        // Reject -0.0/subnormal/tiny thresholds; canonical
        // thresholds are 1.0 (SIMD-0194) or 2.0 (legacy), other
        // genesis values below 1.0 would zero the minimum.
        if !t.is_finite() || t < 1.0 {
            return Err(RentError::InvalidThreshold {
                bytes: self.exemption_threshold,
            });
        }
        Ok(())
    }

    /// Serialize to the exact 17-byte little-endian account layout.
    pub fn to_bytes(&self) -> [u8; RENT_SYSVAR_LEN] {
        let mut out = [0u8; RENT_SYSVAR_LEN];
        out[0..8].copy_from_slice(&self.lamports_per_byte.to_le_bytes());
        out[8..16].copy_from_slice(&self.exemption_threshold);
        out[16] = self.burn_percent;
        out
    }

    /// Parse the exact 17-byte layout and validate field ranges. Any
    /// other length is rejected.
    pub fn from_bytes(data: &[u8]) -> Result<Self, RentError> {
        if data.len() != RENT_SYSVAR_LEN {
            return Err(RentError::InvalidLength {
                expected: RENT_SYSVAR_LEN,
                got: data.len(),
            });
        }
        let rent = Self {
            lamports_per_byte: u64::from_le_bytes(data[0..8].try_into().expect("8 bytes")),
            exemption_threshold: data[8..16].try_into().expect("8 bytes"),
            burn_percent: data[16],
        };
        rent.validate()?;
        Ok(rent)
    }

    /// Rent-exempt minimum balance for `data_len` bytes of account data,
    /// with checked arithmetic.
    ///
    /// `(128 + data_len) * lamports_per_byte`, times the threshold for
    /// legacy/other parameters. Rejects `data_len` over 10 MiB (even at
    /// a zero rate, matching the SDK) and any overflow.
    pub fn try_minimum_balance(&self, data_len: usize) -> Result<u64, RentError> {
        self.validate()?;
        let data_len_u64 = u64::try_from(data_len).map_err(|_| RentError::Overflow)?;
        if data_len_u64 > MAX_PERMITTED_DATA_LENGTH {
            return Err(RentError::DataTooLarge {
                data_len: data_len_u64,
                max: MAX_PERMITTED_DATA_LENGTH,
            });
        }
        let effective_bytes = ACCOUNT_STORAGE_OVERHEAD
            .checked_add(data_len_u64)
            .ok_or(RentError::Overflow)?;
        let base = effective_bytes
            .checked_mul(self.lamports_per_byte)
            .ok_or(RentError::Overflow)?;
        match self.era() {
            RentEra::Simd0194 => Ok(base),
            RentEra::Legacy => base.checked_mul(2).ok_or(RentError::Overflow),
            RentEra::Other => {
                let t = self.threshold_f64();
                if !t.is_finite() || t < 0.0 {
                    return Err(RentError::InvalidThreshold {
                        bytes: self.exemption_threshold,
                    });
                }
                // Mirror the SDK f64 fallback (truncating cast), with
                // the range checked instead of saturating.
                let scaled = base as f64 * t;
                // U64::MAX as f64 == 2^64; compare exclusively.
                if !scaled.is_finite() || scaled >= 18_446_744_073_709_551_616.0 {
                    return Err(RentError::Overflow);
                }
                Ok(scaled as u64)
            }
        }
    }

    /// Whether `balance` makes an account of `data_len` bytes rent-exempt.
    pub fn is_exempt(&self, balance: u64, data_len: usize) -> Result<bool, RentError> {
        Ok(balance >= self.try_minimum_balance(data_len)?)
    }

    /// Lamports still needed to reach the rent-exempt minimum; zero when
    /// already exempt. Note a zero balance is not a live account on
    /// Solana (it is removed); the shortfall is still the full minimum.
    pub fn shortfall(&self, balance: u64, data_len: usize) -> Result<u64, RentError> {
        Ok(self.try_minimum_balance(data_len)?.saturating_sub(balance))
    }

    /// Modern deposit assessment (collection disabled): exempt, or below
    /// the minimum by a stated shortfall.
    pub fn assess(&self, balance: u64, data_len: usize) -> Result<RentAssessment, RentError> {
        let minimum = self.try_minimum_balance(data_len)?;
        if balance >= minimum {
            Ok(RentAssessment::Exempt { minimum })
        } else {
            Ok(RentAssessment::BelowMinimum {
                minimum,
                shortfall: minimum - balance,
            })
        }
    }

    /// Legacy rent due for a non-exempt account: one year of rent is
    /// `(128 + data_len) * lamports_per_byte_year`, prorated by
    /// `years_elapsed` and truncated to whole lamports (SDK
    /// `due_amount`). Only defined for legacy parameters; the result is
    /// not capped by the account balance (the legacy collector failed
    /// the account load when the balance could not cover it).
    pub fn legacy_due_amount(&self, data_len: usize, years_elapsed: f64) -> Result<u64, RentError> {
        self.validate()?;
        if self.era() != RentEra::Legacy {
            return Err(RentError::NotLegacyParameters);
        }
        check_years_elapsed(years_elapsed)?;
        let data_len_u64 = u64::try_from(data_len).map_err(|_| RentError::Overflow)?;
        if data_len_u64 > MAX_PERMITTED_DATA_LENGTH {
            return Err(RentError::DataTooLarge {
                data_len: data_len_u64,
                max: MAX_PERMITTED_DATA_LENGTH,
            });
        }
        let per_year = ACCOUNT_STORAGE_OVERHEAD
            .checked_add(data_len_u64)
            .and_then(|bytes| bytes.checked_mul(self.lamports_per_byte))
            .ok_or(RentError::Overflow)?;
        let due = per_year as f64 * years_elapsed;
        if !due.is_finite() || due >= 18_446_744_073_709_551_616.0 {
            return Err(RentError::Overflow);
        }
        Ok(due as u64)
    }

    /// Legacy rent due with the exemption check first (SDK `due`):
    /// exempt accounts owe nothing regardless of elapsed time.
    pub fn legacy_due(
        &self,
        balance: u64,
        data_len: usize,
        years_elapsed: f64,
    ) -> Result<RentDue, RentError> {
        // Invalid elapsed is an error even when exempt.
        check_years_elapsed(years_elapsed)?;
        if self.era() != RentEra::Legacy {
            return Err(RentError::NotLegacyParameters);
        }
        if self.is_exempt(balance, data_len)? {
            Ok(RentDue::Exempt)
        } else {
            Ok(RentDue::Paying(
                self.legacy_due_amount(data_len, years_elapsed)?,
            ))
        }
    }

    /// Split collected legacy rent into `(burned, distributed)`:
    /// `burned = floor(collected * burn_percent / 100)`, the remainder
    /// distributed to validators. Checked via `u128`, so even
    /// `u64::MAX` collected cannot overflow.
    pub fn calculate_burn(&self, rent_collected: u64) -> Result<(u64, u64), RentError> {
        if self.burn_percent > 100 {
            return Err(RentError::InvalidBurnPercent(self.burn_percent));
        }
        let burned = (u128::from(rent_collected) * u128::from(self.burn_percent) / 100) as u64;
        Ok((burned, rent_collected - burned))
    }
}

/// Rent-exempt minimum at an explicit post-SIMD-0194 rate, without
/// constructing a [`RentSysvar`]: `(128 + data_len) * lamports_per_byte`,
/// checked, with the 10 MiB data cap enforced.
pub fn rent_exempt_minimum(lamports_per_byte: u64, data_len: usize) -> Result<u64, RentError> {
    RentSysvar::with_lamports_per_byte(lamports_per_byte).try_minimum_balance(data_len)
}

/// Modern rent assessment for one account (see [`RentSysvar::assess`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RentAssessment {
    Exempt { minimum: u64 },
    BelowMinimum { minimum: u64, shortfall: u64 },
}

impl RentAssessment {
    pub fn is_exempt(&self) -> bool {
        matches!(self, RentAssessment::Exempt { .. })
    }

    pub fn minimum(&self) -> u64 {
        match self {
            RentAssessment::Exempt { minimum } => *minimum,
            RentAssessment::BelowMinimum { minimum, .. } => *minimum,
        }
    }
}

/// Legacy rent-due result (SDK `RentDue`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RentDue {
    /// Balance meets the rent-exempt minimum; nothing is owed.
    Exempt,
    /// Lamports owed. May be zero when the elapsed time prorates below
    /// one lamport; the legacy collector made no change in that case.
    Paying(u64),
}

impl RentDue {
    pub fn lamports(&self) -> u64 {
        match self {
            RentDue::Exempt => 0,
            RentDue::Paying(x) => *x,
        }
    }

    pub fn is_exempt(&self) -> bool {
        matches!(self, RentDue::Exempt)
    }
}

fn check_years_elapsed(years_elapsed: f64) -> Result<(), RentError> {
    if !years_elapsed.is_finite() || years_elapsed < 0.0 {
        return Err(RentError::InvalidElapsed);
    }
    Ok(())
}

/// Legacy collector elapsed-time conversion: `slots_elapsed /
/// slots_per_year`, with a zero `slots_per_year` yielding zero years
/// (mirroring the collector). `slots_elapsed` is the caller's sum of
/// slots over the epochs from the account's `rent_epoch` through the
/// current epoch; that sum needs the epoch schedule (warmup epochs have
/// fewer slots), which this module does not model.
pub fn legacy_years_elapsed(slots_elapsed: u64, slots_per_year: f64) -> Result<f64, RentError> {
    if !slots_per_year.is_finite() || slots_per_year < 0.0 || slots_per_year.is_sign_negative() {
        return Err(RentError::InvalidElapsed);
    }
    if slots_per_year == 0.0 {
        return Ok(0.0);
    }
    let years = slots_elapsed as f64 / slots_per_year;
    if !years.is_finite() {
        return Err(RentError::InvalidElapsed);
    }
    Ok(years)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_minimums_at_default_rate() {
        let rent = RentSysvar::default();
        // (128 + data_len) * 6_960.
        assert_eq!(rent.try_minimum_balance(0), Ok(890_880));
        assert_eq!(rent.try_minimum_balance(82), Ok(1_461_600)); // mint
        assert_eq!(rent.try_minimum_balance(165), Ok(2_039_280)); // token acct
        assert_eq!(rent.try_minimum_balance(200), Ok(2_282_880)); // stake acct
        assert_eq!(rent.try_minimum_balance(1_500), Ok(11_330_880));
        assert_eq!(
            rent.try_minimum_balance(MAX_PERMITTED_DATA_LENGTH as usize),
            Ok((128 + MAX_PERMITTED_DATA_LENGTH) * 6_960)
        );
    }

    #[test]
    fn legacy_and_default_minimums_agree() {
        let legacy = RentSysvar::legacy();
        let default = RentSysvar::default();
        for data_len in [0usize, 1, 82, 165, 1_024, 10_000, 1_048_576] {
            assert_eq!(
                legacy.try_minimum_balance(data_len),
                default.try_minimum_balance(data_len),
                "data_len {data_len}"
            );
        }
        // Legacy formula spelled out: (128 + 165) * 3_480 * 2.
        assert_eq!(legacy.try_minimum_balance(165), Ok(293 * 3_480 * 2));
        assert_eq!(legacy.era(), RentEra::Legacy);
        assert_eq!(default.era(), RentEra::Simd0194);
        assert_eq!(legacy.threshold_f64(), 2.0);
        assert_eq!(default.threshold_f64(), 1.0);
    }

    #[test]
    fn simd0437_step_minimums_for_token_account() {
        // 293 effective bytes at each defined step rate.
        let expected = [
            2_039_280u64,
            1_855_569,
            1_488_440,
            754_475,
            387_346,
            203_928,
        ];
        for (rate, want) in SIMD0437_LAMPORTS_PER_BYTE_STEPS.iter().zip(expected) {
            assert_eq!(rent_exempt_minimum(*rate, 165), Ok(want), "rate {rate}");
        }
        // Steps strictly decrease; empty-account minimum at step 3.
        assert!(
            SIMD0437_LAMPORTS_PER_BYTE_STEPS
                .windows(2)
                .all(|w| w[0] > w[1])
        );
        assert_eq!(rent_exempt_minimum(2_575, 0), Ok(329_600));
        assert_eq!(rent_exempt_minimum(5_080, 0), Ok(650_240));
    }

    #[test]
    fn minimum_balance_checked_edges() {
        let rent = RentSysvar::default();
        // One byte over the 10 MiB cap is rejected, even when free.
        let too_big = MAX_PERMITTED_DATA_LENGTH as usize + 1;
        assert_eq!(
            rent.try_minimum_balance(too_big),
            Err(RentError::DataTooLarge {
                data_len: MAX_PERMITTED_DATA_LENGTH + 1,
                max: MAX_PERMITTED_DATA_LENGTH,
            })
        );
        assert_eq!(
            RentSysvar::free().try_minimum_balance(too_big),
            Err(RentError::DataTooLarge {
                data_len: MAX_PERMITTED_DATA_LENGTH + 1,
                max: MAX_PERMITTED_DATA_LENGTH,
            })
        );
        // Overflow is an error, never a wrap or panic.
        assert_eq!(rent_exempt_minimum(u64::MAX, 0), Err(RentError::Overflow));
        assert_eq!(
            rent_exempt_minimum(u64::MAX / 128 + 1, 0),
            Err(RentError::Overflow)
        );
        // Largest rate that still fits at data_len 0.
        let max_rate = u64::MAX / 128;
        assert_eq!(rent_exempt_minimum(max_rate, 0), Ok(max_rate * 128));
        // Legacy doubling overflow.
        let legacy_huge = RentSysvar {
            lamports_per_byte: u64::MAX / 256 + 1,
            ..RentSysvar::legacy()
        };
        assert_eq!(legacy_huge.try_minimum_balance(0), Err(RentError::Overflow));
        // Zero rate: minimum zero, exempt even at zero balance.
        let free = RentSysvar::free();
        assert_eq!(free.try_minimum_balance(165), Ok(0));
        assert_eq!(free.is_exempt(0, 165), Ok(true));
    }

    #[test]
    fn other_threshold_mirrors_sdk_float_fallback() {
        let rent = RentSysvar {
            lamports_per_byte: 1_000,
            exemption_threshold: 2.2f64.to_le_bytes(),
            burn_percent: 50,
        };
        assert_eq!(rent.era(), RentEra::Other);
        // (128 + 0) * 1_000 * 2.2 = 281_600.
        assert_eq!(rent.try_minimum_balance(0), Ok(281_600));
        // Truncation, not rounding: 128 * 1 * 1.5 = 192 exactly;
        // 129 * 1 * 1.5 = 193.5 -> 193.
        let trunc = RentSysvar {
            lamports_per_byte: 1,
            exemption_threshold: 1.5f64.to_le_bytes(),
            burn_percent: 50,
        };
        assert_eq!(trunc.try_minimum_balance(1), Ok(193));
        // Invalid thresholds are rejected.
        for bad in [f64::NAN, f64::INFINITY, -1.0] {
            let rent = RentSysvar {
                exemption_threshold: bad.to_le_bytes(),
                ..RentSysvar::default()
            };
            assert!(matches!(
                rent.try_minimum_balance(0),
                Err(RentError::InvalidThreshold { .. })
            ));
            assert!(rent.validate().is_err());
        }
    }

    #[test]
    fn exempt_shortfall_and_assessment() {
        let rent = RentSysvar::default();
        assert_eq!(rent.is_exempt(2_039_280, 165), Ok(true));
        assert_eq!(rent.is_exempt(2_039_279, 165), Ok(false));
        assert_eq!(rent.shortfall(2_039_280, 165), Ok(0));
        assert_eq!(rent.shortfall(2_000_000, 165), Ok(39_280));
        assert_eq!(rent.shortfall(0, 0), Ok(890_880));
        assert_eq!(
            rent.assess(1_000_000, 165),
            Ok(RentAssessment::BelowMinimum {
                minimum: 2_039_280,
                shortfall: 1_039_280,
            })
        );
        let ok = rent.assess(u64::MAX, 165).expect("assesses");
        assert!(ok.is_exempt());
        assert_eq!(ok.minimum(), 2_039_280);
    }

    #[test]
    fn legacy_rent_due_model() {
        let rent = RentSysvar::legacy();
        // One year for a token account: 293 * 3_480 = 1_019_640.
        assert_eq!(rent.legacy_due_amount(165, 1.0), Ok(1_019_640));
        assert_eq!(rent.legacy_due_amount(165, 0.5), Ok(509_820));
        assert_eq!(rent.legacy_due_amount(165, 0.0), Ok(0));
        // Prorates below one lamport truncate to Paying(0).
        assert_eq!(rent.legacy_due(0, 165, 1e-9), Ok(RentDue::Paying(0)));
        // Exempt balance owes nothing however much time elapsed.
        assert_eq!(rent.legacy_due(2_039_280, 165, 100.0), Ok(RentDue::Exempt));
        assert_eq!(
            rent.legacy_due(2_039_279, 165, 1.0),
            Ok(RentDue::Paying(1_019_640))
        );
        assert_eq!(RentDue::Exempt.lamports(), 0);
        assert!(RentDue::Exempt.is_exempt());
        assert_eq!(RentDue::Paying(7).lamports(), 7);
        assert!(!RentDue::Paying(7).is_exempt());
        // Due is not capped by balance.
        assert_eq!(
            rent.legacy_due(10, 165, 2.0),
            Ok(RentDue::Paying(2_039_280))
        );
        // Invalid elapsed values.
        for bad in [f64::NAN, f64::INFINITY, -0.5] {
            assert_eq!(
                rent.legacy_due_amount(165, bad),
                Err(RentError::InvalidElapsed)
            );
        }
        // Non-legacy parameters have no per-year due amount.
        assert_eq!(
            RentSysvar::default().legacy_due(0, 165, 1.0),
            Err(RentError::NotLegacyParameters)
        );
        // Overflow in per-year base.
        let huge = RentSysvar {
            lamports_per_byte: u64::MAX,
            ..RentSysvar::legacy()
        };
        assert_eq!(huge.legacy_due_amount(0, 1.0), Err(RentError::Overflow));
    }

    #[test]
    fn legacy_years_elapsed_conversion() {
        assert_eq!(legacy_years_elapsed(0, 1_000.0), Ok(0.0));
        assert_eq!(legacy_years_elapsed(500, 1_000.0), Ok(0.5));
        // Zero slots-per-year yields zero, mirroring the collector.
        assert_eq!(legacy_years_elapsed(123, 0.0), Ok(0.0));
        assert_eq!(
            legacy_years_elapsed(1, -1.0),
            Err(RentError::InvalidElapsed)
        );
        assert_eq!(
            legacy_years_elapsed(1, f64::NAN),
            Err(RentError::InvalidElapsed)
        );
    }

    #[test]
    fn burn_split_checked() {
        let rent = RentSysvar::default(); // 50%
        assert_eq!(rent.calculate_burn(0), Ok((0, 0)));
        assert_eq!(rent.calculate_burn(100), Ok((50, 50)));
        // Floor: 101 * 50 / 100 = 50 burned, 51 distributed.
        assert_eq!(rent.calculate_burn(101), Ok((50, 51)));
        let (burned, distributed) = rent.calculate_burn(u64::MAX).expect("no overflow");
        assert_eq!(burned + distributed, u64::MAX);
        assert_eq!(burned, u64::MAX / 2);
        let all = RentSysvar {
            burn_percent: 100,
            ..RentSysvar::default()
        };
        assert_eq!(all.calculate_burn(999), Ok((999, 0)));
        let none = RentSysvar {
            burn_percent: 0,
            ..RentSysvar::default()
        };
        assert_eq!(none.calculate_burn(999), Ok((0, 999)));
        let invalid = RentSysvar {
            burn_percent: 101,
            ..RentSysvar::default()
        };
        assert_eq!(
            invalid.calculate_burn(100),
            Err(RentError::InvalidBurnPercent(101))
        );
        assert_eq!(invalid.validate(), Err(RentError::InvalidBurnPercent(101)));
    }

    #[test]
    fn clock_serialization_golden_and_roundtrip() {
        let clock = ClockSysvar {
            slot: 1,
            epoch_start_timestamp: -2,
            epoch: 3,
            leader_schedule_epoch: 4,
            unix_timestamp: 5,
        };
        let bytes = clock.to_bytes();
        assert_eq!(bytes.len(), 40);
        assert_eq!(&bytes[0..8], &1u64.to_le_bytes());
        assert_eq!(&bytes[8..16], &(-2i64).to_le_bytes());
        assert_eq!(&bytes[16..24], &3u64.to_le_bytes());
        assert_eq!(&bytes[24..32], &4u64.to_le_bytes());
        assert_eq!(&bytes[32..40], &5i64.to_le_bytes());
        assert_eq!(ClockSysvar::from_bytes(&bytes), Ok(clock));

        let extremes = ClockSysvar {
            slot: u64::MAX,
            epoch_start_timestamp: i64::MIN,
            epoch: u64::MAX - 1,
            leader_schedule_epoch: 0,
            unix_timestamp: i64::MAX,
        };
        assert_eq!(ClockSysvar::from_bytes(&extremes.to_bytes()), Ok(extremes));
        assert_eq!(
            ClockSysvar::from_bytes(&[0u8; 40]),
            Ok(ClockSysvar::default())
        );
        // Exact length only.
        assert_eq!(
            ClockSysvar::from_bytes(&bytes[..39]),
            Err(RentError::InvalidLength {
                expected: 40,
                got: 39
            })
        );
        let mut long = bytes.to_vec();
        long.push(0);
        assert_eq!(
            ClockSysvar::from_bytes(&long),
            Err(RentError::InvalidLength {
                expected: 40,
                got: 41
            })
        );
    }

    #[test]
    fn rent_serialization_golden_and_roundtrip() {
        let rent = RentSysvar::default();
        let bytes = rent.to_bytes();
        assert_eq!(bytes.len(), 17);
        // 6_960 = 0x1B30 little-endian, threshold 1.0 bytes, burn 50.
        assert_eq!(
            bytes,
            [0x30, 0x1B, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 240, 63, 50]
        );
        assert_eq!(RentSysvar::from_bytes(&bytes), Ok(rent));

        let legacy = RentSysvar::legacy();
        let legacy_bytes = legacy.to_bytes();
        // 3_480 = 0x0D98, threshold 2.0 bytes.
        assert_eq!(&legacy_bytes[0..8], &[0x98, 0x0D, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&legacy_bytes[8..16], &EXEMPTION_THRESHOLD_2_0_BYTES);
        assert_eq!(RentSysvar::from_bytes(&legacy_bytes), Ok(legacy));

        // A SIMD-0437 step rate round-trips and prices from the bytes.
        let step3 = RentSysvar::with_lamports_per_byte(2_575);
        let parsed = RentSysvar::from_bytes(&step3.to_bytes()).expect("parses");
        assert_eq!(parsed.try_minimum_balance(165), Ok(754_475));

        // Exact length only; invalid burn rejected on parse.
        assert_eq!(
            RentSysvar::from_bytes(&bytes[..16]),
            Err(RentError::InvalidLength {
                expected: 17,
                got: 16
            })
        );
        let mut bad_burn = bytes;
        bad_burn[16] = 200;
        assert_eq!(
            RentSysvar::from_bytes(&bad_burn),
            Err(RentError::InvalidBurnPercent(200))
        );
        let mut bad_threshold = bytes;
        bad_threshold[8..16].copy_from_slice(&f64::NAN.to_le_bytes());
        assert!(matches!(
            RentSysvar::from_bytes(&bad_threshold),
            Err(RentError::InvalidThreshold { .. })
        ));
    }

    #[test]
    fn sysvar_ids_and_classification() {
        assert_eq!(ClockSysvar::ID, CLOCK_SYSVAR_ID);
        assert_eq!(RentSysvar::ID, RENT_SYSVAR_ID);
        assert_ne!(CLOCK_SYSVAR_ID, RENT_SYSVAR_ID);
        assert_ne!(CLOCK_SYSVAR_ID, SYSVAR_OWNER_ID);
        // Canonical sysvar ids end in zero padding bytes.
        assert_eq!(&CLOCK_SYSVAR_ID[28..], &[0, 0, 0, 0]);
        assert_eq!(&RENT_SYSVAR_ID[28..], &[0, 0, 0, 0]);
        assert_eq!(classify_sysvar(&CLOCK_SYSVAR_ID), Some(SysvarKind::Clock));
        assert_eq!(classify_sysvar(&RENT_SYSVAR_ID), Some(SysvarKind::Rent));
        assert_eq!(classify_sysvar(&SYSVAR_OWNER_ID), None);
        assert_eq!(classify_sysvar(&[0u8; 32]), None);
        // Owner must also match.
        assert_eq!(
            is_sysvar_account(&CLOCK_SYSVAR_ID, &SYSVAR_OWNER_ID),
            Some(SysvarKind::Clock)
        );
        assert_eq!(is_sysvar_account(&CLOCK_SYSVAR_ID, &[0u8; 32]), None);
        assert_eq!(CLOCK_SYSVAR_ADDRESS.len(), 43);
        assert_eq!(RENT_SYSVAR_ADDRESS.len(), 43);
        assert_eq!(SYSVAR_OWNER_ADDRESS.len(), 43);
    }

    #[test]
    fn error_display_is_descriptive() {
        let cases = [
            (
                RentError::DataTooLarge {
                    data_len: 10,
                    max: 5,
                },
                "account data length 10 exceeds maximum 5",
            ),
            (RentError::Overflow, "rent arithmetic overflow"),
            (
                RentError::InvalidBurnPercent(101),
                "invalid burn percent 101: valid range is 0..=100",
            ),
            (
                RentError::InvalidLength {
                    expected: 40,
                    got: 3,
                },
                "invalid sysvar data length: expected 40, got 3",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
        let boxed: Box<dyn std::error::Error> = Box::new(RentError::Overflow);
        assert_eq!(boxed.to_string(), "rent arithmetic overflow");
    }
}
