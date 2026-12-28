//! sBPF real-program execution harness (devnet ELF, local execution only).
//!
//! In simple words: take a real Solana program's ELF bytes (for example
//! fetched read-only from devnet with `getAccountInfo`), check the ELF,
//! build the exact input buffer a Solana runtime would hand the program
//! (accounts + instruction data + program id), run it on Hypercore's
//! sBPF interpreter subset (`shc_core::sbpf`), and report exactly what
//! happened: success, guest error, load rejection, compute used, logs,
//! syscalls seen, and any account changes. Example: the Memo program
//! with one signer account and memo bytes as instruction data should
//! log the memo and exit 0 — if our interpreter subset cannot run it,
//! the report names the exact blocker instead of claiming success.
//!
//! What this is not: no keys, no funds, no transaction is sent, nothing
//! joins devnet, and a local success is NOT mainnet/devnet equivalence.
//! Known model divergences inherited from `shc_core::sbpf` and this
//! harness, stated up front:
//! - The interpreter maps the serialized input region writable
//!   (`Config::writable_input`), as canonical Solana does, and
//!   account writeback is diffed with privilege/key/flag/conservation
//!   checks.
//! - Compute metering is the interpreter's model cost (1 per slot plus
//!   per-syscall model costs), NOT canonical Solana compute units. The
//!   budget cap mirrors canonical limits (default 200,000, max
//!   1,400,000 per instruction) but consumption numbers are not CU.
//! - Only the `BuiltinSyscalls` subset exists; CPI is denied by the
//!   default policy and every other syscall hash is an honest
//!   `UnknownSyscall`, never fake success.
//! - The interpreter rejects unsupported opcodes anywhere in the entry
//!   text segment, including dead code; canonical verification differs.
//! - Input serialization follows the canonical copied-input layout
//!   (duplicate markers, 10,240-byte realloc reserve, rent epoch
//!   `u64::MAX`); direct-mapping layouts are not modelled.
//!
//! This module is wired into `lib.rs` as `pub mod sbpf_devnet;`.

use std::collections::BTreeMap;
use std::fmt;

use shc_core::hash::{sha256, to_hex};
use shc_core::rent_sysvar::RentSysvar;
use shc_core::sbpf::{
    BuiltinSyscalls, ClockSysvar, Config, ElfInfo, EpochRewardsSysvar, EpochScheduleSysvar,
    INPUT_BASE, Instruction, LogEntry, MAX_INPUT_LEN, Memory, Program, SYSCALL_ABORT,
    SYSCALL_SOL_ALLOC_FREE, SYSCALL_SOL_CREATE_PROGRAM_ADDRESS, SYSCALL_SOL_CURVE_VALIDATE_POINT,
    SYSCALL_SOL_GET_CLOCK_SYSVAR, SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR,
    SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR, SYSCALL_SOL_GET_LAST_RESTART_SLOT,
    SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION, SYSCALL_SOL_GET_RENT_SYSVAR,
    SYSCALL_SOL_GET_RETURN_DATA, SYSCALL_SOL_GET_STACK_HEIGHT, SYSCALL_SOL_GET_SYSVAR,
    SYSCALL_SOL_INVOKE_SIGNED_C, SYSCALL_SOL_INVOKE_SIGNED_RUST, SYSCALL_SOL_LOG,
    SYSCALL_SOL_LOG_64, SYSCALL_SOL_LOG_DATA, SYSCALL_SOL_LOG_PUBKEY, SYSCALL_SOL_MEMCMP,
    SYSCALL_SOL_MEMCPY, SYSCALL_SOL_MEMMOVE, SYSCALL_SOL_MEMSET, SYSCALL_SOL_PANIC,
    SYSCALL_SOL_REMAINING_COMPUTE_UNITS, SYSCALL_SOL_SET_RETURN_DATA, SYSCALL_SOL_SHA256,
    SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS, SbpfError, SyscallHandler, validate_elf,
};

/// Canonical realloc reserve appended after each account's data.
pub const MAX_PERMITTED_DATA_INCREASE: usize = 10_240;
/// Harness cap on accounts per invocation (canonical tx account-lock cap).
pub const MAX_HARNESS_ACCOUNTS: usize = 64;
/// Harness cap on instruction data (canonical CPI data cap).
pub const MAX_INSTRUCTION_DATA: usize = 10_240;
/// Canonical default compute budget per instruction.
pub const DEFAULT_COMPUTE_LIMIT: u64 = 200_000;
/// Canonical maximum compute budget per instruction.
pub const MAX_COMPUTE_LIMIT: u64 = 1_400_000;
/// Duplicate marker for a non-duplicate account record.
pub const NON_DUP_MARKER: u8 = 0xff;
/// Serialized account header size before account data:
/// marker/flags/padding (8) + key (32) + owner (32) + lamports (8) +
/// data length (8).
pub const ACCOUNT_HEADER_LEN: usize = 88;
/// Canonical maximum account data length (10 MiB).
pub const MAX_ACCOUNT_DATA_LEN: usize = 10 * 1024 * 1024;

/// One synthetic account handed to the program. Synthetic means the
/// caller invents it; nothing here is fetched account state unless the
/// caller fetched it themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessAccount {
    pub key: [u8; 32],
    pub owner: [u8; 32],
    pub lamports: u64,
    pub data: Vec<u8>,
    pub is_signer: bool,
    pub is_writable: bool,
    pub executable: bool,
}

impl HarnessAccount {
    /// A plain writable, non-signer account owned by `owner`.
    pub fn new(key: [u8; 32], owner: [u8; 32], lamports: u64, data: Vec<u8>) -> Self {
        HarnessAccount {
            key,
            owner,
            lamports,
            data,
            is_signer: false,
            is_writable: true,
            executable: false,
        }
    }
}

/// Why harness input construction or parsing failed. Distinct from
/// `SbpfError`: these are harness-side rejections before/without guest
/// execution, and are reported as such, never as guest failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessError {
    TooManyAccounts {
        count: usize,
        max: usize,
    },
    InstructionDataTooLarge {
        len: usize,
        max: usize,
    },
    /// Serialized input would exceed the interpreter input cap.
    InputTooLarge {
        len: usize,
        max: usize,
    },
    /// Same key repeated with different owner/lamports/data/executable.
    /// (Signer/writable differences are merged by union, as canonical
    /// privilege merging does; state differences are not mergeable.)
    ConflictingDuplicate {
        key: [u8; 32],
    },
    BadComputeLimit {
        limit: u64,
    },
    AccountDataTooLarge {
        len: usize,
        max: usize,
    },
    /// Output buffer does not parse as the layout we serialized.
    MalformedOutput(&'static str),
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HarnessError {}

/// Serialize accounts + instruction data + program id into the canonical
/// copied-input layout (all little-endian):
/// `u64 num_accounts`, then per account either a duplicate record
/// (`u8 first_index` + 7 padding bytes) or a full record
/// (`0xff, is_signer, is_writable, executable, 4 padding, key, owner,
/// lamports, data_len, data, 10240 reserve, align-to-8 padding,
/// rent_epoch = u64::MAX`), then `u64 instruction_data_len`,
/// instruction data, and the 32-byte program id.
///
/// Duplicate keys: signer/writable are unioned into the first record
/// (canonical privilege merging); conflicting state is rejected.
pub fn serialize_input(
    program_id: &[u8; 32],
    accounts: &[HarnessAccount],
    instruction_data: &[u8],
) -> Result<Vec<u8>, HarnessError> {
    if accounts.len() > MAX_HARNESS_ACCOUNTS {
        return Err(HarnessError::TooManyAccounts {
            count: accounts.len(),
            max: MAX_HARNESS_ACCOUNTS,
        });
    }
    for acct in accounts {
        if acct.data.len() > MAX_ACCOUNT_DATA_LEN {
            return Err(HarnessError::AccountDataTooLarge {
                len: acct.data.len(),
                max: MAX_ACCOUNT_DATA_LEN,
            });
        }
    }
    if instruction_data.len() > MAX_INSTRUCTION_DATA {
        return Err(HarnessError::InstructionDataTooLarge {
            len: instruction_data.len(),
            max: MAX_INSTRUCTION_DATA,
        });
    }
    // First-occurrence index and merged privileges per key.
    let mut first: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut merged: Vec<(bool, bool)> = Vec::with_capacity(accounts.len());
    for (i, acct) in accounts.iter().enumerate() {
        match first.get(&acct.key) {
            None => {
                first.insert(acct.key, i);
                merged.push((acct.is_signer, acct.is_writable));
            }
            Some(&j) => {
                let orig = &accounts[j];
                if orig.owner != acct.owner
                    || orig.lamports != acct.lamports
                    || orig.data != acct.data
                    || orig.executable != acct.executable
                {
                    return Err(HarnessError::ConflictingDuplicate { key: acct.key });
                }
                merged[j].0 |= acct.is_signer;
                merged[j].1 |= acct.is_writable;
                merged.push((acct.is_signer, acct.is_writable));
            }
        }
    }
    // Exact size first, so an oversized input is rejected before alloc.
    // Alignment is buffer-relative, so compute the body (everything
    // before instruction data) first, then add the tail.
    let mut total: usize = 8; // num_accounts
    let overflow = || HarnessError::InputTooLarge {
        len: usize::MAX,
        max: MAX_INPUT_LEN,
    };
    for (i, acct) in accounts.iter().enumerate() {
        if first[&acct.key] != i {
            total = total.checked_add(8).ok_or_else(overflow)?;
        } else {
            let record = ACCOUNT_HEADER_LEN
                .checked_add(acct.data.len())
                .and_then(|r| r.checked_add(MAX_PERMITTED_DATA_INCREASE))
                .ok_or_else(overflow)?;
            total = total
                .checked_add(record)
                .and_then(|t| t.checked_add(7))
                .map(|t| t / 8 * 8)
                .and_then(|t| t.checked_add(8))
                .ok_or_else(overflow)?;
        }
    }
    total = total
        .checked_add(8 + instruction_data.len() + 32)
        .ok_or_else(overflow)?;
    if total > MAX_INPUT_LEN {
        return Err(HarnessError::InputTooLarge {
            len: total,
            max: MAX_INPUT_LEN,
        });
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(accounts.len() as u64).to_le_bytes());
    for (i, acct) in accounts.iter().enumerate() {
        let j = first[&acct.key];
        if j != i {
            out.push(j as u8);
            out.extend_from_slice(&[0u8; 7]);
            continue;
        }
        let (is_signer, is_writable) = merged[i];
        out.push(NON_DUP_MARKER);
        out.push(is_signer as u8);
        out.push(is_writable as u8);
        out.push(acct.executable as u8);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&acct.key);
        out.extend_from_slice(&acct.owner);
        out.extend_from_slice(&acct.lamports.to_le_bytes());
        out.extend_from_slice(&(acct.data.len() as u64).to_le_bytes());
        out.extend_from_slice(&acct.data);
        out.resize(out.len() + MAX_PERMITTED_DATA_INCREASE, 0);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&u64::MAX.to_le_bytes()); // rent epoch
    }
    out.extend_from_slice(&(instruction_data.len() as u64).to_le_bytes());
    out.extend_from_slice(instruction_data);
    out.extend_from_slice(program_id);
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

/// One account record parsed back out of a serialized input buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAccount {
    pub key: [u8; 32],
    pub owner: [u8; 32],
    pub lamports: u64,
    pub data: Vec<u8>,
    pub is_signer: bool,
    pub is_writable: bool,
    pub executable: bool,
    /// `Some(first_index)` when this slot was a duplicate record.
    pub duplicate_of: Option<usize>,
    /// Rent epoch field as parsed (canonical serialized value is
    /// `u64::MAX`); guest writes here are diff violations.
    pub rent_epoch: u64,
    /// Any padding/reserve/alignment byte was nonzero.
    pub reserved_nonzero: bool,
}

/// Parse a buffer in the layout `serialize_input` produces. Used to
/// read account state back after execution (writeback diffing) and to
/// round-trip-test the serializer. Strict: boolean bytes must be 0/1,
/// lengths must fit, duplicate indexes must point backwards.
pub type ParsedInput = (Vec<ParsedAccount>, Vec<u8>, [u8; 32]);

pub fn parse_input(bytes: &[u8]) -> Result<ParsedInput, HarnessError> {
    parse_input_inner(bytes, None)
}

/// Parse a post-execution buffer against the *original* serialized
/// layout: the realloc reserve is fixed after the
/// original data, so a guest that grew/shrank `data_len` within
/// the reserve must be read from the fixed region — parsing
/// against the new length misaligns every following record.
/// `original` is the account list that was serialized.
pub fn parse_input_for_accounts(
    bytes: &[u8],
    original: &[HarnessAccount],
) -> Result<ParsedInput, HarnessError> {
    let mut first: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    // Layout records duplicate-of index so guest marker
    // rewrites are detected instead of hiding an account.
    let mut layout: Vec<Result<usize, usize>> = Vec::with_capacity(original.len());
    for (i, acct) in original.iter().enumerate() {
        if let Some(first_index) = first.get(&acct.key) {
            layout.push(Err(*first_index));
        } else {
            first.insert(acct.key, i);
            layout.push(Ok(acct.data.len()));
        }
    }
    parse_input_inner(bytes, Some(&layout))
}

fn parse_input_inner(
    bytes: &[u8],
    layout: Option<&[Result<usize, usize>]>,
) -> Result<ParsedInput, HarnessError> {
    fn take<'a>(bytes: &'a [u8], off: &mut usize, len: usize) -> Result<&'a [u8], HarnessError> {
        let end = off
            .checked_add(len)
            .filter(|e| *e <= bytes.len())
            .ok_or(HarnessError::MalformedOutput("truncated"))?;
        let slice = &bytes[*off..end];
        *off = end;
        Ok(slice)
    }
    fn take_u64(bytes: &[u8], off: &mut usize) -> Result<u64, HarnessError> {
        let b = take(bytes, off, 8)?;
        Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }
    fn take_bool(bytes: &[u8], off: &mut usize) -> Result<bool, HarnessError> {
        match take(bytes, off, 1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(HarnessError::MalformedOutput("non-boolean flag")),
        }
    }
    let mut off = 0usize;
    let count = take_u64(bytes, &mut off)?;
    if count > MAX_HARNESS_ACCOUNTS as u64 {
        return Err(HarnessError::MalformedOutput("account count over cap"));
    }
    if let Some(layout) = layout
        && count as usize != layout.len()
    {
        return Err(HarnessError::MalformedOutput(
            "account count does not match original layout",
        ));
    }
    let mut accounts: Vec<ParsedAccount> = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let marker = take(bytes, &mut off, 1)?[0];
        // Marker must match original layout exactly.
        if let Some(layout) = layout {
            match layout[i] {
                Ok(_) if marker != NON_DUP_MARKER => {
                    return Err(HarnessError::MalformedOutput(
                        "account marker rewritten to duplicate",
                    ));
                }
                Err(first_index) if marker as usize != first_index => {
                    return Err(HarnessError::MalformedOutput(
                        "duplicate marker does not match original layout",
                    ));
                }
                _ => {}
            }
        }
        if marker != NON_DUP_MARKER {
            let j = marker as usize;
            if j >= i {
                return Err(HarnessError::MalformedOutput(
                    "duplicate index not backwards",
                ));
            }
            let padding = take(bytes, &mut off, 7)?;
            let mut dup = accounts[j].clone();
            dup.reserved_nonzero = dup.reserved_nonzero || padding.iter().any(|b| *b != 0);
            dup.duplicate_of = Some(j);
            accounts.push(dup);
            continue;
        }
        let is_signer = take_bool(bytes, &mut off)?;
        let is_writable = take_bool(bytes, &mut off)?;
        let executable = take_bool(bytes, &mut off)?;
        let mut reserved_nonzero = take(bytes, &mut off, 4)?.iter().any(|b| *b != 0);
        let key: [u8; 32] = take(bytes, &mut off, 32)?.try_into().expect("32 bytes");
        let owner: [u8; 32] = take(bytes, &mut off, 32)?.try_into().expect("32 bytes");
        let lamports = take_u64(bytes, &mut off)?;
        let data_len = take_u64(bytes, &mut off)?;
        // Data plus reserve must fit in what remains; check before alloc.
        let data_len = usize::try_from(data_len)
            .map_err(|_| HarnessError::MalformedOutput("data length overflow"))?;
        if data_len > bytes.len() {
            return Err(HarnessError::MalformedOutput("data length over buffer"));
        }
        if data_len > MAX_ACCOUNT_DATA_LEN {
            return Err(HarnessError::MalformedOutput("account data over cap"));
        }
        // Fixed-region parsing when the original layout is known
        // data region + reserve span original_len + 10240
        // regardless of the guest-written data_len.
        let original_len = layout.and_then(|l| l.get(i).copied()).and_then(|r| r.ok());
        let data = match original_len {
            Some(original_len) => {
                if data_len > original_len + MAX_PERMITTED_DATA_INCREASE {
                    return Err(HarnessError::MalformedOutput(
                        "account data grew beyond realloc reserve",
                    ));
                }
                let data = take(bytes, &mut off, data_len)?.to_vec();
                // Skip the truncated tail (old data bytes the guest
                // legitimately left behind on shrink) unchecked;
                // the reserve remainder must still be zero.
                let skip = original_len.max(data_len) - data_len;
                take(bytes, &mut off, skip)?;
                let reserve_rest =
                    original_len + MAX_PERMITTED_DATA_INCREASE - original_len.max(data_len);
                reserved_nonzero |= take(bytes, &mut off, reserve_rest)?.iter().any(|b| *b != 0);
                data
            }
            None => {
                let data = take(bytes, &mut off, data_len)?.to_vec();
                reserved_nonzero |= take(bytes, &mut off, MAX_PERMITTED_DATA_INCREASE)?
                    .iter()
                    .any(|b| *b != 0);
                data
            }
        };
        while !off.is_multiple_of(8) {
            reserved_nonzero |= take(bytes, &mut off, 1)?[0] != 0;
        }
        let rent_epoch = take_u64(bytes, &mut off)?;
        accounts.push(ParsedAccount {
            key,
            owner,
            lamports,
            data,
            is_signer,
            is_writable,
            executable,
            duplicate_of: None,
            rent_epoch,
            reserved_nonzero,
        });
    }
    let ix_len = take_u64(bytes, &mut off)?;
    let ix_len = usize::try_from(ix_len)
        .map_err(|_| HarnessError::MalformedOutput("instruction length overflow"))?;
    if ix_len > MAX_INSTRUCTION_DATA {
        return Err(HarnessError::MalformedOutput("instruction data over cap"));
    }
    let instruction_data = take(bytes, &mut off, ix_len)?.to_vec();
    let program_id: [u8; 32] = take(bytes, &mut off, 32)?.try_into().expect("32 bytes");
    if off != bytes.len() {
        return Err(HarnessError::MalformedOutput("trailing bytes"));
    }
    Ok((accounts, instruction_data, program_id))
}

/// What one account changed during execution, and whether the change
/// would be permitted canonically. `violations` names each rule the
/// change breaks (read-only account changed, owner changed, lamports
/// changed on an account the program does not own, data changed on an
/// account the program does not own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDiff {
    pub key: [u8; 32],
    pub lamports_before: u64,
    pub lamports_after: u64,
    pub data_changed: bool,
    /// SHA-256 of the account's final data bytes; the hash is what
    /// compared-proof checks final state against, so a data change
    /// can be verified, not just flagged.
    pub data_after_sha256: [u8; 32],
    /// Final data bytes, retained only when the data changed
    /// (`Some` iff `data_changed`), so a replay caller can commit
    /// the post-state into its account map. `None` means the
    /// pre-execution bytes stand; it never means empty data.
    pub data_after: Option<Vec<u8>>,
    pub owner_changed: bool,
    /// Owner after execution (equals the pre-execution owner when
    /// unchanged), for final-owner comparison.
    pub owner_after: [u8; 32],
    pub data_len_before: usize,
    pub data_len_after: usize,
    pub violations: Vec<&'static str>,
}

impl AccountDiff {
    pub fn changed(&self) -> bool {
        self.lamports_before != self.lamports_after || self.data_changed || self.owner_changed
    }
}

/// Diff pre-execution accounts against parsed post-execution records.
/// Only first occurrences are diffed (duplicates alias them).
pub fn diff_accounts(
    program_id: &[u8; 32],
    before: &[HarnessAccount],
    after: &[ParsedAccount],
) -> Vec<AccountDiff> {
    // Privileges come from the merged *before* state, never
    // from guest-written flags.
    let mut merged: BTreeMap<[u8; 32], (bool, bool)> = BTreeMap::new();
    for b in before {
        let e = merged.entry(b.key).or_insert((false, false));
        e.0 |= b.is_signer;
        e.1 |= b.is_writable;
    }
    let mut diffs = Vec::new();
    let mut seen: BTreeMap<[u8; 32], ()> = BTreeMap::new();
    let mut lamports_before_total: u128 = 0;
    let mut lamports_after_total: u128 = 0;
    let mut duplicate_violations: Vec<&'static str> = Vec::new();
    for (b, a) in before.iter().zip(after.iter()) {
        if a.duplicate_of.is_some() || seen.insert(b.key, ()).is_some() {
            // Duplicate-slot reserved/padding writes are
            // violations, not dropped with the skipped slot.
            if a.reserved_nonzero {
                duplicate_violations.push("duplicate account reserved padding nonzero");
            }
            if a.key != b.key {
                duplicate_violations.push("duplicate account key mismatch");
            }
            continue;
        }
        lamports_before_total += u128::from(b.lamports);
        lamports_after_total += u128::from(a.lamports);
        let (merged_signer, merged_writable) = merged[&b.key];
        let data_changed = b.data != a.data;
        let owner_changed = b.owner != a.owner;
        let lamports_changed = b.lamports != a.lamports;
        let mut violations = Vec::new();
        if a.key != b.key {
            violations.push("account key changed");
        }
        if a.is_signer != merged_signer {
            violations.push("signer flag changed");
        }
        if a.is_writable != merged_writable {
            violations.push("writable flag changed");
        }
        if a.executable != b.executable {
            violations.push("executable flag changed");
        }
        if a.rent_epoch != u64::MAX {
            violations.push("rent epoch field changed");
        }
        if a.reserved_nonzero {
            violations.push("reserved padding/reserve bytes nonzero");
        }
        if a.data.len() > b.data.len() + MAX_PERMITTED_DATA_INCREASE {
            violations.push("account data grew beyond realloc reserve");
        }
        if (data_changed || owner_changed || lamports_changed) && !merged_writable {
            violations.push("read-only account changed");
        }
        if owner_changed && b.owner != *program_id {
            violations.push("owner changed on account not owned by program");
        }
        if data_changed && b.owner != *program_id {
            violations.push("data changed on account not owned by program");
        }
        if a.lamports < b.lamports && b.owner != *program_id {
            violations.push("lamports debited from account not owned by program");
        }
        diffs.push(AccountDiff {
            key: b.key,
            lamports_before: b.lamports,
            lamports_after: a.lamports,
            data_changed,
            data_after_sha256: sha256(&a.data),
            data_after: data_changed.then(|| a.data.clone()),
            owner_changed,
            owner_after: a.owner,
            data_len_before: b.data.len(),
            data_len_after: a.data.len(),
            violations,
        });
    }
    // Count/conservation violations are reported even when no
    // per-account diff exists: a synthetic entry
    // carries them instead of dropping them silently.
    let mut global_violations: Vec<&'static str> = duplicate_violations;
    if before.len() != after.len() {
        global_violations.push("account count changed");
    }
    // Totals over the zipped prefix only prove conservation when
    // counts match; a count change is already its own violation.
    if before.len() == after.len() && lamports_before_total != lamports_after_total {
        global_violations.push("lamport conservation violated");
    }
    if !global_violations.is_empty() {
        match diffs.first_mut() {
            Some(first) => first.violations.extend(global_violations),
            None => diffs.push(AccountDiff {
                key: [0; 32],
                lamports_before: 0,
                lamports_after: 0,
                data_changed: false,
                data_after_sha256: sha256(&[]),
                data_after: None,
                owner_changed: false,
                owner_after: [0; 32],
                data_len_before: 0,
                data_len_after: 0,
                violations: global_violations,
            }),
        }
    }
    diffs
}

/// Syscall names for every hash this harness knows about, implemented
/// or not. Unknown hashes are reported as unknown, never guessed.
pub fn syscall_name(hash: u32) -> Option<&'static str> {
    Some(match hash {
        SYSCALL_ABORT => "abort",
        SYSCALL_SOL_PANIC => "sol_panic_",
        SYSCALL_SOL_LOG => "sol_log_",
        SYSCALL_SOL_LOG_64 => "sol_log_64_",
        SYSCALL_SOL_SHA256 => "sol_sha256",
        SYSCALL_SOL_MEMCPY => "sol_memcpy_",
        SYSCALL_SOL_MEMMOVE => "sol_memmove_",
        SYSCALL_SOL_MEMSET => "sol_memset_",
        SYSCALL_SOL_MEMCMP => "sol_memcmp_",
        SYSCALL_SOL_GET_CLOCK_SYSVAR => "sol_get_clock_sysvar",
        SYSCALL_SOL_INVOKE_SIGNED_C => "sol_invoke_signed_c",
        SYSCALL_SOL_INVOKE_SIGNED_RUST => "sol_invoke_signed_rust",
        SYSCALL_SOL_CREATE_PROGRAM_ADDRESS => "sol_create_program_address",
        SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS => "sol_try_find_program_address",
        SYSCALL_SOL_SET_RETURN_DATA => "sol_set_return_data",
        SYSCALL_SOL_GET_RETURN_DATA => "sol_get_return_data",
        SYSCALL_SOL_LOG_PUBKEY => "sol_log_pubkey",
        SYSCALL_SOL_LOG_DATA => "sol_log_data",
        SYSCALL_SOL_GET_RENT_SYSVAR => "sol_get_rent_sysvar",
        SYSCALL_SOL_GET_EPOCH_SCHEDULE_SYSVAR => "sol_get_epoch_schedule_sysvar",
        SYSCALL_SOL_GET_LAST_RESTART_SLOT => "sol_get_last_restart_slot",
        SYSCALL_SOL_REMAINING_COMPUTE_UNITS => "sol_remaining_compute_units",
        SYSCALL_SOL_GET_STACK_HEIGHT => "sol_get_stack_height",
        SYSCALL_SOL_ALLOC_FREE => "sol_alloc_free_",
        SYSCALL_SOL_GET_SYSVAR => "sol_get_sysvar",
        SYSCALL_SOL_GET_EPOCH_REWARDS_SYSVAR => "sol_get_epoch_rewards_sysvar",
        SYSCALL_SOL_GET_PROCESSED_SIBLING_INSTRUCTION => "sol_get_processed_sibling_instruction",
        SYSCALL_SOL_CURVE_VALIDATE_POINT => "sol_curve_validate_point",
        _ => return None,
    })
}

/// Which syscalls a run may use. The default is the interpreter's safe
/// built-in subset with CPI denied (the built-in handler returns
/// `UnsupportedCpi` for both invoke ABIs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallPolicy {
    /// Built-in subset only; CPI denied; unknown hashes rejected.
    BuiltinOnly,
    /// No syscalls at all: every hash is denied before dispatch.
    DenyAll,
    /// Only these hashes may dispatch (still only to the built-in
    /// subset, so allowlisting CPI or an unknown hash still fails
    /// honestly inside the handler).
    AllowList(std::collections::BTreeSet<u32>),
}

impl SyscallPolicy {
    fn allows(&self, hash: u32) -> bool {
        match self {
            SyscallPolicy::BuiltinOnly => true,
            SyscallPolicy::DenyAll => false,
            SyscallPolicy::AllowList(set) => set.contains(&hash),
        }
    }
}

/// Policy-enforcing, accounting wrapper around `BuiltinSyscalls`.
/// Counts every attempted syscall by hash, including denied ones, so a
/// report shows exactly what the guest tried to do.
pub struct PolicySyscalls {
    inner: BuiltinSyscalls,
    policy: SyscallPolicy,
    pub attempted: BTreeMap<u32, u64>,
    pub denied: BTreeMap<u32, u64>,
}

impl PolicySyscalls {
    pub fn new(policy: SyscallPolicy, program_id: [u8; 32], clock: Option<ClockSysvar>) -> Self {
        let mut inner = BuiltinSyscalls::with_program_id(program_id);
        if let Some(clock) = clock {
            inner = BuiltinSyscalls::with_clock(clock);
            inner.set_program_id(program_id);
        }
        PolicySyscalls {
            inner,
            policy,
            attempted: BTreeMap::new(),
            denied: BTreeMap::new(),
        }
    }

    /// Supply rent/epoch/last-restart sysvars to the guest.
    pub fn set_sysvars(
        &mut self,
        rent: Option<RentSysvar>,
        epoch_schedule: Option<EpochScheduleSysvar>,
        last_restart_slot: Option<u64>,
    ) {
        if let Some(rent) = rent {
            self.inner.set_rent_sysvar(rent);
        }
        if let Some(schedule) = epoch_schedule {
            self.inner.set_epoch_schedule(schedule);
        }
        if let Some(slot) = last_restart_slot {
            self.inner.set_last_restart_slot(slot);
        }
    }

    pub fn set_epoch_rewards(&mut self, epoch_rewards: EpochRewardsSysvar) {
        self.inner.set_epoch_rewards(epoch_rewards);
    }

    pub fn return_data(&self) -> Option<([u8; 32], Vec<u8>)> {
        self.inner
            .return_data()
            .map(|(id, data)| (*id, data.to_vec()))
    }
}

impl SyscallHandler for PolicySyscalls {
    fn syscall(
        &mut self,
        hash: u32,
        regs: &mut [u64; 11],
        memory: &mut Memory,
    ) -> Result<u64, SbpfError> {
        let attempted = self.attempted.entry(hash).or_insert(0);
        *attempted = attempted.saturating_add(1);
        if !self.policy.allows(hash) {
            let denied = self.denied.entry(hash).or_insert(0);
            *denied = denied.saturating_add(1);
            return Err(SbpfError::UnknownSyscall { hash });
        }
        self.inner.syscall(hash, regs, memory)
    }

    fn syscall_compute_cost(
        &mut self,
        hash: u32,
        regs: &[u64; 11],
        memory: &Memory,
    ) -> Result<u64, SbpfError> {
        if !self.policy.allows(hash) {
            // Quote 0; dispatch will deny. The call slot itself is
            // still charged by the interpreter.
            return Ok(0);
        }
        self.inner.syscall_compute_cost(hash, regs, memory)
    }

    fn take_logs(&mut self) -> Vec<LogEntry> {
        self.inner.take_logs()
    }

    fn begin_run(&mut self) -> Result<(), SbpfError> {
        self.inner.begin_run()
    }

    fn syscall_compute_refund(&mut self) -> u64 {
        self.inner.syscall_compute_refund()
    }

    fn set_remaining_compute(&mut self, remaining: u64) {
        self.inner.set_remaining_compute(remaining);
    }

    fn end_run(&mut self, success: bool) {
        self.inner.end_run(success);
    }
}

/// Compute budget for one invocation. The cap mirrors canonical limits;
/// consumption is interpreter model cost, not canonical CU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeBudget {
    limit: u64,
}

impl Default for ComputeBudget {
    fn default() -> Self {
        ComputeBudget {
            limit: DEFAULT_COMPUTE_LIMIT,
        }
    }
}

impl ComputeBudget {
    pub fn new(limit: u64) -> Result<Self, HarnessError> {
        if limit == 0 || limit > MAX_COMPUTE_LIMIT {
            return Err(HarnessError::BadComputeLimit { limit });
        }
        Ok(ComputeBudget { limit })
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    fn config(&self) -> Config {
        Config {
            compute_limit: self.limit,
            writable_input: true,
            ..Config::default()
        }
    }
}

/// Everything needed for one local invocation.
#[derive(Debug, Clone)]
pub struct Invocation {
    #[allow(dead_code)]
    pub program_id: [u8; 32],
    pub accounts: Vec<HarnessAccount>,
    pub instruction_data: Vec<u8>,
    pub budget: ComputeBudget,
    pub policy: SyscallPolicy,
    /// Deterministic clock for `sol_get_clock_sysvar`; `None` makes
    /// that syscall unsupported, never wall-clock time.
    pub clock: Option<ClockSysvar>,
    /// Sysvars; `None` = syscall unsupported, never invented.
    pub rent: Option<RentSysvar>,
    pub epoch_schedule: Option<EpochScheduleSysvar>,
    pub last_restart_slot: Option<u64>,
    pub epoch_rewards: Option<EpochRewardsSysvar>,
    /// Expected ELF sha256 binding program_id to these bytes.
    pub expected_elf_sha256: Option<[u8; 32]>,
    /// When true, execution requires `expected_elf_sha256`.
    pub require_program_binding: bool,
}

impl Invocation {
    pub fn new(program_id: [u8; 32], accounts: Vec<HarnessAccount>, data: Vec<u8>) -> Self {
        Invocation {
            program_id,
            accounts,
            instruction_data: data,
            budget: ComputeBudget::default(),
            policy: SyscallPolicy::BuiltinOnly,
            clock: None,
            rent: None,
            epoch_schedule: None,
            last_restart_slot: None,
            epoch_rewards: None,
            expected_elf_sha256: None,
            require_program_binding: false,
        }
    }

    pub fn with_program_binding(mut self, expected_elf_sha256: [u8; 32]) -> Self {
        self.expected_elf_sha256 = Some(expected_elf_sha256);
        self.require_program_binding = true;
        self
    }
}

/// ELF facts recorded before execution, so a report is self-describing
/// even when loading or execution fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSummary {
    pub len: usize,
    pub sha256_hex: String,
    /// Present when structural ELF validation passed.
    pub info: Option<ElfInfo>,
    /// Static syscall hashes present in the entry text segment
    /// (hash -> call sites), present when the program loaded.
    pub static_syscalls: BTreeMap<u32, u64>,
    /// Static syscall hashes with no known name: predicted divergences
    /// if reached.
    pub unknown_static_syscalls: Vec<u32>,
}

/// How one invocation ended. Every variant is a real observed outcome;
/// there is no "assumed success".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionOutcome {
    /// Guest exited; `return_value` is r0 (0 = success by convention,
    /// nonzero is a program error code, still a completed run).
    Exited { return_value: u64 },
    /// Guest execution failed inside the interpreter.
    GuestError { error: String },
    /// ELF validation / program load rejected the bytes.
    LoadRejected { error: String },
    /// Harness rejected the invocation before execution.
    InputRejected { error: String },
}

impl ExecutionOutcome {
    /// Stable bucket name for divergence accounting.
    pub fn kind(&self) -> &'static str {
        match self {
            ExecutionOutcome::Exited { return_value: 0 } => "exited_zero",
            ExecutionOutcome::Exited { .. } => "exited_nonzero",
            ExecutionOutcome::GuestError { .. } => "guest_error",
            ExecutionOutcome::LoadRejected { .. } => "load_rejected",
            ExecutionOutcome::InputRejected { .. } => "input_rejected",
        }
    }
}

/// What the caller expected, for divergence accounting. `None` fields
/// are not compared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expectation {
    /// Expected outcome kind (see `ExecutionOutcome::kind`).
    pub outcome_kind: Option<&'static str>,
    pub return_value: Option<u64>,
}

/// Verdict of comparing one report against an expectation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Matched,
    Diverged,
    NotCompared,
}

/// Full report of one local invocation.
#[derive(Debug, Clone)]
pub struct ExecutionReport {
    pub elf: ElfSummary,
    #[allow(dead_code)]
    pub program_id: [u8; 32],
    pub input_len: usize,
    pub outcome: ExecutionOutcome,
    /// Model compute consumed; `Some` once execution started,
    /// including a guest error (partial consumption is reported),
    /// `None` only when load/input rejection meant nothing ran.
    pub compute_used: Option<u64>,
    pub compute_limit: u64,
    pub instructions_executed: Option<u64>,
    pub logs: Vec<LogEntry>,
    /// Syscalls attempted at runtime, hash -> count.
    pub syscalls_attempted: BTreeMap<u32, u64>,
    /// Syscalls denied by policy, hash -> count.
    pub syscalls_denied: BTreeMap<u32, u64>,
    pub return_data: Option<([u8; 32], Vec<u8>)>,
    /// Account diffs; empty when execution did not complete (guest
    /// error, load rejection, input rejection), so final-state
    /// fields of a non-completed run are not-compared, never
    /// matched against a fabricated post-state.
    pub account_diffs: Vec<AccountDiff>,
    pub verdict: Verdict,
}

impl ExecutionReport {
    /// One-line honest summary, safe to print in a run report.
    pub fn summary_line(&self) -> String {
        let compute = match self.compute_used {
            Some(c) => format!("{c}/{} model units", self.compute_limit),
            None => format!("n/a (limit {})", self.compute_limit),
        };
        format!(
            "elf {} bytes sha256={} outcome={} compute={} logs={} syscalls_attempted={:?} verdict={:?}",
            self.elf.len,
            self.elf.sha256_hex,
            self.outcome.kind(),
            compute,
            self.logs.len(),
            self.syscalls_attempted
                .keys()
                .map(|h| syscall_name(*h).unwrap_or("<unknown>"))
                .collect::<Vec<_>>(),
            self.verdict,
        )
    }
}

/// Run one invocation of `elf_bytes` locally. Never panics on guest
/// input; every failure is a named outcome in the report.
pub fn execute(elf_bytes: &[u8], invocation: &Invocation, expect: &Expectation) -> ExecutionReport {
    let mut summary = ElfSummary {
        len: elf_bytes.len(),
        sha256_hex: to_hex(&sha256(elf_bytes)),
        info: None,
        static_syscalls: BTreeMap::new(),
        unknown_static_syscalls: Vec::new(),
    };
    let mut report = ExecutionReport {
        elf: summary.clone(),
        program_id: invocation.program_id,
        input_len: 0,
        outcome: ExecutionOutcome::InputRejected {
            error: "not run".to_string(),
        },
        compute_used: None,
        compute_limit: invocation.budget.limit(),
        instructions_executed: None,
        logs: Vec::new(),
        syscalls_attempted: BTreeMap::new(),
        syscalls_denied: BTreeMap::new(),
        return_data: None,
        account_diffs: Vec::new(),
        verdict: Verdict::NotCompared,
    };
    let finish = |mut report: ExecutionReport, summary: ElfSummary| {
        report.elf = summary;
        report.verdict = verdict(&report.outcome, expect, &report.account_diffs);
        report
    };

    // Program binding.
    if invocation.require_program_binding && invocation.expected_elf_sha256.is_none() {
        report.outcome = ExecutionOutcome::InputRejected {
            error: "program binding required but expected ELF sha256 not supplied".to_string(),
        };
        return finish(report, summary);
    }
    if let Some(expected) = invocation.expected_elf_sha256
        && sha256(elf_bytes) != expected
    {
        report.outcome = ExecutionOutcome::InputRejected {
            error: "ELF sha256 does not match program binding".to_string(),
        };
        return finish(report, summary);
    }
    // 1. ELF structural validation (recorded even if load later fails).
    match validate_elf(elf_bytes) {
        Ok(info) => summary.info = Some(info),
        Err(e) => {
            report.outcome = ExecutionOutcome::LoadRejected {
                error: format!("validate_elf: {e}"),
            };
            return finish(report, summary);
        }
    }
    // 2. Full load: decode + static checks.
    let program = match Program::from_elf(elf_bytes) {
        Ok(p) => p,
        Err(e) => {
            report.outcome = ExecutionOutcome::LoadRejected {
                error: format!("Program::from_elf: {e}"),
            };
            return finish(report, summary);
        }
    };
    for insn in program.instructions() {
        if let Instruction::Syscall { hash } = insn {
            *summary.static_syscalls.entry(*hash).or_insert(0) += 1;
        }
    }
    summary.unknown_static_syscalls = summary
        .static_syscalls
        .keys()
        .filter(|h| syscall_name(**h).is_none())
        .copied()
        .collect();
    // 3. Serialize the canonical input buffer.
    let input = match serialize_input(
        &invocation.program_id,
        &invocation.accounts,
        &invocation.instruction_data,
    ) {
        Ok(input) => input,
        Err(e) => {
            report.outcome = ExecutionOutcome::InputRejected {
                error: e.to_string(),
            };
            return finish(report, summary);
        }
    };
    report.input_len = input.len();
    // 4. Execute under policy + budget.
    let mut handler = PolicySyscalls::new(
        invocation.policy.clone(),
        invocation.program_id,
        invocation.clock,
    );
    handler.set_sysvars(
        invocation.rent,
        invocation.epoch_schedule,
        invocation.last_restart_slot,
    );
    if let Some(epoch_rewards) = invocation.epoch_rewards {
        handler.set_epoch_rewards(epoch_rewards);
    }
    // Failure keeps compute/instructions/logs.
    let run = program.run_with_syscalls_report(&input, &invocation.budget.config(), &mut handler);
    report.compute_used = Some(run.compute_used);
    report.instructions_executed = Some(run.instructions_executed);
    report.logs = run.logs.clone();
    report.syscalls_attempted = handler.attempted.clone();
    report.syscalls_denied = handler.denied.clone();
    report.return_data = handler.return_data();
    match run.result {
        Ok(outcome) => {
            // Read the input region back and diff accounts. A parse
            // failure here is reported as a guest error outcome rather
            // than hidden, because the buffer no longer matches the
            // layout the runtime would deserialize.
            match outcome.memory.read_bytes(INPUT_BASE, input.len()) {
                Ok(after_bytes) => {
                    match parse_input_for_accounts(&after_bytes, &invocation.accounts) {
                        Ok((after, after_ix, after_program)) => {
                            report.account_diffs =
                                diff_accounts(&invocation.program_id, &invocation.accounts, &after);
                            // Guest writes to instruction-data/program-id
                            // fields are violations too.
                            let mut tail_violations: Vec<&'static str> = Vec::new();
                            if after_ix != invocation.instruction_data {
                                tail_violations.push("instruction data field changed");
                            }
                            if after_program != invocation.program_id {
                                tail_violations.push("program id field changed");
                            }
                            if !tail_violations.is_empty() {
                                match report.account_diffs.first_mut() {
                                    Some(first) => first.violations.extend(tail_violations),
                                    None => report.account_diffs.push(AccountDiff {
                                        key: [0; 32],
                                        lamports_before: 0,
                                        lamports_after: 0,
                                        data_changed: false,
                                        data_after_sha256: sha256(&[]),
                                        data_after: None,
                                        owner_changed: false,
                                        owner_after: [0; 32],
                                        data_len_before: 0,
                                        data_len_after: 0,
                                        violations: tail_violations,
                                    }),
                                }
                            }
                            report.outcome = ExecutionOutcome::Exited {
                                return_value: outcome.return_value,
                            };
                        }
                        Err(e) => {
                            report.outcome = ExecutionOutcome::GuestError {
                                error: format!("output buffer unparseable: {e}"),
                            };
                        }
                    }
                }
                Err(e) => {
                    report.outcome = ExecutionOutcome::GuestError {
                        error: format!("output buffer unreadable: {e}"),
                    };
                }
            }
        }
        Err(e) => {
            report.outcome = ExecutionOutcome::GuestError {
                error: e.to_string(),
            };
        }
    }
    finish(report, summary)
}

fn verdict(outcome: &ExecutionOutcome, expect: &Expectation, diffs: &[AccountDiff]) -> Verdict {
    // Any account-diff violation is a divergence, even when
    // outcome kind/return value match (or nothing was compared).
    if diffs.iter().any(|d| !d.violations.is_empty()) {
        return Verdict::Diverged;
    }
    let mut compared = false;
    if let Some(kind) = expect.outcome_kind {
        compared = true;
        if outcome.kind() != kind {
            return Verdict::Diverged;
        }
    }
    if let Some(rv) = expect.return_value {
        compared = true;
        match outcome {
            ExecutionOutcome::Exited { return_value } if *return_value == rv => {}
            _ => return Verdict::Diverged,
        }
    }
    if compared {
        Verdict::Matched
    } else {
        Verdict::NotCompared
    }
}

/// Aggregate divergence accounting over many reports. Invariant:
/// `matched + diverged + not_compared == total`, and the outcome-kind
/// counts also sum to `total`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DivergenceLedger {
    pub total: usize,
    pub matched: usize,
    pub diverged: usize,
    pub not_compared: usize,
    pub outcome_counts: BTreeMap<&'static str, usize>,
    /// Guest/load/input error text -> count, so blockers are exact.
    pub error_counts: BTreeMap<String, usize>,
    pub total_compute_used: u64,
    /// A counter saturated or the error-key cap was hit.
    pub overflowed: bool,
}

/// Cap on distinct error keys retained.
pub const MAX_LEDGER_ERROR_KEYS: usize = 128;

impl DivergenceLedger {
    pub fn record(&mut self, report: &ExecutionReport) {
        fn bump(slot: &mut usize, overflowed: &mut bool) {
            let (next, overflow) = slot.overflowing_add(1);
            *overflowed |= overflow;
            *slot = if overflow { usize::MAX } else { next };
        }
        bump(&mut self.total, &mut self.overflowed);
        match report.verdict {
            Verdict::Matched => bump(&mut self.matched, &mut self.overflowed),
            Verdict::Diverged => bump(&mut self.diverged, &mut self.overflowed),
            Verdict::NotCompared => bump(&mut self.not_compared, &mut self.overflowed),
        }
        let count = self
            .outcome_counts
            .entry(report.outcome.kind())
            .or_insert(0);
        bump(count, &mut self.overflowed);
        let error = match &report.outcome {
            ExecutionOutcome::GuestError { error }
            | ExecutionOutcome::LoadRejected { error }
            | ExecutionOutcome::InputRejected { error } => Some(error.clone()),
            ExecutionOutcome::Exited { .. } => None,
        };
        if let Some(error) = error {
            // Bounded, single-line error keys.
            let mut key: String = error
                .chars()
                .map(|c| if c.is_control() { '_' } else { c })
                .take(256)
                .collect();
            // Reserve one slot for the overflow bucket itself, so
            // the map never exceeds MAX_LEDGER_ERROR_KEYS entries.
            let cap = if self.error_counts.contains_key("<other-errors>") {
                MAX_LEDGER_ERROR_KEYS
            } else {
                MAX_LEDGER_ERROR_KEYS - 1
            };
            if !self.error_counts.contains_key(&key) && self.error_counts.len() >= cap {
                self.overflowed = true;
                key = "<other-errors>".to_string();
            }
            let count = self.error_counts.entry(key).or_insert(0);
            bump(count, &mut self.overflowed);
        }
        let (next, overflow) = self
            .total_compute_used
            .overflowing_add(report.compute_used.unwrap_or(0));
        self.overflowed |= overflow;
        self.total_compute_used = if overflow { u64::MAX } else { next };
    }

    pub fn invariant_holds(&self) -> bool {
        !self.overflowed
            && self
                .matched
                .checked_add(self.diverged)
                .and_then(|s| s.checked_add(self.not_compared))
                == Some(self.total)
            && self
                .outcome_counts
                .values()
                .try_fold(0usize, |acc, v| acc.checked_add(*v))
                == Some(self.total)
            // Every error outcome is bucketed exactly once, and the
            // distinct-key cap (including its overflow bucket) held.
            && self.error_counts.len() <= MAX_LEDGER_ERROR_KEYS
            && self
                .error_counts
                .values()
                .try_fold(0usize, |acc, v| acc.checked_add(*v))
                == ["guest_error", "load_rejected", "input_rejected"]
                    .iter()
                    .try_fold(0usize, |acc, kind| {
                        acc.checked_add(self.outcome_counts.get(kind).copied().unwrap_or(0))
                    })
    }
}
