//! sBPF pipeline wiring: fetched program account -> ELF -> cache ->
//! local execution -> compared proof.
//!
//! In simple words: three pieces already existed but did not touch.
//! [`crate::devnet_accounts`] can fetch a program account and its
//! programdata account read-only; [`crate::sbpf_devnet`] can execute
//! ELF bytes locally; [`crate::block_replay`] and
//! `shc_core::pipeline` both stop at "unsupported program" for every
//! custom program. This module is the glue between them, and only
//! the glue: it extracts the ELF from fetched accounts, caches it
//! under its program id with the exact binding (loader, programdata
//! address, deploy slot, ELF SHA-256, fetch context slot), turns a
//! replay report's uncovered-program counts into a fetch plan, and
//! executes a cached ELF against a caller expectation, reporting
//! matched / diverged / not-compared per field. Example: replay says
//! program `ab…` blocked 40 transactions; the fetch plan names `ab…`
//! first; after fetching `ab…` and its programdata, the ELF is cached
//! and one instruction can be executed and compared. That is a
//! compared local proof for that instruction — never block
//! equivalence, never mainnet/devnet equivalence.
//!
//! What this is not, stated exactly:
//! - No fetching happens here. Inputs are already-fetched
//!   [`AccountFetch`] values (live RPC or cache file); the two-step
//!   upgradeable-loader dance is surfaced as
//!   [`ElfResolveError::NeedsProgramData`] naming the exact next key
//!   to fetch, never guessed or auto-fetched.
//! - The cache is in-memory and bounded; nothing is persisted, and
//!   over-cap inserts are refused, never silently evicted.
//! - Execution is `sbpf_devnet::execute` with its stated model
//!   divergences (model compute units, built-in syscall subset, CPI
//!   denied). Recorded canonical CU is therefore always
//!   not-compared here, with the reason named.
//! - Final account data is compared by SHA-256
//!   (`AccountDiff::data_after_sha256`); changed bytes are also
//!   retained (`AccountDiff::data_after`) so the replay layer
//!   below can commit them;
//!   final lamports, final owner, final data length, outcome
//!   kind, return value, and return data (program, length, and
//!   SHA-256) are compared directly. A run that did not complete
//!   has no account diffs, so its final-state and return-data
//!   fields are not-compared, and an empty expectation is
//!   not-compared with that reason named, never matched.
//! - A cached ELF only counts as already-cached for a replay
//!   report when it is proven to be the ELF that was live at the
//!   report's slot: observed at or after that slot, with (for the
//!   upgradeable loader) a deploy slot at or before it. A cached
//!   ELF deployed after the block, observed before it, or paired
//!   at an unknown slot is `cached_unproven_for_slot` — present
//!   in the cache, but not coverage for that block, and never
//!   folded into the already-cached count. Zero-incidence report
//!   entries are partitioned separately and unlock nothing.
//! - `shc_core::pipeline` admission is unchanged: it still rejects
//!   custom programs with `AdmissionError::UnsupportedProgram`.
//!   [`pipeline_unsupported_program`] only reads that error so a
//!   caller can route the program into this fetch/cache/execute
//!   path.
//! - [`execute_replay_tx`] is the replay execution wiring: it
//!   resolves each instruction's program (cache proven for the
//!   slot, else program + programdata extraction from fetches),
//!   executes against the replay `AccountMap` state type
//!   `block_replay` commits into, and commits atomically or
//!   rolls the whole transaction back, failing closed (state
//!   untouched, named reason) on a missing program, missing
//!   programdata, unproven-for-slot ELF, or missing account
//!   pre-state. The remaining seam is the call site inside
//!   `block_replay` (and pipeline admission): routing an
//!   `unsupported-program` transaction here, plus fee charging
//!   and canonical CU accounting, which stay with the caller —
//!   this layer charges no fee and reports model compute only.
//! - Sysvars for replay execution come from the replay state
//!   itself: when the state map holds a sysvar account
//!   (clock, rent, epoch schedule, last restart slot, epoch
//!   rewards) owned by the sysvar owner with the exact canonical
//!   length, its parsed value is supplied to the guest; a sysvar
//!   absent from state stays unsupported, never invented. The
//!   clock therefore carries the pre-state (parent-slot) value,
//!   which is the sourced value available here — the child
//!   slot's estimated timestamp is not fabricated. Guest writes
//!   to the serialized reserved/reserve scratch bytes do not
//!   block commit: canonical write-back ignores those bytes, and
//!   deployed Pinocchio programs store their borrow marker and
//!   original data length there by design; the diff still
//!   reports the writes, this layer just does not treat them as
//!   a canonical violation.
use std::collections::BTreeMap;
use std::fmt;

use shc_core::hash::{sha256, to_hex};
use shc_core::pipeline::AdmissionError;
use shc_core::rent_sysvar::{CLOCK_SYSVAR_ID, RENT_SYSVAR_ID, RentSysvar, SYSVAR_OWNER_ID};
use shc_core::sbpf::{
    ClockSysvar, EPOCH_REWARDS_SYSVAR_ID, EPOCH_SCHEDULE_SYSVAR_ID, EpochRewardsSysvar,
    EpochScheduleSysvar, LAST_RESTART_SLOT_SYSVAR_ID,
};
use shc_core::system_program::AccountMap;

use crate::block_replay::BlockReplayReport;
use crate::devnet_accounts::{
    AccountFetch, LoaderKind, PROGRAMDATA_METADATA_SIZE, UpgradeableLoaderState,
    decode_upgradeable_loader_state,
};
use crate::sbpf_devnet::{
    ExecutionOutcome, ExecutionReport, Expectation, HarnessAccount, Invocation, Verdict, execute,
};

/// Default cap on distinct programs held in the ELF cache.
pub const DEFAULT_MAX_CACHED_PROGRAMS: usize = 64;
/// Default cap on summed cached ELF bytes (32 MiB).
pub const DEFAULT_MAX_CACHED_ELF_BYTES: usize = 32 * 1024 * 1024;
/// Cap on one ELF: the canonical 10 MiB account-data maximum minus
/// the programdata header is the largest ELF a loader account can
/// hold; anything larger cannot have come from one.
pub const MAX_SINGLE_ELF_BYTES: usize = 10 * 1024 * 1024 - PROGRAMDATA_METADATA_SIZE;

/// Whether the program account and its programdata account were
/// observed at the same fetch context slot. An upgrade between two
/// fetches would pair a program with a newer ELF; that pairing is
/// refused when both slots are known and differ, and labelled
/// unknown when either fetch did not report a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotBinding {
    /// Both accounts observed at this context slot (or a direct
    /// loader-v1/v2 ELF observed at this slot).
    SameSlot(u64),
    /// At least one fetch reported no context slot; the pairing is
    /// not slot-proven.
    Unknown,
}

/// One program's ELF, extracted from fetched accounts with its exact
/// binding. `elf_sha256` is derived from `elf` at extraction and
/// re-checked at cache insert, so the two cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramElf {
    pub program_id: [u8; 32],
    pub loader: LoaderKind,
    pub elf: Vec<u8>,
    pub elf_sha256: [u8; 32],
    /// Upgradeable loader only: the programdata account holding the
    /// ELF. `None` for loader v1/v2, whose ELF is in the program
    /// account itself.
    pub programdata_address: Option<[u8; 32]>,
    /// Upgradeable loader only: slot the programdata was last
    /// deployed/upgraded at. `None` for loader v1/v2 (immutable, no
    /// deploy slot in the account).
    pub deploy_slot: Option<u64>,
    pub upgrade_authority: Option<[u8; 32]>,
    pub slot_binding: SlotBinding,
    /// Cluster label copied from the fetch provenance (`devnet` for
    /// `devnet_accounts` fetches). Copied, never invented.
    pub cluster: String,
}

/// Whether a cached ELF is proven to be the ELF live at one
/// specific slot (e.g. a replay report's block slot). Only
/// [`SlotProof::Proven`] may be counted as covering that slot;
/// every other variant is a named reason it may not, however
/// plausible the ELF looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotProof {
    /// Observed at or after the slot, and (upgradeable loader)
    /// last deployed at or before it: no deployment between the
    /// slot and the observation can have swapped the ELF, so
    /// this is the ELF that was live at the slot. For the
    /// immutable direct loaders the observation alone suffices.
    Proven,
    /// Program/programdata pairing was not slot-proven at fetch
    /// time, so no slot claim can be made from it.
    UnknownSlotBinding,
    /// Observed before the slot; an upgrade between observation
    /// and the slot cannot be ruled out.
    ObservedBeforeSlot { observed_slot: u64, slot: u64 },
    /// Last deployed after the slot; this ELF was not yet live
    /// at the slot and cannot cover it.
    DeployAfterSlot { deploy_slot: u64, slot: u64 },
    /// Upgradeable-loader binding without a deploy slot (a
    /// hand-built or corrupted binding); nothing is proven.
    MissingDeploySlot,
    /// Loader kind has no ELF to prove (native/other owner).
    UnsupportedLoader,
}

impl SlotProof {
    pub fn kind(&self) -> &'static str {
        match self {
            SlotProof::Proven => "proven-for-slot",
            SlotProof::UnknownSlotBinding => "unknown-slot-binding",
            SlotProof::ObservedBeforeSlot { .. } => "observed-before-slot",
            SlotProof::DeployAfterSlot { .. } => "deploy-after-slot",
            SlotProof::MissingDeploySlot => "missing-deploy-slot",
            SlotProof::UnsupportedLoader => "unsupported-loader",
        }
    }

    pub fn is_proven(&self) -> bool {
        matches!(self, SlotProof::Proven)
    }
}

fn slot_proof(
    loader: LoaderKind,
    deploy_slot: Option<u64>,
    slot_binding: SlotBinding,
    slot: u64,
) -> SlotProof {
    let observed_slot = match slot_binding {
        SlotBinding::SameSlot(observed) => observed,
        SlotBinding::Unknown => return SlotProof::UnknownSlotBinding,
    };
    if observed_slot < slot {
        return SlotProof::ObservedBeforeSlot {
            observed_slot,
            slot,
        };
    }
    match loader {
        LoaderKind::BpfLoaderV1 | LoaderKind::BpfLoaderV2 => SlotProof::Proven,
        LoaderKind::Upgradeable => match deploy_slot {
            None => SlotProof::MissingDeploySlot,
            Some(deploy_slot) if deploy_slot > slot => {
                SlotProof::DeployAfterSlot { deploy_slot, slot }
            }
            Some(_) => SlotProof::Proven,
        },
        LoaderKind::Native | LoaderKind::Other => SlotProof::UnsupportedLoader,
    }
}

impl ProgramElf {
    pub fn elf_len(&self) -> usize {
        self.elf.len()
    }

    /// Context slot the binding was observed at, when known.
    pub fn observation_slot(&self) -> Option<u64> {
        match self.slot_binding {
            SlotBinding::SameSlot(slot) => Some(slot),
            SlotBinding::Unknown => None,
        }
    }

    /// Proof (or the named lack of it) that this ELF was the one
    /// live at `slot`. See [`SlotProof`].
    pub fn proof_for_slot(&self, slot: u64) -> SlotProof {
        slot_proof(self.loader, self.deploy_slot, self.slot_binding, slot)
    }

    pub fn summary_line(&self) -> String {
        format!(
            "program {} loader={} elf={} bytes sha256={} deploy_slot={:?} slot_binding={:?} cluster={}",
            to_hex(&self.program_id),
            self.loader.as_str(),
            self.elf.len(),
            to_hex(&self.elf_sha256),
            self.deploy_slot,
            self.slot_binding,
            self.cluster,
        )
    }
}

/// Why a program's ELF could not be resolved from fetched accounts.
/// Every variant is a named, countable blocker; none is treated as
/// an empty program or a successful resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfResolveError {
    /// The program id was not among the requested keys in any fetch.
    NotFetched { program_id: [u8; 32] },
    /// Fetched, and the endpoint reported the account does not exist.
    MissingAccount { program_id: [u8; 32] },
    /// Account exists but is not executable; it is not a program.
    NotExecutable { program_id: [u8; 32] },
    /// Native-loader program: no ELF exists to execute.
    NativeProgram { program_id: [u8; 32] },
    /// Executable, but owned by no known loader; not guessed at.
    UnknownLoader {
        program_id: [u8; 32],
        owner: [u8; 32],
    },
    /// Upgradeable-loader program account decoded, but its
    /// programdata account has not been fetched yet. This is the
    /// exact next fetch key, not a failure of the program.
    NeedsProgramData {
        program_id: [u8; 32],
        programdata_address: [u8; 32],
    },
    /// Programdata was fetched and reported missing.
    ProgramDataMissing {
        program_id: [u8; 32],
        programdata_address: [u8; 32],
    },
    /// Programdata account is not owned by the upgradeable loader,
    /// or is executable, or does not decode as programdata state.
    ProgramDataMalformed {
        program_id: [u8; 32],
        programdata_address: [u8; 32],
        detail: String,
    },
    /// Loader account bytes do not decode as the expected state
    /// (e.g. a buffer/uninitialized state on the program account).
    MalformedLoaderState {
        program_id: [u8; 32],
        detail: String,
    },
    /// Program and programdata were observed at different context
    /// slots; pairing them could bind the program to an ELF from a
    /// different deployment. Refused, never merged.
    ContextSlotMismatch {
        program_id: [u8; 32],
        program_slot: u64,
        programdata_slot: u64,
    },
    /// Program and programdata fetches carry different cluster
    /// labels; the same addresses on two clusters are different
    /// accounts, so pairing them would bind the program to another
    /// cluster's ELF. Refused, never merged.
    ClusterMismatch {
        program_id: [u8; 32],
        program_cluster: String,
        programdata_cluster: String,
    },
    /// Resolved ELF is empty; there is nothing to execute.
    EmptyElf { program_id: [u8; 32] },
    /// Resolved ELF exceeds what one loader account can hold.
    ElfTooLarge {
        program_id: [u8; 32],
        len: usize,
        max: usize,
    },
    /// Two observations of the same account contradict each other
    /// at the same cluster and context slot (or duplicate slots
    /// inside one fetch disagree). Account state at one slot is
    /// one thing; picking either observation would be a guess, so
    /// resolution is refused until a consistent refetch.
    AmbiguousObservation {
        program_id: [u8; 32],
        detail: String,
    },
}

impl ElfResolveError {
    /// Stable bucket name for coverage accounting.
    pub fn kind(&self) -> &'static str {
        match self {
            ElfResolveError::NotFetched { .. } => "not-fetched",
            ElfResolveError::MissingAccount { .. } => "missing-account",
            ElfResolveError::NotExecutable { .. } => "not-executable",
            ElfResolveError::NativeProgram { .. } => "native-program",
            ElfResolveError::UnknownLoader { .. } => "unknown-loader",
            ElfResolveError::NeedsProgramData { .. } => "needs-programdata",
            ElfResolveError::ProgramDataMissing { .. } => "programdata-missing",
            ElfResolveError::ProgramDataMalformed { .. } => "programdata-malformed",
            ElfResolveError::MalformedLoaderState { .. } => "malformed-loader-state",
            ElfResolveError::ContextSlotMismatch { .. } => "context-slot-mismatch",
            ElfResolveError::ClusterMismatch { .. } => "cluster-mismatch",
            ElfResolveError::EmptyElf { .. } => "empty-elf",
            ElfResolveError::ElfTooLarge { .. } => "elf-too-large",
            ElfResolveError::AmbiguousObservation { .. } => "ambiguous-observation",
        }
    }
}

impl fmt::Display for ElfResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {self:?}", self.kind())
    }
}

impl std::error::Error for ElfResolveError {}

fn check_elf(program_id: [u8; 32], elf: &[u8]) -> Result<(), ElfResolveError> {
    if elf.is_empty() {
        return Err(ElfResolveError::EmptyElf { program_id });
    }
    if elf.len() > MAX_SINGLE_ELF_BYTES {
        return Err(ElfResolveError::ElfTooLarge {
            program_id,
            len: elf.len(),
            max: MAX_SINGLE_ELF_BYTES,
        });
    }
    Ok(())
}

/// Latest observation of `key` across chronological fetches.
/// Duplicate slots for `key` inside one fetch must agree exactly,
/// and two fetches of the same cluster at the same context slot
/// must agree exactly: state at one slot cannot be two things,
/// and silently keeping the first (or last) would bind the
/// program to an arbitrarily chosen ELF.
fn latest_observation<'a>(
    fetches: &[&'a AccountFetch],
    key: &[u8; 32],
    program_id: &[u8; 32],
) -> Result<Option<(&'a AccountFetch, &'a crate::devnet_accounts::AccountSlot)>, ElfResolveError> {
    let ambiguous = |detail: String| ElfResolveError::AmbiguousObservation {
        program_id: *program_id,
        detail,
    };
    let mut observations: Vec<(&AccountFetch, &crate::devnet_accounts::AccountSlot)> = Vec::new();
    for fetch in fetches {
        let mut in_fetch = fetch.accounts.iter().filter(|slot| slot.pubkey == *key);
        let Some(slot) = in_fetch.next() else {
            continue;
        };
        if in_fetch.any(|dup| dup.account != slot.account) {
            return Err(ambiguous(format!(
                "duplicate slots for {} in one fetch disagree",
                to_hex(key)
            )));
        }
        observations.push((fetch, slot));
    }
    // Every same-cluster, same-context-slot pair must agree, not
    // just neighbours: 500=A, 501=B, 500=C is still contradictory.
    for (i, (fetch, slot)) in observations.iter().enumerate() {
        for (prev_fetch, prev_slot) in &observations[..i] {
            if prev_fetch.provenance.cluster == fetch.provenance.cluster
                && prev_fetch.provenance.context_slot.is_some()
                && prev_fetch.provenance.context_slot == fetch.provenance.context_slot
                && prev_slot.account != slot.account
            {
                return Err(ambiguous(format!(
                    "observations of {} on {} at context slot {:?} disagree",
                    to_hex(key),
                    fetch.provenance.cluster,
                    fetch.provenance.context_slot,
                )));
            }
        }
    }
    Ok(observations.into_iter().last())
}

/// Extract one program's ELF from already-fetched accounts. Fetches
/// are in chronological order and a later fetch of the same key
/// supersedes an earlier one (a refetch after a missing report or
/// an upgrade is the current observation; the stale one must not
/// shadow it). Then, for the upgradeable loader, the programdata
/// account is resolved the same way, so the natural two-step
/// flow — fetch program, read [`ElfResolveError::NeedsProgramData`],
/// fetch programdata, call again with both fetches — works without
/// merging fetch values by hand.
pub fn extract_program_elf(
    fetches: &[&AccountFetch],
    program_id: &[u8; 32],
) -> Result<ProgramElf, ElfResolveError> {
    let found = latest_observation(fetches, program_id, program_id)?;
    let (fetch, slot) = found.ok_or(ElfResolveError::NotFetched {
        program_id: *program_id,
    })?;
    let account = slot
        .account
        .as_ref()
        .ok_or(ElfResolveError::MissingAccount {
            program_id: *program_id,
        })?;
    if !account.executable {
        return Err(ElfResolveError::NotExecutable {
            program_id: *program_id,
        });
    }
    let loader = LoaderKind::from_owner(&account.owner);
    let program_slot = fetch.provenance.context_slot;
    match loader {
        LoaderKind::Native => Err(ElfResolveError::NativeProgram {
            program_id: *program_id,
        }),
        LoaderKind::Other => Err(ElfResolveError::UnknownLoader {
            program_id: *program_id,
            owner: account.owner,
        }),
        LoaderKind::BpfLoaderV1 | LoaderKind::BpfLoaderV2 => {
            // ELF is the program account's own data.
            check_elf(*program_id, &account.data)?;
            Ok(ProgramElf {
                program_id: *program_id,
                loader,
                elf_sha256: sha256(&account.data),
                elf: account.data.clone(),
                programdata_address: None,
                deploy_slot: None,
                upgrade_authority: None,
                slot_binding: match program_slot {
                    Some(slot) => SlotBinding::SameSlot(slot),
                    None => SlotBinding::Unknown,
                },
                cluster: fetch.provenance.cluster.clone(),
            })
        }
        LoaderKind::Upgradeable => {
            let state = decode_upgradeable_loader_state(&account.data).map_err(|detail| {
                ElfResolveError::MalformedLoaderState {
                    program_id: *program_id,
                    detail,
                }
            })?;
            let programdata_address = match state {
                UpgradeableLoaderState::Program {
                    programdata_address,
                } => programdata_address,
                other => {
                    return Err(ElfResolveError::MalformedLoaderState {
                        program_id: *program_id,
                        detail: format!(
                            "executable upgradeable-loader account decodes as {} state, \
                             expected program state",
                            other.kind_str()
                        ),
                    });
                }
            };
            let pd_found = latest_observation(fetches, &programdata_address, program_id)?;
            let (pd_fetch, pd_slot) = pd_found.ok_or(ElfResolveError::NeedsProgramData {
                program_id: *program_id,
                programdata_address,
            })?;
            if pd_fetch.provenance.cluster != fetch.provenance.cluster {
                return Err(ElfResolveError::ClusterMismatch {
                    program_id: *program_id,
                    program_cluster: fetch.provenance.cluster.clone(),
                    programdata_cluster: pd_fetch.provenance.cluster.clone(),
                });
            }
            let pd_account =
                pd_slot
                    .account
                    .as_ref()
                    .ok_or(ElfResolveError::ProgramDataMissing {
                        program_id: *program_id,
                        programdata_address,
                    })?;
            let malformed = |detail: String| ElfResolveError::ProgramDataMalformed {
                program_id: *program_id,
                programdata_address,
                detail,
            };
            if LoaderKind::from_owner(&pd_account.owner) != LoaderKind::Upgradeable {
                return Err(malformed(format!(
                    "programdata owner {} is not the upgradeable loader",
                    to_hex(&pd_account.owner)
                )));
            }
            if pd_account.executable {
                return Err(malformed(
                    "programdata account is executable; programdata is never executable"
                        .to_string(),
                ));
            }
            let pd_state = decode_upgradeable_loader_state(&pd_account.data).map_err(&malformed)?;
            let (deploy_slot, upgrade_authority, elf_len, elf_sha256) = match pd_state {
                UpgradeableLoaderState::ProgramData {
                    slot,
                    upgrade_authority,
                    elf_len,
                    elf_sha256,
                } => (slot, upgrade_authority, elf_len, elf_sha256),
                other => {
                    return Err(malformed(format!(
                        "programdata account decodes as {} state, expected programdata",
                        other.kind_str()
                    )));
                }
            };
            let elf = pd_account.data[PROGRAMDATA_METADATA_SIZE..].to_vec();
            // The decoded length/hash cover exactly these bytes; a
            // mismatch would mean the decoder and the slice disagree.
            if elf.len() != elf_len || sha256(&elf) != elf_sha256 {
                return Err(malformed(
                    "programdata ELF slice disagrees with decoded length/hash".to_string(),
                ));
            }
            check_elf(*program_id, &elf)?;
            let slot_binding = match (program_slot, pd_fetch.provenance.context_slot) {
                (Some(a), Some(b)) if a != b => {
                    return Err(ElfResolveError::ContextSlotMismatch {
                        program_id: *program_id,
                        program_slot: a,
                        programdata_slot: b,
                    });
                }
                (Some(a), Some(_)) => SlotBinding::SameSlot(a),
                _ => SlotBinding::Unknown,
            };
            Ok(ProgramElf {
                program_id: *program_id,
                loader,
                elf,
                elf_sha256,
                programdata_address: Some(programdata_address),
                deploy_slot: Some(deploy_slot),
                upgrade_authority,
                slot_binding,
                cluster: fetch.provenance.cluster.clone(),
            })
        }
    }
}

/// What a cache insert did. Replacements and conflicts are always
/// named; a cached ELF is never silently swapped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertOutcome {
    Inserted,
    /// Same program, same ELF hash already cached; nothing changed.
    AlreadyCachedSame,
    /// Upgradeable program re-deployed at a newer deploy slot; the
    /// older ELF was replaced and its hash is reported.
    ReplacedNewerDeploy {
        old_elf_sha256: [u8; 32],
    },
    /// Same ELF bytes re-observed at a newer deploy slot; the
    /// cached binding (deploy slot, slot binding, programdata)
    /// was refreshed. Without this the cache would keep the old
    /// deploy slot and later accept an intermediate deployment
    /// that is actually stale.
    RefreshedNewerDeploySameElf {
        old_deploy_slot: u64,
        new_deploy_slot: u64,
    },
    /// Same ELF and deploy slot, but the binding itself was
    /// strengthened or moved by a strictly newer observation
    /// (unknown slot binding became same-slot, or the
    /// programdata/upgrade-authority binding changed at a newer
    /// observed slot). The refreshed binding replaces the old
    /// one and is counted separately from a plain re-insert.
    RefreshedBindingSameElf,
}

/// Why a cache insert was refused. The cache is unchanged on error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheError {
    /// `elf_sha256` does not match `elf`; the binding is broken.
    BindingMismatch {
        program_id: [u8; 32],
    },
    EmptyElf {
        program_id: [u8; 32],
    },
    ElfTooLarge {
        program_id: [u8; 32],
        len: usize,
        max: usize,
    },
    /// Program-count cap reached; refused, not evicted.
    CacheFullPrograms {
        max: usize,
    },
    /// Summed-bytes cap would be exceeded; refused, not evicted.
    CacheFullBytes {
        max: usize,
    },
    /// Same program, different ELF, and no newer deploy slot proves
    /// the incoming ELF supersedes the cached one (same/unknown
    /// deploy slot, or an immutable loader whose bytes changed —
    /// an inconsistent fetch either way).
    ConflictingElf {
        program_id: [u8; 32],
        cached_elf_sha256: [u8; 32],
        incoming_elf_sha256: [u8; 32],
    },
    /// Incoming deploy slot is older than the cached one.
    StaleDeploy {
        program_id: [u8; 32],
        cached_deploy_slot: u64,
        incoming_deploy_slot: u64,
    },
    /// The binding itself is impossible or contradicts the cached
    /// binding without a newer deploy/observation to explain it:
    /// a native/other-owner "ELF", an upgradeable binding with no
    /// programdata/deploy slot, a direct-loader binding carrying
    /// them, or same-ELF/same-deploy metadata (programdata,
    /// upgrade authority) that changed with no newer observation.
    /// Refused; the cached binding is unchanged.
    ConflictingBinding {
        program_id: [u8; 32],
        detail: String,
    },
}

impl CacheError {
    /// Stable bucket name for coverage accounting.
    pub fn kind(&self) -> &'static str {
        match self {
            CacheError::BindingMismatch { .. } => "binding-mismatch",
            CacheError::EmptyElf { .. } => "empty-elf",
            CacheError::ElfTooLarge { .. } => "elf-too-large",
            CacheError::CacheFullPrograms { .. } => "cache-full-programs",
            CacheError::CacheFullBytes { .. } => "cache-full-bytes",
            CacheError::ConflictingElf { .. } => "conflicting-elf",
            CacheError::StaleDeploy { .. } => "stale-deploy",
            CacheError::ConflictingBinding { .. } => "conflicting-binding",
        }
    }
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CacheError {}

/// Bounded in-memory program ELF cache, keyed by
/// `(cluster, program_id)`: the same program id on devnet and
/// mainnet-beta is two different programs with unrelated ELFs and
/// deploy slots, and neither may shadow or replace the other.
/// The program-count cap counts `(cluster, program)` pairs.
#[derive(Debug, Clone)]
pub struct ProgramElfCache {
    entries: BTreeMap<(String, [u8; 32]), ProgramElf>,
    total_elf_bytes: usize,
    max_programs: usize,
    max_total_elf_bytes: usize,
}

impl Default for ProgramElfCache {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CACHED_PROGRAMS, DEFAULT_MAX_CACHED_ELF_BYTES)
    }
}

impl ProgramElfCache {
    /// Zero caps are raised to 1 so a cache is never unusable by
    /// construction; callers wanting refusal use the insert errors.
    pub fn new(max_programs: usize, max_total_elf_bytes: usize) -> Self {
        ProgramElfCache {
            entries: BTreeMap::new(),
            total_elf_bytes: 0,
            max_programs: max_programs.max(1),
            max_total_elf_bytes: max_total_elf_bytes.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_elf_bytes(&self) -> usize {
        self.total_elf_bytes
    }

    /// The cached ELF for a program when exactly one cluster holds
    /// it. `None` when absent *or* held under several clusters
    /// (ambiguous — use [`ProgramElfCache::get_in_cluster`]).
    pub fn get(&self, program_id: &[u8; 32]) -> Option<&ProgramElf> {
        let mut found = self
            .entries
            .values()
            .filter(|entry| entry.program_id == *program_id);
        match (found.next(), found.next()) {
            (Some(only), None) => Some(only),
            _ => None,
        }
    }

    pub fn get_in_cluster(&self, cluster: &str, program_id: &[u8; 32]) -> Option<&ProgramElf> {
        self.entries.get(&(cluster.to_string(), *program_id))
    }

    /// Cached under any cluster.
    pub fn contains(&self, program_id: &[u8; 32]) -> bool {
        self.entries
            .keys()
            .any(|(_, cached_id)| cached_id == program_id)
    }

    pub fn contains_in_cluster(&self, cluster: &str, program_id: &[u8; 32]) -> bool {
        self.entries
            .contains_key(&(cluster.to_string(), *program_id))
    }

    /// Clusters holding this program id, sorted (deterministic).
    pub fn clusters_for(&self, program_id: &[u8; 32]) -> Vec<String> {
        self.entries
            .keys()
            .filter(|(_, cached_id)| cached_id == program_id)
            .map(|(cluster, _)| cluster.clone())
            .collect()
    }

    /// Cached program ids, deduplicated across clusters, sorted.
    pub fn program_ids(&self) -> Vec<[u8; 32]> {
        self.entries
            .keys()
            .map(|(_, id)| *id)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn insert(&mut self, program: ProgramElf) -> Result<InsertOutcome, CacheError> {
        if sha256(&program.elf) != program.elf_sha256 {
            return Err(CacheError::BindingMismatch {
                program_id: program.program_id,
            });
        }
        if program.elf.is_empty() {
            return Err(CacheError::EmptyElf {
                program_id: program.program_id,
            });
        }
        if program.elf.len() > MAX_SINGLE_ELF_BYTES {
            return Err(CacheError::ElfTooLarge {
                program_id: program.program_id,
                len: program.elf.len(),
                max: MAX_SINGLE_ELF_BYTES,
            });
        }
        // Binding shape: a hand-built ProgramElf must not smuggle
        // an impossible binding into the cache (native/other
        // owner has no ELF; upgradeable requires programdata +
        // deploy slot; direct loaders carry neither).
        let binding_shape_ok = match program.loader {
            LoaderKind::Upgradeable => {
                program.programdata_address.is_some() && program.deploy_slot.is_some()
            }
            LoaderKind::BpfLoaderV1 | LoaderKind::BpfLoaderV2 => {
                program.programdata_address.is_none()
                    && program.deploy_slot.is_none()
                    && program.upgrade_authority.is_none()
            }
            LoaderKind::Native | LoaderKind::Other => false,
        };
        if !binding_shape_ok {
            return Err(CacheError::ConflictingBinding {
                program_id: program.program_id,
                detail: format!(
                    "loader {} with programdata={:?} deploy_slot={:?} \
                     upgrade_authority={:?} is not a possible binding",
                    program.loader.as_str(),
                    program.programdata_address.map(|a| to_hex(&a)),
                    program.deploy_slot,
                    program.upgrade_authority.map(|a| to_hex(&a)),
                ),
            });
        }
        let key = (program.cluster.clone(), program.program_id);
        if let Some(cached) = self.entries.get(&key) {
            if cached.elf_sha256 == program.elf_sha256 {
                if cached.loader != program.loader {
                    return Err(CacheError::ConflictingElf {
                        program_id: program.program_id,
                        cached_elf_sha256: cached.elf_sha256,
                        incoming_elf_sha256: program.elf_sha256,
                    });
                }
                if let (Some(cached_slot), Some(incoming_slot)) =
                    (cached.deploy_slot, program.deploy_slot)
                    && incoming_slot > cached_slot
                {
                    // Same bytes, newer binding: refresh it, or a
                    // later intermediate deploy would look newer
                    // than the stale cached slot and be accepted.
                    self.entries.insert(key, program);
                    return Ok(InsertOutcome::RefreshedNewerDeploySameElf {
                        old_deploy_slot: cached_slot,
                        new_deploy_slot: incoming_slot,
                    });
                }
                if let (Some(cached_slot), Some(incoming_slot)) =
                    (cached.deploy_slot, program.deploy_slot)
                    && incoming_slot < cached_slot
                {
                    // Stale re-observation of the same bytes: keep
                    // the newer cached binding untouched.
                    return Ok(InsertOutcome::AlreadyCachedSame);
                }
                // Same ELF, same deploy slot (or direct loader):
                // binding metadata may only move on a strictly
                // newer observation. A programdata/authority
                // change with no newer observation is a
                // contradiction, not an already-cached no-op, and
                // an unknown-slot re-observation must not weaken
                // a same-slot binding.
                let metadata_changed = cached.programdata_address != program.programdata_address
                    || cached.upgrade_authority != program.upgrade_authority;
                let newer_observation =
                    match (cached.observation_slot(), program.observation_slot()) {
                        (Some(cached_obs), Some(incoming_obs)) => incoming_obs > cached_obs,
                        (None, Some(_)) => true,
                        _ => false,
                    };
                if metadata_changed && !newer_observation {
                    return Err(CacheError::ConflictingBinding {
                        program_id: program.program_id,
                        detail: "same ELF and deploy slot but programdata/\
                                 upgrade-authority binding changed without a \
                                 newer observation"
                            .to_string(),
                    });
                }
                if metadata_changed || newer_observation {
                    self.entries.insert(key, program);
                    return Ok(InsertOutcome::RefreshedBindingSameElf);
                }
                return Ok(InsertOutcome::AlreadyCachedSame);
            }
            match (cached.deploy_slot, program.deploy_slot) {
                (Some(cached_slot), Some(incoming_slot)) if incoming_slot > cached_slot => {
                    let new_total = self
                        .total_elf_bytes
                        .checked_sub(cached.elf.len())
                        .and_then(|t| t.checked_add(program.elf.len()))
                        .ok_or(CacheError::CacheFullBytes {
                            max: self.max_total_elf_bytes,
                        })?;
                    if new_total > self.max_total_elf_bytes {
                        return Err(CacheError::CacheFullBytes {
                            max: self.max_total_elf_bytes,
                        });
                    }
                    let old_elf_sha256 = cached.elf_sha256;
                    self.total_elf_bytes = new_total;
                    self.entries.insert(key, program);
                    return Ok(InsertOutcome::ReplacedNewerDeploy { old_elf_sha256 });
                }
                (Some(cached_slot), Some(incoming_slot)) if incoming_slot < cached_slot => {
                    return Err(CacheError::StaleDeploy {
                        program_id: program.program_id,
                        cached_deploy_slot: cached_slot,
                        incoming_deploy_slot: incoming_slot,
                    });
                }
                _ => {
                    return Err(CacheError::ConflictingElf {
                        program_id: program.program_id,
                        cached_elf_sha256: cached.elf_sha256,
                        incoming_elf_sha256: program.elf_sha256,
                    });
                }
            }
        }
        if self.entries.len() >= self.max_programs {
            return Err(CacheError::CacheFullPrograms {
                max: self.max_programs,
            });
        }
        let new_total = self.total_elf_bytes.checked_add(program.elf.len()).ok_or(
            CacheError::CacheFullBytes {
                max: self.max_total_elf_bytes,
            },
        )?;
        if new_total > self.max_total_elf_bytes {
            return Err(CacheError::CacheFullBytes {
                max: self.max_total_elf_bytes,
            });
        }
        self.total_elf_bytes = new_total;
        self.entries.insert(key, program);
        Ok(InsertOutcome::Inserted)
    }

    /// Resolve and cache each requested program from fetched
    /// accounts. One outcome per requested program, in request
    /// order; a failure for one program never drops the others.
    pub fn ingest(
        &mut self,
        fetches: &[&AccountFetch],
        program_ids: &[[u8; 32]],
    ) -> Vec<IngestOutcome> {
        program_ids
            .iter()
            .map(
                |program_id| match extract_program_elf(fetches, program_id) {
                    Ok(program) => match self.insert(program) {
                        Ok(outcome) => IngestOutcome::Cached {
                            program_id: *program_id,
                            outcome,
                        },
                        Err(error) => IngestOutcome::CacheRefused {
                            program_id: *program_id,
                            error,
                        },
                    },
                    Err(error) => IngestOutcome::Unresolved {
                        program_id: *program_id,
                        error,
                    },
                },
            )
            .collect()
    }
}

/// Per-program result of [`ProgramElfCache::ingest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestOutcome {
    Cached {
        program_id: [u8; 32],
        outcome: InsertOutcome,
    },
    Unresolved {
        program_id: [u8; 32],
        error: ElfResolveError,
    },
    CacheRefused {
        program_id: [u8; 32],
        error: CacheError,
    },
}

impl IngestOutcome {
    pub fn program_id(&self) -> [u8; 32] {
        match self {
            IngestOutcome::Cached { program_id, .. }
            | IngestOutcome::Unresolved { program_id, .. }
            | IngestOutcome::CacheRefused { program_id, .. } => *program_id,
        }
    }

    /// Stable bucket name for coverage accounting.
    pub fn kind(&self) -> &'static str {
        match self {
            IngestOutcome::Cached { .. } => "cached",
            IngestOutcome::CacheRefused { .. } => "cache-refused",
            IngestOutcome::Unresolved { error, .. } => error.kind(),
        }
    }
}

/// Which uncovered programs to fetch next, derived from a replay
/// report. Counts are uncovered transactions invoking the program
/// (once per transaction per program, as `block_replay` counts
/// them), so the plan is ordered by coverage unlocked, not guessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchPlan {
    /// Report slot the cached-ELF proof was judged against.
    pub report_slot: u64,
    /// In the cache *and proven to be the ELF live at
    /// `report_slot`* ([`SlotProof::Proven`]):
    /// `(program_id, uncovered_tx_count)`. Only this list may be
    /// read as coverage the cache already unlocks for the block.
    pub already_cached: Vec<([u8; 32], usize)>,
    /// In the cache for the report's cluster, but not proven for
    /// `report_slot`: `(program_id, uncovered_tx_count,
    /// SlotProof::kind)`. Present, yet not coverage for this
    /// block; a refetch observed at/after the slot (or an older
    /// deployment's ELF, when deployed after it) is still
    /// needed. Never folded into `already_cached`.
    pub cached_unproven_for_slot: Vec<([u8; 32], usize, &'static str)>,
    /// Not cached in the report's cluster: fetch these program
    /// accounts first, then their programdata accounts as
    /// `NeedsProgramData` names them.
    pub to_fetch: Vec<([u8; 32], usize)>,
    /// Report keys with a zero incidence count. They unlock
    /// nothing and need no fetch, so they are partitioned here
    /// instead of inflating any list above.
    pub zero_count_program_keys: Vec<String>,
    /// Report keys that are not 64-char lowercase hex; reported,
    /// never silently dropped or guessed.
    pub unparseable_program_keys: Vec<String>,
    /// The same unparseable keys with their counts, so their
    /// share of the gap is accounted, not just named.
    pub unparseable_program_counts: Vec<(String, usize)>,
    /// Sum of counts in `already_cached` (program-transaction
    /// incidences, see below). Proven-for-slot only.
    pub already_cached_program_tx_count: usize,
    /// Sum of counts in `cached_unproven_for_slot`.
    pub cached_unproven_program_tx_count: usize,
    /// Sum of counts in `to_fetch`.
    pub to_fetch_program_tx_count: usize,
    /// Sum of counts in `unparseable_program_counts`.
    pub unparseable_program_tx_count: usize,
    /// Sum of every count in the source report. Counts are
    /// incidences (one transaction invoking two uncovered
    /// programs contributes to both), so this can exceed
    /// `uncovered_transactions` and must never be reported as
    /// transactions covered or coverable.
    pub total_program_tx_count: usize,
    /// Uncovered transactions in the source report.
    pub uncovered_transactions: usize,
}

impl FetchPlan {
    /// Exact partition accounting: every report entry is in
    /// exactly one of already-cached (proven) / cached-unproven /
    /// to-fetch / unparseable / zero-count, each list's incidences
    /// sum to its stated total, the totals sum to
    /// `total_program_tx_count`, no program id appears in two
    /// partitions, and no zero count hides in a nonzero list.
    pub fn invariant_holds(&self) -> bool {
        let sum = |items: &[([u8; 32], usize)]| {
            items
                .iter()
                .try_fold(0usize, |acc, (_, count)| acc.checked_add(*count))
        };
        let unproven_sum = self
            .cached_unproven_for_slot
            .iter()
            .try_fold(0usize, |acc, (_, count, _)| acc.checked_add(*count));
        let unparseable_sum = self
            .unparseable_program_counts
            .iter()
            .try_fold(0usize, |acc, (_, count)| acc.checked_add(*count));
        let mut ids: Vec<[u8; 32]> = Vec::new();
        ids.extend(self.already_cached.iter().map(|(id, _)| *id));
        ids.extend(self.cached_unproven_for_slot.iter().map(|(id, _, _)| *id));
        ids.extend(self.to_fetch.iter().map(|(id, _)| *id));
        let distinct = ids.iter().collect::<std::collections::BTreeSet<_>>().len();
        sum(&self.already_cached) == Some(self.already_cached_program_tx_count)
            && unproven_sum == Some(self.cached_unproven_program_tx_count)
            && sum(&self.to_fetch) == Some(self.to_fetch_program_tx_count)
            && unparseable_sum == Some(self.unparseable_program_tx_count)
            && self
                .already_cached_program_tx_count
                .checked_add(self.cached_unproven_program_tx_count)
                .and_then(|n| n.checked_add(self.to_fetch_program_tx_count))
                .and_then(|n| n.checked_add(self.unparseable_program_tx_count))
                == Some(self.total_program_tx_count)
            && distinct == ids.len()
            && self.already_cached.iter().all(|(_, count)| *count > 0)
            && self
                .cached_unproven_for_slot
                .iter()
                .all(|(_, count, reason)| *count > 0 && *reason != SlotProof::Proven.kind())
            && self.to_fetch.iter().all(|(_, count)| *count > 0)
            && self
                .unparseable_program_counts
                .iter()
                .all(|(key, count)| *count > 0 && parse_hex_32(key).is_none())
            && self.unparseable_program_keys.len() == self.unparseable_program_counts.len()
            && self
                .unparseable_program_keys
                .iter()
                .zip(&self.unparseable_program_counts)
                .all(|(key, (counted_key, _))| key == counted_key)
    }

    pub fn summary_line(&self) -> String {
        format!(
            "report_slot={} uncovered_transactions={} incidences total={} \
             already_cached_proven={} ({} programs) cached_unproven={} ({} programs) \
             to_fetch={} ({} programs) unparseable={} ({} keys) zero_count_keys={}",
            self.report_slot,
            self.uncovered_transactions,
            self.total_program_tx_count,
            self.already_cached_program_tx_count,
            self.already_cached.len(),
            self.cached_unproven_program_tx_count,
            self.cached_unproven_for_slot.len(),
            self.to_fetch_program_tx_count,
            self.to_fetch.len(),
            self.unparseable_program_tx_count,
            self.unparseable_program_keys.len(),
            self.zero_count_program_keys.len(),
        )
    }
}

fn parse_hex_32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (nibble(bytes[2 * i])? << 4) | nibble(bytes[2 * i + 1])?;
    }
    Some(out)
}

/// Build the fetch plan for a replay report against the cache.
/// A program cached only under a different cluster than the
/// report's counts as `to_fetch`, not cached: another cluster's
/// ELF cannot cover this cluster's transactions. A program
/// cached in the report's cluster counts as `already_cached`
/// only when its ELF is proven live at the report's slot
/// ([`ProgramElf::proof_for_slot`]); otherwise it is
/// `cached_unproven_for_slot` with the reason named. Lists sort
/// by uncovered count descending, then program id, so the order
/// is deterministic and coverage-first.
pub fn fetch_plan_from_replay(report: &BlockReplayReport, cache: &ProgramElfCache) -> FetchPlan {
    let mut already_cached = Vec::new();
    let mut cached_unproven_for_slot = Vec::new();
    let mut to_fetch = Vec::new();
    let mut zero_count_program_keys = Vec::new();
    let mut unparseable_program_keys = Vec::new();
    let mut unparseable_program_counts = Vec::new();
    for (hex, count) in &report.uncovered_program_counts {
        if *count == 0 {
            zero_count_program_keys.push(hex.clone());
            continue;
        }
        match parse_hex_32(hex) {
            Some(program_id) => match cache.get_in_cluster(&report.cluster, &program_id) {
                Some(cached) => {
                    let proof = cached.proof_for_slot(report.slot);
                    if proof.is_proven() {
                        already_cached.push((program_id, *count));
                    } else {
                        cached_unproven_for_slot.push((program_id, *count, proof.kind()));
                    }
                }
                None => to_fetch.push((program_id, *count)),
            },
            None => {
                unparseable_program_keys.push(hex.clone());
                unparseable_program_counts.push((hex.clone(), *count));
            }
        }
    }
    let sum = |items: &[([u8; 32], usize)]| {
        items
            .iter()
            .fold(0usize, |acc, (_, count)| acc.saturating_add(*count))
    };
    let already_cached_program_tx_count = sum(&already_cached);
    let cached_unproven_program_tx_count = cached_unproven_for_slot
        .iter()
        .fold(0usize, |acc, (_, count, _)| acc.saturating_add(*count));
    let to_fetch_program_tx_count = sum(&to_fetch);
    let unparseable_program_tx_count = unparseable_program_counts
        .iter()
        .fold(0usize, |acc, (_, count)| acc.saturating_add(*count));
    let by_coverage =
        |a: &([u8; 32], usize), b: &([u8; 32], usize)| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0));
    already_cached.sort_by(by_coverage);
    cached_unproven_for_slot.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    to_fetch.sort_by(by_coverage);
    FetchPlan {
        report_slot: report.slot,
        already_cached,
        cached_unproven_for_slot,
        to_fetch,
        zero_count_program_keys,
        unparseable_program_keys,
        unparseable_program_counts,
        already_cached_program_tx_count,
        cached_unproven_program_tx_count,
        to_fetch_program_tx_count,
        unparseable_program_tx_count,
        total_program_tx_count: already_cached_program_tx_count
            .saturating_add(cached_unproven_program_tx_count)
            .saturating_add(to_fetch_program_tx_count)
            .saturating_add(unparseable_program_tx_count),
        uncovered_transactions: report.uncovered,
    }
}

/// Read the unsupported program out of a pipeline admission error,
/// so a caller can route it into fetch/cache/execute. `None` for
/// every other admission error. Pipeline admission itself is
/// unchanged and still rejects the transaction.
pub fn pipeline_unsupported_program(error: &AdmissionError) -> Option<[u8; 32]> {
    match error {
        AdmissionError::UnsupportedProgram(program) => Some(*program),
        _ => None,
    }
}

/// What a caller expects from one cached execution, for compared
/// proof. Every field is optional; absent fields are not compared,
/// and a field that cannot be compared is reported not-compared
/// with its reason, never matched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComparedExpectation {
    /// Expected `ExecutionOutcome::kind` (`exited_zero`, …).
    pub outcome_kind: Option<&'static str>,
    pub return_value: Option<u64>,
    /// Expected final lamports per account key. Compared against
    /// the execution's account diffs; an account absent from the
    /// diffs (not invoked, or execution did not complete) is
    /// not-compared, not matched.
    pub final_lamports: BTreeMap<[u8; 32], u64>,
    /// Expected SHA-256 of final account data per account key.
    /// Compared against `AccountDiff::data_after_sha256`; absent
    /// from the diffs is not-compared, as with lamports.
    pub final_data_sha256: BTreeMap<[u8; 32], [u8; 32]>,
    /// Expected final owner per account key.
    pub final_owner: BTreeMap<[u8; 32], [u8; 32]>,
    /// Expected final data length per account key. Redundant
    /// with `final_data_sha256` when both are supplied, and
    /// compared independently so a length-only expectation is
    /// still a real comparison.
    pub final_data_len: BTreeMap<[u8; 32], usize>,
    /// Expected return data. Compared only for a completed
    /// (`Exited`) run; a failed run's handler return data is
    /// not committed canonically, so it is not-compared there.
    pub return_data: Option<ReturnDataExpectation>,
    /// Canonical CU recorded by the source chain, if any. Always
    /// not-compared: local consumption is interpreter model units,
    /// not canonical CU.
    pub recorded_cu: Option<u64>,
}

/// Expected `sol_set_return_data` result: absent, or present
/// with the setting program, exact length, and SHA-256 of the
/// bytes (bytes themselves are not retained in the expectation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnDataExpectation {
    Absent,
    Present {
        program_id: [u8; 32],
        data_len: usize,
        data_sha256: [u8; 32],
    },
}

/// Compared-proof verdict for one execution. `Matched` requires at
/// least one field actually compared and no divergences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparedProof {
    pub verdict: Verdict,
    /// Field names actually compared (`outcome_kind`,
    /// `return_value`, `final_lamports:<hex>`, …).
    pub compared: Vec<String>,
    /// One message per differing field or account-diff violation.
    pub divergences: Vec<String>,
    /// One message per expected field that could not be compared,
    /// naming why.
    pub not_compared: Vec<String>,
}

/// One cached execution plus its compared proof.
#[derive(Debug, Clone)]
pub struct ComparedExecution {
    pub program_id: [u8; 32],
    /// Cluster whose cached ELF ran (copied from the binding).
    pub cluster: String,
    pub elf_sha256: [u8; 32],
    /// Binding the ELF ran under, copied so a proof consumer can
    /// judge slot provenance (`proof_for_slot`) without reaching
    /// back into the cache. A matched proof under
    /// `SlotBinding::Unknown` is a local comparison only; it
    /// does not prove the ELF was live at any particular slot.
    pub loader: LoaderKind,
    pub programdata_address: Option<[u8; 32]>,
    pub deploy_slot: Option<u64>,
    pub slot_binding: SlotBinding,
    pub report: ExecutionReport,
    pub proof: ComparedProof,
}

impl ComparedExecution {
    /// Proof (or the named lack of it) that the ELF that ran was
    /// live at `slot`. A `Matched` verdict with anything other
    /// than [`SlotProof::Proven`] here must not be counted as
    /// covering a transaction from `slot`.
    pub fn proof_for_slot(&self, slot: u64) -> SlotProof {
        slot_proof(self.loader, self.deploy_slot, self.slot_binding, slot)
    }
}

/// Why a cached execution could not start. Distinct from a guest
/// error: nothing ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecuteCachedError {
    /// Program not in the cache; fetch and ingest it first.
    CacheMiss { program_id: [u8; 32] },
    /// Invocation names a different program than the cache key.
    ProgramMismatch {
        cache_program_id: [u8; 32],
        invocation_program_id: [u8; 32],
    },
    /// Caller supplied an expected ELF hash that disagrees with the
    /// cached binding; refused rather than executing either ELF.
    BindingMismatch {
        program_id: [u8; 32],
        cached_elf_sha256: [u8; 32],
        expected_elf_sha256: [u8; 32],
    },
    /// Cached under several clusters and the caller did not name
    /// one; executing either ELF would be a guess.
    AmbiguousCluster {
        program_id: [u8; 32],
        clusters: Vec<String>,
    },
}

impl ExecuteCachedError {
    /// Stable bucket name for coverage accounting.
    pub fn kind(&self) -> &'static str {
        match self {
            ExecuteCachedError::CacheMiss { .. } => "cache-miss",
            ExecuteCachedError::ProgramMismatch { .. } => "program-mismatch",
            ExecuteCachedError::BindingMismatch { .. } => "binding-mismatch",
            ExecuteCachedError::AmbiguousCluster { .. } => "ambiguous-cluster",
        }
    }
}

impl fmt::Display for ExecuteCachedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ExecuteCachedError {}

/// Execute a cached program's ELF with the cache binding enforced
/// (`require_program_binding` against the cached SHA-256), then
/// compare against `expect`. The invocation's own binding, if set,
/// must agree with the cache or nothing runs.
pub fn execute_cached(
    cache: &ProgramElfCache,
    program_id: &[u8; 32],
    invocation: Invocation,
    expect: &ComparedExpectation,
) -> Result<ComparedExecution, ExecuteCachedError> {
    let clusters = cache.clusters_for(program_id);
    match clusters.len() {
        0 => Err(ExecuteCachedError::CacheMiss {
            program_id: *program_id,
        }),
        1 => execute_cached_in_cluster(cache, &clusters[0], program_id, invocation, expect),
        _ => Err(ExecuteCachedError::AmbiguousCluster {
            program_id: *program_id,
            clusters,
        }),
    }
}

/// [`execute_cached`] against one named cluster's cached ELF.
pub fn execute_cached_in_cluster(
    cache: &ProgramElfCache,
    cluster: &str,
    program_id: &[u8; 32],
    mut invocation: Invocation,
    expect: &ComparedExpectation,
) -> Result<ComparedExecution, ExecuteCachedError> {
    let program =
        cache
            .get_in_cluster(cluster, program_id)
            .ok_or(ExecuteCachedError::CacheMiss {
                program_id: *program_id,
            })?;
    if invocation.program_id != *program_id {
        return Err(ExecuteCachedError::ProgramMismatch {
            cache_program_id: *program_id,
            invocation_program_id: invocation.program_id,
        });
    }
    if let Some(expected) = invocation.expected_elf_sha256
        && expected != program.elf_sha256
    {
        return Err(ExecuteCachedError::BindingMismatch {
            program_id: *program_id,
            cached_elf_sha256: program.elf_sha256,
            expected_elf_sha256: expected,
        });
    }
    invocation.expected_elf_sha256 = Some(program.elf_sha256);
    invocation.require_program_binding = true;
    let inner_expect = Expectation {
        outcome_kind: expect.outcome_kind,
        return_value: expect.return_value,
    };
    let report = execute(&program.elf, &invocation, &inner_expect);
    let proof = compare(&report, expect);
    Ok(ComparedExecution {
        program_id: *program_id,
        cluster: program.cluster.clone(),
        elf_sha256: program.elf_sha256,
        loader: program.loader,
        programdata_address: program.programdata_address,
        deploy_slot: program.deploy_slot,
        slot_binding: program.slot_binding,
        report,
        proof,
    })
}

fn compare(report: &ExecutionReport, expect: &ComparedExpectation) -> ComparedProof {
    let mut compared = Vec::new();
    let mut divergences = Vec::new();
    let mut not_compared = Vec::new();

    if expect.outcome_kind.is_none()
        && expect.return_value.is_none()
        && expect.final_lamports.is_empty()
        && expect.final_data_sha256.is_empty()
        && expect.final_owner.is_empty()
        && expect.final_data_len.is_empty()
        && expect.return_data.is_none()
        && expect.recorded_cu.is_none()
    {
        not_compared.push("no expectation fields supplied: nothing was compared".to_string());
    }
    if let Some(kind) = expect.outcome_kind {
        compared.push("outcome_kind".to_string());
        if report.outcome.kind() != kind {
            divergences.push(format!(
                "outcome_kind: expected {kind}, actual {} ({:?})",
                report.outcome.kind(),
                report.outcome
            ));
        }
    }
    if let Some(expected_rv) = expect.return_value {
        match &report.outcome {
            ExecutionOutcome::Exited { return_value } => {
                compared.push("return_value".to_string());
                if *return_value != expected_rv {
                    divergences.push(format!(
                        "return_value: expected {expected_rv}, actual {return_value}"
                    ));
                }
            }
            other => not_compared.push(format!(
                "return_value: execution ended as {}, no return value to compare",
                other.kind()
            )),
        }
    }
    if let Some(expected_rd) = &expect.return_data {
        match &report.outcome {
            ExecutionOutcome::Exited { .. } => {
                compared.push("return_data".to_string());
                match (expected_rd, &report.return_data) {
                    (ReturnDataExpectation::Absent, None) => {}
                    (ReturnDataExpectation::Absent, Some((program, data))) => {
                        divergences.push(format!(
                            "return_data: expected absent, actual {} bytes from {}",
                            data.len(),
                            to_hex(program)
                        ));
                    }
                    (ReturnDataExpectation::Present { .. }, None) => {
                        divergences.push("return_data: expected present, actual absent".to_string())
                    }
                    (
                        ReturnDataExpectation::Present {
                            program_id,
                            data_len,
                            data_sha256,
                        },
                        Some((actual_program, data)),
                    ) => {
                        if actual_program != program_id
                            || data.len() != *data_len
                            || sha256(data) != *data_sha256
                        {
                            divergences.push(format!(
                                "return_data: expected program {} len {data_len} sha256 {}, \
                                 actual program {} len {} sha256 {}",
                                to_hex(program_id),
                                to_hex(data_sha256),
                                to_hex(actual_program),
                                data.len(),
                                to_hex(&sha256(data)),
                            ));
                        }
                    }
                }
            }
            other => not_compared.push(format!(
                "return_data: execution ended as {}; return data from a \
                 non-completed run is not committed and not compared",
                other.kind()
            )),
        }
    }
    // A key with several diffs (e.g. a real all-zero account plus
    // the synthetic global-violation diff sbpf_devnet keys by
    // [0; 32]) is ambiguous: comparing against the first would
    // fabricate a field comparison, so it is not-compared.
    let unique_diff = |key: &[u8; 32]| {
        let mut matches = report.account_diffs.iter().filter(|d| d.key == *key);
        match (matches.next(), matches.next()) {
            (Some(diff), None) => Ok(Some(diff)),
            (None, _) => Ok(None),
            (Some(_), Some(_)) => Err(()),
        }
    };
    macro_rules! compare_final {
        ($map:expr, $field:literal, $check:expr) => {
            for (key, expected) in $map {
                match unique_diff(key) {
                    Ok(Some(diff)) => {
                        compared.push(format!("{}:{}", $field, to_hex(key)));
                        let check: &dyn Fn(&crate::sbpf_devnet::AccountDiff) -> Option<String> =
                            &$check;
                        if let Some(message) = check(diff) {
                            divergences.push(message);
                        }
                        let _ = expected;
                    }
                    Ok(None) => not_compared.push(format!(
                        "{} {}: account absent from execution diffs \
                         (not invoked or execution did not complete)",
                        $field,
                        to_hex(key)
                    )),
                    Err(()) => not_compared.push(format!(
                        "{} {}: multiple execution diffs for this account; \
                         ambiguous, not compared against any of them",
                        $field,
                        to_hex(key)
                    )),
                }
            }
        };
    }
    compare_final!(
        &expect.final_lamports,
        "final_lamports",
        |diff: &crate::sbpf_devnet::AccountDiff| {
            let expected = expect.final_lamports[&diff.key];
            (diff.lamports_after != expected).then(|| {
                format!(
                    "final_lamports {}: expected {expected}, actual {}",
                    to_hex(&diff.key),
                    diff.lamports_after
                )
            })
        }
    );
    compare_final!(
        &expect.final_data_sha256,
        "final_data_sha256",
        |diff: &crate::sbpf_devnet::AccountDiff| {
            let expected = expect.final_data_sha256[&diff.key];
            (diff.data_after_sha256 != expected).then(|| {
                format!(
                    "final_data_sha256 {}: expected {}, actual {}",
                    to_hex(&diff.key),
                    to_hex(&expected),
                    to_hex(&diff.data_after_sha256)
                )
            })
        }
    );
    compare_final!(
        &expect.final_owner,
        "final_owner",
        |diff: &crate::sbpf_devnet::AccountDiff| {
            let expected = expect.final_owner[&diff.key];
            (diff.owner_after != expected).then(|| {
                format!(
                    "final_owner {}: expected {}, actual {}",
                    to_hex(&diff.key),
                    to_hex(&expected),
                    to_hex(&diff.owner_after)
                )
            })
        }
    );
    compare_final!(
        &expect.final_data_len,
        "final_data_len",
        |diff: &crate::sbpf_devnet::AccountDiff| {
            let expected = expect.final_data_len[&diff.key];
            (diff.data_len_after != expected).then(|| {
                format!(
                    "final_data_len {}: expected {expected}, actual {}",
                    to_hex(&diff.key),
                    diff.data_len_after
                )
            })
        }
    );
    if let Some(cu) = expect.recorded_cu {
        not_compared.push(format!(
            "recorded_cu {cu}: local consumption is interpreter model units, \
             not canonical CU; never compared"
        ));
    }
    // Account-diff violations are divergences even when every
    // compared field matches (same rule as sbpf_devnet::verdict).
    for diff in &report.account_diffs {
        for violation in &diff.violations {
            divergences.push(format!(
                "account {} violation: {violation}",
                to_hex(&diff.key)
            ));
        }
    }
    if report.verdict == Verdict::Diverged && divergences.is_empty() {
        divergences.push("sbpf_devnet verdict diverged".to_string());
    }

    let verdict = if !divergences.is_empty() {
        Verdict::Diverged
    } else if compared.is_empty() {
        Verdict::NotCompared
    } else {
        Verdict::Matched
    };
    ComparedProof {
        verdict,
        compared,
        divergences,
        not_compared,
    }
}

/// Exact coverage accounting over ingest + execute steps.
/// Invariants: `requested == cached + cache_refused + unresolved`
/// (unresolved bucketed by [`ElfResolveError::kind`], refusals by
/// [`CacheError::kind`], cached split by insert outcome) and
/// `executed == matched + diverged + not_compared`, with
/// execution start refusals counted separately by
/// [`ExecuteCachedError::kind`] so attempts that never ran do
/// not vanish from the denominator. A `matched` run may still
/// carry not-compared fields (e.g. recorded CU); those runs are
/// sub-counted in `matched_with_not_compared`, never silently
/// presented as fully compared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PipeCoverage {
    pub requested: usize,
    pub cached: usize,
    /// `cached` split by insert outcome; sums to `cached`.
    pub cached_inserted: usize,
    pub cached_already_same: usize,
    pub cached_refreshed_same_elf: usize,
    pub cached_refreshed_binding_same_elf: usize,
    pub cached_replaced_newer_deploy: usize,
    pub cache_refused: usize,
    pub cache_refused_by_kind: BTreeMap<&'static str, usize>,
    pub unresolved_by_kind: BTreeMap<&'static str, usize>,
    pub executed: usize,
    pub matched: usize,
    /// Subset of `matched` whose proof still has not-compared
    /// fields; `matched - matched_with_not_compared` is the
    /// fully-compared count.
    pub matched_with_not_compared: usize,
    /// Executed runs whose ELF pairing was not slot-proven
    /// (`SlotBinding::Unknown`); subset of `executed`.
    pub executed_unknown_slot_binding: usize,
    /// Subset of `matched` (and of
    /// `executed_unknown_slot_binding`) matched under an
    /// unknown slot binding: a local comparison only, never
    /// proof the ELF was live at any particular slot, so it
    /// must not be counted as block coverage.
    pub matched_unknown_slot_binding: usize,
    pub diverged: usize,
    pub not_compared: usize,
    /// Execution attempts refused before anything ran
    /// (cache miss, binding mismatch, …), bucketed by kind.
    /// Total attempts = `executed + execute_refused`.
    pub execute_refused: usize,
    pub execute_refused_by_kind: BTreeMap<&'static str, usize>,
    /// Field-level totals over executed runs.
    pub compared_fields: usize,
    pub divergence_fields: usize,
    pub not_compared_fields: usize,
    /// Execution outcome kinds over executed runs; sums to
    /// `executed`.
    pub outcome_counts: BTreeMap<&'static str, usize>,
}

impl PipeCoverage {
    pub fn record_ingest(&mut self, outcomes: &[IngestOutcome]) {
        for outcome in outcomes {
            self.requested = self.requested.saturating_add(1);
            match outcome {
                IngestOutcome::Cached { outcome, .. } => {
                    self.cached = self.cached.saturating_add(1);
                    let slot = match outcome {
                        InsertOutcome::Inserted => &mut self.cached_inserted,
                        InsertOutcome::AlreadyCachedSame => &mut self.cached_already_same,
                        InsertOutcome::RefreshedNewerDeploySameElf { .. } => {
                            &mut self.cached_refreshed_same_elf
                        }
                        InsertOutcome::RefreshedBindingSameElf => {
                            &mut self.cached_refreshed_binding_same_elf
                        }
                        InsertOutcome::ReplacedNewerDeploy { .. } => {
                            &mut self.cached_replaced_newer_deploy
                        }
                    };
                    *slot = slot.saturating_add(1);
                }
                IngestOutcome::CacheRefused { error, .. } => {
                    self.cache_refused = self.cache_refused.saturating_add(1);
                    let count = self.cache_refused_by_kind.entry(error.kind()).or_insert(0);
                    *count = count.saturating_add(1);
                }
                IngestOutcome::Unresolved { error, .. } => {
                    let count = self.unresolved_by_kind.entry(error.kind()).or_insert(0);
                    *count = count.saturating_add(1);
                }
            }
        }
    }

    pub fn record_execution(&mut self, execution: &ComparedExecution) {
        self.executed = self.executed.saturating_add(1);
        let unknown_binding = execution.slot_binding == SlotBinding::Unknown;
        if unknown_binding {
            self.executed_unknown_slot_binding =
                self.executed_unknown_slot_binding.saturating_add(1);
        }
        match execution.proof.verdict {
            Verdict::Matched => {
                self.matched = self.matched.saturating_add(1);
                if !execution.proof.not_compared.is_empty() {
                    self.matched_with_not_compared =
                        self.matched_with_not_compared.saturating_add(1);
                }
                if unknown_binding {
                    self.matched_unknown_slot_binding =
                        self.matched_unknown_slot_binding.saturating_add(1);
                }
            }
            Verdict::Diverged => self.diverged = self.diverged.saturating_add(1),
            Verdict::NotCompared => self.not_compared = self.not_compared.saturating_add(1),
        }
        self.compared_fields = self
            .compared_fields
            .saturating_add(execution.proof.compared.len());
        self.divergence_fields = self
            .divergence_fields
            .saturating_add(execution.proof.divergences.len());
        self.not_compared_fields = self
            .not_compared_fields
            .saturating_add(execution.proof.not_compared.len());
        let count = self
            .outcome_counts
            .entry(execution.report.outcome.kind())
            .or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Count an execution attempt that was refused before
    /// anything ran, so it stays in the attempt denominator.
    pub fn record_execute_error(&mut self, error: &ExecuteCachedError) {
        self.execute_refused = self.execute_refused.saturating_add(1);
        let count = self
            .execute_refused_by_kind
            .entry(error.kind())
            .or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Record either side of an `execute_cached` result; the
    /// refusal side cannot be forgotten by construction.
    pub fn record_execute_result(
        &mut self,
        result: &Result<ComparedExecution, ExecuteCachedError>,
    ) {
        match result {
            Ok(execution) => self.record_execution(execution),
            Err(error) => self.record_execute_error(error),
        }
    }

    /// Total execution attempts: ran plus refused-before-running.
    pub fn execute_attempted(&self) -> usize {
        self.executed.saturating_add(self.execute_refused)
    }

    pub fn unresolved(&self) -> usize {
        // Saturating, never panicking/wrapping on forged counts;
        // `invariant_holds` uses checked sums and rejects them.
        self.unresolved_by_kind
            .values()
            .fold(0usize, |acc, v| acc.saturating_add(*v))
    }

    pub fn invariant_holds(&self) -> bool {
        let sum = |values: &BTreeMap<&'static str, usize>| {
            values
                .values()
                .try_fold(0usize, |acc, v| acc.checked_add(*v))
        };
        let unresolved = sum(&self.unresolved_by_kind);
        unresolved.is_some()
            && self
                .cached
                .checked_add(self.cache_refused)
                .and_then(|n| n.checked_add(unresolved.unwrap_or(usize::MAX)))
                == Some(self.requested)
            && self
                .cached_inserted
                .checked_add(self.cached_already_same)
                .and_then(|n| n.checked_add(self.cached_refreshed_same_elf))
                .and_then(|n| n.checked_add(self.cached_refreshed_binding_same_elf))
                .and_then(|n| n.checked_add(self.cached_replaced_newer_deploy))
                == Some(self.cached)
            && sum(&self.cache_refused_by_kind) == Some(self.cache_refused)
            && self
                .matched
                .checked_add(self.diverged)
                .and_then(|n| n.checked_add(self.not_compared))
                == Some(self.executed)
            && self.matched_with_not_compared <= self.matched
            && self.executed_unknown_slot_binding <= self.executed
            && self.matched_unknown_slot_binding <= self.matched
            && self.matched_unknown_slot_binding <= self.executed_unknown_slot_binding
            // Field totals must be able to explain the verdicts:
            // every matched run compared >= 1 field, every
            // diverged run diverged on >= 1 field/violation, and
            // every matched-with-not-compared and every
            // not-compared run carries >= 1 not-compared reason.
            && self.compared_fields >= self.matched
            && self.divergence_fields >= self.diverged
            && self
                .matched_with_not_compared
                .checked_add(self.not_compared)
                .is_some_and(|minimum| self.not_compared_fields >= minimum)
            && self
                .executed
                .checked_add(self.execute_refused)
                .is_some()
            && sum(&self.execute_refused_by_kind) == Some(self.execute_refused)
            && sum(&self.outcome_counts) == Some(self.executed)
    }

    pub fn summary_line(&self) -> String {
        format!(
            "requested={} cached={} (inserted={} already_same={} refreshed={} \
             refreshed_binding={} replaced={}) \
             cache_refused={} {:?} unresolved={} {:?} \
             attempted={} executed={} matched={} matched_with_not_compared={} \
             executed_unknown_slot_binding={} matched_unknown_slot_binding={} \
             diverged={} not_compared={} execute_refused={} {:?} \
             fields compared={} divergences={} not_compared={} outcomes={:?}",
            self.requested,
            self.cached,
            self.cached_inserted,
            self.cached_already_same,
            self.cached_refreshed_same_elf,
            self.cached_refreshed_binding_same_elf,
            self.cached_replaced_newer_deploy,
            self.cache_refused,
            self.cache_refused_by_kind,
            self.unresolved(),
            self.unresolved_by_kind,
            self.execute_attempted(),
            self.executed,
            self.matched,
            self.matched_with_not_compared,
            self.executed_unknown_slot_binding,
            self.matched_unknown_slot_binding,
            self.diverged,
            self.not_compared,
            self.execute_refused,
            self.execute_refused_by_kind,
            self.compared_fields,
            self.divergence_fields,
            self.not_compared_fields,
            self.outcome_counts,
        )
    }
}

// Replay execution wiring: custom-program transaction -> AccountMap commit

/// One account reference of a replay instruction, as resolved from
/// the transaction message (lookup tables already resolved by the
/// caller; an unresolved lookup reference never reaches here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayAccountMeta {
    pub key: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

/// One instruction of a replay transaction invoking a custom
/// (sBPF) program. Native-program instructions are not routed
/// here; `block_replay` covers those itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayInstruction {
    pub program_id: [u8; 32],
    pub accounts: Vec<ReplayAccountMeta>,
    pub data: Vec<u8>,
}

/// A transaction whose instructions all invoke custom programs,
/// executed atomically: every instruction commits, or none does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTx {
    pub instructions: Vec<ReplayInstruction>,
}

/// Why a replay transaction could not execute at all. Every
/// variant is fail-closed: the state map is untouched and the
/// transaction stays uncovered, with the exact blocker named —
/// never executed against a guessed program or invented
/// pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayUncovered {
    /// No instructions: canonically invalid, nothing to cover.
    EmptyTransaction,
    /// Program ELF could not be resolved from cache or fetches
    /// (not fetched, missing account, programdata not yet
    /// fetched, malformed loader state, …). The inner error
    /// names the exact next step, e.g. the programdata key.
    ProgramUnresolved {
        program_id: [u8; 32],
        error: ElfResolveError,
    },
    /// An ELF is available but not proven to be the one live at
    /// the replay slot (deployed after it, observed before it,
    /// unknown slot binding). Executing it could run the wrong
    /// program version, so it is refused for this slot.
    ElfUnprovenForSlot {
        program_id: [u8; 32],
        slot: u64,
        proof_kind: &'static str,
    },
    /// Fetched program belongs to a different cluster than the
    /// replay; another cluster's ELF cannot cover this state.
    ClusterMismatch {
        program_id: [u8; 32],
        replay_cluster: String,
        fetched_cluster: String,
    },
    /// Resolved ELF was refused by the bounded cache (full,
    /// conflicting binding, …); refused, never executed uncached
    /// under a binding the cache rejected.
    CacheRefused {
        program_id: [u8; 32],
        error: CacheError,
    },
    /// An instruction account has no pre-state in the replay
    /// state map. Absence is not treated as a zero-balance
    /// system account here: in block replay a missing touched
    /// account means the pre-state is incomplete, and inventing
    /// it would fabricate the execution.
    MissingPreState { key: [u8; 32] },
}

impl ReplayUncovered {
    /// Stable bucket name for coverage accounting.
    pub fn kind(&self) -> &'static str {
        match self {
            ReplayUncovered::EmptyTransaction => "empty-transaction",
            ReplayUncovered::ProgramUnresolved { .. } => "program-unresolved",
            ReplayUncovered::ElfUnprovenForSlot { .. } => "elf-unproven-for-slot",
            ReplayUncovered::ClusterMismatch { .. } => "cluster-mismatch",
            ReplayUncovered::CacheRefused { .. } => "cache-refused",
            ReplayUncovered::MissingPreState { .. } => "missing-pre-state",
        }
    }
}

/// How one replay transaction ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayTxOutcome {
    /// Every instruction exited 0 with no account-diff
    /// violations; post-state was committed into the state map.
    Committed,
    /// An instruction exited nonzero: a canonical program error.
    /// The whole transaction was rolled back (fee charging, if
    /// any, is the caller's; this layer charges none). This is
    /// a covered execution — the program ran and decided.
    ProgramError {
        instruction_index: usize,
        return_value: u64,
    },
    /// Execution started but could not complete under the model
    /// (guest error incl. CPI/unknown syscall, load rejection,
    /// input rejection, account-diff violation). Rolled back;
    /// not covered — the model gap is named, never papered over
    /// as a program error or a success.
    ExecutionFailed {
        instruction_index: usize,
        kind: &'static str,
        detail: String,
    },
    /// Never executed (or stopped before the named instruction
    /// on missing pre-state); state untouched. Not covered.
    Uncovered {
        instruction_index: Option<usize>,
        reason: ReplayUncovered,
    },
}

impl ReplayTxOutcome {
    pub fn kind(&self) -> &'static str {
        match self {
            ReplayTxOutcome::Committed => "committed",
            ReplayTxOutcome::ProgramError { .. } => "program-error",
            ReplayTxOutcome::ExecutionFailed { .. } => "execution-failed",
            ReplayTxOutcome::Uncovered { .. } => "uncovered",
        }
    }

    /// Covered means the custom program(s) actually executed
    /// under the model and the commit/rollback decision is the
    /// program's own (exit 0 commits, nonzero rolls back). It
    /// is not chain equivalence: CPI is denied, syscalls are
    /// the built-in subset, and compute is model units, so a
    /// transaction needing more surfaces as `ExecutionFailed`,
    /// uncovered.
    pub fn covered(&self) -> bool {
        matches!(
            self,
            ReplayTxOutcome::Committed | ReplayTxOutcome::ProgramError { .. }
        )
    }
}

/// Per-instruction record of a replay execution.
#[derive(Debug, Clone)]
pub struct ReplayIxReport {
    pub instruction_index: usize,
    pub program_id: [u8; 32],
    pub elf_sha256: [u8; 32],
    /// `cache` (proven for the slot, or no slot asserted) or
    /// `fetch` (extracted from program + programdata accounts
    /// and inserted into the cache during this call).
    pub program_source: &'static str,
    pub report: ExecutionReport,
}

/// Result of [`execute_replay_tx`].
#[derive(Debug, Clone)]
pub struct ReplayTxReport {
    pub outcome: ReplayTxOutcome,
    /// Instructions actually executed, in order. Empty when the
    /// transaction was uncovered before execution; on a
    /// mid-transaction failure it includes the failing
    /// instruction, whose effects were rolled back with the rest.
    pub instructions: Vec<ReplayIxReport>,
    /// Summed interpreter model compute over executed
    /// instructions. Not canonical CU; never compare it to a
    /// recorded `cu=`.
    pub model_compute_used: u64,
    /// Return data of the last executed instruction that set it,
    /// committed only on `Committed`; `None` otherwise (a failed
    /// transaction's return data is not committed canonically).
    pub return_data: Option<([u8; 32], Vec<u8>)>,
    /// Accounts whose committed state differs from pre-state,
    /// sorted. Empty unless `Committed`.
    pub committed_keys: Vec<[u8; 32]>,
}

impl ReplayTxReport {
    pub fn covered(&self) -> bool {
        self.outcome.covered()
    }

    pub fn summary_line(&self) -> String {
        format!(
            "replay-tx outcome={} covered={} instructions_executed={} \
             model_compute={} committed_keys={}",
            self.outcome.kind(),
            self.covered(),
            self.instructions.len(),
            self.model_compute_used,
            self.committed_keys.len(),
        )
    }
}

// ReplayUncovered carries named fail-closed detail by design;
// boxing it would churn every caller for a cold error path.
#[allow(clippy::result_large_err)]
fn resolve_replay_program(
    cache: &mut ProgramElfCache,
    cluster: &str,
    slot: Option<u64>,
    fetches: &[&AccountFetch],
    program_id: &[u8; 32],
) -> Result<(ProgramElf, &'static str), ReplayUncovered> {
    let cached = cache.get_in_cluster(cluster, program_id).cloned();
    if let Some(program) = &cached {
        let proven = match slot {
            None => true,
            Some(slot) => program.proof_for_slot(slot).is_proven(),
        };
        if proven {
            return Ok((program.clone(), "cache"));
        }
    }
    if !fetches.is_empty() {
        let program = extract_program_elf(fetches, program_id).map_err(|error| {
            ReplayUncovered::ProgramUnresolved {
                program_id: *program_id,
                error,
            }
        })?;
        if program.cluster != cluster {
            return Err(ReplayUncovered::ClusterMismatch {
                program_id: *program_id,
                replay_cluster: cluster.to_string(),
                fetched_cluster: program.cluster.clone(),
            });
        }
        if let Some(slot) = slot {
            let proof = program.proof_for_slot(slot);
            if !proof.is_proven() {
                return Err(ReplayUncovered::ElfUnprovenForSlot {
                    program_id: *program_id,
                    slot,
                    proof_kind: proof.kind(),
                });
            }
        }
        cache
            .insert(program.clone())
            .map_err(|error| ReplayUncovered::CacheRefused {
                program_id: *program_id,
                error,
            })?;
        return Ok((program, "fetch"));
    }
    match (cached, slot) {
        (Some(program), Some(slot)) => Err(ReplayUncovered::ElfUnprovenForSlot {
            program_id: *program_id,
            slot,
            proof_kind: program.proof_for_slot(slot).kind(),
        }),
        _ => Err(ReplayUncovered::ProgramUnresolved {
            program_id: *program_id,
            error: ElfResolveError::NotFetched {
                program_id: *program_id,
            },
        }),
    }
}

/// Sysvar values sourced from replay state accounts.
/// Each field is `Some` only when the state map holds that
/// sysvar account, owned by the sysvar owner, with exactly the
/// canonical serialized length and parseable fields; otherwise
/// `None`, so the corresponding syscall stays unsupported
/// instead of serving an invented value.
struct StateSysvars {
    clock: Option<ClockSysvar>,
    rent: Option<RentSysvar>,
    epoch_schedule: Option<EpochScheduleSysvar>,
    last_restart_slot: Option<u64>,
    epoch_rewards: Option<EpochRewardsSysvar>,
}

fn sysvars_from_state(state: &AccountMap) -> StateSysvars {
    let data = |id: &[u8; 32], len: usize| -> Option<&[u8]> {
        let account = state.get(id)?;
        if account.owner != SYSVAR_OWNER_ID || account.data.len() != len {
            return None;
        }
        Some(&account.data)
    };
    let u64_at = |bytes: &[u8], off: usize| {
        u64::from_le_bytes(bytes[off..off + 8].try_into().expect("8 bytes"))
    };
    let i64_at = |bytes: &[u8], off: usize| {
        i64::from_le_bytes(bytes[off..off + 8].try_into().expect("8 bytes"))
    };
    StateSysvars {
        clock: data(&CLOCK_SYSVAR_ID, 40).map(|b| ClockSysvar {
            slot: u64_at(b, 0),
            epoch_start_timestamp: i64_at(b, 8),
            epoch: u64_at(b, 16),
            leader_schedule_epoch: u64_at(b, 24),
            unix_timestamp: i64_at(b, 32),
        }),
        rent: data(&RENT_SYSVAR_ID, RentSysvar::LEN).and_then(|b| RentSysvar::from_bytes(b).ok()),
        epoch_schedule: data(&EPOCH_SCHEDULE_SYSVAR_ID, 33).and_then(|b| {
            if b[16] > 1 {
                return None;
            }
            Some(EpochScheduleSysvar {
                slots_per_epoch: u64_at(b, 0),
                leader_schedule_slot_offset: u64_at(b, 8),
                warmup: b[16] != 0,
                first_normal_epoch: u64_at(b, 17),
                first_normal_slot: u64_at(b, 25),
            })
        }),
        last_restart_slot: data(&LAST_RESTART_SLOT_SYSVAR_ID, 8).map(|b| u64_at(b, 0)),
        epoch_rewards: data(&EPOCH_REWARDS_SYSVAR_ID, 81).and_then(|b| {
            if b[80] > 1 {
                return None;
            }
            Some(EpochRewardsSysvar {
                distribution_starting_block_height: u64_at(b, 0),
                num_partitions: u64_at(b, 8),
                parent_blockhash: b[16..48].try_into().expect("32 bytes"),
                total_points: u128::from_le_bytes(b[48..64].try_into().expect("16 bytes")),
                total_rewards: u64_at(b, 64),
                distributed_rewards: u64_at(b, 72),
                active: b[80] != 0,
            })
        }),
    }
}

/// Execute a custom-program transaction against replay state and
/// commit or roll back atomically.
///
/// In simple words: for each instruction, first make sure the
/// exact program is known — from the cache when its ELF is
/// proven live at `slot`, otherwise by loading the program
/// account and its programdata account out of `fetches` (the
/// two-step upgradeable-loader resolution; a missing programdata
/// is named, never guessed) and caching the result. Then run
/// the instructions in order against a working copy of the
/// touched accounts, so a later instruction sees an earlier
/// one's effects. All exit 0: the working copy is written back
/// into `state` (lamports, owner, data; `nonce`/`version`
/// preserved — `AccountMap` carries no executable flag, so an
/// instruction account equal to the program id is presented
/// executable and every other account non-executable). Any
/// nonzero exit, guest/load/input failure, diff violation, or
/// missing account pre-state: `state` is left exactly as it
/// was. Program resolution for every instruction happens
/// before any execution, so an uncovered program late in the
/// transaction cannot leave earlier effects behind either.
///
/// Not modelled here, stated exactly: no fee is charged, no
/// canonical CU is produced (model compute only), CPI is denied
/// by the harness policy, zero-lamport accounts are kept in the
/// map rather than purged, and account creation is impossible
/// (every instruction account needs pre-state). Routing
/// `block_replay`'s `unsupported-program` transactions into
/// this function is the remaining call-site seam.
pub fn execute_replay_tx(
    state: &mut AccountMap,
    cache: &mut ProgramElfCache,
    cluster: &str,
    slot: Option<u64>,
    fetches: &[&AccountFetch],
    tx: &ReplayTx,
) -> ReplayTxReport {
    let uncovered = |instruction_index: Option<usize>, reason: ReplayUncovered| ReplayTxReport {
        outcome: ReplayTxOutcome::Uncovered {
            instruction_index,
            reason,
        },
        instructions: Vec::new(),
        model_compute_used: 0,
        return_data: None,
        committed_keys: Vec::new(),
    };
    if tx.instructions.is_empty() {
        return uncovered(None, ReplayUncovered::EmptyTransaction);
    }
    // Preflight: resolve every instruction's program before
    // executing anything (fail-closed, state untouched).
    let mut programs: BTreeMap<[u8; 32], (ProgramElf, &'static str)> = BTreeMap::new();
    for (index, ix) in tx.instructions.iter().enumerate() {
        if programs.contains_key(&ix.program_id) {
            continue;
        }
        match resolve_replay_program(cache, cluster, slot, fetches, &ix.program_id) {
            Ok(resolved) => {
                programs.insert(ix.program_id, resolved);
            }
            Err(reason) => return uncovered(Some(index), reason),
        }
    }
    // Working copy of every touched account that has pre-state.
    let mut working: AccountMap = BTreeMap::new();
    for ix in &tx.instructions {
        for meta in &ix.accounts {
            if let Some(account) = state.get(&meta.key) {
                working.entry(meta.key).or_insert_with(|| account.clone());
            }
        }
    }
    let mut report = ReplayTxReport {
        outcome: ReplayTxOutcome::Committed,
        instructions: Vec::new(),
        model_compute_used: 0,
        return_data: None,
        committed_keys: Vec::new(),
    };
    let mut last_return_data: Option<([u8; 32], Vec<u8>)> = None;
    for (index, ix) in tx.instructions.iter().enumerate() {
        // Fail closed on missing pre-state, checked against the
        // working state so earlier instructions' effects count.
        if let Some(meta) = ix.accounts.iter().find(|m| !working.contains_key(&m.key)) {
            report.outcome = ReplayTxOutcome::Uncovered {
                instruction_index: Some(index),
                reason: ReplayUncovered::MissingPreState { key: meta.key },
            };
            return report;
        }
        let (program, source) = &programs[&ix.program_id];
        let accounts: Vec<HarnessAccount> = ix
            .accounts
            .iter()
            .map(|meta| {
                let account = &working[&meta.key];
                HarnessAccount {
                    key: meta.key,
                    owner: account.owner,
                    lamports: account.lamports,
                    data: account.data.clone(),
                    is_signer: meta.is_signer,
                    is_writable: meta.is_writable,
                    executable: meta.key == ix.program_id,
                }
            })
            .collect();
        // Supply sysvars sourced from the replay state
        // (pre-state clock/rent/... accounts when captured);
        // absent sysvars stay unsupported, never invented.
        let sysvars = sysvars_from_state(state);
        let mut invocation = Invocation::new(ix.program_id, accounts, ix.data.clone())
            .with_program_binding(program.elf_sha256);
        invocation.clock = sysvars.clock;
        invocation.rent = sysvars.rent;
        invocation.epoch_schedule = sysvars.epoch_schedule;
        invocation.last_restart_slot = sysvars.last_restart_slot;
        invocation.epoch_rewards = sysvars.epoch_rewards;
        let execution = execute(&program.elf, &invocation, &Expectation::default());
        report.model_compute_used = report
            .model_compute_used
            .saturating_add(execution.compute_used.unwrap_or(0));
        if execution.return_data.is_some() {
            last_return_data = execution.return_data.clone();
        }
        let outcome = execution.outcome.clone();
        // Guest writes to the serialized reserved/reserve
        // scratch bytes are not a canonical violation — write-back
        // ignores those bytes, and deployed Pinocchio programs
        // store their borrow marker (record byte 0) and original
        // data length (reserved bytes 4..8) there by design. The
        // diff still reports them in the instruction report; they
        // just do not block commit here. Every other diff
        // violation (read-only change, owner/key/flag change,
        // lamport/data change on an account the program does not
        // own, growth beyond the reserve, ...) still fails closed.
        let violations: Vec<String> = execution
            .account_diffs
            .iter()
            .flat_map(|diff| {
                diff.violations
                    .iter()
                    .filter(|v| {
                        **v != "reserved padding/reserve bytes nonzero"
                            && **v != "duplicate account reserved padding nonzero"
                    })
                    .map(move |v| format!("account {} violation: {v}", to_hex(&diff.key)))
            })
            .collect();
        report.instructions.push(ReplayIxReport {
            instruction_index: index,
            program_id: ix.program_id,
            elf_sha256: program.elf_sha256,
            program_source: source,
            report: execution,
        });
        if !violations.is_empty() {
            report.outcome = ReplayTxOutcome::ExecutionFailed {
                instruction_index: index,
                kind: "account-diff-violation",
                detail: violations.join("; "),
            };
            return report;
        }
        match outcome {
            ExecutionOutcome::Exited { return_value: 0 } => {
                // Apply this instruction's diffs to the working
                // copy; the real state is written only at commit.
                let diffs = &report
                    .instructions
                    .last()
                    .expect("just pushed")
                    .report
                    .account_diffs;
                for diff in diffs {
                    if let Some(account) = working.get_mut(&diff.key) {
                        account.lamports = diff.lamports_after;
                        account.owner = diff.owner_after;
                        if let Some(data) = &diff.data_after {
                            account.data = data.clone();
                        }
                    }
                }
            }
            ExecutionOutcome::Exited { return_value } => {
                report.outcome = ReplayTxOutcome::ProgramError {
                    instruction_index: index,
                    return_value,
                };
                return report;
            }
            other => {
                let detail = match &other {
                    ExecutionOutcome::GuestError { error }
                    | ExecutionOutcome::LoadRejected { error }
                    | ExecutionOutcome::InputRejected { error } => error.clone(),
                    ExecutionOutcome::Exited { .. } => unreachable!("handled above"),
                };
                report.outcome = ReplayTxOutcome::ExecutionFailed {
                    instruction_index: index,
                    kind: other.kind(),
                    detail,
                };
                return report;
            }
        }
    }
    // Commit: write the working copy back, naming changed keys.
    for (key, account) in &working {
        if state.get(key) != Some(account) {
            report.committed_keys.push(*key);
        }
        state.insert(*key, account.clone());
    }
    report.return_data = last_return_data;
    report
}
