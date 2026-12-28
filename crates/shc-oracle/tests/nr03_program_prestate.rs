//! Program-account pre-state — structured
//! manifest gaps by address/role, loaded-account ALT-contents
//! membership, and historical slot binding for upgradeable
//! programs (program + programdata + loader closure).
//!
//! All accounts here are SYNTHETIC, labelled as such, and are not
//! source-chain evidence. No network: historical binding is judged
//! offline over synthetic fetches, exactly as it would be over a
//! read-only RPC fetch. A complete exact-parent manifest and the
//! ALT historical binding are pinned by `cr07_prestate`; this file
//! pins the extensions: missing/absent accounts named by address
//! AND role AND via, a lookup-loaded account that appears in no
//! supplied table contents blocking completeness, and a later
//! fetch proving a historical program's ELF only when the
//! programdata deployment slot is strictly before the block.

use shc_core::system_program::SYSTEM_PROGRAM_ID;
use shc_oracle::block_replay::{AltContents, TouchedAccount, TouchedAccounts};
use shc_oracle::devnet_accounts::{
    ADDRESS_LOOKUP_TABLE_PROGRAM_ID, AccountFetch, AccountFetchProvenance, AccountRpcMethod,
    AccountSlot, AccountSnapshot, BPF_LOADER_UPGRADEABLE_ID, BPF_LOADER_V2_ID, CLOCK_SYSVAR_ID,
    ManifestEntryStatus, ManifestReason, NATIVE_LOADER_ID, RENT_SYSVAR_ID,
    bind_fetched_alts_for_historical_block, bind_fetched_program_for_historical_block,
    bind_fetched_programs_for_historical_block, encode_base58_32, verify_touched_manifest,
};

const SLOT: u64 = 1_000;
const PARENT: u64 = 999;
const SYSVAR_PROGRAM: [u8; 32] = [9; 32];
const PAYER: [u8; 32] = [11; 32];
const LOADED: [u8; 32] = [12; 32];
const TABLE: [u8; 32] = [13; 32];
const PROGRAM: [u8; 32] = [14; 32];
const PROGRAMDATA: [u8; 32] = [15; 32];
const ALT_PROGRAMDATA: [u8; 32] = [16; 32];
const OTHER: [u8; 32] = [17; 32];

fn touched_account(
    pubkey: [u8; 32],
    program: bool,
    lookup_table: bool,
    loaded: bool,
) -> TouchedAccount {
    TouchedAccount {
        pubkey,
        writable: false,
        signer: false,
        fee_payer: pubkey == PAYER,
        program,
        lookup_table,
        loaded,
        static_key: !loaded,
        tx_count: 1,
        writable_tx_count: 0,
        first_tx_index: 0,
    }
}

/// SYNTHETIC touched set: payer + invoked upgradeable program +
/// lookup table + one lookup-loaded account.
fn touched() -> TouchedAccounts {
    let mut accounts = vec![
        touched_account(PAYER, false, false, false),
        touched_account(PROGRAM, true, false, false),
        touched_account(TABLE, false, true, false),
        touched_account(LOADED, false, false, true),
    ];
    accounts.sort_by_key(|account| account.pubkey);
    TouchedAccounts {
        slot: SLOT,
        accounts,
        total_txs: 1,
        complete_txs: 1,
        incomplete_txs: Vec::new(),
        unresolved_lookups: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
    }
}

fn alt_contents(addresses: Vec<[u8; 32]>) -> Vec<AltContents> {
    vec![AltContents {
        table: TABLE,
        addresses,
        source_label: "synthetic".to_string(),
        deactivation_slot: Some(u64::MAX),
        last_extended_slot: Some(900),
        authority: Some(None),
    }]
}

fn present(pubkey: [u8; 32], owner: [u8; 32], executable: bool, data: Vec<u8>) -> AccountSlot {
    AccountSlot {
        pubkey,
        account: Some(AccountSnapshot {
            lamports: 1_141_440,
            owner,
            executable,
            rent_epoch: Some(u64::MAX),
            space: Some(data.len() as u64),
            data,
        }),
    }
}

fn absent(pubkey: [u8; 32]) -> AccountSlot {
    AccountSlot {
        pubkey,
        account: None,
    }
}

fn table_data(addresses: &[[u8; 32]], last_extended_slot: u64) -> Vec<u8> {
    let mut data = vec![0u8; 56];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    data[12..20].copy_from_slice(&last_extended_slot.to_le_bytes());
    for address in addresses {
        data.extend_from_slice(address);
    }
    data
}

fn program_link(programdata: [u8; 32]) -> Vec<u8> {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&programdata);
    data
}

fn programdata_data(deployment_slot: u64, elf: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; 45];
    data[0..4].copy_from_slice(&3u32.to_le_bytes());
    data[4..12].copy_from_slice(&deployment_slot.to_le_bytes());
    data.extend_from_slice(elf);
    data
}

/// SYNTHETIC fetch builder (not devnet data).
fn synthetic_fetch(context_slot: Option<u64>, slots: Vec<AccountSlot>) -> AccountFetch {
    let found = slots.iter().filter(|slot| slot.account.is_some()).count();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://api.devnet.solana.com".into(),
            cluster: "devnet".into(),
            fetched_at_label: "synthetic".into(),
            method: AccountRpcMethod::GetMultipleAccounts,
            context_slot,
            api_version: None,
            requested_count: slots.len(),
            found_count: found,
            missing_count: slots.len() - found,
            total_data_bytes: slots
                .iter()
                .filter_map(|slot| slot.account.as_ref())
                .map(|account| account.data.len())
                .sum(),
            notes: Vec::new(),
        },
        accounts: slots,
    }
}

/// Every account the full closure needs, synthetic state at the
/// parent slot.
fn full_slots() -> Vec<AccountSlot> {
    vec![
        present(PAYER, SYSTEM_PROGRAM_ID, false, vec![]),
        present(LOADED, SYSTEM_PROGRAM_ID, false, vec![1]),
        present(
            TABLE,
            ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            false,
            table_data(&[LOADED], 900),
        ),
        present(
            PROGRAM,
            BPF_LOADER_UPGRADEABLE_ID,
            true,
            program_link(PROGRAMDATA),
        ),
        present(
            SYSTEM_PROGRAM_ID,
            NATIVE_LOADER_ID,
            true,
            b"system".to_vec(),
        ),
        present(
            PROGRAMDATA,
            BPF_LOADER_UPGRADEABLE_ID,
            false,
            programdata_data(900, b"\x7fELF-synthetic-program"),
        ),
        present(
            ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            BPF_LOADER_UPGRADEABLE_ID,
            true,
            program_link(ALT_PROGRAMDATA),
        ),
        present(
            ALT_PROGRAMDATA,
            BPF_LOADER_UPGRADEABLE_ID,
            false,
            programdata_data(900, b"\x7fELF-synthetic-alt"),
        ),
        present(
            BPF_LOADER_UPGRADEABLE_ID,
            NATIVE_LOADER_ID,
            true,
            b"upgradeable-loader".to_vec(),
        ),
        present(
            NATIVE_LOADER_ID,
            NATIVE_LOADER_ID,
            true,
            b"native-loader".to_vec(),
        ),
        present(CLOCK_SYSVAR_ID, SYSVAR_PROGRAM, false, vec![0; 40]),
        present(RENT_SYSVAR_ID, SYSVAR_PROGRAM, false, vec![0; 17]),
        present(
            SYSVAR_PROGRAM,
            NATIVE_LOADER_ID,
            true,
            b"sysvar-program".to_vec(),
        ),
    ]
}

#[test]
fn complete_manifest_has_no_gaps_by_role() {
    let manifest = verify_touched_manifest(
        &touched(),
        &alt_contents(vec![LOADED]),
        Some(PARENT),
        &[synthetic_fetch(Some(PARENT), full_slots())],
    );
    assert!(manifest.complete, "{:?}", manifest.blockers);
    assert!(manifest.missing_gaps().is_empty());
    assert!(manifest.absent_blocking_gaps().is_empty());
    assert!(manifest.missing_by_role().is_empty());
    assert!(manifest.absent_blocking_by_role().is_empty());
    let json = manifest.to_json();
    assert!(json.contains("\"missing_by_role\": {}"), "{json}");
    assert!(json.contains("\"absent_blocking_by_role\": {}"), "{json}");
}

#[test]
fn missing_closure_named_by_address_role_and_via() {
    // Omit both programdata accounts and the upgradeable loader:
    // the manifest must say exactly which address is owed under
    // which role, and via which program.
    let slots: Vec<AccountSlot> = full_slots()
        .into_iter()
        .filter(|slot| {
            ![PROGRAMDATA, ALT_PROGRAMDATA, BPF_LOADER_UPGRADEABLE_ID].contains(&slot.pubkey)
        })
        .collect();
    let manifest = verify_touched_manifest(
        &touched(),
        &alt_contents(vec![LOADED]),
        Some(PARENT),
        &[synthetic_fetch(Some(PARENT), slots)],
    );
    assert!(!manifest.complete);
    let mut want_missing = vec![PROGRAMDATA, ALT_PROGRAMDATA, BPF_LOADER_UPGRADEABLE_ID];
    want_missing.sort_unstable();
    assert_eq!(manifest.missing_keys, want_missing);
    assert_eq!(manifest.next_fetch_keys(), want_missing);

    let gaps = manifest.missing_gaps();
    assert_eq!(gaps.len(), 3);
    let gap = |key: [u8; 32]| gaps.iter().find(|gap| gap.pubkey == key).unwrap();
    assert_eq!(gap(PROGRAMDATA).reasons, vec![ManifestReason::ProgramData]);
    assert_eq!(gap(PROGRAMDATA).via, vec![PROGRAM]);
    assert_eq!(gap(PROGRAMDATA).status, ManifestEntryStatus::Missing);
    assert_eq!(gap(PROGRAMDATA).roles_str(), "programdata");
    assert_eq!(
        gap(ALT_PROGRAMDATA).via,
        vec![ADDRESS_LOOKUP_TABLE_PROGRAM_ID]
    );
    assert!(
        gap(BPF_LOADER_UPGRADEABLE_ID)
            .reasons
            .contains(&ManifestReason::Loader)
    );
    assert!(
        gap(BPF_LOADER_UPGRADEABLE_ID)
            .reasons
            .contains(&ManifestReason::OwnerProgram)
    );

    let by_role = manifest.missing_by_role();
    let mut want_programdata = vec![PROGRAMDATA, ALT_PROGRAMDATA];
    want_programdata.sort_unstable();
    assert_eq!(by_role["programdata"], want_programdata);
    assert_eq!(by_role["loader"], vec![BPF_LOADER_UPGRADEABLE_ID]);
    assert_eq!(by_role["owner-program"], vec![BPF_LOADER_UPGRADEABLE_ID]);

    let blockers = manifest.blockers.join("\n");
    assert!(
        blockers.contains(&format!(
            "{}[programdata via {}]",
            encode_base58_32(&PROGRAMDATA),
            encode_base58_32(&PROGRAM)
        )),
        "{blockers}"
    );
    let json = manifest.to_json();
    assert!(json.contains("\"missing_by_role\": {"), "{json}");
    assert!(json.contains("\"programdata\": ["), "{json}");
}

#[test]
fn absent_programdata_is_a_gap_by_role_not_a_fetch_round() {
    // Fetched at the parent slot and reported gone: distinct from
    // missing, grouped under its role, and not in next_fetch_keys.
    let slots: Vec<AccountSlot> = full_slots()
        .into_iter()
        .map(|slot| {
            if slot.pubkey == PROGRAMDATA {
                absent(PROGRAMDATA)
            } else {
                slot
            }
        })
        .collect();
    let manifest = verify_touched_manifest(
        &touched(),
        &alt_contents(vec![LOADED]),
        Some(PARENT),
        &[synthetic_fetch(Some(PARENT), slots)],
    );
    assert!(!manifest.complete);
    assert!(
        manifest.missing_keys.is_empty(),
        "{:?}",
        manifest.missing_keys
    );
    assert_eq!(manifest.absent_blocking_keys, vec![PROGRAMDATA]);
    let gaps = manifest.absent_blocking_gaps();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].pubkey, PROGRAMDATA);
    assert_eq!(gaps[0].status, ManifestEntryStatus::Absent);
    assert_eq!(gaps[0].reasons, vec![ManifestReason::ProgramData]);
    assert_eq!(gaps[0].via, vec![PROGRAM]);
    assert_eq!(
        manifest.absent_blocking_by_role()["programdata"],
        vec![PROGRAMDATA]
    );
    assert!(
        manifest
            .to_json()
            .contains("\"absent_blocking_by_role\": {")
    );
}

#[test]
fn loaded_account_in_no_supplied_table_contents_blocks() {
    // Fetched table matches supplied contents exactly, but the
    // lookup-loaded touched account is in neither: touched set and
    // table contents disagree, so completeness must fail closed.
    let slots: Vec<AccountSlot> = full_slots()
        .into_iter()
        .map(|slot| {
            if slot.pubkey == TABLE {
                present(
                    TABLE,
                    ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
                    false,
                    table_data(&[OTHER], 900),
                )
            } else {
                slot
            }
        })
        .collect();
    let manifest = verify_touched_manifest(
        &touched(),
        &alt_contents(vec![OTHER]),
        Some(PARENT),
        &[synthetic_fetch(Some(PARENT), slots)],
    );
    assert!(!manifest.complete);
    assert_eq!(manifest.alt_tables_bound, 1);
    let blockers = manifest.blockers.join("\n");
    assert!(
        blockers.contains(&encode_base58_32(&LOADED))
            && blockers.contains("appears in no supplied lookup table contents"),
        "{blockers}"
    );
}

/// SYNTHETIC later fetch of the program closure.
fn program_fetch(context_slot: Option<u64>, deployment_slot: u64) -> AccountFetch {
    synthetic_fetch(
        context_slot,
        vec![
            present(
                PROGRAM,
                BPF_LOADER_UPGRADEABLE_ID,
                true,
                program_link(PROGRAMDATA),
            ),
            present(
                PROGRAMDATA,
                BPF_LOADER_UPGRADEABLE_ID,
                false,
                programdata_data(deployment_slot, b"\x7fELF-synthetic-program"),
            ),
            present(
                BPF_LOADER_UPGRADEABLE_ID,
                NATIVE_LOADER_ID,
                true,
                b"upgradeable-loader".to_vec(),
            ),
        ],
    )
}

#[test]
fn historical_program_binding_proves_elf_when_deployed_before_block() {
    let binding =
        bind_fetched_program_for_historical_block(&program_fetch(Some(1_500), 900), &PROGRAM, SLOT)
            .unwrap();
    assert_eq!(binding.program, PROGRAM);
    assert_eq!(binding.programdata, PROGRAMDATA);
    assert_eq!(binding.loader, BPF_LOADER_UPGRADEABLE_ID);
    assert_eq!(binding.block_slot, SLOT);
    assert_eq!(binding.fetched_context_slot, 1_500);
    assert_eq!(binding.deployment_slot, 900);
    assert_eq!(binding.elf_len, b"\x7fELF-synthetic-program".len());
    assert_eq!(
        binding.elf_sha256,
        shc_core::hash::sha256(b"\x7fELF-synthetic-program")
    );
    // Honest limits travel with the binding.
    let caveats = binding.caveats.join("\n");
    assert!(caveats.contains("upgrade authority"), "{caveats}");
    assert!(
        caveats.contains("extension appending zero bytes"),
        "{caveats}"
    );
}

#[test]
fn historical_program_binding_is_fail_closed() {
    // Upgraded in the block slot itself: within-slot order unproven.
    let err = bind_fetched_program_for_historical_block(
        &program_fetch(Some(1_500), SLOT),
        &PROGRAM,
        SLOT,
    )
    .unwrap_err();
    assert!(err.contains("at or after block slot"), "{err}");
    // Upgraded after the block.
    let err = bind_fetched_program_for_historical_block(
        &program_fetch(Some(1_500), 1_200),
        &PROGRAM,
        SLOT,
    )
    .unwrap_err();
    assert!(err.contains("at or after block slot"), "{err}");
    // Fetched before the block: could have been upgraded since.
    let err =
        bind_fetched_program_for_historical_block(&program_fetch(Some(999), 900), &PROGRAM, SLOT)
            .unwrap_err();
    assert!(err.contains("before block slot"), "{err}");
    // No context slot: undatable.
    let err = bind_fetched_program_for_historical_block(&program_fetch(None, 900), &PROGRAM, SLOT)
        .unwrap_err();
    assert!(err.contains("no context slot"), "{err}");

    // Programdata not captured: named by address and role and via.
    let mut fetch = program_fetch(Some(1_500), 900);
    fetch.accounts.retain(|slot| slot.pubkey != PROGRAMDATA);
    let err = bind_fetched_program_for_historical_block(&fetch, &PROGRAM, SLOT).unwrap_err();
    assert!(
        err.contains(&format!(
            "{} [programdata via {}]",
            encode_base58_32(&PROGRAMDATA),
            encode_base58_32(&PROGRAM)
        )),
        "{err}"
    );
    // Loader not captured.
    let mut fetch = program_fetch(Some(1_500), 900);
    fetch
        .accounts
        .retain(|slot| slot.pubkey != BPF_LOADER_UPGRADEABLE_ID);
    let err = bind_fetched_program_for_historical_block(&fetch, &PROGRAM, SLOT).unwrap_err();
    assert!(err.contains("[loader via"), "{err}");
    // Programdata absent at fetch.
    let mut fetch = program_fetch(Some(1_500), 900);
    fetch.accounts[1] = absent(PROGRAMDATA);
    let err = bind_fetched_program_for_historical_block(&fetch, &PROGRAM, SLOT).unwrap_err();
    assert!(err.contains("reported absent"), "{err}");
    // Empty ELF.
    let fetch = synthetic_fetch(
        Some(1_500),
        vec![
            present(
                PROGRAM,
                BPF_LOADER_UPGRADEABLE_ID,
                true,
                program_link(PROGRAMDATA),
            ),
            present(
                PROGRAMDATA,
                BPF_LOADER_UPGRADEABLE_ID,
                false,
                programdata_data(900, b""),
            ),
            present(
                BPF_LOADER_UPGRADEABLE_ID,
                NATIVE_LOADER_ID,
                true,
                b"loader".to_vec(),
            ),
        ],
    );
    let err = bind_fetched_program_for_historical_block(&fetch, &PROGRAM, SLOT).unwrap_err();
    assert!(err.contains("empty ELF"), "{err}");

    // Native and BPF-loader programs carry no deployment slot:
    // historical ELF unprovable, never guessed.
    for owner in [NATIVE_LOADER_ID, BPF_LOADER_V2_ID] {
        let fetch = synthetic_fetch(
            Some(1_500),
            vec![present(PROGRAM, owner, true, b"\x7fELF".to_vec())],
        );
        let err = bind_fetched_program_for_historical_block(&fetch, &PROGRAM, SLOT).unwrap_err();
        assert!(err.contains("no deployment slot"), "{err}");
    }
    // Absent / not executable / not in fetch.
    let fetch = synthetic_fetch(Some(1_500), vec![absent(PROGRAM)]);
    assert!(
        bind_fetched_program_for_historical_block(&fetch, &PROGRAM, SLOT)
            .unwrap_err()
            .contains("reported absent")
    );
    let fetch = synthetic_fetch(
        Some(1_500),
        vec![present(
            PROGRAM,
            BPF_LOADER_UPGRADEABLE_ID,
            false,
            program_link(PROGRAMDATA),
        )],
    );
    assert!(
        bind_fetched_program_for_historical_block(&fetch, &PROGRAM, SLOT)
            .unwrap_err()
            .contains("not executable")
    );
    let fetch = synthetic_fetch(Some(1_500), vec![]);
    assert!(
        bind_fetched_program_for_historical_block(&fetch, &PROGRAM, SLOT)
            .unwrap_err()
            .contains("was not in the fetch")
    );
}

#[test]
fn batch_historical_binding_gives_per_account_verdicts() {
    // Two invoked programs (upgradeable provable, native not) and
    // two tables (one bound, one extended after the block): every
    // verdict present, sorted, none hiding another.
    let table2 = [18; 32];
    let mut accounts = vec![
        touched_account(PROGRAM, true, false, false),
        touched_account(SYSTEM_PROGRAM_ID, true, false, false),
        touched_account(TABLE, false, true, false),
        touched_account(table2, false, true, false),
    ];
    accounts.sort_by_key(|account| account.pubkey);
    let touched = TouchedAccounts {
        slot: SLOT,
        accounts,
        total_txs: 1,
        complete_txs: 1,
        incomplete_txs: Vec::new(),
        unresolved_lookups: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
    };
    let fetch = synthetic_fetch(
        Some(1_500),
        vec![
            present(
                PROGRAM,
                BPF_LOADER_UPGRADEABLE_ID,
                true,
                program_link(PROGRAMDATA),
            ),
            present(
                PROGRAMDATA,
                BPF_LOADER_UPGRADEABLE_ID,
                false,
                programdata_data(900, b"\x7fELF-synthetic-program"),
            ),
            present(
                BPF_LOADER_UPGRADEABLE_ID,
                NATIVE_LOADER_ID,
                true,
                b"loader".to_vec(),
            ),
            present(
                SYSTEM_PROGRAM_ID,
                NATIVE_LOADER_ID,
                true,
                b"system".to_vec(),
            ),
            present(
                TABLE,
                ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
                false,
                table_data(&[LOADED], 900),
            ),
            present(
                table2,
                ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
                false,
                table_data(&[OTHER], 1_200),
            ),
        ],
    );

    let programs = bind_fetched_programs_for_historical_block(&fetch, &touched);
    assert_eq!(programs.len(), 2);
    assert!(programs[0].0 < programs[1].0, "sorted by program");
    let ok: Vec<_> = programs
        .iter()
        .filter(|(_, verdict)| verdict.is_ok())
        .collect();
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].0, PROGRAM);
    let native_err = programs
        .iter()
        .find(|(key, _)| *key == SYSTEM_PROGRAM_ID)
        .unwrap()
        .1
        .as_ref()
        .unwrap_err();
    assert!(native_err.contains("no deployment slot"), "{native_err}");

    let tables = bind_fetched_alts_for_historical_block(&fetch, &touched);
    assert_eq!(tables.len(), 2);
    let bound: Vec<_> = tables
        .iter()
        .filter(|(_, verdict)| verdict.is_ok())
        .collect();
    assert_eq!(bound.len(), 1);
    assert_eq!(bound[0].0, TABLE);
    assert_eq!(
        bound[0].1.as_ref().unwrap().contents.addresses,
        vec![LOADED]
    );
    let late_err = tables
        .iter()
        .find(|(key, _)| *key == table2)
        .unwrap()
        .1
        .as_ref()
        .unwrap_err();
    assert!(late_err.contains("last extended"), "{late_err}");
}
