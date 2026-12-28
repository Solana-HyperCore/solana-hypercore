//! Real pre-state capture — full touched-account
//! manifest with ALT-contents, owner/loader/programdata closure.
//!
//! Pins: a manifest is complete only when the wire-visible touched
//! set, every referenced lookup table bound to its fetched table
//! account, every invoked program's loader + programdata ELF
//! holder, every present account's owner program, and the
//! clock/rent sysvars were all fetched at exactly the parent slot;
//! missing (not fetched) is distinct from absent (fetched, reported
//! gone) and from extra (fetched, not required), and each blocks
//! completeness by name; hashes bind touched roles, ALT index
//! order, and every entry's state. The saved 6-account exact-parent
//! capture (slot 534045035) is exact for those 6 accounts and the
//! manifest must name the closure accounts it does not contain —
//! it is not a full block pre-state. Synthetic accounts are
//! labelled synthetic and are not source-chain evidence. No
//! network.

use shc_core::system_program::SYSTEM_PROGRAM_ID;
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    encode_v0_message, system_transfer_data,
};
use shc_oracle::block_bundle::{
    BlockBundle, BlockTx, OutcomeStatus, TxOutcome, parse_block_bundle,
};
use shc_oracle::block_replay::{AltContents, TouchedAccount, TouchedAccounts, touched_accounts};
use shc_oracle::devnet_accounts::{
    ADDRESS_LOOKUP_TABLE_PROGRAM_ID, AccountFetch, AccountFetchProvenance, AccountRpcMethod,
    AccountSlot, AccountSnapshot, BPF_LOADER_UPGRADEABLE_ID, BPF_LOADER_V2_ID, CLOCK_SYSVAR_ID,
    DevnetAccountsConfig, ManifestEntryStatus, ManifestReason, NATIVE_LOADER_ID, RENT_SYSVAR_ID,
    alt_contents_sha256, encode_base58_32, initial_manifest_requirement, parse_account_cache,
    touched_set_sha256, verify_touched_manifest,
};

const SLOT: u64 = 1_000;
const PARENT: u64 = 999;
const SYSVAR_PROGRAM: [u8; 32] = [9; 32];

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn tx(wire_bytes: Vec<u8>) -> BlockTx {
    BlockTx {
        wire_bytes,
        expected: Some(TxOutcome {
            status: OutcomeStatus::Committed,
            fee_lamports: Some(5_000),
            compute_units: None,
        }),
    }
}

/// SYNTHETIC block: legacy transfer + v0 tx invoking an
/// upgradeable program with one writable and one readonly
/// lookup-loaded account.
struct Synthetic {
    bundle: BlockBundle,
    payer: [u8; 32],
    dest: [u8; 32],
    loaded_w: [u8; 32],
    loaded_r: [u8; 32],
    table: [u8; 32],
    program: [u8; 32],
    programdata: [u8; 32],
    alt_programdata: [u8; 32],
}

fn synthetic() -> Synthetic {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let loaded_w = keypair(3).1;
    let loaded_r = keypair(4).1;
    let table = keypair(5).1;
    let program = keypair(6).1;

    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let legacy = encode_legacy_message(
        &header,
        &[payer.1, dest, SYSTEM_PROGRAM_ID],
        &[9; 32],
        &[CompiledInstruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: system_transfer_data(10),
        }],
    );
    let legacy_tx = encode_transaction(
        &[shc_core::auth::sign_message(&payer.0, &legacy).0],
        &legacy,
    );
    let v0 = encode_v0_message(
        &header,
        &[payer.1, program],
        &[9; 32],
        &[CompiledInstruction {
            program_id_index: 1,
            account_indices: vec![0, 2, 3],
            data: vec![1, 2, 3],
        }],
        &[AddressLookup {
            account_key: table,
            writable_indices: vec![0],
            readonly_indices: vec![1],
        }],
    );
    let v0_tx = encode_transaction(&[shc_core::auth::sign_message(&payer.0, &v0).0], &v0);

    Synthetic {
        bundle: BlockBundle {
            name: "cr07-synthetic".to_string(),
            cluster: "synthetic".to_string(),
            provenance: "synthetic-example".to_string(),
            slot: SLOT,
            parent_slot: Some(PARENT),
            blockhash: None,
            lookups: vec![(table, vec![loaded_w, loaded_r])],
            txs: vec![tx(legacy_tx), tx(v0_tx)],
            expected_root: None,
        },
        payer: payer.1,
        dest,
        loaded_w,
        loaded_r,
        table,
        program,
        programdata: [7; 32],
        alt_programdata: [8; 32],
    }
}

fn alt_contents(s: &Synthetic) -> Vec<AltContents> {
    vec![AltContents {
        table: s.table,
        addresses: vec![s.loaded_w, s.loaded_r],
        source_label: "synthetic".to_string(),
        deactivation_slot: Some(u64::MAX),
        last_extended_slot: Some(900),
        authority: Some(None),
    }]
}

fn present(
    pubkey: [u8; 32],
    lamports: u64,
    owner: [u8; 32],
    executable: bool,
    data: Vec<u8>,
) -> AccountSlot {
    AccountSlot {
        pubkey,
        account: Some(AccountSnapshot {
            lamports,
            owner,
            executable,
            rent_epoch: Some(u64::MAX),
            space: Some(data.len() as u64),
            data,
        }),
    }
}

fn table_data(addresses: &[[u8; 32]], deactivation_slot: u64) -> Vec<u8> {
    let mut data = vec![0u8; 56];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..12].copy_from_slice(&deactivation_slot.to_le_bytes());
    data[12..20].copy_from_slice(&900u64.to_le_bytes());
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

fn programdata_data(elf: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; 45];
    data[0..4].copy_from_slice(&3u32.to_le_bytes());
    data[4..12].copy_from_slice(&900u64.to_le_bytes());
    data.extend_from_slice(elf);
    data
}

/// SYNTHETIC fetch builder (not devnet data).
fn synthetic_fetch(context_slot: u64, slots: Vec<AccountSlot>) -> AccountFetch {
    let found = slots.iter().filter(|slot| slot.account.is_some()).count();
    AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://api.devnet.solana.com".into(),
            cluster: "devnet".into(),
            fetched_at_label: "synthetic".into(),
            method: AccountRpcMethod::GetMultipleAccounts,
            context_slot: Some(context_slot),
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

/// Every account the full closure needs, synthetic state.
fn full_slots(s: &Synthetic) -> Vec<AccountSlot> {
    vec![
        present(s.payer, 1_000_000, SYSTEM_PROGRAM_ID, false, vec![]),
        AccountSlot {
            pubkey: s.dest,
            account: None, // touched-only: legitimately absent
        },
        present(s.loaded_w, 500, SYSTEM_PROGRAM_ID, false, vec![1]),
        present(s.loaded_r, 600, SYSTEM_PROGRAM_ID, false, vec![2]),
        present(
            s.table,
            1_141_440,
            ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            false,
            table_data(&[s.loaded_w, s.loaded_r], u64::MAX),
        ),
        present(
            s.program,
            1_141_440,
            BPF_LOADER_UPGRADEABLE_ID,
            true,
            program_link(s.programdata),
        ),
        present(
            SYSTEM_PROGRAM_ID,
            1,
            NATIVE_LOADER_ID,
            true,
            b"system".to_vec(),
        ),
        // Closure accounts: programdata, ALT program + its
        // programdata, loaders, sysvars + their owner program.
        present(
            s.programdata,
            10_000,
            BPF_LOADER_UPGRADEABLE_ID,
            false,
            programdata_data(b"\x7fELF-synthetic-program"),
        ),
        present(
            ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            1_141_440,
            BPF_LOADER_UPGRADEABLE_ID,
            true,
            program_link(s.alt_programdata),
        ),
        present(
            s.alt_programdata,
            10_000,
            BPF_LOADER_UPGRADEABLE_ID,
            false,
            programdata_data(b"\x7fELF-synthetic-alt"),
        ),
        present(
            BPF_LOADER_UPGRADEABLE_ID,
            1,
            NATIVE_LOADER_ID,
            true,
            b"upgradeable-loader".to_vec(),
        ),
        present(
            NATIVE_LOADER_ID,
            1,
            NATIVE_LOADER_ID,
            true,
            b"native-loader".to_vec(),
        ),
        present(
            CLOCK_SYSVAR_ID,
            1_169_280,
            SYSVAR_PROGRAM,
            false,
            vec![0; 40],
        ),
        present(
            RENT_SYSVAR_ID,
            1_009_200,
            SYSVAR_PROGRAM,
            false,
            vec![0; 17],
        ),
        present(
            SYSVAR_PROGRAM,
            1,
            NATIVE_LOADER_ID,
            true,
            b"sysvar-program".to_vec(),
        ),
    ]
}

#[test]
fn complete_manifest_binds_alt_loader_programdata_owner_closure() {
    let s = synthetic();
    let touched = touched_accounts(&s.bundle, &[]);
    assert!(touched.is_complete(), "{:?}", touched.blockers);
    // payer, dest, system, program, table, loaded-w, loaded-r.
    assert_eq!(touched.accounts.len(), 7);

    let slots = full_slots(&s);
    let (first, second) = slots.split_at(7);
    let fetches = vec![
        synthetic_fetch(PARENT, first.to_vec()),
        synthetic_fetch(PARENT, second.to_vec()),
    ];
    let manifest = verify_touched_manifest(&touched, &alt_contents(&s), Some(PARENT), &fetches);
    assert!(manifest.complete, "{:?}", manifest.blockers);
    assert_eq!(manifest.required, 15);
    assert_eq!(
        (manifest.present, manifest.absent, manifest.missing),
        (14, 1, 0)
    );
    assert_eq!(
        manifest.present + manifest.absent + manifest.missing,
        manifest.required
    );
    assert_eq!(
        (manifest.alt_tables_required, manifest.alt_tables_bound),
        (1, 1)
    );
    assert_eq!(manifest.programs_checked, 2); // system + upgradeable program
    assert_eq!(manifest.loaders_checked, 2); // native + upgradeable
    assert_eq!(manifest.programdata_checked, 2);
    assert!(manifest.next_fetch_keys().is_empty());

    let entry = |key: [u8; 32]| manifest.entries.iter().find(|e| e.pubkey == key).unwrap();
    assert_eq!(entry(s.dest).status, ManifestEntryStatus::Absent);
    assert_eq!(entry(s.table).decoded_kind, Some("lookup-table"));
    assert_eq!(entry(s.table).alt_address_count, Some(2));
    assert_eq!(entry(s.program).programdata_address, Some(s.programdata));
    assert_eq!(entry(s.programdata).decoded_kind, Some("programdata"));
    assert!(entry(s.programdata).elf_len.unwrap() > 0);
    assert!(
        entry(s.programdata)
            .reasons
            .contains(&ManifestReason::ProgramData)
    );
    assert_eq!(entry(s.programdata).via, vec![s.program]);
    assert!(
        entry(CLOCK_SYSVAR_ID)
            .reasons
            .contains(&ManifestReason::ImplicitRuntime)
    );
    let json = manifest.to_json();
    assert!(json.contains("\"complete\": true"), "{json}");
    assert!(json.contains("\"alt_tables_bound\": 1"), "{json}");
}

#[test]
fn missing_closure_account_is_named_and_next_round_closes_it() {
    let s = synthetic();
    let touched = touched_accounts(&s.bundle, &[]);
    // Round 1: touched + sysvars only, as a live capture starts.
    let slots = full_slots(&s);
    let round1: Vec<AccountSlot> = slots
        .iter()
        .filter(|slot| {
            touched.get(&slot.pubkey).is_some()
                || slot.pubkey == CLOCK_SYSVAR_ID
                || slot.pubkey == RENT_SYSVAR_ID
        })
        .cloned()
        .collect();
    let manifest = verify_touched_manifest(
        &touched,
        &alt_contents(&s),
        Some(PARENT),
        &[synthetic_fetch(PARENT, round1)],
    );
    assert!(!manifest.complete);
    // Discovered from round 1: the invoked program's programdata,
    // the ALT program (table owner), both loaders, the sysvar
    // owner program. The ALT program's own programdata is not yet
    // discoverable: it appears only once the ALT program is fetched.
    let mut want_missing = vec![
        s.programdata,
        ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
        BPF_LOADER_UPGRADEABLE_ID,
        NATIVE_LOADER_ID,
        SYSVAR_PROGRAM,
    ];
    want_missing.sort();
    assert_eq!(manifest.missing_keys, want_missing);
    assert_eq!(manifest.next_fetch_keys(), want_missing);
    assert!(
        manifest
            .blockers
            .iter()
            .any(|b| b.contains("not fetched") && b.contains("unknown is not absent")),
        "{:?}",
        manifest.blockers
    );

    // Round 2 fetches exactly the missing keys; that discovers
    // one more closure account (the ALT program's programdata).
    let round2: Vec<AccountSlot> = slots
        .iter()
        .filter(|slot| want_missing.contains(&slot.pubkey))
        .cloned()
        .collect();
    let round1_again: Vec<AccountSlot> = slots
        .iter()
        .filter(|slot| !want_missing.contains(&slot.pubkey) && slot.pubkey != s.alt_programdata)
        .cloned()
        .collect();
    let manifest = verify_touched_manifest(
        &touched,
        &alt_contents(&s),
        Some(PARENT),
        &[
            synthetic_fetch(PARENT, round1_again.clone()),
            synthetic_fetch(PARENT, round2.clone()),
        ],
    );
    assert!(!manifest.complete);
    assert_eq!(manifest.missing_keys, vec![s.alt_programdata]);

    // Round 3 fetches it: closure closes.
    let round3: Vec<AccountSlot> = slots
        .iter()
        .filter(|slot| slot.pubkey == s.alt_programdata)
        .cloned()
        .collect();
    let manifest = verify_touched_manifest(
        &touched,
        &alt_contents(&s),
        Some(PARENT),
        &[
            synthetic_fetch(PARENT, round1_again),
            synthetic_fetch(PARENT, round2),
            synthetic_fetch(PARENT, round3),
        ],
    );
    assert!(manifest.complete, "{:?}", manifest.blockers);
}

#[test]
fn absent_extra_wrong_slot_and_inconsistent_state_all_block() {
    let s = synthetic();
    let touched = touched_accounts(&s.bundle, &[]);
    let judge = |slots: Vec<AccountSlot>| {
        verify_touched_manifest(
            &touched,
            &alt_contents(&s),
            Some(PARENT),
            &[synthetic_fetch(PARENT, slots)],
        )
    };

    // Programdata reported absent: not missing, still blocking.
    let mut slots = full_slots(&s);
    for slot in &mut slots {
        if slot.pubkey == s.programdata {
            slot.account = None;
        }
    }
    let manifest = judge(slots);
    assert!(!manifest.complete);
    assert_eq!(manifest.absent_blocking_keys, vec![s.programdata]);
    assert!(manifest.missing_keys.is_empty());

    // Extra fetched account: exact set refused.
    let mut slots = full_slots(&s);
    slots.push(present([42; 32], 1, SYSTEM_PROGRAM_ID, false, vec![]));
    let manifest = judge(slots);
    assert!(!manifest.complete);
    assert_eq!(manifest.extra_keys, vec![[42; 32]]);

    // Duplicate fetch of one account across batches.
    let slots = full_slots(&s);
    let manifest = verify_touched_manifest(
        &touched,
        &alt_contents(&s),
        Some(PARENT),
        &[
            synthetic_fetch(PARENT, slots.clone()),
            synthetic_fetch(PARENT, vec![slots[0].clone()]),
        ],
    );
    assert!(!manifest.complete);
    assert!(
        manifest
            .blockers
            .iter()
            .any(|b| b.contains("more than once")),
        "{:?}",
        manifest.blockers
    );

    // State from the block slot itself is not pre-state.
    let manifest = verify_touched_manifest(
        &touched,
        &alt_contents(&s),
        Some(PARENT),
        &[synthetic_fetch(SLOT, full_slots(&s))],
    );
    assert!(!manifest.complete);
    assert!(
        manifest
            .blockers
            .iter()
            .any(|b| b.contains("not exactly the parent slot")),
        "{:?}",
        manifest.blockers
    );

    // Invoked program not executable; deactivating table.
    let mut slots = full_slots(&s);
    for slot in &mut slots {
        if slot.pubkey == s.program {
            slot.account.as_mut().unwrap().executable = false;
        }
        if slot.pubkey == s.table {
            slot.account.as_mut().unwrap().data = table_data(&[s.loaded_w, s.loaded_r], 950);
        }
    }
    let manifest = judge(slots);
    assert!(!manifest.complete);
    assert!(
        manifest
            .blockers
            .iter()
            .any(|b| b.contains("not executable")),
        "{:?}",
        manifest.blockers
    );
    assert!(
        manifest
            .blockers
            .iter()
            .any(|b| b.contains("deactivating") && b.contains("slot-hashes")),
        "{:?}",
        manifest.blockers
    );
}

#[test]
fn alt_contents_must_match_fetched_table_exactly() {
    let s = synthetic();
    let touched = touched_accounts(&s.bundle, &[]);
    let fetches = [synthetic_fetch(PARENT, full_slots(&s))];

    // Same addresses, wrong index order: not bound.
    let mut swapped = alt_contents(&s);
    swapped[0].addresses = vec![s.loaded_r, s.loaded_w];
    let manifest = verify_touched_manifest(&touched, &swapped, Some(PARENT), &fetches);
    assert!(!manifest.complete);
    assert_eq!(manifest.alt_tables_bound, 0);
    assert!(
        manifest
            .blockers
            .iter()
            .any(|b| b.contains("differ from the contents used to resolve")),
        "{:?}",
        manifest.blockers
    );
    // Index order is bound in the hash too.
    assert_ne!(
        alt_contents_sha256(&swapped),
        alt_contents_sha256(&alt_contents(&s))
    );

    // Contents not supplied at all: requirement and manifest refuse.
    let err = initial_manifest_requirement(&touched, &[], Some(PARENT), "synthetic").unwrap_err();
    assert!(err.contains("contents not supplied"), "{err}");
    let manifest = verify_touched_manifest(&touched, &[], Some(PARENT), &fetches);
    assert!(!manifest.complete);
    assert!(
        manifest
            .blockers
            .iter()
            .any(|b| b.contains("contents were not supplied")),
        "{:?}",
        manifest.blockers
    );

    // Round-1 requirement is exactly the touched keys.
    let requirement =
        initial_manifest_requirement(&touched, &alt_contents(&s), Some(PARENT), "synthetic")
            .unwrap();
    assert_eq!(requirement.keys, touched.keys());
    assert_eq!(requirement.effective_parent_slot(), Some(PARENT));
}

#[test]
fn hash_binding_is_deterministic_and_tamper_evident() {
    let s = synthetic();
    let touched = touched_accounts(&s.bundle, &[]);
    let slots = full_slots(&s);
    let (first, second) = slots.split_at(7);
    let forward = verify_touched_manifest(
        &touched,
        &alt_contents(&s),
        Some(PARENT),
        &[
            synthetic_fetch(PARENT, first.to_vec()),
            synthetic_fetch(PARENT, second.to_vec()),
        ],
    );
    // Batch order and in-batch order do not change the manifest.
    let mut reversed_second = second.to_vec();
    reversed_second.reverse();
    let backward = verify_touched_manifest(
        &touched,
        &alt_contents(&s),
        Some(PARENT),
        &[
            synthetic_fetch(PARENT, reversed_second),
            synthetic_fetch(PARENT, first.to_vec()),
        ],
    );
    assert_eq!(forward.manifest_sha256, backward.manifest_sha256);
    assert_eq!(forward.entries, backward.entries);

    // One lamport substituted: hash changes.
    let mut tampered = full_slots(&s);
    tampered[0].account.as_mut().unwrap().lamports += 1;
    let tampered = verify_touched_manifest(
        &touched,
        &alt_contents(&s),
        Some(PARENT),
        &[synthetic_fetch(PARENT, tampered)],
    );
    assert!(tampered.complete, "{:?}", tampered.blockers);
    assert_ne!(tampered.manifest_sha256, forward.manifest_sha256);

    // A dropped closure account changes the hash and blocks.
    let dropped: Vec<AccountSlot> = full_slots(&s)
        .into_iter()
        .filter(|slot| slot.pubkey != s.alt_programdata)
        .collect();
    let dropped = verify_touched_manifest(
        &touched,
        &alt_contents(&s),
        Some(PARENT),
        &[synthetic_fetch(PARENT, dropped)],
    );
    assert!(!dropped.complete);
    assert_eq!(dropped.missing_keys, vec![s.alt_programdata]);
    assert_ne!(dropped.manifest_sha256, forward.manifest_sha256);

    // Role change in the touched set changes its hash.
    let mut reroled = touched.clone();
    reroled.accounts[0].writable = !reroled.accounts[0].writable;
    assert_ne!(touched_set_sha256(&reroled), touched_set_sha256(&touched));
}

#[test]
fn saved_exact_parent_capture_names_its_missing_closure() {
    // Sysvar id constants spell the real accounts from the report.
    assert_eq!(
        encode_base58_32(&CLOCK_SYSVAR_ID),
        "SysvarC1ock11111111111111111111111111111111"
    );
    assert_eq!(
        encode_base58_32(&RENT_SYSVAR_ID),
        "SysvarRent111111111111111111111111111111111"
    );

    const REAL_CACHE: &str =
        include_str!("../../../fixtures/devnet-prestate-2026-12-17/prestate-accounts.cache");
    let config = DevnetAccountsConfig::new("2026-12-17T11:24:43Z");
    let fetch = parse_account_cache(REAL_CACHE, &config).unwrap();
    assert_eq!(fetch.provenance.context_slot, Some(534_045_035));
    assert_eq!(fetch.accounts.len(), 6);

    // Touched rows built from the real captured keys (programs +
    // sysvars); this is a role assignment over real keys, not a
    // claim about block 534045036's transactions.
    let mut accounts: Vec<TouchedAccount> = fetch
        .accounts
        .iter()
        .map(|slot| TouchedAccount {
            pubkey: slot.pubkey,
            writable: false,
            signer: false,
            fee_payer: false,
            program: slot.account.as_ref().is_some_and(|a| a.executable),
            lookup_table: false,
            loaded: false,
            static_key: true,
            tx_count: 1,
            writable_tx_count: 0,
            first_tx_index: 0,
        })
        .collect();
    accounts.sort_by_key(|account| account.pubkey);
    let touched = TouchedAccounts {
        slot: 534_045_036,
        accounts,
        total_txs: 1,
        complete_txs: 1,
        incomplete_txs: Vec::new(),
        unresolved_lookups: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
    };

    let manifest = verify_touched_manifest(
        &touched,
        &[],
        Some(534_045_035),
        std::slice::from_ref(&fetch),
    );
    assert!(
        !manifest.complete,
        "6 sampled accounts are not a full manifest"
    );
    assert_eq!((manifest.present, manifest.absent), (6, 0));
    // Missing closure, exactly: both upgradeable programs'
    // programdata (decoded from the real program accounts), the
    // three loader accounts, and the sysvar owner program.
    let programdata: Vec<[u8; 32]> = fetch
        .program_accounts()
        .iter()
        .filter_map(|info| info.programdata_address())
        .collect();
    assert_eq!(programdata.len(), 2);
    for key in &programdata {
        assert!(manifest.missing_keys.contains(key), "missing programdata");
    }
    for loader in [
        NATIVE_LOADER_ID,
        BPF_LOADER_V2_ID,
        BPF_LOADER_UPGRADEABLE_ID,
    ] {
        assert!(manifest.missing_keys.contains(&loader), "missing loader");
    }
    let clock_owner = fetch
        .slot(&CLOCK_SYSVAR_ID)
        .unwrap()
        .account
        .as_ref()
        .unwrap()
        .owner;
    assert!(manifest.missing_keys.contains(&clock_owner));
    assert_eq!(manifest.missing_keys.len(), 6);
    assert_eq!(manifest.required, 12);
    assert_eq!(manifest.alt_tables_required, 0);
    // Deterministic over the saved fixture.
    let again = verify_touched_manifest(&touched, &[], Some(534_045_035), &[fetch]);
    assert_eq!(manifest.manifest_sha256, again.manifest_sha256);
}

#[test]
fn saved_real_bundles_manifest_accounting_is_exact() {
    // Complete touched set, no fetches: everything touched plus
    // clock/rent is missing, by exact count.
    const BUNDLE_155: &str = include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle");
    let block = parse_block_bundle(BUNDLE_155).unwrap();
    let touched = touched_accounts(&block, &[]);
    assert!(touched.is_complete(), "{:?}", touched.blockers);
    let requirement =
        initial_manifest_requirement(&touched, &[], block.parent_slot, "saved-fixture").unwrap();
    assert_eq!(requirement.keys.len(), touched.accounts.len());

    let manifest = verify_touched_manifest(&touched, &[], block.parent_slot, &[]);
    assert!(!manifest.complete);
    let mut want_missing = touched.keys();
    for sysvar in [CLOCK_SYSVAR_ID, RENT_SYSVAR_ID] {
        if !want_missing.contains(&sysvar) {
            want_missing.push(sysvar);
        }
    }
    want_missing.sort();
    assert_eq!(manifest.missing_keys, want_missing);
    assert_eq!(manifest.present, 0);

    // Unresolved lookups: no manifest requirement, named blocker.
    const BUNDLE_156: &str = include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle");
    let block = parse_block_bundle(BUNDLE_156).unwrap();
    let touched = touched_accounts(&block, &[]);
    assert!(!touched.is_complete());
    let err = initial_manifest_requirement(&touched, &[], block.parent_slot, "saved-fixture")
        .unwrap_err();
    assert!(
        err.contains("contents not supplied") || err.contains("incomplete"),
        "{err}"
    );
    let manifest = verify_touched_manifest(&touched, &[], block.parent_slot, &[]);
    assert!(!manifest.complete);
    assert!(
        manifest
            .blockers
            .iter()
            .any(|b| b.contains("touched set") && b.contains("incomplete")),
        "{:?}",
        manifest.blockers
    );
}

// Miss quantification + historical ALT binding

use shc_oracle::block_replay::{ReplayOptions, replay_block};
use shc_oracle::devnet_accounts::{
    bind_fetched_alt_for_historical_block, quantify_prestate_misses,
};

#[test]
fn saved_bundles_miss_quantification_reconciles() {
    const BUNDLES: [&str; 6] = [
        include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
        include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907253.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907254.bundle"),
        include_str!("../../../fixtures/devnet-2026-12-17/devnet-block-533907255.bundle"),
    ];
    let mut reports = Vec::new();
    let mut manifests = Vec::new();
    for text in BUNDLES {
        let block = parse_block_bundle(text).unwrap();
        reports.push(replay_block(&block, &ReplayOptions::default()));
        // No real pre-state is saved for these blocks: the manifest
        // over zero fetches names every required account unknown.
        let touched = touched_accounts(&block, &[]);
        manifests.push(verify_touched_manifest(
            &touched,
            &[],
            block.parent_slot,
            &[],
        ));
    }
    let q = quantify_prestate_misses(&reports, &manifests);
    println!("{}", q.to_json());
    assert!(q.reconciles(), "{}", q.to_json());
    assert_eq!(q.manifests_supplied, 6);
    assert_eq!(
        q.manifests_complete, 0,
        "no saved block has a real pre-state"
    );
    assert!(q.manifest_missing > 0);
    // Exact measured partition over the saved sample: of 135
    // uncovered transactions, none is blocked by ALT contents
    // alone, 3 carry a missing-table reason behind a semantics
    // reason, and 132 are semantics-only (134 carry
    // unsupported-program). Pre-state incompleteness instead
    // blocks comparison: 26 of 27 covered transactions were not
    // compared for incomplete state.
    assert_eq!((q.total, q.covered, q.uncovered), (162, 27, 135));
    assert_eq!(
        (
            q.uncovered_alt_only,
            q.uncovered_alt_plus_semantics,
            q.uncovered_semantics_only
        ),
        (0, 3, 132)
    );
    assert_eq!(
        (q.distinct_missing_tables, q.txs_referencing_missing_tables),
        (2, 3)
    );
    assert_eq!(
        (
            q.covered_compared,
            q.covered_matched,
            q.covered_diverged,
            q.covered_not_compared_incomplete_state
        ),
        (1, 1, 0, 26)
    );
    assert_eq!(
        q.semantics_kind_counts.get("unsupported-program"),
        Some(&134)
    );
    assert_eq!((q.manifest_required, q.manifest_missing), (823, 823));
}

#[test]
fn historical_alt_binding_is_fail_closed() {
    let s = synthetic();
    let table_slot = |deactivation: u64| {
        present(
            s.table,
            1_141_440,
            ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            false,
            table_data(&[s.loaded_w, s.loaded_r], deactivation),
        )
    };
    // Fetched long after the block, last extended at 900 < 1000:
    // contents are exactly what the block resolved against.
    let fetch = synthetic_fetch(2_000, vec![table_slot(u64::MAX)]);
    let binding = bind_fetched_alt_for_historical_block(&fetch, &s.table, SLOT).unwrap();
    assert_eq!(binding.contents.addresses, vec![s.loaded_w, s.loaded_r]);
    assert_eq!(binding.contents.last_extended_slot, Some(900));
    assert!(binding.caveats.is_empty());

    // Deactivating: identity proven, usability caveated.
    let fetch = synthetic_fetch(2_000, vec![table_slot(950)]);
    let binding = bind_fetched_alt_for_historical_block(&fetch, &s.table, SLOT).unwrap();
    assert_eq!(binding.caveats.len(), 1);
    assert!(binding.caveats[0].contains("slot-hashes"));

    // Extended at/after the block: prefix unprovable, refused.
    let mut data = table_data(&[s.loaded_w, s.loaded_r], u64::MAX);
    data[12..20].copy_from_slice(&1_500u64.to_le_bytes());
    let fetch = synthetic_fetch(
        2_000,
        vec![present(
            s.table,
            1_141_440,
            ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            false,
            data,
        )],
    );
    let err = bind_fetched_alt_for_historical_block(&fetch, &s.table, SLOT).unwrap_err();
    assert!(err.contains("last extended"), "{err}");

    // Absent (closed) table, pre-block fetch, and unfetched table.
    let fetch = synthetic_fetch(
        2_000,
        vec![AccountSlot {
            pubkey: s.table,
            account: None,
        }],
    );
    let err = bind_fetched_alt_for_historical_block(&fetch, &s.table, SLOT).unwrap_err();
    assert!(err.contains("absent"), "{err}");
    let fetch = synthetic_fetch(PARENT - 1, vec![table_slot(u64::MAX)]);
    let err = bind_fetched_alt_for_historical_block(&fetch, &s.table, SLOT).unwrap_err();
    assert!(err.contains("before block"), "{err}");
    let fetch = synthetic_fetch(2_000, vec![table_slot(u64::MAX)]);
    let err = bind_fetched_alt_for_historical_block(&fetch, &s.dest, SLOT).unwrap_err();
    assert!(err.contains("not in the fetch"), "{err}");
}

#[test]
fn bound_historical_alt_contents_flip_alt_only_tx_to_covered() {
    // v0 system transfer whose destination is lookup-loaded: the
    // only gap without contents is ALT resolution.
    let payer = keypair(1);
    let dest = keypair(2).1;
    let table = keypair(5).1;
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
    };
    let message = encode_v0_message(
        &header,
        &[payer.1, SYSTEM_PROGRAM_ID],
        &[9; 32],
        &[CompiledInstruction {
            program_id_index: 1,
            account_indices: vec![0, 2],
            data: system_transfer_data(7),
        }],
        &[AddressLookup {
            account_key: table,
            writable_indices: vec![0],
            readonly_indices: vec![],
        }],
    );
    let wire = encode_transaction(
        &[shc_core::auth::sign_message(&payer.0, &message).0],
        &message,
    );
    let block = BlockBundle {
        name: "cr07-alt-only-synthetic".to_string(),
        cluster: "synthetic".to_string(),
        provenance: "synthetic-example".to_string(),
        slot: SLOT,
        parent_slot: Some(PARENT),
        blockhash: None,
        lookups: Vec::new(),
        txs: vec![tx(wire)],
        expected_root: None,
    };

    let report = replay_block(&block, &ReplayOptions::default());
    let q = quantify_prestate_misses(&[report], &[]);
    assert_eq!(
        (
            q.uncovered,
            q.uncovered_alt_only,
            q.uncovered_semantics_only
        ),
        (1, 1, 0),
        "{}",
        q.to_json()
    );

    // A table fetched after the block, unchanged since slot 900,
    // binds historically and flips the transaction to covered.
    // (Synthetic table state; the binding rule is what is pinned.)
    let fetch = synthetic_fetch(
        2_000,
        vec![present(
            table,
            1_141_440,
            ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
            false,
            table_data(&[dest], u64::MAX),
        )],
    );
    let binding = bind_fetched_alt_for_historical_block(&fetch, &table, SLOT).unwrap();
    let options = ReplayOptions {
        alt_contents: vec![binding.contents],
        ..ReplayOptions::default()
    };
    let report = replay_block(&block, &options);
    assert_eq!((report.covered, report.uncovered), (1, 0));
}
