//! Program-cache + prestate-cache fixtures -> replay ->
//! status/fee/post-state comparison, divergences loud.
//!
//! Honest state at writing: no fixture files exist under
//! `fixtures/` yet (no `program-cache*` / `prestate-cache*`), so
//! the path is proven with a synthetic-labelled fixture set built
//! through the same serializer/loader a real fetch will use, plus
//! the existing `hypercore-devnet-accounts 1` account-cache
//! spelling fetches already emit. Synthetic results are
//! labelled synthetic in the report and prove the mechanism only;
//! they are not chain evidence and do not move the saved-sample
//! coverage (30/289, matched 2, diverged 0).
//!
//! Cache-push decision (see docs/STATUS.md): the
//! batch cache files are not in git, so when
//! `fixtures/program-cache/batch-00.cache` is absent (CI) the
//! real-cache test below still verifies the manifest pin and the
//! Prestate refusal (prestate-cache IS in git) and skips
//! only the batch-byte load + full attempt, with an explicit
//! `CACHE-DATA-ABSENT` line -- never a silent pass.

use shc_core::hash::sha256;
use shc_core::sbpf::encode_raw;
use shc_core::system_program::SYSTEM_PROGRAM_ID;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_oracle::block_bundle::{BlockBundle, BlockTx, OutcomeStatus, TxOutcome};
use shc_oracle::block_replay::{
    FixtureText, ReplayCacheAccount, ReplayFixtureInputs, parse_replay_cache,
    replay_block_with_fixtures, serialize_replay_cache,
};
use shc_oracle::devnet_accounts::{
    AccountFetch, AccountFetchProvenance, AccountRpcMethod, AccountSlot, AccountSnapshot,
    BPF_LOADER_UPGRADEABLE_ID,
};

const PROG: [u8; 32] = [9; 32];
const PDATA: [u8; 32] = [11; 32];
const COUNTER: [u8; 32] = [7; 32];
const SLOT: u64 = 400;
const PARENT: u64 = 399;

fn make_elf(text: &[[u8; 8]]) -> Vec<u8> {
    let phoff = 64usize;
    let text_off = phoff + 56;
    let text_len = text.len() * 8;
    let mut b = vec![0u8; text_off + text_len];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    b[18..20].copy_from_slice(&247u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    let p = phoff;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    b[p + 8..p + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
    b[p + 16..p + 24].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&(text_len as u64).to_le_bytes());
    b[p + 40..p + 48].copy_from_slice(&(text_len as u64).to_le_bytes());
    b[p + 48..p + 56].copy_from_slice(&8u64.to_le_bytes());
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    b
}

/// Increments byte 0 of account 0's data (input offset 96).
fn counter_elf() -> Vec<u8> {
    make_elf(&[
        encode_raw(0x71, 2, 1, 96, 0),
        encode_raw(0x07, 2, 0, 0, 1),
        encode_raw(0x73, 1, 2, 96, 0),
        encode_raw(0xb7, 0, 0, 0, 0),
        encode_raw(0x95, 0, 0, 0, 0),
    ])
}

fn exit_elf(value: i32) -> Vec<u8> {
    make_elf(&[
        encode_raw(0xb7, 0, 0, 0, value),
        encode_raw(0x95, 0, 0, 0, 0),
    ])
}

fn acct(
    lamports: u64,
    owner: [u8; 32],
    executable: bool,
    data: Vec<u8>,
) -> Option<ReplayCacheAccount> {
    Some(ReplayCacheAccount {
        lamports,
        owner,
        executable,
        data,
    })
}

fn program_accounts(elf: &[u8]) -> Vec<([u8; 32], Option<ReplayCacheAccount>)> {
    let mut program_data = 2u32.to_le_bytes().to_vec();
    program_data.extend_from_slice(&PDATA);
    let mut pdata_data = 3u32.to_le_bytes().to_vec();
    pdata_data.extend_from_slice(&100u64.to_le_bytes()); // deploy slot
    pdata_data.push(0);
    pdata_data.extend_from_slice(&[0u8; 32]);
    assert_eq!(pdata_data.len(), 45);
    pdata_data.extend_from_slice(elf);
    vec![
        (
            PROG,
            acct(1_000_000, BPF_LOADER_UPGRADEABLE_ID, true, program_data),
        ),
        (
            PDATA,
            acct(2_000_000, BPF_LOADER_UPGRADEABLE_ID, false, pdata_data),
        ),
    ]
}

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn legacy_tx(
    payer: &([u8; 32], [u8; 32]),
    keys: &[[u8; 32]],
    readonly_unsigned: u8,
    instructions: Vec<CompiledInstruction>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: readonly_unsigned,
    };
    let message = encode_legacy_message(&header, keys, &[9; 32], &instructions);
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    encode_transaction(&[signature], &message)
}

fn expect(status: OutcomeStatus, fee: u64) -> Option<TxOutcome> {
    Some(TxOutcome {
        status,
        fee_lamports: Some(fee),
        compute_units: None,
    })
}

/// Tx0 system transfer (covered), tx1 custom counter (flips).
fn bundle(payer: &([u8; 32], [u8; 32]), dest: [u8; 32]) -> BlockBundle {
    let mut custom_expected = expect(OutcomeStatus::Committed, 5_000).unwrap();
    custom_expected.compute_units = Some(12_345);
    BlockBundle {
        name: "pf04-synthetic".to_string(),
        cluster: "devnet".to_string(),
        provenance: "synthetic-example".to_string(),
        slot: SLOT,
        parent_slot: Some(PARENT),
        blockhash: None,
        lookups: Vec::new(),
        txs: vec![
            BlockTx {
                wire_bytes: legacy_tx(
                    payer,
                    &[payer.1, dest, SYSTEM_PROGRAM_ID],
                    1,
                    vec![CompiledInstruction {
                        program_id_index: 2,
                        account_indices: vec![0, 1],
                        data: system_transfer_data(10_000),
                    }],
                ),
                expected: expect(OutcomeStatus::Committed, 5_000),
            },
            BlockTx {
                wire_bytes: legacy_tx(
                    payer,
                    &[payer.1, COUNTER, PROG],
                    1,
                    vec![CompiledInstruction {
                        program_id_index: 2,
                        account_indices: vec![1],
                        data: vec![],
                    }],
                ),
                expected: Some(custom_expected),
            },
        ],
        expected_root: None,
    }
}

struct Fixtures {
    program: String,
    prestate: String,
    poststate: String,
}

fn fixtures(payer: [u8; 32], dest: [u8; 32], elf: &[u8]) -> Fixtures {
    Fixtures {
        program: serialize_replay_cache(
            "synthetic-pf04-program-cache",
            "devnet",
            500,
            true,
            &program_accounts(elf),
        )
        .unwrap(),
        prestate: serialize_replay_cache(
            "synthetic-pf04-prestate-cache",
            "devnet",
            PARENT,
            true,
            &[
                (payer, acct(1_000_000, SYSTEM_PROGRAM_ID, false, vec![])),
                (COUNTER, acct(2_000_000, PROG, false, vec![41])),
                (dest, None),
            ],
        )
        .unwrap(),
        poststate: serialize_replay_cache(
            "synthetic-pf04-poststate-cache",
            "devnet",
            SLOT,
            true,
            &[
                (payer, acct(980_000, SYSTEM_PROGRAM_ID, false, vec![])),
                (COUNTER, acct(2_000_000, PROG, false, vec![42])),
                (dest, acct(10_000, SYSTEM_PROGRAM_ID, false, vec![])),
            ],
        )
        .unwrap(),
    }
}

fn inputs<'a>(f: &'a Fixtures) -> ReplayFixtureInputs<'a> {
    ReplayFixtureInputs {
        program_caches: vec![FixtureText {
            name: "program-cache.synthetic",
            text: &f.program,
            expected_sha256: Some(sha256(f.program.as_bytes())),
        }],
        prestate_caches: vec![FixtureText {
            name: "prestate-cache.synthetic",
            text: &f.prestate,
            expected_sha256: None,
        }],
        poststate_caches: vec![FixtureText {
            name: "poststate-cache.synthetic",
            text: &f.poststate,
            expected_sha256: None,
        }],
    }
}

#[test]
fn synthetic_fixtures_flip_and_match_status_fee_poststate() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let f = fixtures(payer.1, dest, &counter_elf());
    let report = replay_block_with_fixtures(&bundle(&payer, dest), &inputs(&f)).unwrap();
    eprintln!("{}", report.summary_line());
    assert!(report.reconciles(), "{report:?}");
    assert!(report.synthetic_labelled);
    assert_eq!(
        (
            report.total,
            report.covered_before,
            report.flipped_txs,
            report.covered_after,
            report.uncovered_after
        ),
        (2, 1, 1, 2, 0)
    );
    assert_eq!(
        (report.compared_txs, report.matched_txs, report.diverged_txs),
        (2, 2, 0)
    );
    assert_eq!(report.fee_compared_txs, 2);
    // Recorded CU on the flipped tx is named not-compared, never matched.
    assert_eq!(report.cu_not_compared_flipped_txs, 1);
    assert_eq!(report.poststate_status, "compared");
    assert_eq!(
        (
            report.poststate_compared_accounts,
            report.poststate_matched_accounts,
            report.poststate_diverged_accounts
        ),
        (3, 3, 0)
    );
    assert!(report.divergences.is_empty());
    assert_eq!(report.route.final_state[&COUNTER].data, vec![42]);
    assert_eq!(report.route.final_state[&payer.1].lamports, 980_000);
    assert_eq!(report.prestate_known_absent, 1);
}

#[test]
fn divergences_are_loud_with_expected_vs_actual() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let mut f = fixtures(payer.1, dest, &counter_elf());
    // Reference disagrees on balance, owner, and data.
    f.poststate = serialize_replay_cache(
        "synthetic-pf04-poststate-cache",
        "devnet",
        SLOT,
        true,
        &[
            (payer.1, acct(980_001, SYSTEM_PROGRAM_ID, false, vec![])),
            (COUNTER, acct(2_000_000, PROG, false, vec![43])),
            (dest, acct(10_000, PROG, false, vec![])),
        ],
    )
    .unwrap();
    let mut b = bundle(&payer, dest);
    b.txs[1].expected = expect(OutcomeStatus::ExecutionFailed, 9_999);
    let report = replay_block_with_fixtures(&b, &inputs(&f)).unwrap();
    eprintln!("{}", report.summary_line());
    for line in &report.divergences {
        eprintln!("{line}");
    }
    assert!(report.reconciles());
    assert_eq!((report.matched_txs, report.diverged_txs), (1, 1));
    assert_eq!(report.poststate_diverged_accounts, 3);
    let joined = report.divergences.join("\n");
    for needle in [
        "tx=1 field=status expected=execution-failed actual=committed",
        "field=fee expected=9999 actual=5000",
        "field=lamports expected=980001 actual=980000 delta=-1",
        "field=owner",
        "field=data",
        "first_diff_byte=0",
    ] {
        assert!(joined.contains(needle), "missing {needle} in:\n{joined}");
    }
}

#[test]
fn program_error_flips_and_matches_execution_failed() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let mut f = fixtures(payer.1, dest, &exit_elf(7));
    // Counter unchanged, payer pays both fees + transfer.
    f.poststate = serialize_replay_cache(
        "synthetic-pf04-poststate-cache",
        "devnet",
        SLOT,
        true,
        &[
            (payer.1, acct(980_000, SYSTEM_PROGRAM_ID, false, vec![])),
            (COUNTER, acct(2_000_000, PROG, false, vec![41])),
            (dest, acct(10_000, SYSTEM_PROGRAM_ID, false, vec![])),
        ],
    )
    .unwrap();
    let mut b = bundle(&payer, dest);
    b.txs[1].expected = expect(OutcomeStatus::ExecutionFailed, 5_000);
    let report = replay_block_with_fixtures(&b, &inputs(&f)).unwrap();
    assert!(report.reconciles(), "{}", report.summary_line());
    assert_eq!((report.flipped_txs, report.matched_txs), (1, 2));
    assert_eq!(report.poststate_matched_accounts, 3);
}

#[test]
fn missing_program_stays_uncovered_and_poststate_not_comparable() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let mut f = fixtures(payer.1, dest, &counter_elf());
    // Program cache holds a different program: resolution fails closed.
    f.program = serialize_replay_cache(
        "synthetic-pf04-program-cache",
        "devnet",
        500,
        true,
        &[([8; 32], acct(1, SYSTEM_PROGRAM_ID, false, vec![]))],
    )
    .unwrap();
    let report = replay_block_with_fixtures(&bundle(&payer, dest), &inputs(&f)).unwrap();
    eprintln!("{}", report.summary_line());
    assert!(report.reconciles());
    assert_eq!((report.flipped_txs, report.uncovered_after), (0, 1));
    assert!(
        report
            .poststate_status
            .starts_with("not-comparable:uncovered-after=1")
    );
    assert_eq!(report.poststate_compared_accounts, 0);
    assert!(
        report.tx_comparisons[1]
            .verdict
            .starts_with("not-compared:uncovered:program-unresolved")
    );
}

#[test]
fn hash_slot_cluster_and_synthetic_mismatches_refuse() {
    let payer = keypair(1);
    let dest = keypair(2).1;
    let b = bundle(&payer, dest);
    let f = fixtures(payer.1, dest, &counter_elf());

    // Pinned hash mismatch.
    let mut bad = inputs(&f);
    bad.program_caches[0].expected_sha256 = Some([0; 32]);
    let err = replay_block_with_fixtures(&b, &bad).unwrap_err();
    assert!(err.contains("pinned sha256 mismatch"), "{err}");

    // Tampered body: integrity hash catches it.
    let tampered = f
        .prestate
        .replacen("lamports=1000000", "lamports=9000000", 1);
    let mut bad = inputs(&f);
    bad.prestate_caches[0].text = &tampered;
    let err = replay_block_with_fixtures(&b, &bad).unwrap_err();
    assert!(err.contains("integrity hash mismatch"), "{err}");

    // Prestate at the block slot is not pre-state.
    let wrong_slot = serialize_replay_cache(
        "synthetic-pf04-prestate-cache",
        "devnet",
        SLOT,
        true,
        &[(payer.1, acct(1_000_000, SYSTEM_PROGRAM_ID, false, vec![]))],
    )
    .unwrap();
    let mut bad = inputs(&f);
    bad.prestate_caches[0].text = &wrong_slot;
    let err = replay_block_with_fixtures(&b, &bad).unwrap_err();
    assert!(err.contains("never relabelled"), "{err}");

    // Program cache observed before the block slot.
    let early = serialize_replay_cache(
        "synthetic-pf04-program-cache",
        "devnet",
        PARENT,
        true,
        &program_accounts(&counter_elf()),
    )
    .unwrap();
    let mut bad = inputs(&f);
    bad.program_caches[0].text = &early;
    bad.program_caches[0].expected_sha256 = None;
    let err = replay_block_with_fixtures(&b, &bad).unwrap_err();
    assert!(err.contains("before bundle slot"), "{err}");

    // Cluster mismatch.
    let other_cluster = serialize_replay_cache(
        "synthetic-pf04-prestate-cache",
        "mainnet-beta",
        PARENT,
        true,
        &[(payer.1, acct(1_000_000, SYSTEM_PROGRAM_ID, false, vec![]))],
    )
    .unwrap();
    let mut bad = inputs(&f);
    bad.prestate_caches[0].text = &other_cluster;
    let err = replay_block_with_fixtures(&b, &bad).unwrap_err();
    assert!(err.contains("cluster"), "{err}");

    // Real-labelled fixture against a synthetic bundle: refused.
    let real = serialize_replay_cache(
        "pf04-poststate-cache",
        "devnet",
        SLOT,
        false,
        &[(payer.1, acct(980_000, SYSTEM_PROGRAM_ID, false, vec![]))],
    )
    .unwrap();
    let mut bad = inputs(&f);
    bad.poststate_caches[0].text = &real;
    let err = replay_block_with_fixtures(&b, &bad).unwrap_err();
    assert!(err.contains("synthetic"), "{err}");

    // Missing fixture roles refuse by name.
    let err = replay_block_with_fixtures(&b, &ReplayFixtureInputs::default()).unwrap_err();
    assert!(err.contains("pf01"), "{err}");
    let mut bad = inputs(&f);
    bad.prestate_caches.clear();
    let err = replay_block_with_fixtures(&b, &bad).unwrap_err();
    assert!(err.contains("pf03"), "{err}");

    // Conflicting duplicate across prestate files.
    let conflict = serialize_replay_cache(
        "synthetic-pf04-prestate-cache-b",
        "devnet",
        PARENT,
        true,
        &[(payer.1, acct(5, SYSTEM_PROGRAM_ID, false, vec![]))],
    )
    .unwrap();
    let mut bad = inputs(&f);
    bad.prestate_caches.push(FixtureText {
        name: "prestate-cache-b.synthetic",
        text: &conflict,
        expected_sha256: None,
    });
    let err = replay_block_with_fixtures(&b, &bad).unwrap_err();
    assert!(err.contains("conflicting records"), "{err}");
}

#[test]
fn devnet_account_cache_spelling_is_consumed() {
    // The spelling fetches already emit.
    let payer = keypair(1);
    let dest = keypair(2).1;
    let f = fixtures(payer.1, dest, &counter_elf());
    let accounts: Vec<AccountSlot> = program_accounts(&counter_elf())
        .into_iter()
        .map(|(pubkey, account)| AccountSlot {
            pubkey,
            account: account.map(|a| AccountSnapshot {
                lamports: a.lamports,
                owner: a.owner,
                executable: a.executable,
                rent_epoch: None,
                space: Some(a.data.len() as u64),
                data: a.data,
            }),
        })
        .collect();
    let fetch = AccountFetch {
        provenance: AccountFetchProvenance {
            endpoint: "https://api.devnet.solana.com".to_string(),
            cluster: "devnet".to_string(),
            fetched_at_label: "synthetic-pf04".to_string(),
            method: AccountRpcMethod::GetMultipleAccounts,
            context_slot: Some(500),
            api_version: None,
            requested_count: accounts.len(),
            found_count: accounts.len(),
            missing_count: 0,
            total_data_bytes: accounts
                .iter()
                .filter_map(|s| s.account.as_ref())
                .map(|a| a.data.len())
                .sum(),
            notes: vec!["synthetic-labelled pf04 fixture".to_string()],
        },
        accounts,
    };
    let program_text = fetch.to_cache_text().unwrap();
    let parsed = parse_replay_cache("program-cache.cache", &program_text).unwrap();
    assert!(parsed.synthetic);
    assert_eq!(parsed.slot, Some(500));
    let mut inp = inputs(&f);
    inp.program_caches[0].text = &program_text;
    inp.program_caches[0].expected_sha256 = None;
    let report = replay_block_with_fixtures(&bundle(&payer, dest), &inp).unwrap();
    assert!(report.reconciles(), "{}", report.summary_line());
    assert_eq!((report.flipped_txs, report.matched_txs), (1, 2));
    assert_eq!(report.poststate_matched_accounts, 3);
}

#[test]
fn real_pf01_program_cache_loads_and_pf03_prestate_refuses_exactly() {
    // Real fixtures landed in parallel. Program cache:
    // devnet-accounts batches, ELF proven for most gating txs per
    // its manifest. Prestate cache: current-context state only,
    // manifest records 0/289 exact-parent complete, so replay
    // must refuse it as pre-state rather than relabel it. Real
    // flips therefore stay 0 until prospective parent-slot
    // capture; that blocker is named, not papered over.
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures");
    let manifest = std::fs::read_to_string(format!("{root}/program-cache/manifest.json")).unwrap();
    assert!(manifest.contains("\"format\": \"hypercore-program-cache-manifest 1\""));
    let batch_sha = manifest
        .split("\"file\": \"batch-00.cache\"")
        .nth(1)
        .and_then(|rest| rest.split("\"file_sha256\": \"").nth(1))
        .and_then(|rest| rest.split('"').next())
        .expect("batch-00 sha in manifest")
        .to_string();
    assert_eq!(batch_sha.len(), 64, "batch-00 sha256 pin in manifest");
    assert!(batch_sha.chars().all(|c| c.is_ascii_hexdigit()));
    // Batch bytes are not in git. Absent = CI mode: pin
    // checked above, prestate refusal below still runs, batch
    // load + full attempt skipped with a labelled line.
    let batch_path = format!("{root}/program-cache/batch-00.cache");
    let batch = if std::path::Path::new(&batch_path).exists() {
        let batch = std::fs::read_to_string(&batch_path).unwrap();
        assert_eq!(
            shc_oracle::block_bundle::encode_hex(&sha256(batch.as_bytes())),
            batch_sha,
            "batch-00 bytes must match pf01 manifest pin"
        );
        let parsed = parse_replay_cache("program-cache/batch-00.cache", &batch).unwrap();
        eprintln!(
            "pf04 real program-cache batch-00: slot={:?} accounts={} synthetic={}",
            parsed.slot,
            parsed.accounts.len(),
            parsed.synthetic
        );
        assert!(!parsed.synthetic);
        assert_eq!(parsed.cluster, "devnet");
        assert!(parsed.slot.unwrap() >= 533_729_155);
        assert!(!parsed.accounts.is_empty());
        Some(batch)
    } else {
        eprintln!(
            "CACHE-DATA-ABSENT: fixtures/program-cache/batch-00.cache not in tree; \
             skipping real program-cache load and full replay attempt; \
             manifest pin and prestate refusal still verified (docs/STATUS.md)."
        );
        None
    };

    let prestate_manifest =
        std::fs::read_to_string(format!("{root}/prestate-cache/manifest.json")).unwrap();
    assert!(prestate_manifest.contains("\"tx_exact_parent_complete\": 0"));
    let accounts =
        std::fs::read_to_string(format!("{root}/prestate-cache/accounts.jsonl")).unwrap();
    let err = parse_replay_cache("prestate-cache/accounts.jsonl", &accounts).unwrap_err();
    eprintln!("pf04 real prestate refusal: {err}");
    assert!(err.contains("not exact parent-slot pre-state"), "{err}");

    // Full attempt on a saved bundle refuses at the prestate role.
    // Needs the batch bytes; in CI mode that portion is the
    // labelled skip above and no attempt is claimed.
    let Some(batch) = batch else { return };
    let bundle_text =
        std::fs::read_to_string(format!("{root}/devnet/devnet-block-533729155.bundle")).unwrap();
    let saved = shc_oracle::block_bundle::parse_block_bundle(&bundle_text).unwrap();
    let inputs = ReplayFixtureInputs {
        program_caches: vec![FixtureText {
            name: "program-cache/batch-00.cache",
            text: &batch,
            expected_sha256: None,
        }],
        prestate_caches: vec![FixtureText {
            name: "prestate-cache/accounts.jsonl",
            text: &accounts,
            expected_sha256: None,
        }],
        poststate_caches: Vec::new(),
    };
    let err = replay_block_with_fixtures(&saved, &inputs).unwrap_err();
    assert!(err.contains("not exact parent-slot pre-state"), "{err}");
}
