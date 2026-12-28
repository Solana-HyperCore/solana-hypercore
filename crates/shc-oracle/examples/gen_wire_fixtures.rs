//! Deterministic generator for the `fixtures/wire-*.bundle` wire
//! fixture bundles (format: `shc_oracle::wire_fixture`).
//!
//! Run from the workspace root:
//!
//! ```text
//! cargo run -p shc-oracle --example gen_wire_fixtures -- [--out-dir DIR] [--force|--check]
//! ```
//!
//! Default output directory is `fixtures`. Regeneration is guarded
//! if an existing fixture would change (especially its
//! expect-root), nothing is written and the root diff is printed;
//! pass `--force` only after independent review of the root change,
//! because re-pinning expectations to whatever the code now does
//! makes differential evidence circular. `--check` verifies the
//! existing fixtures match generation without writing.
//!
//! Every bundle is built from fixed seeds, so the signed wire bytes are
//! identical on every run. The `expect-root` line is not hand-written:
//! each bundle is first run through the pipeline via
//! `run_wire_bundle`, and the actual final state root is pinned into
//! the file. The expected statuses are the scenario's intent; if the
//! pipeline disagrees, the files are still written (with the true root)
//! and the generator then fails loudly listing every mismatch, so a
//! status disagreement can never be silently baked into a fixture.
//! After writing, each file is re-parsed and re-run as a self-check.

use std::path::PathBuf;
use std::process::ExitCode;

use shc_core::auth::sign_message;
use shc_core::hash::to_hex;
use shc_core::types::AccountId;
use shc_core::wire::{
    AddressLookup, CompiledInstruction, MessageHeader, SYSTEM_PROGRAM_ID, encode_legacy_message,
    encode_transaction, encode_v0_message, system_transfer_data,
};
use shc_oracle::wire_fixture::{
    STATUS_COMMITTED, STATUS_EXECUTION_FAILED, STATUS_REJECTED, WireFixtureBundle,
    parse_wire_bundle, run_wire_bundle, serialize_wire_bundle,
};

/// Generous fee-payer funding: covers the per-signature fee plus every
/// transfer below, with room to spare.
const PAYER_LAMPORTS: u64 = 10_000_000;
/// Pre-funded destination balance (destinations exist before the run).
const DEST_LAMPORTS: u64 = 500_000;
/// Primary destination account (not a signer; any fixed id works).
const DEST: AccountId = [9u8; 32];
/// Secondary destination account.
const DEST_B: AccountId = [10u8; 32];
/// Address lookup table id for the v0 scenario.
const TABLE: AccountId = [0x7au8; 32];

/// The fee-payer account id for a seed (its public key).
fn payer_id(seed: [u8; 32]) -> AccountId {
    let (_, payer) = sign_message(&seed, b"hypercore wire fixture payer");
    payer
}

/// Build a signed legacy system transfer; returns (fee payer, wire).
fn signed_transfer(
    seed: [u8; 32],
    dest: AccountId,
    lamports: u64,
    blockhash: [u8; 32],
) -> (AccountId, Vec<u8>) {
    let payer = payer_id(seed);
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1, // system program, last key
    };
    let keys = [payer, dest, SYSTEM_PROGRAM_ID];
    let instruction = CompiledInstruction {
        program_id_index: 2,
        account_indices: vec![0, 1],
        data: system_transfer_data(lamports),
    };
    let message = encode_legacy_message(&header, &keys, &blockhash, &[instruction]);
    let (signature, signer) = sign_message(&seed, &message);
    assert_eq!(signer, payer, "signer must be the fee payer");
    (payer, encode_transaction(&[signature], &message))
}

/// Build a signed v0 system transfer whose destination is loaded
/// writable from a lookup table; returns (fee payer, wire). The table
/// holds exactly `[dest]`, so the destination's combined account index
/// is 2 (after the two static keys: payer, system program).
fn signed_v0_lookup_transfer(
    seed: [u8; 32],
    _dest: AccountId,
    lamports: u64,
    blockhash: [u8; 32],
) -> (AccountId, Vec<u8>) {
    let payer = payer_id(seed);
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1, // system program, last static key
    };
    let keys = [payer, SYSTEM_PROGRAM_ID];
    let instruction = CompiledInstruction {
        program_id_index: 1,
        account_indices: vec![0, 2],
        data: system_transfer_data(lamports),
    };
    let lookup = AddressLookup {
        account_key: TABLE,
        writable_indices: vec![0],
        readonly_indices: Vec::new(),
    };
    let message = encode_v0_message(&header, &keys, &blockhash, &[instruction], &[lookup]);
    let (signature, signer) = sign_message(&seed, &message);
    assert_eq!(signer, payer, "signer must be the fee payer");
    (payer, encode_transaction(&[signature], &message))
}

fn bundle(
    name: &str,
    accounts: Vec<(AccountId, u64)>,
    lookups: Vec<(AccountId, Vec<AccountId>)>,
    wire_txs: Vec<Vec<u8>>,
    expected_status: &[&str],
) -> WireFixtureBundle {
    WireFixtureBundle {
        name: name.to_string(),
        accounts,
        lookups,
        wire_txs,
        expected_status: expected_status.iter().map(|s| s.to_string()).collect(),
        expected_root: None, // filled from the pipeline run in main
    }
}

/// All scenarios, in file order. Seeds and blockhashes are fixed and
/// distinct per transaction (except the deliberate duplicate), so the
/// output bytes never change between runs.
fn scenarios() -> Vec<WireFixtureBundle> {
    let mut out = Vec::new();

    // Two independent authorized transfers: disjoint payers and
    // destinations, both commit.
    {
        let (payer_a, wire_a) = signed_transfer([1u8; 32], DEST, 100_000, [0xa1; 32]);
        let (payer_b, wire_b) = signed_transfer([2u8; 32], DEST_B, 50_000, [0xa2; 32]);
        out.push(bundle(
            "wire-authorized-transfers",
            vec![
                (payer_a, PAYER_LAMPORTS),
                (payer_b, PAYER_LAMPORTS),
                (DEST, DEST_LAMPORTS),
                (DEST_B, DEST_LAMPORTS),
            ],
            Vec::new(),
            vec![wire_a, wire_b],
            &[STATUS_COMMITTED, STATUS_COMMITTED],
        ));
    }

    // One valid transfer, then one whose signature byte is flipped:
    // the second must be rejected before execution.
    {
        let (payer_a, wire_a) = signed_transfer([3u8; 32], DEST, 100_000, [0xa3; 32]);
        let (payer_b, mut wire_b) = signed_transfer([4u8; 32], DEST_B, 50_000, [0xa4; 32]);
        wire_b[1] ^= 0xff; // inside the signature, after the 1-byte count
        out.push(bundle(
            "wire-invalid-signature",
            vec![
                (payer_a, PAYER_LAMPORTS),
                (payer_b, PAYER_LAMPORTS),
                (DEST, DEST_LAMPORTS),
                (DEST_B, DEST_LAMPORTS),
            ],
            Vec::new(),
            vec![wire_a, wire_b],
            &[STATUS_COMMITTED, STATUS_REJECTED],
        ));
    }

    // A truncated transaction (rejected as malformed) followed by a
    // valid one, proving a malformed entry does not poison the batch.
    {
        let (payer_a, wire_a) = signed_transfer([5u8; 32], DEST, 100_000, [0xa5; 32]);
        let truncated = wire_a[..20].to_vec();
        let (payer_b, wire_b) = signed_transfer([6u8; 32], DEST, 75_000, [0xa6; 32]);
        out.push(bundle(
            "wire-malformed",
            vec![
                (payer_a, PAYER_LAMPORTS),
                (payer_b, PAYER_LAMPORTS),
                (DEST, DEST_LAMPORTS),
            ],
            Vec::new(),
            vec![truncated, wire_b],
            &[STATUS_REJECTED, STATUS_COMMITTED],
        ));
    }

    // Three transfers into the same hot destination. The third payer
    // can cover the fee but not the transfer, so it execution-fails
    // while the first two commit.
    {
        let (payer_a, wire_a) = signed_transfer([7u8; 32], DEST, 100_000, [0xa7; 32]);
        let (payer_b, wire_b) = signed_transfer([8u8; 32], DEST, 200_000, [0xa8; 32]);
        let (payer_c, wire_c) = signed_transfer([11u8; 32], DEST, 100_000, [0xa9; 32]);
        out.push(bundle(
            "wire-hot-account",
            vec![
                (payer_a, PAYER_LAMPORTS),
                (payer_b, PAYER_LAMPORTS),
                (payer_c, 50_000),
                (DEST, DEST_LAMPORTS),
            ],
            Vec::new(),
            vec![wire_a, wire_b, wire_c],
            &[STATUS_COMMITTED, STATUS_COMMITTED, STATUS_EXECUTION_FAILED],
        ));
    }

    // v0 message: the destination is not a static key; it is loaded
    // writable from the lookup table whose contents are in the bundle.
    {
        let (payer, wire) = signed_v0_lookup_transfer([12u8; 32], DEST, 100_000, [0xaa; 32]);
        out.push(bundle(
            "wire-lookup-table",
            vec![(payer, PAYER_LAMPORTS), (DEST, DEST_LAMPORTS)],
            vec![(TABLE, vec![DEST])],
            vec![wire],
            &[STATUS_COMMITTED],
        ));
    }

    // The exact same signed transaction twice: first commits, second
    // execution-fails as a duplicate (admitted, then refused by the
    // engine's duplicate check).
    {
        let (payer, wire) = signed_transfer([13u8; 32], DEST, 100_000, [0xab; 32]);
        out.push(bundle(
            "wire-duplicate",
            vec![(payer, PAYER_LAMPORTS), (DEST, DEST_LAMPORTS)],
            Vec::new(),
            vec![wire.clone(), wire],
            &[STATUS_COMMITTED, STATUS_EXECUTION_FAILED],
        ));
    }

    out
}

fn main() -> ExitCode {
    // Strict args: unknown/extra arguments are usage errors.
    let mut out_dir = PathBuf::from("fixtures");
    let mut force = false;
    let mut check_only = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-dir" => match args.next() {
                Some(dir) => out_dir = PathBuf::from(dir),
                None => {
                    eprintln!("usage: gen_wire_fixtures [--out-dir DIR] [--force|--check]");
                    return ExitCode::from(2);
                }
            },
            "--force" => force = true,
            "--check" => check_only = true,
            other => {
                eprintln!("unknown argument: {other}");
                eprintln!("usage: gen_wire_fixtures [--out-dir DIR] [--force|--check]");
                return ExitCode::from(2);
            }
        }
    }
    if force && check_only {
        eprintln!("--force and --check are mutually exclusive");
        return ExitCode::from(2);
    }
    if std::fs::symlink_metadata(&out_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        eprintln!("refusing symlinked output directory {}", out_dir.display());
        return ExitCode::FAILURE;
    }
    if !check_only && let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("cannot create {}: {e}", out_dir.display());
        return ExitCode::FAILURE;
    }

    // Generate everything first; write nothing until every existing
    // fixture has been compared.
    let mut problems: Vec<String> = Vec::new();
    let mut generated: Vec<(PathBuf, String, String, usize)> = Vec::new();
    for mut bundle in scenarios() {
        let report = run_wire_bundle(&bundle);
        bundle.expected_root = Some(report.actual_root);
        for mismatch in &report.mismatches {
            problems.push(format!("{}: {mismatch}", bundle.name));
        }
        let text = serialize_wire_bundle(&bundle);
        let path = out_dir.join(format!("{}.bundle", bundle.name));
        generated.push((
            path,
            text,
            to_hex(&report.actual_root),
            bundle.wire_txs.len(),
        ));
        match parse_wire_bundle(&generated.last().unwrap().1) {
            Ok(reparsed) => {
                if reparsed != bundle {
                    problems.push(format!(
                        "{}: serialized form does not parse back",
                        bundle.name
                    ));
                }
                let rerun = run_wire_bundle(&reparsed);
                for mismatch in &rerun.mismatches {
                    problems.push(format!("{}: re-run: {mismatch}", bundle.name));
                }
            }
            Err(e) => problems.push(format!(
                "{}: serialized form does not parse: {e}",
                bundle.name
            )),
        }
    }

    let mut changed: Vec<String> = Vec::new();
    for (path, text, root_hex, _) in &generated {
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            problems.push(format!("refusing symlinked fixture {}", path.display()));
            continue;
        }
        if let Ok(existing) = std::fs::read_to_string(path) {
            if existing != *text {
                let old_root = existing
                    .lines()
                    .find_map(|l| l.strip_prefix("expect-root "))
                    .unwrap_or("(none)");
                changed.push(format!(
                    "{}: expect-root {old_root} -> {root_hex} (content differs)",
                    path.display()
                ));
            }
        } else if check_only {
            changed.push(format!("{}: missing", path.display()));
        }
    }
    if !changed.is_empty() && !force {
        eprintln!("fixture regeneration would change tracked fixtures:");
        for line in &changed {
            eprintln!("  {line}");
        }
        eprintln!(
            "nothing written. Review the root change independently;              re-run with --force only if the new roots are correct."
        );
        return ExitCode::FAILURE;
    }
    if check_only {
        if problems.is_empty() {
            println!("wire fixtures match generation (check only, nothing written)");
            return ExitCode::SUCCESS;
        }
    } else {
        for line in &changed {
            println!("overwriting (--force): {line}");
        }
        for (path, text, root_hex, txs) in &generated {
            if let Err(e) = std::fs::write(path, text) {
                eprintln!("cannot write {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
            println!(
                "wrote {} ({} txs, expect-root {})",
                path.display(),
                txs,
                root_hex
            );
        }
    }

    if problems.is_empty() {
        println!("all wire fixture bundles generated and verified");
        ExitCode::SUCCESS
    } else {
        eprintln!("wire fixture generation found disagreements:");
        for problem in &problems {
            eprintln!("  {problem}");
        }
        ExitCode::FAILURE
    }
}
