//! Ed25519 precompile as a covered shape in
//! `block_bundle::classify_tx` / `classify_block`.
//!
//! Covered only when strict verification passes
//! (`shc_core::native_programs::verify_ed25519_instruction`), with
//! exactly zero accounts and 1..=32 entries — the same shape
//! `block_replay` executes. Every other Ed25519 shape (bad
//! signature, zero entries, nonzero padding, accounts present,
//! truncated offsets, over the entry cap) stays uncovered with
//! `unsupported-ed25519-shape`: strict rejection is not a canonical
//! verdict and is never counted as covered or as an execution
//! failure. Secp256k1 stays `unsupported-program` (no
//! secp256k1/keccak verification primitive in this crate; shape
//! classification alone must not become coverage).
//!
//! All transactions here are synthetic, signed with fixed test
//! seeds. The fixture census test reads the cached devnet bundles
//! under `fixtures/devnet*` and prints exact classify_block counts
//! so the before/after delta is measured, not asserted from memory.

use shc_core::native_programs::{ED25519_PROGRAM_ID, SECP256K1_PROGRAM_ID};
use shc_core::system_program::SYSTEM_PROGRAM_ID;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_oracle::block_bundle::{UncoveredKind, classify_block, classify_tx, parse_block_bundle};

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

/// Signed legacy transaction: (program index, account indices, data).
fn build_signed(
    signers: &[([u8; 32], [u8; 32])],
    account_keys: Vec<[u8; 32]>,
    header: (u8, u8, u8),
    instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let header = MessageHeader {
        num_required_signatures: header.0,
        num_readonly_signed_accounts: header.1,
        num_readonly_unsigned_accounts: header.2,
    };
    let instructions: Vec<CompiledInstruction> = instructions
        .into_iter()
        .map(
            |(program_id_index, account_indices, data)| CompiledInstruction {
                program_id_index,
                account_indices,
                data,
            },
        )
        .collect();
    let message = encode_legacy_message(&header, &account_keys, &[9; 32], &instructions);
    let signatures: Vec<[u8; 64]> = signers
        .iter()
        .map(|(secret, _)| shc_core::auth::sign_message(secret, &message).0)
        .collect();
    encode_transaction(&signatures, &message)
}

/// Self-contained one-entry Ed25519 precompile data signing
/// `message`; when `message_ix` is set the message slice is offset 0
/// of that instruction's data (caller makes those bytes `message`).
fn ed25519_data(signer: &([u8; 32], [u8; 32]), message: &[u8], message_ix: Option<u16>) -> Vec<u8> {
    let signature = shc_core::auth::sign_message(&signer.0, message).0;
    let sig_offset = 16u16;
    let key_offset = sig_offset + 64;
    let msg_offset = key_offset + 32;
    let mut data = vec![1u8, 0];
    let record: [u16; 7] = [
        sig_offset,
        u16::MAX,
        key_offset,
        u16::MAX,
        if message_ix.is_some() { 0 } else { msg_offset },
        message.len() as u16,
        message_ix.unwrap_or(u16::MAX),
    ];
    for field in record {
        data.extend_from_slice(&field.to_le_bytes());
    }
    data.extend_from_slice(&signature);
    data.extend_from_slice(&signer.1);
    if message_ix.is_none() {
        data.extend_from_slice(message);
    }
    data
}

/// Payer -> destination transfer plus one Ed25519 instruction whose
/// data/accounts the caller controls.
fn transfer_plus_ed25519(ed_accounts: Vec<u8>, ed_data: Vec<u8>) -> Vec<u8> {
    let payer = keypair(1);
    let destination = keypair(2).1;
    build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, destination, SYSTEM_PROGRAM_ID, ED25519_PROGRAM_ID],
        (1, 0, 2),
        vec![
            (2, vec![0, 1], system_transfer_data(50_000)),
            (3, ed_accounts, ed_data),
        ],
    )
}

#[test]
fn strict_verified_ed25519_is_covered_with_and_without_transfer() {
    let attester = keypair(7);
    let wire = transfer_plus_ed25519(vec![], ed25519_data(&attester, b"attest-42", None));
    let coverage = classify_tx(0, &wire, &[]);
    assert!(coverage.covered(), "reasons: {:?}", coverage.reasons);

    // Ed25519-only transaction (payer + precompile program).
    let payer = keypair(1);
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, ED25519_PROGRAM_ID],
        (1, 0, 1),
        vec![(1, vec![], ed25519_data(&attester, b"only", None))],
    );
    assert!(classify_tx(0, &wire, &[]).covered());
}

#[test]
fn cross_instruction_message_reference_is_covered() {
    // Message slice = the 12-byte transfer instruction data of ix 0.
    let attester = keypair(7);
    let message = system_transfer_data(50_000);
    let wire = transfer_plus_ed25519(vec![], ed25519_data(&attester, &message, Some(0)));
    let coverage = classify_tx(0, &wire, &[]);
    assert!(coverage.covered(), "reasons: {:?}", coverage.reasons);
}

#[test]
fn ed25519_strict_failures_stay_uncovered_never_covered() {
    let attester = keypair(7);
    let good = ed25519_data(&attester, b"attest-42", None);

    let mut bad_sig = good.clone();
    bad_sig[16] ^= 0xff; // first signature byte
    let mut bad_padding = good.clone();
    bad_padding[1] = 1;
    let truncated = good[..10].to_vec(); // offset record cut short
    // 33 entries: records fit, cap rejects before verification.
    let mut over_cap = vec![33u8, 0];
    over_cap.resize(2 + 33 * 14, 0);

    let cases: Vec<(Vec<u8>, Vec<u8>, &str)> = vec![
        (vec![], bad_sig, "bad signature"),
        (vec![], vec![0, 0], "zero entries"),
        (vec![], bad_padding, "nonzero padding"),
        (vec![], truncated, "truncated offsets"),
        (vec![], over_cap, "over entry cap"),
        (vec![0], good.clone(), "accounts present"),
        (vec![], Vec::new(), "empty data"),
    ];
    for (accounts, data, label) in cases {
        let wire = transfer_plus_ed25519(accounts, data);
        let coverage = classify_tx(0, &wire, &[]);
        assert!(!coverage.covered(), "{label} must not be covered");
        assert_eq!(coverage.reasons.len(), 1, "{label}: {:?}", coverage.reasons);
        assert_eq!(
            coverage.reasons[0].kind.as_str(),
            "unsupported-ed25519-shape",
            "{label}"
        );
        assert!(
            coverage.reasons[0].detail.contains("instruction 1"),
            "{label}: {}",
            coverage.reasons[0].detail
        );
    }
}

#[test]
fn verified_ed25519_does_not_cover_other_programs() {
    // Ed25519 strict-verifies, but the application program beside it
    // is still the (only) uncovered reason.
    let payer = keypair(1);
    let attester = keypair(7);
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, ED25519_PROGRAM_ID, [0xaa; 32]],
        (1, 0, 2),
        vec![
            (1, vec![], ed25519_data(&attester, b"attest", None)),
            (2, vec![0], vec![1, 2, 3]),
        ],
    );
    let coverage = classify_tx(0, &wire, &[]);
    assert_eq!(coverage.reasons.len(), 1);
    assert_eq!(coverage.reasons[0].kind, UncoveredKind::UnsupportedProgram);
    assert!(coverage.reasons[0].detail.contains("instruction 1"));
}

#[test]
fn secp256k1_shape_alone_is_not_coverage() {
    // No secp256k1/keccak verification primitive exists in this
    // crate, so even a shape-plausible instruction stays uncovered.
    let payer = keypair(1);
    let wire = build_signed(
        std::slice::from_ref(&payer),
        vec![payer.1, SECP256K1_PROGRAM_ID],
        (1, 0, 1),
        vec![(1, vec![], vec![0])],
    );
    let coverage = classify_tx(0, &wire, &[]);
    assert!(!coverage.covered());
    assert_eq!(coverage.reasons[0].kind, UncoveredKind::UnsupportedProgram);
}

#[test]
fn devnet_fixture_classify_census() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let mut total = 0usize;
    let mut covered = 0usize;
    for dir in ["devnet", "devnet-2026-12-17"] {
        let mut paths: Vec<_> = std::fs::read_dir(root.join(dir))
            .expect("fixture dir exists")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "bundle"))
            .collect();
        paths.sort();
        assert!(!paths.is_empty(), "{dir} has bundles");
        for path in paths {
            let text = std::fs::read_to_string(&path).expect("bundle readable");
            let bundle = parse_block_bundle(&text).expect("bundle parses");
            let summary = classify_block(&bundle);
            assert_eq!(summary.covered + summary.uncovered, summary.total);
            total += summary.total;
            covered += summary.covered;
            println!(
                "cov1-census {} total={} covered={} uncovered={} reasons={:?}",
                path.file_name().unwrap().to_string_lossy(),
                summary.total,
                summary.covered,
                summary.uncovered,
                summary
                    .reason_counts
                    .iter()
                    .map(|(k, v)| (k.as_str(), *v))
                    .collect::<Vec<_>>()
            );
        }
    }
    println!(
        "cov1-census ALL total={total} covered={covered} uncovered={}",
        total - covered
    );
}
