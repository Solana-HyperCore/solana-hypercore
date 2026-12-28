#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Memo v2 coverage tests for `block_replay`.
//!
//! Measured shape (saved census block, slot 482170918, 246 txs):
//! top-level program tx counts — System 103, Compute Budget 77,
//! Associated Token 41, SPL Token 32, pAMMBay 24, Memo 18. Sole
//! non-System/non-Compute-Budget program: Memo in 11 transactions
//! (all v0, no lookup tables, System transfer + ASCII memo, fee
//! 5,000, committed). Those 11 are the next safely implementable
//! shape: Memo validates UTF-8/signers and changes no state. The
//! larger shapes need token-account state / PDA derivation /
//! unknown custom logic and stay uncovered.
//!
//! The 11 wire transactions below are reconstructed deterministically
//! from `fixtures/census-sample.json` JSON fields (v0 message:
//! header, account keys, blockhash, instructions, zero lookups;
//! signature from the fixture). Replay verifies each real signature
//! over the reconstructed message, so a wrong reconstruction would
//! be rejected/diverged, not matched. Before Memo support these 11
//! were uncovered (`unsupported-program`); the exact before/after
//! on this set is 0/11 covered -> 11/11 covered, matched 11 under
//! labelled synthetic funding (status/fee only; not source-chain
//! state evidence, not equivalence).

use shc_core::compute_budget::{COMPUTE_BUDGET_PROGRAM_ID, encode_set_compute_unit_limit};
use shc_core::memo_program::MEMO_PROGRAM_ID;
use shc_core::system_program::{Account, SYSTEM_PROGRAM_ID};
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
    system_transfer_data,
};
use shc_oracle::block_bundle::{BlockBundle, BlockTx, OutcomeStatus, TxOutcome};
use shc_oracle::block_replay::{
    PreState, PreStateSource, ReplayOptions, ReplayUncoveredKind, replay_block,
};

/// The 11 census Memo-shape transactions (see module docs).
const CENSUS_MEMO_WIRE_HEX: [&str; 11] = [
    // census index 41, fee 5000, committed
    "01df0256a74c0c53ca69aec38d449424e3f7b5e242af5f31800470022cfed304b1b54ed19adc1c8fc6feb83bb5fd3c4bdad78ec89a18223694484c872867ade4048001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349c18c583660e84a01533c17aabcb03555a57700a0143288492db784901600fc4560000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002438663036303366332d386533372d343530392d623133392d39623062623564343834313300",
    // census index 42, fee 5000, committed
    "0193522908db425c8c4b1baa7e8903360e26fbeceaa530c77ed6ee967196db3a8a3ffae59f65c4625a4d7f27ab0afa83edc15e1f8266bae4f2c550e6b6a6c3280c8001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349c3c983ebf0b8cbb0454729de7795f816673ffd3f65dffe0125018b8a0998514960000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002466386165643737642d663234612d343437362d383263392d30663631663538663836353400",
    // census index 43, fee 5000, committed
    "01ec148edfac6a6394bd5166a4f5ae10c462ac6a20e8fb84258228c3d6f53122b05fe048a8afe0fae10520da83be7066cdb8277d000aae13918f459fe690a071018001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349c506aa1c6f44f8309feab291629423d185e589b07d4730533ca11ae368f1106590000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002462353733396132662d383837652d343464302d616165372d36383831623265343766623000",
    // census index 44, fee 5000, committed
    "018c942a20c69d210af8c586c99b46559856c890569364334ddbd585f74718da70ed16a1985e1d018dde72afd2135f3ab96c97d7e4a0130c4631e141020dad23058001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349ca4c7c4b8e40766def8933697863d2b5979b43de4369647211f079639e33a570b0000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002465663766373533612d383866622d343736612d383564622d39623330303736653563383600",
    // census index 122, fee 5000, committed
    "01b7f49bceecc35268f5d4ab376ea49dbfc72ddc2272e7695ba4f658dd563af8bd11fea0a9df8b2267f2157ff8d74fe38dd83f1142878ca4e40c4c796e4dc4070d8001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349c6b966e9a06414a94e310fe8dcd406a7910a6e7125b871f616e5f04413bb0b5890000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002431323037333239382d666330652d343863332d383063662d63363162343433346232313800",
    // census index 124, fee 5000, committed
    "0159668149a43be3f74c0d92be24815489e46c92ca64131575607ebaf184d64f4f111b94bf800f9470275e6102004a918550935ee8a447647965601fe7e43e59058001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349cab3a20777a456e658ff3ef61dab5578b9704733563c037562e08ca9cf60a908f0000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002434316366623537362d656165322d343466652d616631662d30393661643564356461333500",
    // census index 164, fee 5000, committed
    "01345a8761f4ca97c7b18123f0f9248d2fa4a89fb83483be6649770d9a1bd15727aa5833533f464433c7c99ff5e441590190ebdcd68ebfa6c0b63e98aad4095d068001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349c1259665a278f466b912e3e6648f54bb41ceaabaf19f64b9d300ccc026995a3410000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002437316534336461342d393237642d343064642d386366642d33626433383730623339393200",
    // census index 166, fee 5000, committed
    "01f29ca9eb1299a954c99de6782c72ad3dead6b84edf7afe60c926f75ee2a2b685e1afe838bc4f600747e5079b80b0626b8f1868e3b31cd0c8889d5751647396068001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349cfb9ec0d9d60d131ce00954c0ebc3e73d30b79f89ed75919fb5aa0a4817b7f7e30000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002438356162303864322d316532652d346637652d613164362d64653335306663666238633900",
    // census index 206, fee 5000, committed
    "01543e4108cadcf17695fc6b1630bdc9804712ae798224c940697e24e752795984a0212ecd0449fa71b5db1c8401869e1d22feae2f5a0d3309fab96759afcf7d0c8001000204ca093ed041315f1f1b154e408c11bb2f6c761c9ec57643810929a7bc8a6c4481b14e0de55e9fba86396ebfd548cff8c92011eac7b75baa9b2d9c6a86f5a171410000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448da6ae8bbdba7cbfc4fde7bbd1d0cbb6876940e2a4feb227149e66eea11cbd0bb2020301002c424f4e4b626f74204d45562d50726f74656374207472616e73616374696f6e207072696f7269747920746970020200010c0200000040420f000000000000",
    // census index 208, fee 5000, committed
    "01819454f6a13cdb46e7b963dfe688552392e41a19ae40dc740c1dc1537eb64e7000bbd23766a4c1c6b26965e80a1eadd21ff6403b6f88c2551b3c1f18f05739098001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349c2f1244147dfa997c51a787b52f417547a801fb0df91973b387075ff38db483830000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002466363139643239362d363735372d343062642d613732642d33663632663233363235646300",
    // census index 209, fee 5000, committed
    "019b623775ea2f40b6d62021606477c3c7546a2f64175274ab1e85cfac1741f8b10c958251866decaa61f61b460a8dd7d3443ec706915211e5158f3599e8aeb8058001000204f35f06b5425cc6d801ec2b44f7bca0aff3ffdb1c9f72202c60105455198e349c8b9f74c30806856816fc464accd5ead8ca619aa7ec318de17dbf841b538aa0bd0000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d1383026ef870d39452bdf203b70717397451efff334e2d5f5cf0ffbb4668b03f02020200010c0200000000ca9a3b0000000003002431363966353834342d313264382d346462312d616436332d65663135663934623761636400",
];

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn bundle(txs: Vec<BlockTx>) -> BlockBundle {
    BlockBundle {
        name: "memo-coverage-test".to_string(),
        cluster: "synthetic".to_string(),
        provenance: "synthetic-example".to_string(),
        slot: 482_170_918,
        parent_slot: Some(482_170_917),
        blockhash: None,
        lookups: Vec::new(),
        txs,
        expected_root: None,
    }
}

fn tx(wire_bytes: Vec<u8>, status: OutcomeStatus, fee: u64) -> BlockTx {
    BlockTx {
        wire_bytes,
        expected: Some(TxOutcome {
            status,
            fee_lamports: Some(fee),
            compute_units: None,
        }),
    }
}

#[test]
fn census_memo_shape_eleven_covered_and_matched() {
    let txs: Vec<BlockTx> = CENSUS_MEMO_WIRE_HEX
        .iter()
        .map(|hex| tx(hex_bytes(hex), OutcomeStatus::Committed, 5_000))
        .collect();
    // Fund each distinct fee payer (wire offset 70: 1-byte signature
    // count + 64-byte signature + v0 prefix/header/key count) with
    // invented test lamports: ten of these share one payer sending
    // 1 SOL each, so the 10 SOL synthetic seed would drain mid-set.
    // This is labelled synthetic funding, not source-chain state.
    let mut payers: Vec<[u8; 32]> = Vec::new();
    for hex in CENSUS_MEMO_WIRE_HEX {
        let wire = hex_bytes(hex);
        let mut payer = [0u8; 32];
        payer.copy_from_slice(&wire[70..102]);
        if !payers.contains(&payer) {
            payers.push(payer);
        }
    }
    assert_eq!(payers.len(), 2);
    let options = ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "synthetic-test-pre-state".to_string(),
            accounts: payers
                .iter()
                .map(|payer| (*payer, Account::system(100_000_000_000)))
                .collect(),
        }),
        ..ReplayOptions::default()
    };
    let report = replay_block(&bundle(txs), &options);
    // Exact after count on this measured set (before: 0 covered,
    // 11 unsupported-program). Synthetic labelled pre-state.
    assert_eq!(
        (report.total, report.covered, report.uncovered),
        (11, 11, 0)
    );
    assert_eq!(report.compared, 11);
    assert_eq!(report.matched_txs, 11);
    assert_eq!(report.diverged_txs, 0);
    assert!(
        report.reason_counts.is_empty(),
        "{:?}",
        report.reason_counts
    );
    assert!(report.uncovered_program_counts.is_empty());
    for entry in &report.entries {
        assert!(
            entry
                .classification
                .instructions
                .iter()
                .any(|ix| ix.kind == "memo"),
            "entry {} has no memo instruction: {:?}",
            entry.index,
            entry.classification.instructions
        );
    }
}

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = [seed; 32];
    (secret, shc_core::auth::sign_message(&secret, b"").1)
}

fn funded(entries: &[([u8; 32], u64)]) -> ReplayOptions {
    ReplayOptions {
        pre_state: Some(PreState {
            source: PreStateSource::CallerProvided,
            label: "synthetic-test-pre-state".to_string(),
            accounts: entries
                .iter()
                .map(|(id, lamports)| (*id, Account::system(*lamports)))
                .collect(),
        }),
        ..ReplayOptions::default()
    }
}

/// Legacy signed tx: payer, destination, System, Memo (+ optional
/// Compute Budget at index 4). `instructions` are (program index,
/// account indices, data).
fn legacy_memo_tx(
    payer: &([u8; 32], [u8; 32]),
    destination: [u8; 32],
    with_compute_budget: bool,
    instructions: Vec<(u8, Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let mut keys = vec![payer.1, destination, SYSTEM_PROGRAM_ID, MEMO_PROGRAM_ID];
    let mut readonly_unsigned = 2;
    if with_compute_budget {
        keys.push(COMPUTE_BUDGET_PROGRAM_ID);
        readonly_unsigned = 3;
    }
    let header = MessageHeader {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: readonly_unsigned,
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
    let message = encode_legacy_message(&header, &keys, &[9; 32], &instructions);
    let signature = shc_core::auth::sign_message(&payer.0, &message).0;
    encode_transaction(&[signature], &message)
}

#[test]
fn memo_signer_account_and_invalid_memo_execution_semantics() {
    let payer = keypair(1);
    let destination = keypair(2).1;

    // Memo naming the payer as signer account: covered, commits,
    // transfer applies, memo changes no balance.
    let wire = legacy_memo_tx(
        &payer,
        destination,
        false,
        vec![
            (2, vec![0, 1], system_transfer_data(50_000)),
            (3, vec![0], b"signed memo".to_vec()),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
    assert_eq!(report.final_balances[&destination], 50_000);
    assert_eq!(report.final_balances[&payer.1], 945_000);

    // Memo naming a non-signer: covered, execution-failed with fee,
    // transfer rolled back (landed instruction error semantics).
    let wire = legacy_memo_tx(
        &payer,
        destination,
        false,
        vec![
            (2, vec![0, 1], system_transfer_data(50_000)),
            (3, vec![1], b"unsigned memo".to_vec()),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
    assert_eq!(report.final_balances[&payer.1], 995_000);
    assert!(!report.final_balances.contains_key(&destination));

    // Invalid UTF-8 memo: covered shape, execution-failed with fee.
    let wire = legacy_memo_tx(
        &payer,
        destination,
        false,
        vec![(3, vec![], vec![b'o', b'k', 0xff])],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::ExecutionFailed, 5_000)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
    assert_eq!(
        report.entries[0].classification.instructions[0].kind,
        "memo-invalid-utf8"
    );
}

#[test]
fn memo_outside_covered_shape_is_uncovered_not_approximated() {
    let payer = keypair(1);
    let destination = keypair(2).1;

    // Valid non-ASCII memo: metering unmodelled -> uncovered.
    let wire = legacy_memo_tx(
        &payer,
        destination,
        false,
        vec![(3, vec![], "héllo".as_bytes().to_vec())],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedMemoShape],
        1
    );
    assert!(report.entries[0].actual.is_none());
    // Memo id never appears as an unsupported program.
    assert!(report.uncovered_program_counts.is_empty());

    // Explicit CU limit below the Memo allocation bound: uncovered,
    // even though the chain might commit or fail it — local SBF
    // metering cannot decide, so it is not approximated.
    let wire = legacy_memo_tx(
        &payer,
        destination,
        true,
        vec![
            (4, vec![], encode_set_compute_unit_limit(20_000).to_vec()),
            (2, vec![0, 1], system_transfer_data(50_000)),
            (3, vec![], b"memo".to_vec()),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.uncovered), (0, 1));
    assert_eq!(
        report.reason_counts[&ReplayUncoveredKind::UnsupportedMemoShape],
        1
    );

    // Limit covering the bound (200,000 memo + 150 CB + 150
    // transfer): covered and commits.
    let wire = legacy_memo_tx(
        &payer,
        destination,
        true,
        vec![
            (4, vec![], encode_set_compute_unit_limit(200_300).to_vec()),
            (2, vec![0, 1], system_transfer_data(50_000)),
            (3, vec![], b"memo".to_vec()),
        ],
    );
    let report = replay_block(
        &bundle(vec![tx(wire, OutcomeStatus::Committed, 5_000)]),
        &funded(&[(payer.1, 1_000_000)]),
    );
    assert_eq!((report.covered, report.matched_txs), (1, 1));
    assert_eq!(report.final_balances[&destination], 50_000);
}
