#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Block reconstruction + replay accounting tests.
//!
//! The module under test is standalone (not yet wired into
//! `lib.rs`), so it is included by path, exactly as
//! `entry_decode` was before wiring. Synthetic entries/shreds are
//! built by hand and labelled synthetic. The cached devnet
//! bundles are real finalized devnet blocks (see
//! `tests/devnet_replay.rs` for provenance); they carry no entry,
//! tick, or shred data, so the devnet tests prove transaction
//! wire-list equivalence over the entry-decodable subset and
//! replay-count equivalence against the existing replay report —
//! never that the synthetic entry grouping used here is the real
//! block's grouping.

#[path = "../src/block_reconstruct.rs"]
mod block_reconstruct;

use block_reconstruct::*;
use shc_core::canonical_net::{DeshreddedRun, deshred_canonical_data_shreds};
use shc_core::entry_decode::{
    BlockCompleteness, BlockExpectations, BlockIssue, ComponentInput, EntryDecodeLimits,
    EntryEncodeInput, decode_entry_batch, encode_entry_batch, poh_entry_next_hash,
};
use shc_core::hash::sha256;
use shc_core::net_runtime::parse_canonical_shred;
use shc_core::wire::{
    CompiledInstruction, MessageHeader, encode_legacy_message, encode_transaction,
};
use shc_oracle::block_bundle::parse_block_bundle;
use shc_oracle::block_replay::{ReplayNotCompared, ReplayOptions, ReplayTxVerdict, replay_block};

fn legacy_tx(signature_byte: u8) -> Vec<u8> {
    let message = encode_legacy_message(
        &MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        &[[1u8; 32], [2u8; 32]],
        &[7u8; 32],
        &[CompiledInstruction {
            program_id_index: 1,
            account_indices: vec![0],
            data: vec![9, 8, 7],
        }],
    );
    encode_transaction(&[[signature_byte; 64]], &message)
}

type EntrySpec = (u64, Vec<Vec<u8>>);

/// Encodes one entry batch whose hashes form a real PoH chain
/// from `parent_hash` (computed with entry_decode's own
/// `poh_entry_next_hash`). Returns (bytes, entry hashes, final).
fn chained_batch(parent_hash: [u8; 32], specs: &[EntrySpec]) -> (Vec<u8>, Vec<[u8; 32]>, [u8; 32]) {
    let encode = |hashes: &[[u8; 32]]| -> Vec<u8> {
        let tx_refs: Vec<Vec<&[u8]>> = specs
            .iter()
            .map(|(_, txs)| txs.iter().map(|tx| tx.as_slice()).collect())
            .collect();
        let inputs: Vec<EntryEncodeInput<'_>> = specs
            .iter()
            .zip(&tx_refs)
            .zip(hashes)
            .map(|(((num_hashes, _), txs), hash)| EntryEncodeInput {
                num_hashes: *num_hashes,
                hash: *hash,
                transactions: txs,
            })
            .collect();
        encode_entry_batch(&inputs, &EntryDecodeLimits::default()).unwrap()
    };
    let placeholder = vec![[0u8; 32]; specs.len()];
    let decoded = decode_entry_batch(&encode(&placeholder), &EntryDecodeLimits::default()).unwrap();
    let mut current = parent_hash;
    let mut hashes = Vec::new();
    for entry in &decoded.entries {
        current = poh_entry_next_hash(&current, entry, &sha256, 1_000_000).unwrap();
        hashes.push(current);
    }
    (encode(&hashes), hashes, current)
}

fn component<'a>(
    slot: u64,
    first: u32,
    last: u32,
    data_complete_end: bool,
    last_in_slot: bool,
    bytes: &'a [u8],
) -> ComponentInput<'a> {
    ComponentInput {
        slot,
        first_shred_index: first,
        last_shred_index: last,
        data_complete_end,
        last_in_slot,
        bytes,
    }
}

fn parent_hash() -> [u8; 32] {
    [0x42u8; 32]
}

/// One complete synthetic component: tx entry, then final tick.
fn complete_block_bytes() -> (Vec<u8>, [u8; 32], Vec<Vec<u8>>) {
    let tx_a = legacy_tx(0x11);
    let tx_b = legacy_tx(0x22);
    let (bytes, _, final_hash) = chained_batch(
        parent_hash(),
        &[(2, vec![tx_a.clone(), tx_b.clone()]), (3, vec![])],
    );
    (bytes, final_hash, vec![tx_a, tx_b])
}

// ---------- labels / honesty ----------

#[test]
fn labels_name_the_exact_blockers() {
    assert!(BLOCK_RECONSTRUCT_LABEL.contains("root unknown unless proven"));
    assert!(BLOCK_RECONSTRUCT_LABEL.contains("no peer contacted"));
    let joined = BLOCK_RECONSTRUCT_MUST_PROVE.join("\n");
    for needle in [
        "serializer byte-identity",
        "component byte offsets",
        "shred provenance",
        "parent facts",
        "pre-state",
        "differential proof",
    ] {
        assert!(joined.contains(needle), "missing blocker: {needle}");
    }
}

// ---------- reconstruction: complete / proven ----------

#[test]
fn complete_block_proven_from_parent_hash() {
    let (bytes, final_hash, txs) = complete_block_bytes();
    let options = ReconstructOptions {
        parent_blockhash: Some(parent_hash()),
        expected_blockhash: Some(final_hash),
        expectations: BlockExpectations {
            expected_ticks: Some(1),
            hashes_per_tick: None,
            require_final_tick: true,
        },
        ..ReconstructOptions::default()
    };
    let block = reconstruct_from_components(
        100,
        Some(3),
        Some(42),
        &[component(100, 0, 0, true, true, &bytes)],
        &options,
    )
    .unwrap();
    assert_eq!(block.slot, 100);
    assert_eq!(block.parent, ParentSlot::Known(97));
    assert_eq!(block.parent_offset, Some(3));
    assert_eq!(block.shred_version, Some(42));
    assert_eq!(block.entries.len(), 2);
    assert_eq!(block.tick_count, 1);
    assert_eq!(block.tick_entry_indices, vec![1]);
    assert_eq!(block.transaction_entry_count, 1);
    assert_eq!(block.total_num_hashes, 5);
    assert!(block.is_complete());
    assert!(block.issues.is_empty());
    assert!(block.gaps.is_empty());
    // Wire list exact, in block order, with entry back-references.
    assert_eq!(block.transactions.len(), 2);
    assert_eq!(
        block.tx_wire_list(),
        vec![txs[0].as_slice(), txs[1].as_slice()]
    );
    assert_eq!(block.transactions[0].entry_index, 0);
    assert_eq!(block.entries[0].first_tx_index, Some(0));
    assert_eq!(block.entries[0].tx_count, 2);
    assert!(block.entries[1].is_tick());
    assert_eq!(block.entries[1].first_tx_index, None);
    // PoH verified and blockhash proven relative to supplied parent.
    assert!(matches!(
        block.poh,
        PohStatus::Verified {
            entries_verified: 2,
            final_hash: h,
            ..
        } if h == final_hash
    ));
    assert_eq!(block.blockhash.proven_hash(), Some(final_hash));
    assert_eq!(block.expected_blockhash_matches_claimed, Some(true));
    assert_eq!(block.verdict, ReconstructionVerdict::CompleteAndProven);
    assert_eq!(block.verdict.as_str(), "complete-and-proven");
}

#[test]
fn expected_hash_match_without_parent_hash_is_not_proof() {
    let (bytes, final_hash, _) = complete_block_bytes();
    let options = ReconstructOptions {
        expected_blockhash: Some(final_hash),
        ..ReconstructOptions::default()
    };
    let block = reconstruct_from_components(
        100,
        Some(1),
        None,
        &[component(100, 0, 0, true, true, &bytes)],
        &options,
    )
    .unwrap();
    assert!(block.is_complete());
    assert_eq!(block.poh, PohStatus::NotCheckedNoParentHash);
    // Claimed hash matches the expectation, yet stays unknown.
    assert_eq!(block.expected_blockhash_matches_claimed, Some(true));
    assert_eq!(
        block.blockhash,
        BlockHashStatus::Unknown {
            claimed_final_entry_hash: Some(final_hash),
            blockers: vec![BlockHashBlocker::PohNotVerified],
        }
    );
    assert_eq!(block.verdict, ReconstructionVerdict::CompleteButUnproven);
}

#[test]
fn expected_hash_mismatch_blocks_proof_even_when_poh_verifies() {
    let (bytes, _, _) = complete_block_bytes();
    let options = ReconstructOptions {
        parent_blockhash: Some(parent_hash()),
        expected_blockhash: Some([0xeeu8; 32]),
        ..ReconstructOptions::default()
    };
    let block = reconstruct_from_components(
        100,
        Some(1),
        None,
        &[component(100, 0, 0, true, true, &bytes)],
        &options,
    )
    .unwrap();
    assert!(block.poh.is_verified());
    assert_eq!(block.expected_blockhash_matches_claimed, Some(false));
    assert!(matches!(
        block.blockhash,
        BlockHashStatus::Unknown { blockers, .. }
            if blockers == vec![BlockHashBlocker::ExpectedBlockhashMismatch]
    ));
    assert_eq!(block.verdict, ReconstructionVerdict::CompleteButUnproven);
}

#[test]
fn multi_component_chain_and_global_indices() {
    let tx = legacy_tx(0x33);
    let (bytes1, _, mid) = chained_batch(parent_hash(), &[(1, vec![])]);
    let (bytes2, _, final_hash) = chained_batch(mid, &[(1, vec![tx.clone()]), (1, vec![])]);
    let options = ReconstructOptions {
        parent_blockhash: Some(parent_hash()),
        ..ReconstructOptions::default()
    };
    let block = reconstruct_from_components(
        7,
        Some(1),
        None,
        &[
            component(7, 0, 0, true, false, &bytes1),
            component(7, 1, 1, true, true, &bytes2),
        ],
        &options,
    )
    .unwrap();
    assert_eq!(block.entries.len(), 3);
    assert_eq!(block.tick_entry_indices, vec![0, 2]);
    assert_eq!(block.transactions[0].entry_index, 1);
    assert_eq!(block.transactions[0].component_index, 1);
    assert_eq!(block.entries[1].index_in_component, 0);
    assert_eq!(block.blockhash.proven_hash(), Some(final_hash));
    assert_eq!(block.components.len(), 2);
}

#[test]
fn poh_mismatch_reports_global_entry_index() {
    let (bytes1, _, mid) = chained_batch(parent_hash(), &[(1, vec![]), (1, vec![])]);
    // Second component: correct chain, then tamper the final hash.
    let (_, hashes2, _) = chained_batch(mid, &[(1, vec![])]);
    let tampered = {
        let mut h = hashes2[0];
        h[0] ^= 1;
        h
    };
    // Re-encode component 2 with the tampered hash.
    let inputs = [EntryEncodeInput {
        num_hashes: 1,
        hash: tampered,
        transactions: &[],
    }];
    let bytes2 = encode_entry_batch(&inputs, &EntryDecodeLimits::default()).unwrap();
    let options = ReconstructOptions {
        parent_blockhash: Some(parent_hash()),
        ..ReconstructOptions::default()
    };
    let block = reconstruct_from_components(
        7,
        Some(1),
        None,
        &[
            component(7, 0, 0, true, false, &bytes1),
            component(7, 1, 1, true, true, &bytes2),
        ],
        &options,
    )
    .unwrap();
    assert!(block.is_complete(), "structure complete, chain diverged");
    assert!(matches!(
        block.poh,
        PohStatus::Mismatch { entry_index: 2, actual, .. } if actual == tampered
    ));
    assert_eq!(block.blockhash.proven_hash(), None);
    assert_eq!(block.verdict, ReconstructionVerdict::CompleteButUnproven);
}

#[test]
fn poh_budget_exceeded_is_not_a_mismatch() {
    let (bytes, _, _) = complete_block_bytes();
    let options = ReconstructOptions {
        parent_blockhash: Some(parent_hash()),
        limits: ReconstructLimits {
            max_poh_hashes: 1,
            ..ReconstructLimits::default()
        },
        ..ReconstructOptions::default()
    };
    let block = reconstruct_from_components(
        100,
        Some(1),
        None,
        &[component(100, 0, 0, true, true, &bytes)],
        &options,
    )
    .unwrap();
    assert!(matches!(block.poh, PohStatus::BudgetExceeded { .. }));
    assert_eq!(block.blockhash.proven_hash(), None);
}

// ---------- reconstruction: incomplete ----------

#[test]
fn incomplete_block_accounts_exactly_and_hash_unknown() {
    let tx = legacy_tx(0x44);
    let (bytes, _, final_hash) = chained_batch(parent_hash(), &[(1, vec![tx.clone()])]);
    let options = ReconstructOptions {
        parent_blockhash: Some(parent_hash()),
        ..ReconstructOptions::default()
    };
    // Starts at shred 5, not data-complete, not last-in-slot,
    // final entry not a tick.
    let block = reconstruct_from_components(
        100,
        Some(1),
        None,
        &[component(100, 5, 5, false, false, &bytes)],
        &options,
    )
    .unwrap();
    assert_eq!(block.completeness, BlockCompleteness::Incomplete);
    assert_eq!(block.verdict, ReconstructionVerdict::Incomplete);
    assert_eq!(block.gaps, vec![(0, 4)]);
    for issue in [
        BlockIssue::ShredGap {
            missing_first: 0,
            missing_last: 4,
        },
        BlockIssue::ComponentNotDataComplete { component_index: 0 },
        BlockIssue::MissingLastInSlot,
        BlockIssue::FinalEntryNotTick,
    ] {
        assert!(block.issues.contains(&issue), "missing issue {issue:?}");
    }
    // Present content still exact; PoH not recomputed across a gap.
    assert_eq!(block.tx_wire_list(), vec![tx.as_slice()]);
    assert_eq!(block.poh, PohStatus::NotCheckedIncomplete { gap_count: 1 });
    assert!(matches!(
        block.blockhash,
        BlockHashStatus::Unknown {
            claimed_final_entry_hash: Some(h),
            blockers,
        } if h == final_hash
            && blockers.contains(&BlockHashBlocker::IncompleteBlock)
            && blockers.contains(&BlockHashBlocker::PohNotVerified)
    ));
}

#[test]
fn tick_expectation_mismatch_is_incomplete() {
    let (bytes, _, _) = complete_block_bytes();
    let options = ReconstructOptions {
        expectations: BlockExpectations {
            expected_ticks: Some(64),
            hashes_per_tick: None,
            require_final_tick: true,
        },
        ..ReconstructOptions::default()
    };
    let block = reconstruct_from_components(
        100,
        Some(1),
        None,
        &[component(100, 0, 0, true, true, &bytes)],
        &options,
    )
    .unwrap();
    assert!(block.issues.contains(&BlockIssue::TickCountMismatch {
        expected: 64,
        got: 1
    }));
    assert_eq!(block.verdict, ReconstructionVerdict::Incomplete);
}

#[test]
fn parent_slot_derivation_exact() {
    let (bytes, _, _) = complete_block_bytes();
    let cases: [(u64, Option<u16>, ParentSlot); 5] = [
        (100, Some(3), ParentSlot::Known(97)),
        (
            100,
            None,
            ParentSlot::Unknown(ParentUnknownReason::NoParentOffsetSupplied),
        ),
        (
            100,
            Some(0),
            ParentSlot::Unknown(ParentUnknownReason::ZeroParentOffset),
        ),
        (
            5,
            Some(9),
            ParentSlot::Unknown(ParentUnknownReason::ParentOffsetExceedsSlot {
                slot: 5,
                parent_offset: 9,
            }),
        ),
        (
            0,
            Some(0),
            ParentSlot::Unknown(ParentUnknownReason::GenesisNoParent),
        ),
    ];
    for (slot, offset, want) in cases {
        let block = reconstruct_from_components(
            slot,
            offset,
            None,
            &[component(slot, 0, 0, true, true, &bytes)],
            &ReconstructOptions::default(),
        )
        .unwrap();
        assert_eq!(block.parent, want, "slot {slot} offset {offset:?}");
        assert_eq!(block.parent.known(), want.known());
    }
}

// ---------- deshredded runs ----------

fn run(
    slot: u64,
    first: u32,
    last: u32,
    component_ends: Vec<u32>,
    last_in_slot: bool,
    bytes: Vec<u8>,
) -> DeshreddedRun {
    DeshreddedRun {
        slot,
        parent_offset: 2,
        shred_version: 42,
        first_index: first,
        last_index: last,
        bytes,
        component_ends,
        last_in_slot,
    }
}

#[test]
fn unsplittable_and_disagreeing_runs_rejected() {
    let (bytes, _, _) = complete_block_bytes();
    let options = ReconstructOptions::default();
    assert_eq!(
        reconstruct_from_deshredded_runs(&[], &options),
        Err(ReconstructError::EmptyRuns)
    );
    // Two components concatenated in one run: never guessed apart.
    let multi = run(100, 0, 63, vec![31, 63], true, bytes.clone());
    assert!(matches!(
        reconstruct_from_deshredded_runs(&[multi], &options),
        Err(ReconstructError::UnsplittableRun { run_index: 0, .. })
    ));
    // Complete component plus partial tail: also unsplittable.
    let tail = run(100, 0, 40, vec![31], false, bytes.clone());
    assert!(matches!(
        reconstruct_from_deshredded_runs(&[tail], &options),
        Err(ReconstructError::UnsplittableRun { .. })
    ));
    // Component end outside the run.
    let outside = run(100, 0, 10, vec![31], false, bytes.clone());
    assert!(matches!(
        reconstruct_from_deshredded_runs(&[outside], &options),
        Err(ReconstructError::InvalidRun { run_index: 0, .. })
    ));
    // Inverted range.
    let inverted = run(100, 10, 0, vec![], false, bytes.clone());
    assert!(matches!(
        reconstruct_from_deshredded_runs(&[inverted], &options),
        Err(ReconstructError::InvalidRun { .. })
    ));
    // Disagreement on version / parent offset / slot.
    let good = run(100, 0, 0, vec![0], true, bytes.clone());
    let mut other_version = run(100, 1, 1, vec![1], true, bytes.clone());
    other_version.shred_version = 43;
    assert!(matches!(
        reconstruct_from_deshredded_runs(&[good.clone(), other_version], &options),
        Err(ReconstructError::RunDisagreement {
            field: "shred_version",
            ..
        })
    ));
    let mut other_parent = run(100, 1, 1, vec![1], true, bytes.clone());
    other_parent.parent_offset = 3;
    assert!(matches!(
        reconstruct_from_deshredded_runs(&[good.clone(), other_parent], &options),
        Err(ReconstructError::RunDisagreement {
            field: "parent_offset",
            ..
        })
    ));
    let other_slot = run(101, 1, 1, vec![1], true, bytes);
    assert!(matches!(
        reconstruct_from_deshredded_runs(&[good, other_slot], &options),
        Err(ReconstructError::RunDisagreement { field: "slot", .. })
    ));
}

#[test]
fn partial_run_is_one_incomplete_component() {
    let (bytes, _, txs) = complete_block_bytes();
    // No data-complete end: one partial component spanning the run.
    let partial = run(100, 0, 0, vec![], false, bytes);
    let block =
        reconstruct_from_deshredded_runs(&[partial], &ReconstructOptions::default()).unwrap();
    assert_eq!(block.parent, ParentSlot::Known(98));
    assert_eq!(block.tx_wire_list().len(), txs.len());
    assert_eq!(block.verdict, ReconstructionVerdict::Incomplete);
    assert!(
        block
            .issues
            .contains(&BlockIssue::ComponentNotDataComplete { component_index: 0 })
    );
}

/// Synthetic data shred (grammar per net_runtime / canonical_net
/// tests): 0x96 variant, slot/index/version/fec/parent/flags/size.
fn data_shred(slot: u64, index: u32, flags: u8, ledger: &[u8]) -> Vec<u8> {
    let mut d: Vec<u8> = (0..1203).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    d[64] = 0x96;
    d[65..73].copy_from_slice(&slot.to_le_bytes());
    d[73..77].copy_from_slice(&index.to_le_bytes());
    d[77..79].copy_from_slice(&42u16.to_le_bytes());
    d[79..83].copy_from_slice(&0u32.to_le_bytes());
    d[83..85].copy_from_slice(&2u16.to_le_bytes()); // parent_offset
    d[85] = flags;
    let size = (88 + ledger.len()) as u16;
    d[86..88].copy_from_slice(&size.to_le_bytes());
    d[88..88 + ledger.len()].copy_from_slice(ledger);
    d
}

#[test]
fn deshred_to_reconstruct_end_to_end_synthetic() {
    // Entry batch in shred 0 (short), minimum-size padding shreds
    // 1..=30, data-complete + last-in-slot at shred 31 (the only
    // index where data-complete is grammatical in an FEC set).
    let (bytes, final_hash, txs) = complete_block_bytes();
    assert!(bytes.len() <= 963);
    let mut shreds: Vec<Vec<u8>> = Vec::new();
    shreds.push(data_shred(1000, 0, 0, &bytes));
    for index in 1..31u32 {
        shreds.push(data_shred(1000, index, 0, &[]));
    }
    shreds.push(data_shred(1000, 31, 0xc0, &[]));
    let headers: Vec<_> = shreds
        .iter()
        .map(|s| parse_canonical_shred(s, Some(42)).unwrap())
        .collect();
    let pairs: Vec<_> = headers
        .iter()
        .zip(&shreds)
        .map(|(h, s)| (h, s.as_slice()))
        .collect();
    let run = deshred_canonical_data_shreds(&pairs).unwrap();
    assert_eq!(run.bytes, bytes);
    assert_eq!(run.component_ends, vec![31]);
    assert!(run.last_in_slot);

    let options = ReconstructOptions {
        parent_blockhash: Some(parent_hash()),
        expected_blockhash: Some(final_hash),
        ..ReconstructOptions::default()
    };
    let block = reconstruct_from_deshredded_runs(&[run], &options).unwrap();
    assert_eq!(block.slot, 1000);
    assert_eq!(block.parent, ParentSlot::Known(998));
    assert_eq!(block.shred_version, Some(42));
    assert_eq!(
        block.tx_wire_list(),
        vec![txs[0].as_slice(), txs[1].as_slice()]
    );
    assert_eq!(block.verdict, ReconstructionVerdict::CompleteAndProven);
}

// ---------- bounds / no panic ----------

#[test]
fn bounds_rejected_before_extraction() {
    let (bytes, _, _) = complete_block_bytes();
    let components = [component(100, 0, 0, true, true, &bytes)];
    for limits in [
        ReconstructLimits {
            max_components: 0,
            ..ReconstructLimits::default()
        },
        ReconstructLimits {
            max_total_ledger_bytes: 10,
            ..ReconstructLimits::default()
        },
        ReconstructLimits {
            max_entries: 1,
            ..ReconstructLimits::default()
        },
        ReconstructLimits {
            max_transactions: 1,
            ..ReconstructLimits::default()
        },
    ] {
        let options = ReconstructOptions {
            limits,
            ..ReconstructOptions::default()
        };
        assert!(matches!(
            reconstruct_from_components(100, Some(1), None, &components, &options),
            Err(ReconstructError::BoundsExceeded { .. })
        ));
    }
}

#[test]
fn mutated_component_bytes_never_panic() {
    let (bytes, _, _) = complete_block_bytes();
    // Every truncation.
    for len in 0..bytes.len() {
        let _ = reconstruct_from_components(
            100,
            Some(1),
            None,
            &[component(100, 0, 0, true, true, &bytes[..len])],
            &ReconstructOptions::default(),
        );
    }
    // Deterministic single/multi-byte mutations.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..500 {
        let mut mutated = bytes.clone();
        for _ in 0..4 {
            let at = (next() as usize) % mutated.len();
            mutated[at] ^= (next() % 256) as u8;
        }
        let _ = reconstruct_from_components(
            100,
            Some(1),
            None,
            &[component(100, 0, 0, true, true, &mutated)],
            &ReconstructOptions {
                parent_blockhash: Some(parent_hash()),
                ..ReconstructOptions::default()
            },
        );
    }
}

// ---------- wire-list equivalence ----------

#[test]
fn wire_list_equivalence_exact() {
    let (bytes, _, txs) = complete_block_bytes();
    let block = reconstruct_from_components(
        100,
        Some(1),
        None,
        &[component(100, 0, 0, true, true, &bytes)],
        &ReconstructOptions::default(),
    )
    .unwrap();
    let equal = compare_block_tx_wire_list(&block, &txs);
    assert!(equal.equal);
    assert_eq!(equal.mismatched_count, 0);

    // Same transactions, swapped order: mismatches, not equality.
    let swapped = vec![txs[1].clone(), txs[0].clone()];
    let cmp = compare_block_tx_wire_list(&block, &swapped);
    assert!(!cmp.equal);
    assert_eq!(cmp.mismatched_count, 2);
    assert_eq!(cmp.first_mismatch_index, Some(0));
    assert_eq!(cmp.mismatched_indices, vec![0, 1]);

    // Missing and extra counted separately.
    let short = vec![txs[0].clone()];
    let cmp = compare_block_tx_wire_list(&block, &short);
    assert!(!cmp.equal);
    assert_eq!(cmp.extra_count, 1);
    assert_eq!(cmp.missing_count, 0);
    let mut long = txs.clone();
    long.push(legacy_tx(0x55));
    let cmp = compare_block_tx_wire_list(&block, &long);
    assert_eq!(cmp.missing_count, 1);
    assert_eq!(cmp.extra_count, 0);
    assert_eq!(cmp.mismatched_count, 0);
}

// ---------- replay accounting ----------

fn mixed_inputs() -> Vec<ReplayTxInput> {
    vec![
        ReplayTxInput::CoveredMatched,
        ReplayTxInput::CoveredMatched,
        ReplayTxInput::CoveredDiverged {
            details: vec!["tx 2: expected status committed, got rejected".to_string()],
        },
        ReplayTxInput::CoveredNotCompared {
            reason: "missing-expected".to_string(),
        },
        ReplayTxInput::Uncovered {
            reasons: vec!["unsupported-program".to_string()],
        },
        ReplayTxInput::Uncovered {
            reasons: vec!["lookup-table-missing".to_string()],
        },
    ]
}

#[test]
fn replay_accounting_partition_exact() {
    let context = ReplayContext {
        block_complete: true,
        poh_proven: true,
    };
    let accounting =
        account_replay_standalone(6, context, mixed_inputs(), RootInput::default()).unwrap();
    assert_eq!(accounting.total, 6);
    assert_eq!(accounting.covered, 4);
    assert_eq!(accounting.uncovered, 2);
    assert_eq!(accounting.compared, 3);
    assert_eq!(accounting.matched, 2);
    assert_eq!(accounting.diverged, 1);
    assert_eq!(accounting.covered_not_compared, 1);
    assert_eq!(accounting.covered + accounting.uncovered, accounting.total);
    assert_eq!(
        accounting.matched + accounting.diverged + accounting.covered_not_compared,
        accounting.covered
    );
    assert_eq!(accounting.entries.len(), 6);
    assert_eq!(accounting.mismatch_message_total, 1);
    assert_eq!(accounting.verdict, ReplayAccountingVerdict::Diverged);
    assert_eq!(accounting.verdict.as_str(), "diverged");
    assert!(accounting.entries[0].input.is_covered());
    assert!(!accounting.entries[5].input.is_covered());
    // No roots supplied: unknown, with every blocker named.
    assert!(matches!(
        accounting.root,
        RootAccounting::Unknown { blockers }
            if blockers.contains(&RootBlocker::MissingExpectedRoot)
                && blockers.contains(&RootBlocker::MissingActualRoot)
                && blockers.contains(&RootBlocker::UncoveredTransactions { count: 2 })
                && blockers.contains(&RootBlocker::PreStateUnproven)
    ));
}

#[test]
fn replay_input_length_mismatch_rejected() {
    let context = ReplayContext {
        block_complete: true,
        poh_proven: true,
    };
    assert_eq!(
        account_replay_standalone(
            6,
            context,
            mixed_inputs()[..5].to_vec(),
            RootInput::default()
        ),
        Err(ReconstructError::ReplayInputLengthMismatch {
            expected: 6,
            got: 5
        })
    );
    let mut extra = mixed_inputs();
    extra.push(ReplayTxInput::CoveredMatched);
    assert!(matches!(
        account_replay_standalone(6, context, extra, RootInput::default()),
        Err(ReconstructError::ReplayInputLengthMismatch { got: 7, .. })
    ));
}

#[test]
fn root_proven_only_when_everything_holds() {
    let root = [0x77u8; 32];
    let proven_context = ReplayContext {
        block_complete: true,
        poh_proven: true,
    };
    let matched = vec![ReplayTxInput::CoveredMatched; 3];
    let root_input = RootInput {
        expected_root: Some(root),
        actual_root: Some(root),
        pre_state_proven: true,
    };
    let accounting =
        account_replay_standalone(3, proven_context, matched.clone(), root_input).unwrap();
    assert_eq!(accounting.root, RootAccounting::MatchedProven { root });
    assert!(accounting.root.is_proven());
    assert_eq!(
        accounting.verdict,
        ReplayAccountingVerdict::ComparedSubsetMatched {
            fully_compared: true
        }
    );

    // Equal roots with one uncovered transaction: unproven.
    let mut with_uncovered = matched.clone();
    with_uncovered[2] = ReplayTxInput::Uncovered {
        reasons: vec!["unsupported-program".to_string()],
    };
    let accounting =
        account_replay_standalone(3, proven_context, with_uncovered, root_input).unwrap();
    assert!(matches!(
        accounting.root,
        RootAccounting::MatchedUnproven { root: r, blockers }
            if r == root
                && blockers == vec![RootBlocker::UncoveredTransactions { count: 1 }]
    ));
    assert_eq!(
        accounting.verdict,
        ReplayAccountingVerdict::ComparedSubsetMatched {
            fully_compared: false
        }
    );

    // Equal roots but pre-state not proven: unproven.
    let accounting = account_replay_standalone(
        3,
        proven_context,
        matched.clone(),
        RootInput {
            pre_state_proven: false,
            ..root_input
        },
    )
    .unwrap();
    assert!(matches!(
        accounting.root,
        RootAccounting::MatchedUnproven { blockers, .. }
            if blockers == vec![RootBlocker::PreStateUnproven]
    ));

    // Differing roots under full conditions: proven divergence.
    let accounting = account_replay_standalone(
        3,
        proven_context,
        matched.clone(),
        RootInput {
            actual_root: Some([0x78u8; 32]),
            ..root_input
        },
    )
    .unwrap();
    assert!(matches!(
        accounting.root,
        RootAccounting::DivergedProven { expected, actual }
            if expected == root && actual == [0x78u8; 32]
    ));
    assert_eq!(accounting.verdict, ReplayAccountingVerdict::Diverged);

    // Differing roots with uncovered effects absent: unknown,
    // because the difference is expected, not attributable.
    let mut with_uncovered = matched;
    with_uncovered[0] = ReplayTxInput::Uncovered { reasons: vec![] };
    let accounting = account_replay_standalone(
        3,
        proven_context,
        with_uncovered,
        RootInput {
            actual_root: Some([0x78u8; 32]),
            ..root_input
        },
    )
    .unwrap();
    assert!(matches!(
        accounting.root,
        RootAccounting::Unknown { blockers }
            if blockers.contains(&RootBlocker::RootMismatch)
                && blockers.contains(&RootBlocker::UncoveredTransactions { count: 1 })
    ));
}

#[test]
fn nothing_compared_and_message_cap_exact() {
    let context = ReplayContext {
        block_complete: false,
        poh_proven: false,
    };
    let accounting = account_replay_standalone(
        2,
        context,
        vec![
            ReplayTxInput::Uncovered { reasons: vec![] },
            ReplayTxInput::CoveredNotCompared {
                reason: "missing-expected".to_string(),
            },
        ],
        RootInput::default(),
    )
    .unwrap();
    assert_eq!(accounting.verdict, ReplayAccountingVerdict::NothingCompared);
    assert_eq!(accounting.compared, 0);

    // Stored messages capped, totals exact.
    let details: Vec<String> = (0..1001).map(|i| format!("detail {i}")).collect();
    let accounting = account_replay_standalone(
        1,
        context,
        vec![ReplayTxInput::CoveredDiverged { details }],
        RootInput::default(),
    )
    .unwrap();
    assert_eq!(
        accounting.mismatch_messages.len(),
        MAX_STORED_MISMATCH_MESSAGES
    );
    assert_eq!(accounting.mismatch_message_total, 1001);
    assert_eq!(accounting.mismatch_messages_truncated, 1);
}

#[test]
fn account_replay_over_reconstructed_block() {
    let (bytes, _, _) = complete_block_bytes();
    let options = ReconstructOptions {
        parent_blockhash: Some(parent_hash()),
        ..ReconstructOptions::default()
    };
    let block = reconstruct_from_components(
        100,
        Some(1),
        None,
        &[component(100, 0, 0, true, true, &bytes)],
        &options,
    )
    .unwrap();
    let root = [0x77u8; 32];
    let accounting = account_replay(
        &block,
        vec![ReplayTxInput::CoveredMatched, ReplayTxInput::CoveredMatched],
        RootInput {
            expected_root: Some(root),
            actual_root: Some(root),
            pre_state_proven: true,
        },
    )
    .unwrap();
    assert_eq!(accounting.total, 2);
    assert_eq!(accounting.root, RootAccounting::MatchedProven { root });
    // Wrong input count against the block is rejected, not padded.
    assert!(matches!(
        account_replay(
            &block,
            vec![ReplayTxInput::CoveredMatched],
            RootInput::default()
        ),
        Err(ReconstructError::ReplayInputLengthMismatch {
            expected: 2,
            got: 1
        })
    ));
}

// ---------- cached devnet bundles ----------

const DEVNET_FIXTURES: [(&str, &str); 3] = [
    (
        "devnet-block-533729155.bundle",
        include_str!("../../../fixtures/devnet/devnet-block-533729155.bundle"),
    ),
    (
        "devnet-block-533729156.bundle",
        include_str!("../../../fixtures/devnet/devnet-block-533729156.bundle"),
    ),
    (
        "devnet-block-533729157.bundle",
        include_str!("../../../fixtures/devnet/devnet-block-533729157.bundle"),
    ),
];

/// A bundle transaction is in the entry-decodable subset exactly
/// when entry_decode's encoder accepts it as a legacy/v0 wire
/// transaction within the packet-size ceiling. V1 and oversized
/// transactions in the real bundles are excluded and counted,
/// never truncated or approximated.
fn entry_decodable(wire: &[u8]) -> bool {
    let inputs = [EntryEncodeInput {
        num_hashes: 1,
        hash: [0u8; 32],
        transactions: &[wire],
    }];
    encode_entry_batch(&inputs, &EntryDecodeLimits::default()).is_ok()
}

#[test]
fn devnet_bundle_tx_list_equivalence_over_decodable_subset() {
    for (label, text) in DEVNET_FIXTURES {
        let bundle = parse_block_bundle(text).unwrap();
        let subset: Vec<Vec<u8>> = bundle
            .txs
            .iter()
            .filter(|tx| entry_decodable(&tx.wire_bytes))
            .map(|tx| tx.wire_bytes.clone())
            .collect();
        let excluded = bundle.txs.len() - subset.len();
        assert!(!subset.is_empty(), "{label}: decodable subset empty");
        assert!(excluded > 0, "{label}: expected v1/oversized exclusions");
        assert_eq!(subset.len() + excluded, bundle.txs.len(), "{label}");

        // Synthetic entry grouping (4 txs per entry + final tick)
        // and synthetic parent hash: the bundle carries no entry
        // or tick data, so only the wire list is being proven.
        let mut specs: Vec<EntrySpec> = subset.chunks(4).map(|chunk| (1, chunk.to_vec())).collect();
        specs.push((1, vec![]));
        let synthetic_parent = [0x09u8; 32];
        let (bytes, _, final_hash) = chained_batch(synthetic_parent, &specs);
        let parent_slot = bundle.parent_slot.expect("devnet bundle parent slot");
        let parent_offset = u16::try_from(bundle.slot - parent_slot).unwrap();
        let options = ReconstructOptions {
            parent_blockhash: Some(synthetic_parent),
            expected_blockhash: Some(final_hash),
            expectations: BlockExpectations {
                expected_ticks: Some(1),
                hashes_per_tick: None,
                require_final_tick: true,
            },
            ..ReconstructOptions::default()
        };
        let block = reconstruct_from_components(
            bundle.slot,
            Some(parent_offset),
            None,
            &[component(bundle.slot, 0, 0, true, true, &bytes)],
            &options,
        )
        .unwrap();
        assert_eq!(block.slot, bundle.slot, "{label}");
        assert_eq!(block.parent, ParentSlot::Known(parent_slot), "{label}");
        assert_eq!(block.tick_count, 1, "{label}");
        assert_eq!(block.transactions.len(), subset.len(), "{label}");
        let equivalence = compare_block_tx_wire_list(&block, &subset);
        assert!(equivalence.equal, "{label}: {equivalence:?}");
        assert_eq!(equivalence.actual_count, subset.len(), "{label}");
        assert_eq!(equivalence.expected_count, subset.len(), "{label}");
    }
}

#[test]
fn devnet_replay_accounting_matches_existing_report() {
    let (mut total, mut covered, mut matched, mut diverged, mut uncovered) = (0, 0, 0, 0, 0);
    for (label, text) in DEVNET_FIXTURES {
        let bundle = parse_block_bundle(text).unwrap();
        let report = replay_block(&bundle, &ReplayOptions::default());
        let inputs: Vec<ReplayTxInput> = report
            .entries
            .iter()
            .map(|entry| match &entry.verdict {
                ReplayTxVerdict::Matched => ReplayTxInput::CoveredMatched,
                ReplayTxVerdict::Diverged(details) => ReplayTxInput::CoveredDiverged {
                    details: details.clone(),
                },
                ReplayTxVerdict::NotCompared(ReplayNotCompared::Uncovered) => {
                    ReplayTxInput::Uncovered {
                        reasons: entry
                            .classification
                            .reasons
                            .iter()
                            .map(|r| r.kind.as_str().to_string())
                            .collect(),
                    }
                }
                ReplayTxVerdict::NotCompared(
                    reason @ (ReplayNotCompared::MissingExpected
                    | ReplayNotCompared::IncompleteState
                    | ReplayNotCompared::PreStateOverCap),
                ) => ReplayTxInput::CoveredNotCompared {
                    reason: reason.as_str().to_string(),
                },
            })
            .collect();
        // Bundle replay has no shred completeness or PoH proof:
        // context says so, and the root stays unknown.
        let accounting = account_replay_standalone(
            report.total,
            ReplayContext {
                block_complete: false,
                poh_proven: false,
            },
            inputs,
            RootInput::default(),
        )
        .unwrap();
        assert_eq!(accounting.total, report.total, "{label}");
        assert_eq!(accounting.covered, report.covered, "{label}");
        assert_eq!(accounting.uncovered, report.uncovered, "{label}");
        assert_eq!(accounting.matched, report.matched_txs, "{label}");
        assert_eq!(accounting.diverged, report.diverged_txs, "{label}");
        assert_eq!(accounting.compared, report.compared, "{label}");
        assert_eq!(
            accounting.covered_not_compared,
            report.not_compared_missing_expected + report.not_compared_incomplete_state,
            "{label}"
        );
        assert!(matches!(
            accounting.root,
            RootAccounting::Unknown { ref blockers }
                if blockers.contains(&RootBlocker::MissingExpectedRoot)
                    && blockers.contains(&RootBlocker::IncompleteBlock)
        ));
        total += accounting.total;
        covered += accounting.covered;
        matched += accounting.matched;
        diverged += accounting.diverged;
        uncovered += accounting.uncovered;
    }
    // Cached fixtures hold 127 transactions in total. Covered /
    // matched / diverged / uncovered totals are asserted equal to
    // the existing replay report per fixture above rather than
    // pinned here, so coverage expansion in block_replay does not
    // silently stale this accounting equivalence test.
    assert_eq!(total, 127);
    assert_eq!(covered + uncovered, total);
    assert!(matched + diverged <= covered);
}
