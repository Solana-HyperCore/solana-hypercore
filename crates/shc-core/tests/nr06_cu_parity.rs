//! CU metering parity — canonical cost schedule, meter
//! exhaustion semantics, CPI/heap/syscall charges, signature and
//! precompile scheduler costs, SIMD-0186 loaded-accounts size, and
//! consumed-vs-charged recording.
//!
//! Every expected value is a known canonical value (Agave
//! `execution_budget.rs` defaults and Solana compute-budget docs,
//! checked 2026-12-25), computed by hand in the comments. These
//! tests prove the schedule arithmetic; they do **not** prove
//! parity against a cluster, because the reference CU sample is
//! still 0 and the meter is not yet wired into sBPF/pipeline
//! execution (other modules).

use shc_core::compute_budget::{
    BPF_LOADER_COMPUTE_UNITS, BPF_LOADER_DEPRECATED_COMPUTE_UNITS,
    BPF_LOADER_UPGRADEABLE_COMPUTE_UNITS, CanonicalCuCosts, ComputationalBudgetExceeded,
    ComputeMeter, DirectSysvar, LOADER_V4_COMPUTE_UNITS, MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
    PRECOMPILE_EXECUTION_COMPUTE_UNITS, SBF_INSTRUCTION_CU, SYSTEM_INSTRUCTION_COMPUTE_UNITS,
    SchedulerCostInputs, VOTE_BLS_POP_VERIFY_COMPUTE_UNITS, VOTE_INSTRUCTION_COMPUTE_UNITS,
    cpi_charge, heap_provisioning_cost, loaded_accounts_data_size, loaded_accounts_data_size_cost,
    loaded_accounts_within_limit, scheduler_cost,
};
use shc_core::cost_per_cu::{
    CuParityStatus, LedgerError, MeteredParityReport, MeteredTxAccounting, TxCuOutcome,
};

#[test]
fn canonical_schedule_values() {
    let c = CanonicalCuCosts::canonical(true);
    // Agave SVMTransactionExecutionCost::default(), field by field.
    assert_eq!(c.log_64_units, 100);
    assert_eq!(c.create_program_address_units, 1_500);
    assert_eq!(c.invoke_units, 946); // SIMD-0339
    assert_eq!(CanonicalCuCosts::canonical(false).invoke_units, 1_000);
    assert_eq!(c.sha256_base_cost, 85);
    assert_eq!(c.sha256_byte_cost, 1);
    assert_eq!(c.log_pubkey_units, 100);
    assert_eq!(c.cpi_bytes_per_unit, 250);
    assert_eq!(c.sysvar_base_cost, 100);
    assert_eq!(c.secp256k1_recover_cost, 25_000);
    assert_eq!(c.syscall_base_cost, 100);
    assert_eq!(c.curve25519_edwards_validate_point_cost, 159);
    assert_eq!(c.curve25519_edwards_add_cost, 473);
    assert_eq!(c.curve25519_edwards_subtract_cost, 475);
    assert_eq!(c.curve25519_edwards_multiply_cost, 2_177);
    assert_eq!(c.curve25519_edwards_msm_base_cost, 2_273);
    assert_eq!(c.curve25519_edwards_msm_incremental_cost, 758);
    assert_eq!(c.curve25519_ristretto_validate_point_cost, 169);
    assert_eq!(c.curve25519_ristretto_add_cost, 521);
    assert_eq!(c.curve25519_ristretto_subtract_cost, 519);
    assert_eq!(c.curve25519_ristretto_multiply_cost, 2_208);
    assert_eq!(c.curve25519_ristretto_msm_base_cost, 2_303);
    assert_eq!(c.curve25519_ristretto_msm_incremental_cost, 788);
    assert_eq!(c.heap_cost, 8);
    assert_eq!(c.mem_op_base_cost, 10);
    assert_eq!(c.alt_bn128_g1_addition_cost, 334);
    assert_eq!(c.alt_bn128_g2_addition_cost, 535);
    assert_eq!(c.alt_bn128_g1_multiplication_cost, 3_840);
    assert_eq!(c.alt_bn128_g2_multiplication_cost, 15_670);
    assert_eq!(c.alt_bn128_pairing_one_pair_cost_first, 36_364);
    assert_eq!(c.alt_bn128_pairing_one_pair_cost_other, 12_121);
    assert_eq!(c.big_modular_exponentiation_base_cost, 50);
    assert_eq!(c.big_modular_exponentiation_cost_divisor, 4);
    assert_eq!(c.poseidon_cost_coefficient_a, 61);
    assert_eq!(c.poseidon_cost_coefficient_c, 542);
    assert_eq!(c.get_remaining_compute_units_cost, 100);
    assert_eq!(c.alt_bn128_g1_compress, 30);
    assert_eq!(c.alt_bn128_g1_decompress, 398);
    assert_eq!(c.alt_bn128_g2_compress, 86);
    assert_eq!(c.alt_bn128_g2_decompress, 13_610);
    assert_eq!(c.bls12_381_g1_add_cost, 128);
    assert_eq!(c.bls12_381_g2_add_cost, 203);
    assert_eq!(c.bls12_381_g1_subtract_cost, 129);
    assert_eq!(c.bls12_381_g2_subtract_cost, 204);
    assert_eq!(c.bls12_381_g1_multiply_cost, 4_627);
    assert_eq!(c.bls12_381_g2_multiply_cost, 8_255);
    assert_eq!(c.bls12_381_g1_decompress_cost, 2_100);
    assert_eq!(c.bls12_381_g2_decompress_cost, 3_050);
    assert_eq!(c.bls12_381_g1_validate_cost, 1_565);
    assert_eq!(c.bls12_381_g2_validate_cost, 1_968);
    assert_eq!(c.bls12_381_one_pair_cost, 25_445);
    assert_eq!(c.bls12_381_additional_pair_cost, 13_023);
    assert_eq!(c.secp256r1_add_cost, 520);
    assert_eq!(c.secp256r1_subtract_cost, 520);
    assert_eq!(c.secp256r1_multiply_cost, 9_000);
    assert_eq!(c.secp256r1_msm_base_cost, 9_000);
    assert_eq!(c.secp256r1_msm_incremental_cost, 3_800);
    assert_eq!(c.secp256r1_validate_cost, 20);
    assert_eq!(c.secp256r1_decompress_cost, 610);
    // Instruction base charges.
    assert_eq!(SBF_INSTRUCTION_CU, 1);
    assert_eq!(SYSTEM_INSTRUCTION_COMPUTE_UNITS, 150);
    assert_eq!(VOTE_INSTRUCTION_COMPUTE_UNITS, 2_100);
    assert_eq!(VOTE_BLS_POP_VERIFY_COMPUTE_UNITS, 34_500);
    assert_eq!(BPF_LOADER_COMPUTE_UNITS, 570);
    assert_eq!(BPF_LOADER_DEPRECATED_COMPUTE_UNITS, 1_140);
    assert_eq!(BPF_LOADER_UPGRADEABLE_COMPUTE_UNITS, 2_370);
    assert_eq!(LOADER_V4_COMPUTE_UNITS, 2_000);
    // Precompiles debit the execution meter by exactly zero.
    assert_eq!(PRECOMPILE_EXECUTION_COMPUTE_UNITS, 0);
}

#[test]
fn syscall_formulas_known_values() {
    let c = CanonicalCuCosts::canonical(true);
    // sol_log_: max(100, len).
    assert_eq!(c.log_cost(0), 100);
    assert_eq!(c.log_cost(40), 100);
    assert_eq!(c.log_cost(4_000), 4_000);
    // sol_log_data: 100 + 100*n + bytes; three 32-byte fields = 496.
    assert_eq!(c.log_data_stages(&[32, 32, 32]), [100, 300, 96]);
    assert_eq!(c.log_data_stages(&[]), [100, 0, 0]);
    // Mem ops: max(10, floor(len/250)).
    assert_eq!(c.mem_op_cost(0), 10);
    assert_eq!(c.mem_op_cost(2_499), 10);
    assert_eq!(c.mem_op_cost(2_500), 10);
    assert_eq!(c.mem_op_cost(2_750), 11);
    assert_eq!(c.mem_op_cost(25_000), 100);
    // Hash: 85 + sum(max(10, floor(len/2))). 32B -> 101, 64B -> 117,
    // 1000B -> 585, two slices 32+64 -> 85+16+32 = 133, empty -> 95.
    assert_eq!(c.hash_cost(&[32]), 101);
    assert_eq!(c.hash_cost(&[64]), 117);
    assert_eq!(c.hash_cost(&[1_000]), 585);
    assert_eq!(c.hash_cost(&[32, 64]), 133);
    assert_eq!(c.hash_cost(&[0]), 95);
    assert_eq!(c.hash_cost(&[]), 85);
    assert_eq!(c.hash_stages(&[32, 64]), vec![85, 16, 32]);
    // PDA: create 1,500; try-find bump 255 -> 1 attempt, bump 254
    // -> 2, bump 1 -> 255 attempts, none -> 256 attempts.
    assert_eq!(c.try_find_program_address_cost(Some(255)), 1_500);
    assert_eq!(c.try_find_program_address_cost(Some(254)), 3_000);
    assert_eq!(c.try_find_program_address_cost(Some(1)), 382_500);
    assert_eq!(c.try_find_program_address_cost(None), 384_000);
    // Return data.
    assert_eq!(c.set_return_data_cost(0), 100);
    assert_eq!(c.set_return_data_cost(1_024), 104); // 100 + 4
    assert_eq!(c.get_return_data_cost(0), 100);
    assert_eq!(c.get_return_data_cost(218), 101); // (218+32)/250 = 1
    assert_eq!(c.get_return_data_cost(1_024), 104); // 1056/250 = 4
    // Sysvars: direct totals and generic copy.
    assert_eq!(DirectSysvar::Clock.cost(), 140);
    assert_eq!(DirectSysvar::EpochSchedule.cost(), 140);
    assert_eq!(DirectSysvar::Rent.cost(), 124);
    assert_eq!(DirectSysvar::LastRestartSlot.cost(), 108);
    assert_eq!(DirectSysvar::EpochRewards.cost(), 196);
    assert_eq!(c.generic_sysvar_cost(0), 110); // 100 + 0 + 10
    assert_eq!(c.generic_sysvar_cost(25_000), 200); // 100 + 0 + 100
    // Poseidon 61*n^2+542.
    assert_eq!(c.poseidon_cost(0), Some(542));
    assert_eq!(c.poseidon_cost(1), Some(603));
    assert_eq!(c.poseidon_cost(2), Some(786));
    assert_eq!(c.poseidon_cost(12), Some(9_326));
    assert_eq!(c.poseidon_cost(u64::MAX), None);
    // MSM: empty pays base; n=3 edwards 2273+2*758, ristretto
    // 2303+2*788.
    assert_eq!(c.curve25519_msm_cost(false, 0), 2_273);
    assert_eq!(c.curve25519_msm_cost(false, 1), 2_273);
    assert_eq!(c.curve25519_msm_cost(false, 3), 3_789);
    assert_eq!(c.curve25519_msm_cost(true, 3), 3_879);
    // BN254 pairing: 36364 + 12121*max(n-1,0) + 85 + len + 32.
    assert_eq!(c.alt_bn128_pairing_cost(0), 36_481);
    assert_eq!(c.alt_bn128_pairing_cost(192), 36_673);
    assert_eq!(c.alt_bn128_pairing_cost(384), 48_986);
    // Malformed non-multiple length is still charged by formula.
    assert_eq!(c.alt_bn128_pairing_cost(193), 36_674);
    // BN254 compression: 100 + op.
    assert_eq!(c.alt_bn128_compression_cost(false, false), 130);
    assert_eq!(c.alt_bn128_compression_cost(false, true), 498);
    assert_eq!(c.alt_bn128_compression_cost(true, false), 186);
    assert_eq!(c.alt_bn128_compression_cost(true, true), 13_710);
    // Secp256r1 MSM: empty pays base.
    assert_eq!(c.secp256r1_msm_cost(0), 9_000);
    assert_eq!(c.secp256r1_msm_cost(3), 16_600);
    // Big mod exp (SIMD-0529): Agave's own published test values.
    assert_eq!(
        c.big_mod_exp_cost(256, 256, &[0x01, 0x00, 0x01]),
        Some(24_108)
    );
    assert_eq!(
        c.big_mod_exp_cost(512, 512, &[0x01, 0x00, 0x01]),
        Some(94_764)
    );
    assert_eq!(c.big_mod_exp_cost(512, 512, &[0xff; 128]), Some(1_330_164));
    assert_eq!(c.big_mod_exp_cost(8, 8, &[0xff; 512]), Some(29_559));
    assert_eq!(c.big_mod_exp_cost(512, 256, &[0x01]), Some(325));
    assert_eq!(c.big_mod_exp_cost(512, 256, &[0x01, 0x00, 0x00]), Some(325));
    // BLS pairing.
    assert_eq!(c.bls12_381_pairing_cost(0), 25_445);
    assert_eq!(c.bls12_381_pairing_cost(1), 25_445);
    assert_eq!(c.bls12_381_pairing_cost(3), 51_491);
}

#[test]
fn heap_provisioning_known_values() {
    // 8 * (ceil(H/32768) - 1), per VM creation.
    assert_eq!(heap_provisioning_cost(0), 0);
    assert_eq!(heap_provisioning_cost(32 * 1024), 0); // default frame
    assert_eq!(heap_provisioning_cost(32 * 1024 + 1_024), 8);
    assert_eq!(heap_provisioning_cost(64 * 1024), 8);
    assert_eq!(heap_provisioning_cost(64 * 1024 + 1_024), 16);
    assert_eq!(heap_provisioning_cost(256 * 1024), 56); // max frame
}

#[test]
fn cpi_charge_simd_0339_and_legacy() {
    let active = CanonicalCuCosts::canonical(true);
    // Entry 946; data 12 -> 0; metas 2 -> floor(68/250)=0;
    // infos 3 -> floor(240/250)=0; accounts 0+0 -> 0.
    let small = cpi_charge(&active, true, 12, 2, 3, &[0, 0]);
    assert_eq!(small.entry, 946);
    assert_eq!(small.total(), 946);
    // Data 10,240 -> 40; metas 255 -> floor(8670/250)=34;
    // infos 255 -> floor(20400/250)=81;
    // accounts 10,000 -> 40 and 249 -> 0.
    let big = cpi_charge(&active, true, 10_240, 255, 255, &[10_000, 249]);
    assert_eq!(big.instruction_translation, 74);
    assert_eq!(big.account_info_translation, 81);
    assert_eq!(big.account_data_translation, 40);
    assert_eq!(big.total(), 946 + 74 + 81 + 40);
    assert_eq!(big.stages(), [946, 74, 81, 40]);
    // Legacy: entry 1,000, no meta/info terms, data/account terms
    // unchanged.
    let legacy_costs = CanonicalCuCosts::canonical(false);
    let legacy = cpi_charge(&legacy_costs, false, 10_240, 255, 255, &[10_000, 249]);
    assert_eq!(legacy.entry, 1_000);
    assert_eq!(legacy.instruction_translation, 40);
    assert_eq!(legacy.account_info_translation, 0);
    assert_eq!(legacy.total(), 1_080);
    // Floor per unique account, not on the sum: 249+249 -> 0+0,
    // while one 498-byte account -> 1.
    assert_eq!(
        cpi_charge(&active, true, 0, 0, 0, &[249, 249]).account_data_translation,
        0
    );
    assert_eq!(
        cpi_charge(&active, true, 0, 0, 0, &[498]).account_data_translation,
        1
    );
}

#[test]
fn meter_exhaustion_semantics_exact() {
    // Exact-fit charge succeeds, leaves 0; zero charge still ok.
    let mut meter = ComputeMeter::new(450);
    meter.consume(150).unwrap();
    meter.consume(150).unwrap();
    meter.consume(150).unwrap();
    assert_eq!(meter.remaining(), 0);
    assert_eq!(meter.consumed(), 450);
    meter.consume(0).unwrap();
    // One unit over: fails, remaining saturates to 0, consumed is
    // the full limit (never limit-plus).
    let mut meter = ComputeMeter::new(449);
    meter.consume(300).unwrap();
    let err = meter.consume(150).unwrap_err();
    assert_eq!(
        err,
        ComputationalBudgetExceeded {
            requested: 150,
            remaining_before: 149,
            limit: 449,
        }
    );
    assert_eq!(meter.remaining(), 0);
    assert_eq!(meter.consumed(), 449);
    // After exhaustion any positive charge fails the same way.
    let err = meter.consume(1).unwrap_err();
    assert_eq!(err.remaining_before, 0);
    assert_eq!(meter.consumed(), 449);
    // Zero limit (v1 unset): zero charge ok, 150 fails at once.
    let mut meter = ComputeMeter::new(0);
    meter.consume(0).unwrap();
    assert_eq!(meter.consume(150).unwrap_err().remaining_before, 0);
    assert_eq!(meter.consumed(), 0);
    // Staged charges: earlier stages stay consumed on failure.
    let mut meter = ComputeMeter::new(1_000);
    let err = meter.consume_staged([946, 74, 81]).unwrap_err();
    assert_eq!(err.requested, 74); // 1000-946=54 remaining, 74 fails
    assert_eq!(err.remaining_before, 54);
    assert_eq!(meter.consumed(), 1_000);
    let mut meter = ComputeMeter::new(1_020);
    let err = meter.consume_staged([946, 74, 81]).unwrap_err();
    assert_eq!(err.requested, 81);
    assert_eq!(err.remaining_before, 0);
    assert_eq!(meter.consumed(), 1_020);
    let mut meter = ComputeMeter::new(1_101);
    meter.consume_staged([946, 74, 81]).unwrap();
    assert_eq!(meter.consumed(), 1_101);
    assert_eq!(meter.remaining(), 0);
}

#[test]
fn loaded_accounts_size_and_cost() {
    // SIMD-0186: data + 64 per unique loaded account, +8,248/ALT.
    assert_eq!(loaded_accounts_data_size(&[], 0), 0);
    assert_eq!(loaded_accounts_data_size(&[0], 0), 64);
    assert_eq!(loaded_accounts_data_size(&[100, 200], 0), 428);
    assert_eq!(loaded_accounts_data_size(&[100, 200], 1), 8_676);
    assert_eq!(loaded_accounts_data_size(&[], 2), 16_496);
    // Limit: equality fits, one byte over does not.
    assert!(loaded_accounts_within_limit(428, 428));
    assert!(!loaded_accounts_within_limit(429, 428));
    assert!(loaded_accounts_within_limit(
        u64::from(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES),
        MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES
    ));
    // Scheduler cost: 8 per started 32 KiB page.
    assert_eq!(loaded_accounts_data_size_cost(0), 0);
    assert_eq!(loaded_accounts_data_size_cost(1), 8);
    assert_eq!(loaded_accounts_data_size_cost(32_768), 8);
    assert_eq!(loaded_accounts_data_size_cost(32_769), 16);
    // Default 64 MiB limit: 2,048 pages = 16,384 CU charged to the
    // block when no tighter limit is requested.
    assert_eq!(
        loaded_accounts_data_size_cost(u64::from(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES)),
        16_384
    );
}

#[test]
fn scheduler_signature_precompile_and_total() {
    // 1 tx sig (720) + 1 secp256k1 (6,690) + 2 ed25519 strict
    // (2*2,400) + 1 secp256r1 (4,800) = 17,010 signature cost.
    // 3 write locks = 900. Data 101 bytes -> floor(101/4)=25.
    // Execution term = requested limit 200,000. Loaded term on the
    // requested 64 MiB limit = 16,384.
    let inputs = SchedulerCostInputs {
        transaction_signatures: 1,
        secp256k1_precompile_signatures: 1,
        ed25519_precompile_signatures: 2,
        ed25519_strict: true,
        secp256r1_precompile_signatures: 1,
        writable_accounts: 3,
        instruction_data_bytes: 101,
        programs_execution_cu: 200_000,
        loaded_accounts_bytes: u64::from(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES),
    };
    let cost = scheduler_cost(&inputs);
    assert_eq!(cost.signature_cost, 17_010);
    assert_eq!(cost.write_lock_cost, 900);
    assert_eq!(cost.instruction_data_cost, 25);
    assert_eq!(cost.programs_execution_cost, 200_000);
    assert_eq!(cost.loaded_accounts_data_size_cost, 16_384);
    assert_eq!(cost.total(), 234_319);
    // Non-strict ed25519: 2*2,280 instead of 2*2,400.
    let non_strict = scheduler_cost(&SchedulerCostInputs {
        ed25519_strict: false,
        ..inputs
    });
    assert_eq!(non_strict.signature_cost, 16_770);
    // Final-accounting form: actual consumed/loaded replace the
    // requested terms; signature terms are unchanged.
    let final_cost = scheduler_cost(&SchedulerCostInputs {
        programs_execution_cu: 450,
        loaded_accounts_bytes: 428,
        ..inputs
    });
    assert_eq!(final_cost.programs_execution_cost, 450);
    assert_eq!(final_cost.loaded_accounts_data_size_cost, 8);
    assert_eq!(final_cost.total(), 17_010 + 900 + 25 + 450 + 8);
    // Bare transfer estimate: 720 + 2*300 + floor(17/4)=4 +
    // limit 450 + loaded 16,384 = 18,158. None of the 720/600/4/
    // 16,384 debits the execution meter.
    let bare = scheduler_cost(&SchedulerCostInputs {
        transaction_signatures: 1,
        secp256k1_precompile_signatures: 0,
        ed25519_precompile_signatures: 0,
        ed25519_strict: true,
        secp256r1_precompile_signatures: 0,
        writable_accounts: 2,
        instruction_data_bytes: 17,
        programs_execution_cu: 450,
        loaded_accounts_bytes: u64::from(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES),
    });
    assert_eq!(bare.total(), 18_158);
}

#[test]
fn consumed_vs_charged_recorded_separately() {
    // Legacy limit+price+transfer shape: consumed 450, charged on
    // a 200,000 limit at 1,000 micro-lamports/CU -> priority fee
    // ceil(1000*200000/1e6) = 200 lamports, on the limit not 450.
    let mut meter = ComputeMeter::new(200_000);
    meter.consume_staged([150, 150, 150]).unwrap();
    let scheduler = scheduler_cost(&SchedulerCostInputs {
        transaction_signatures: 1,
        secp256k1_precompile_signatures: 0,
        ed25519_precompile_signatures: 0,
        ed25519_strict: true,
        secp256r1_precompile_signatures: 0,
        writable_accounts: 2,
        instruction_data_bytes: 17,
        programs_execution_cu: 200_000,
        loaded_accounts_bytes: u64::from(MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES),
    });
    let entry = MeteredTxAccounting::from_meter(
        0,
        TxCuOutcome::Committed,
        &meter,
        200_000,
        1_000,
        &scheduler,
        None,
    )
    .unwrap();
    assert_eq!(entry.accounting.consumed_cu, 450);
    assert_eq!(entry.accounting.charged_cu_limit, 200_000);
    assert_eq!(entry.accounting.unused_charged_cu(), Some(199_550));
    assert_eq!(entry.accounting.priority_fee_lamports, 200);
    // Scheduler: 720+600+4+200,000+16,384.
    assert_eq!(entry.accounting.scheduler_cost_cu, 217_708);
    // No reference recorded: nothing compared, not parity.
    assert_eq!(entry.status(), CuParityStatus::ReferenceMissing);
    assert_eq!(entry.delta(), None);
    let line = entry.to_log_line();
    assert!(line.contains("modelled_consumed=450"), "{line}");
    assert!(line.contains("charged_limit=200000"), "{line}");
    assert!(line.contains("reference_measured=-"), "{line}");
}

#[test]
fn metered_parity_report_counts_and_zero_compared() {
    let scheduler = scheduler_cost(&SchedulerCostInputs {
        transaction_signatures: 1,
        secp256k1_precompile_signatures: 0,
        ed25519_precompile_signatures: 0,
        ed25519_strict: true,
        secp256r1_precompile_signatures: 0,
        writable_accounts: 2,
        instruction_data_bytes: 17,
        programs_execution_cu: 450,
        loaded_accounts_bytes: 428,
    });
    let make = |tx_index: usize, consumed: u64, reference: Option<u64>| {
        let mut meter = ComputeMeter::new(450);
        meter.consume(consumed).unwrap();
        MeteredTxAccounting::from_meter(
            tx_index,
            TxCuOutcome::Committed,
            &meter,
            450,
            0,
            &scheduler,
            reference,
        )
        .unwrap()
    };
    // Current real state: reference sample 0 -> compared 0, parity
    // not proven however many local records exist.
    let report = MeteredParityReport::build(vec![make(0, 450, None), make(1, 300, None)]).unwrap();
    assert_eq!(report.total, 2);
    assert_eq!(report.compared, 0);
    assert_eq!(report.reference_missing, 2);
    assert!(!report.parity_proven_for_compared());
    assert_eq!(report.modelled_consumed_executed, 750);
    assert_eq!(report.charged_cu_limit_executed, 900);
    // Scheduler per tx: 720+600+4+450+8 = 1,782.
    assert_eq!(report.scheduler_cost_executed, 3_564);
    assert_eq!(report.priority_fee_lamports_executed, 0);
    // With references: one exact match, one divergence of +150.
    let report =
        MeteredParityReport::build(vec![make(1, 450, Some(300)), make(0, 450, Some(450))]).unwrap();
    assert_eq!(report.entries[0].tx_index, 0); // sorted
    assert_eq!(report.compared, 2);
    assert_eq!(report.matched, 1);
    assert_eq!(report.diverged, 1);
    assert_eq!(report.total_delta, 150);
    assert_eq!(report.max_abs_delta, 150);
    assert!(!report.parity_proven_for_compared());
    // All compared match: proven for the compared set only.
    let report = MeteredParityReport::build(vec![make(0, 450, Some(450))]).unwrap();
    assert!(report.parity_proven_for_compared());
    assert!(report.render().contains("compared=1 matched=1"));
    // Duplicate tx index rejected, never merged.
    assert_eq!(
        MeteredParityReport::build(vec![make(0, 450, None), make(0, 450, None)]),
        Err(LedgerError::DuplicateTxIndex(0))
    );
}

#[test]
fn sbpf_shaped_execution_through_meter() {
    // Hand-computed sBPF-shaped transaction, SIMD-0339 active,
    // heap 64 KiB: heap provisioning 8 + 1,000 sBPF instructions
    // + log 40 bytes (100) + sha256 of 32 bytes (101) + CPI to
    // System (entry 946 + data 12 -> 0 + metas 2 -> 0 + infos 3
    // -> 0 + account data 0) + System dispatch 150 = 2,305.
    let costs = CanonicalCuCosts::canonical(true);
    let cpi = cpi_charge(&costs, true, 12, 2, 3, &[0, 0]);
    let mut meter = ComputeMeter::new(200_000);
    meter
        .consume_staged([
            heap_provisioning_cost(64 * 1024),
            1_000 * SBF_INSTRUCTION_CU,
            costs.log_cost(40),
            costs.hash_cost(&[32]),
        ])
        .unwrap();
    meter.consume_staged(cpi.stages()).unwrap();
    meter.consume(SYSTEM_INSTRUCTION_COMPUTE_UNITS).unwrap();
    assert_eq!(meter.consumed(), 2_305);
    assert_eq!(meter.remaining(), 197_695);
    // Same work with a limit one below the total fails at the last
    // charge and records consumed == limit.
    let mut meter = ComputeMeter::new(2_304);
    meter
        .consume_staged([
            heap_provisioning_cost(64 * 1024),
            1_000 * SBF_INSTRUCTION_CU,
            costs.log_cost(40),
            costs.hash_cost(&[32]),
        ])
        .unwrap();
    meter.consume_staged(cpi.stages()).unwrap();
    let err = meter.consume(SYSTEM_INSTRUCTION_COMPUTE_UNITS).unwrap_err();
    assert_eq!(err.remaining_before, 149);
    assert_eq!(meter.consumed(), 2_304);
}
