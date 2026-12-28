#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_clamp,
    clippy::vec_init_then_push,
    clippy::field_reassign_with_default
)]
//! Deterministic mutation/invariant corpus round 5: the newest code
//! rounds 1-4 did not target — canonical-shaped shred parsing/FEC
//! validation, sBPF CPI privilege + canonical PDA derivation, and
//! small-operator receipts/identity accounting. (PQ envelope round 5
//! lives in `crates/shc-oracle/tests/fuzz_corpus5_pq.rs` because the
//! envelope code is in `shc-oracle`.)
//!
//! Oracles are invariants, not just "does not panic":
//! - shred: accepted headers have in-datagram ranges and leaf < 64;
//!   a Merkle root is only computed for a header that exactly matches
//!   re-parsing the datagram (mismatched header/bytes pairs reject);
//!   hand-built headers never panic the range/leaf helpers.
//! - CPI/PDA: success implies allowlist + privilege ceiling (signer
//!   only via caller-held flag or canonical PDA seeds under the caller
//!   program, writable never from seeds); validation failures charge
//!   nothing and change nothing; dispatched failures (including a
//!   panicking model executor) roll accounts and return data back and
//!   leave the invoke stack empty; lamports are conserved; canonical
//!   PDA results are off-curve and the found bump is maximal.
//! - receipts/identity: allocated credit never exceeds the pool and
//!   equals it iff score is non-zero; input order does not matter;
//!   unchecked evidence scores zero and checked-but-invalid receipts
//!   are errors, not scores; per-identity caps hold even when the
//!   caller repeats an operator; splitting a bond never raises total
//!   weight/cap/quota; zero-valued identity params never divide by
//!   zero.
//!
//! Deterministic (xorshift64*, fixed seeds), public API only, no new
//! dependencies. Still not coverage-guided fuzzing; see
//! `docs/SECURITY-MODEL.md` finding F7.

use shc_core::contribution::{
    ChunkAssignment, EpochConfig, ReceiptNetworkConfig, RootEvidence, WorkReceipt, aggregate_epoch,
    honest_submissions, receipt_score, validate_receipt,
};
use shc_core::net_runtime::{
    CanonicalShredHeader, CanonicalShredKind, GossipMessageKind, canonical_shred_merkle_root,
    classify_gossip_datagram, parse_canonical_shred, turbine_children, turbine_layer_sizes,
    validate_canonical_fec_set,
};
use shc_core::sbpf::{
    CpiAccountMeta, CpiCallContext, CpiEngine, CpiFrame, CpiInstruction, CpiSignerSeeds, HEAP_BASE,
    MAX_CPI_ACCOUNTS, MAX_CPI_DATA_LEN, MAX_CPI_SIGNERS, MAX_PDA_SEED_LEN, MAX_PDA_SEEDS, Memory,
    MemoryRegion, Permissions, SbpfError, SharedComputeBudget, create_program_address,
    derive_model_pda, derive_pda_signers, find_program_address, is_on_curve,
    parse_sol_invoke_signed_c, parse_sol_invoke_signed_c_with_seeds, parse_sol_invoke_signed_rust,
};
use shc_core::small_operator::Role;
use shc_core::small_operator::identity::{
    EvaluatedIdentity, IdentityCostParams, IdentityRegistration, QuotaCarry,
    WeightedAssignmentConfig, allocate_capped_credit, assign_weighted_chunks,
    bond_needed_for_weight, bond_weight, credit_cap_units, evaluate_registrations,
    max_identities_for_bond_budget, slot_quota, split_scenario, total_weight,
};
use shc_core::system_program::{Account, AccountMap, SYSTEM_PROGRAM_ID, SystemInstruction};

const SHRED_ITERS: usize = 6_000;
const SHRED_HEADER_ITERS: usize = 3_000;
const GOSSIP_TURBINE_ITERS: usize = 3_000;
const CPI_PARSE_ITERS: usize = 6_000;
const CPI_ENGINE_ITERS: usize = 3_000;
const PDA_ITERS: usize = 3_000;
const RECEIPT_ITERS: usize = 2_000;
const IDENTITY_ITERS: usize = 3_000;
const TOTAL_ITERS: usize = SHRED_ITERS
    + SHRED_HEADER_ITERS
    + GOSSIP_TURBINE_ITERS
    + CPI_PARSE_ITERS
    + CPI_ENGINE_ITERS
    + PDA_ITERS
    + RECEIPT_ITERS
    + IDENTITY_ITERS;

#[test]
fn iteration_accounting() {
    assert_eq!(TOTAL_ITERS, 29_000);
    eprintln!("fuzz_corpus5 sampled iterations: {TOTAL_ITERS}");
}

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Rng(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    fn pick_u64(&mut self) -> u64 {
        match self.below(8) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => u64::MAX - 1,
            4 => 1 << 63,
            5 => self.below(2_000) as u64,
            6 => self.next_u64() % 1_000_000,
            _ => self.next_u64(),
        }
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }
    fn id(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes()[..chunk.len()]);
        }
        out
    }
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        for _ in 0..1 + self.below(8) {
            match self.below(6) {
                0 if !out.is_empty() => {
                    let at = self.below(out.len());
                    out[at] = [0u8, 0xff, 0x80, 0x96, 0xb6, 0x66, 0x76][self.below(7)];
                }
                1 if !out.is_empty() => {
                    let at = self.below(out.len());
                    out[at] ^= 1u8 << self.below(8);
                }
                2 => {
                    let len = self.below(out.len() + 2);
                    out.truncate(len);
                }
                3 => {
                    let n = 1 + self.below(64);
                    let extra = self.bytes(n);
                    out.extend_from_slice(&extra);
                }
                4 if out.len() > 16 => {
                    // Splice a length-ish field with an extreme.
                    let at = self.below(out.len() - 8);
                    out[at..at + 8].copy_from_slice(&self.pick_u64().to_le_bytes());
                }
                _ if !out.is_empty() => {
                    let at = self.below(out.len());
                    out[at] = self.next_u64() as u8;
                }
                _ => {}
            }
        }
        out
    }
}

// ---------------- shred parsing ----------------

fn shred_seed(kind: CanonicalShredKind, resigned: bool, index: u32) -> Vec<u8> {
    let (len, variant) = match (kind, resigned) {
        (CanonicalShredKind::Data, false) => (1203, 0x96),
        (CanonicalShredKind::Data, true) => (1203, 0xb6),
        (CanonicalShredKind::Coding, false) => (1228, 0x66),
        (CanonicalShredKind::Coding, true) => (1228, 0x76),
    };
    let mut d = vec![0u8; len];
    for (i, b) in d.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(index as u8);
    }
    d[64] = variant;
    d[65..73].copy_from_slice(&1_000u64.to_le_bytes());
    d[73..77].copy_from_slice(&index.to_le_bytes());
    d[77..79].copy_from_slice(&42u16.to_le_bytes());
    d[79..83].copy_from_slice(&64u32.to_le_bytes());
    match kind {
        CanonicalShredKind::Data => {
            d[83..85].copy_from_slice(&1u16.to_le_bytes());
            d[85] = if index == 95 { 0xc0 } else { 0 };
            let size: u16 = if resigned { 987 } else { 1051 };
            d[86..88].copy_from_slice(&size.to_le_bytes());
        }
        CanonicalShredKind::Coding => {
            d[83..85].copy_from_slice(&32u16.to_le_bytes());
            d[85..87].copy_from_slice(&32u16.to_le_bytes());
            d[87..89].copy_from_slice(&((index - 64) as u16).to_le_bytes());
        }
    }
    d
}

#[test]
fn mutated_shreds_never_panic_and_ranges_stay_inside() {
    let seeds: Vec<Vec<u8>> = [
        shred_seed(CanonicalShredKind::Data, false, 64),
        shred_seed(CanonicalShredKind::Data, true, 95),
        shred_seed(CanonicalShredKind::Coding, false, 64),
        shred_seed(CanonicalShredKind::Coding, true, 95),
    ]
    .into();
    for s in &seeds {
        parse_canonical_shred(s, Some(42)).unwrap();
    }
    let mut rng = Rng::new(0x5348_5245_4435);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..SHRED_ITERS {
        let datagram = rng.mutate(&seeds[i % seeds.len()]);
        let expected_version = [None, Some(42), Some(0), Some(u16::MAX)][rng.below(4)];
        match parse_canonical_shred(&datagram, expected_version) {
            Ok(header) => {
                ok += 1;
                assert_eq!(header.datagram_len, datagram.len());
                assert!(header.index < 32_768);
                assert!(header.leaf_index() < 64, "leaf {}", header.leaf_index());
                for range in [
                    header.chained_root_range(),
                    header.proof_range(),
                    header.erasure_shard_range(),
                ] {
                    assert!(range.start <= range.end && range.end <= datagram.len());
                    let _ = &datagram[range];
                }
                if let Some(range) = header.ledger_data_range() {
                    assert_eq!(range.start, 88);
                    assert!(range.end <= datagram.len());
                }
                if let Some(range) = header.trailer_range() {
                    assert_eq!(range.end, datagram.len());
                    assert_eq!(range.len(), 64);
                }
                // Root reconstruction over a genuinely parsed pair works,
                // and single-shred FEC validation never panics.
                canonical_shred_merkle_root(&header, &datagram).unwrap();
                let _ = validate_canonical_fec_set(&[(&header, &datagram)]);
                // Mismatched pair: same header, another valid datagram of
                // the same length must not silently compute a root under
                // the wrong header (slot/index/signature would be lies).
                let other = &seeds[(i + 1) % seeds.len()];
                if other.len() == datagram.len()
                    && let Ok(root) = canonical_shred_merkle_root(&header, other)
                {
                    assert_eq!(
                        parse_canonical_shred(other, None).unwrap(),
                        header,
                        "root {root:?} computed for mismatched header/bytes"
                    );
                }
            }
            Err(_) => err += 1,
        }
    }
    eprintln!("shred: ok={ok} err={err} of {SHRED_ITERS}");
    assert!(ok > 0 && err > 0);
}

#[test]
fn hand_built_shred_headers_never_panic() {
    let mut rng = Rng::new(0x5348_4845_4144);
    for _ in 0..SHRED_HEADER_ITERS {
        let header = CanonicalShredHeader {
            signature: [rng.next_u64() as u8; 64],
            variant: rng.next_u64() as u8,
            kind: if rng.below(2) == 0 {
                CanonicalShredKind::Data
            } else {
                CanonicalShredKind::Coding
            },
            resigned: rng.below(2) == 0,
            slot: rng.pick_u64(),
            index: rng.pick_u64() as u32,
            shred_version: rng.next_u64() as u16,
            fec_set_index: rng.pick_u64() as u32,
            parent_offset: (rng.below(2) == 0).then(|| rng.next_u64() as u16),
            data_flags: (rng.below(2) == 0).then(|| rng.next_u64() as u8),
            data_size: (rng.below(2) == 0).then(|| rng.next_u64() as u16),
            num_data_shreds: (rng.below(2) == 0).then(|| rng.next_u64() as u16),
            num_coding_shreds: (rng.below(2) == 0).then(|| rng.next_u64() as u16),
            coding_position: (rng.below(2) == 0).then(|| rng.next_u64() as u16),
            datagram_len: [0, 1, 63, 64, 88, 89, 1203, 1228, 1232, usize::MAX][rng.below(10)],
        };
        let _ = header.payload_capacity();
        for range in [
            header.chained_root_range(),
            header.proof_range(),
            header.erasure_shard_range(),
        ] {
            assert!(
                range.start <= range.end && range.end <= header.datagram_len,
                "range {range:?} escapes datagram_len {}",
                header.datagram_len
            );
        }
        if let Some(range) = header.ledger_data_range() {
            assert!(range.start <= range.end && range.end <= header.datagram_len);
        }
        if let Some(range) = header.trailer_range() {
            assert!(range.start <= range.end && range.end <= header.datagram_len);
        }
        let _ = header.leaf_index();
        let _ = header.is_data_complete();
        let _ = header.is_last_in_slot();
        let _ = header.parent_slot();
        // Random datagram paired with the random header: root only for
        // an exact re-parse match; FEC validation never panics.
        let dlen = [0, 89, 1203, 1228][rng.below(4)];
        let datagram = rng.bytes(dlen);
        if canonical_shred_merkle_root(&header, &datagram).is_ok() {
            assert_eq!(parse_canonical_shred(&datagram, None).unwrap(), header);
        }
        let _ = validate_canonical_fec_set(&[(&header, &datagram)]);
    }
}

#[test]
fn gossip_and_turbine_invariants() {
    let mut rng = Rng::new(0x474f_5353_4950);
    for i in 0..GOSSIP_TURBINE_ITERS {
        let dlen = rng.below(1400);
        let mut d = rng.bytes(dlen);
        if d.len() >= 4 && i % 2 == 0 {
            d[..4].copy_from_slice(&(rng.below(9) as u32).to_le_bytes());
        }
        if let Ok(kind) = classify_gossip_datagram(&d) {
            assert!(d.len() <= 1232 && d.len() >= 4);
            if matches!(
                kind,
                GossipMessageKind::PingMessage | GossipMessageKind::PongMessage
            ) {
                assert_eq!(d.len(), 132);
            }
        }
        // Small sizes: layers partition peers; children partition the
        // next layer exactly (disjoint, complete, in range).
        let peer_count = rng.below(500);
        let fanout = rng.below(20);
        let layers = turbine_layer_sizes(peer_count, fanout);
        if peer_count == 0 || fanout == 0 {
            assert!(layers.is_empty());
            assert!(turbine_children(peer_count, fanout, 0).is_empty());
        } else {
            assert_eq!(layers.iter().sum::<usize>(), peer_count);
            let mut all_children: Vec<usize> = Vec::new();
            for index in 0..peer_count {
                let children = turbine_children(peer_count, fanout, index);
                assert!(children.len() <= fanout);
                assert!(children.iter().all(|c| *c < peer_count && *c > index));
                all_children.extend(children);
            }
            all_children.sort_unstable();
            all_children.dedup();
            // Every peer except the root has exactly one parent.
            assert_eq!(all_children.len(), peer_count - 1);
            assert!(turbine_children(peer_count, fanout, peer_count).is_empty());
        }
        // Huge pure-number inputs: no overflow panic, no giant alloc
        // (next layer is tiny by construction).
        if i % 100 == 0 {
            let fanout = (1usize << 62) + rng.below(1_000);
            let peer_count = fanout + 11;
            let layers = turbine_layer_sizes(peer_count, fanout);
            assert_eq!(layers.iter().sum::<usize>(), peer_count);
            for index in [1usize, 2, 3, fanout, peer_count - 1] {
                let children = turbine_children(peer_count, fanout, index);
                assert!(children.iter().all(|c| *c < peer_count));
            }
        }
    }
}

// ---------------- CPI guest-memory parsing ----------------

fn guest_memory(data: Vec<u8>) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: HEAP_BASE,
        data,
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

fn put_u64(data: &mut [u8], off: usize, value: u64) {
    data[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

/// Valid C-ABI invoke image; returns (memory bytes, regs).
fn c_abi_image() -> (Vec<u8>, [u64; 11]) {
    let mut d = vec![0u8; 8192];
    // SolInstruction at 0: program ptr, accounts ptr, len, data ptr, len.
    put_u64(&mut d, 0, HEAP_BASE + 64);
    put_u64(&mut d, 8, HEAP_BASE + 128);
    put_u64(&mut d, 16, 2);
    put_u64(&mut d, 24, HEAP_BASE + 256);
    put_u64(&mut d, 32, 12);
    d[64..96].copy_from_slice(&SYSTEM_PROGRAM_ID);
    // Metas at 128 (16B each): pubkey ptr, writable, signer.
    put_u64(&mut d, 128, HEAP_BASE + 192);
    d[136] = 1;
    d[137] = 1;
    put_u64(&mut d, 144, HEAP_BASE + 224);
    d[152] = 1;
    d[192..224].copy_from_slice(&[1u8; 32]);
    d[224..256].copy_from_slice(&[2u8; 32]);
    d[256..268].copy_from_slice(&SystemInstruction::Transfer { lamports: 5 }.encode());
    // Account infos at 320 (56B each): key ptr ... flags at 48..51.
    put_u64(&mut d, 320, HEAP_BASE + 192);
    d[320 + 48] = 1;
    d[320 + 49] = 1;
    put_u64(&mut d, 376, HEAP_BASE + 224);
    d[376 + 49] = 1;
    // Signer seeds: outer at 512 -> inner descriptors at 544 -> bytes 608.
    put_u64(&mut d, 512, HEAP_BASE + 544);
    put_u64(&mut d, 520, 2);
    put_u64(&mut d, 544, HEAP_BASE + 608);
    put_u64(&mut d, 552, 5);
    put_u64(&mut d, 560, HEAP_BASE + 616);
    put_u64(&mut d, 568, 1);
    d[608..613].copy_from_slice(b"vault");
    d[616] = 254;
    let mut regs = [0u64; 11];
    regs[1] = HEAP_BASE;
    regs[2] = HEAP_BASE + 320;
    regs[3] = 2;
    regs[4] = HEAP_BASE + 512;
    regs[5] = 1;
    (d, regs)
}

/// Valid Rust-ABI invoke image; returns (memory bytes, regs).
fn rust_abi_image() -> (Vec<u8>, [u64; 11]) {
    let mut d = vec![0u8; 8192];
    // StableInstruction at 0: accounts vec (ptr,cap,len), data vec, id.
    put_u64(&mut d, 0, HEAP_BASE + 128);
    put_u64(&mut d, 8, 2);
    put_u64(&mut d, 16, 2);
    put_u64(&mut d, 24, HEAP_BASE + 256);
    put_u64(&mut d, 32, 12);
    put_u64(&mut d, 40, 12);
    d[48..80].copy_from_slice(&SYSTEM_PROGRAM_ID);
    // AccountMeta 34B: pubkey, signer, writable.
    d[128..160].copy_from_slice(&[1u8; 32]);
    d[160] = 1;
    d[161] = 1;
    d[162..194].copy_from_slice(&[2u8; 32]);
    d[194] = 0;
    d[195] = 1;
    d[256..268].copy_from_slice(&SystemInstruction::Transfer { lamports: 5 }.encode());
    // AccountInfo 48B: key ptr at 0, flags 40..43.
    put_u64(&mut d, 320, HEAP_BASE + 640);
    d[320 + 40] = 1;
    d[320 + 41] = 1;
    d[640..672].copy_from_slice(&[1u8; 32]);
    put_u64(&mut d, 368, HEAP_BASE + 672);
    d[368 + 41] = 1;
    d[672..704].copy_from_slice(&[2u8; 32]);
    put_u64(&mut d, 512, HEAP_BASE + 544);
    put_u64(&mut d, 520, 2);
    put_u64(&mut d, 544, HEAP_BASE + 608);
    put_u64(&mut d, 552, 5);
    put_u64(&mut d, 560, HEAP_BASE + 616);
    put_u64(&mut d, 568, 1);
    d[608..613].copy_from_slice(b"vault");
    d[616] = 254;
    let mut regs = [0u64; 11];
    regs[1] = HEAP_BASE;
    regs[2] = HEAP_BASE + 320;
    regs[3] = 2;
    regs[4] = HEAP_BASE + 512;
    regs[5] = 1;
    (d, regs)
}

fn assert_parsed_caps(parsed: &shc_core::sbpf::ParsedCpiInvoke) {
    assert!(parsed.instruction.accounts().len() <= MAX_CPI_ACCOUNTS);
    assert!(parsed.instruction.data().len() <= MAX_CPI_DATA_LEN);
    assert!(parsed.signer_seeds.len() <= MAX_CPI_SIGNERS);
    for seeds in &parsed.signer_seeds {
        assert!(seeds.len() <= MAX_PDA_SEEDS);
        for seed in seeds {
            assert!(seed.len() <= MAX_PDA_SEED_LEN);
        }
    }
    let mut ids: Vec<_> = parsed.instruction.accounts().iter().map(|m| m.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(
        ids.len(),
        parsed.instruction.accounts().len(),
        "duplicate metas"
    );
}

#[test]
fn mutated_cpi_guest_images_never_panic_and_caps_hold() {
    let (c_bytes, c_regs) = c_abi_image();
    let (r_bytes, r_regs) = rust_abi_image();
    assert_parsed_caps(
        &parse_sol_invoke_signed_c_with_seeds(&guest_memory(c_bytes.clone()), &c_regs).unwrap(),
    );
    assert_parsed_caps(
        &parse_sol_invoke_signed_rust(&guest_memory(r_bytes.clone()), &r_regs).unwrap(),
    );
    let mut rng = Rng::new(0x4350_4950_4152);
    let (mut ok, mut err) = (0usize, 0usize);
    for i in 0..CPI_PARSE_ITERS {
        let (seed, seed_regs) = if i % 2 == 0 {
            (&c_bytes, c_regs)
        } else {
            (&r_bytes, r_regs)
        };
        let mut bytes = seed.clone();
        let mut regs = seed_regs;
        // Mutate guest bytes (biased to the structured head) and regs.
        for _ in 0..1 + rng.below(6) {
            let at = rng.below(1024);
            bytes[at] = [0u8, 1, 2, 0xff, 0x80][rng.below(5)];
        }
        for _ in 0..rng.below(3) {
            let reg = 1 + rng.below(5);
            regs[reg] = match rng.below(4) {
                0 => rng.pick_u64(),
                1 => HEAP_BASE + rng.below(8192) as u64,
                2 => rng.below(10) as u64,
                _ => HEAP_BASE.wrapping_add(rng.pick_u64()),
            };
        }
        let memory = guest_memory(bytes);
        for result in [
            parse_sol_invoke_signed_c_with_seeds(&memory, &regs),
            parse_sol_invoke_signed_rust(&memory, &regs),
        ] {
            match result {
                Ok(parsed) => {
                    ok += 1;
                    assert_parsed_caps(&parsed);
                }
                Err(_) => err += 1,
            }
        }
        // No-seeds C parser: supplied seeds are rejected, never dropped.
        if regs[5] > 0 {
            assert_eq!(
                parse_sol_invoke_signed_c(&memory, &regs),
                Err(SbpfError::CpiSignerSeedsUnsupported)
            );
        }
    }
    eprintln!("cpi parse: ok={ok} err={err}");
    assert!(ok > 0 && err > 0);
}

// ---------------- CPI engine + PDA ----------------

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];
const EVE: [u8; 32] = [3; 32];
const ROOT: [u8; 32] = [200; 32];
const PROG_OK: [u8; 32] = [10; 32];
const PROG_FAIL: [u8; 32] = [11; 32];
const PROG_PANIC: [u8; 32] = [12; 32];

fn noop(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Ok(())
}
fn fail(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    Err(SbpfError::GuestAbort)
}
fn panicking(_ctx: &mut CpiCallContext<'_>, _ix: &CpiInstruction) -> Result<(), SbpfError> {
    panic!("model executor panicked on guest-shaped input");
}

#[test]
fn panicking_executor_rolls_back_and_stack_recovers() {
    let mut accounts = AccountMap::new();
    accounts.insert(ALICE, Account::system(10_000));
    let mut engine = CpiEngine::new(accounts, 4).unwrap();
    let _ = engine.register_executor(PROG_PANIC, panicking);
    engine.seed_return_data(ROOT, b"keep me").unwrap();
    let caller = CpiFrame::new(ROOT, vec![CpiAccountMeta::writable_signer(ALICE)]).unwrap();
    let ix = CpiInstruction::new(
        PROG_PANIC,
        vec![CpiAccountMeta::writable_signer(ALICE)],
        vec![1],
    )
    .unwrap();
    let mut budget = SharedComputeBudget::new(1_000_000);
    let result = engine.invoke(&caller, &ix, &mut budget);
    assert!(
        result.is_err(),
        "executor panic must become an error, got {result:?}"
    );
    assert!(engine.active_programs().is_empty(), "stack must recover");
    assert_eq!(engine.account(&ALICE).unwrap().lamports, 10_000);
    assert_eq!(engine.return_data(), Some((&ROOT, b"keep me".as_slice())));
    // Engine remains usable afterwards.
    let transfer = CpiInstruction::new(
        SYSTEM_PROGRAM_ID,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
        SystemInstruction::Transfer { lamports: 7 }.encode(),
    )
    .unwrap();
    let caller = CpiFrame::new(
        ROOT,
        vec![
            CpiAccountMeta::writable_signer(ALICE),
            CpiAccountMeta::writable(BOB),
        ],
    )
    .unwrap();
    engine.invoke(&caller, &transfer, &mut budget).unwrap();
    assert_eq!(engine.account(&BOB).unwrap().lamports, 7);
}

#[test]
fn cpi_engine_semantic_invariants() {
    let (pda, bump) = find_program_address(&[b"vault"], &ROOT).unwrap();
    let mut rng = Rng::new(0x4350_4945_4e47);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..CPI_ENGINE_ITERS {
        let mut accounts = AccountMap::new();
        accounts.insert(ALICE, Account::system(10_000));
        accounts.insert(pda, Account::system(10_000));
        let mut engine = CpiEngine::new(accounts, 1 + rng.below(4)).unwrap();
        let _ = engine.register_executor(PROG_OK, noop);
        let _ = engine.register_executor(PROG_FAIL, fail);
        engine.seed_return_data(ROOT, b"prior").unwrap();
        let before_accounts = engine.accounts().clone();

        let held = |rng: &mut Rng, id: [u8; 32]| CpiAccountMeta {
            id,
            is_signer: rng.below(4) != 0,
            is_writable: rng.below(4) != 0,
        };
        let caller = CpiFrame::new(
            ROOT,
            vec![
                held(&mut rng, ALICE),
                held(&mut rng, BOB),
                held(&mut rng, pda),
            ],
        )
        .unwrap();
        let program = [
            SYSTEM_PROGRAM_ID,
            SYSTEM_PROGRAM_ID,
            PROG_OK,
            PROG_FAIL,
            EVE,
            ROOT,
        ][rng.below(6)];
        let from_pda = rng.below(3) == 0;
        let source = if from_pda { pda } else { ALICE };
        let metas = vec![
            CpiAccountMeta {
                id: source,
                is_signer: rng.below(4) != 0,
                is_writable: rng.below(4) != 0,
            },
            CpiAccountMeta {
                id: BOB,
                is_signer: rng.below(4) == 0,
                is_writable: rng.below(4) != 0,
            },
        ];
        let data = if rng.below(4) == 0 {
            {
                let n = rng.below(20);
                rng.bytes(n)
            }
        } else {
            SystemInstruction::Transfer {
                lamports: rng.below(20_000) as u64,
            }
            .encode()
        };
        let ix = CpiInstruction::new(program, metas, data).unwrap();
        let seeds: CpiSignerSeeds = match rng.below(4) {
            0 => Vec::new(),
            1 => vec![vec![b"vault".to_vec(), vec![bump]]],
            2 => vec![vec![b"vault".to_vec(), vec![rng.next_u64() as u8]]],
            _ => vec![vec![rng.bytes(40)]],
        };
        let limit = [0u64, 500, 2_000, 1_000_000, 1_000_000][rng.below(5)];
        let mut budget = SharedComputeBudget::new(limit);
        let result = engine.invoke_signed(&caller, &ix, &seeds, &mut budget);

        assert!(engine.active_programs().is_empty());
        assert!(budget.used() <= limit);
        let total: u64 = engine.accounts().values().map(|a| a.lamports).sum();
        assert_eq!(total, 20_000, "lamports must be conserved");
        match result {
            Ok(outcome) => {
                ok += 1;
                assert_eq!(outcome.program_id, program);
                assert!(budget.used() >= outcome.compute_charged);
                // Success implies the privilege ceiling held.
                let pda_signers = derive_pda_signers(&ROOT, &seeds).unwrap_or_default();
                for meta in ix.accounts() {
                    let held = caller.accounts().iter().find(|m| m.id == meta.id).unwrap();
                    assert!(
                        !meta.is_writable || held.is_writable,
                        "writable escalation succeeded"
                    );
                    assert!(
                        !meta.is_signer || held.is_signer || pda_signers.contains(&meta.id),
                        "signer escalation succeeded"
                    );
                }
            }
            Err(e) => {
                err += 1;
                let validation = matches!(
                    e,
                    SbpfError::CpiDepthExceeded { .. }
                        | SbpfError::CpiReentrancy { .. }
                        | SbpfError::CpiProgramNotAllowed { .. }
                        | SbpfError::CpiProgramUnsupported { .. }
                        | SbpfError::CpiAccountNotInCaller { .. }
                        | SbpfError::CpiPrivilegeEscalation { .. }
                        | SbpfError::CpiComputeBudgetExceeded { .. }
                        | SbpfError::CpiArgumentTooLarge { .. }
                        | SbpfError::PdaAddressOnCurve
                );
                if validation {
                    // Only signer-seed derivation may be charged
                    // (100 per signer + seed bytes), and only when
                    // derivation actually ran.
                    let derivation: u64 = seeds
                        .iter()
                        .map(|s| 100 + s.iter().map(|x| x.len() as u64).sum::<u64>())
                        .sum();
                    assert!(
                        budget.used() <= derivation,
                        "validation failure overcharged: {e:?} used={} derivation={derivation}",
                        budget.used()
                    );
                    if matches!(e, SbpfError::PdaAddressOnCurve) {
                        assert_eq!(budget.used(), derivation);
                    }
                    assert_eq!(engine.accounts(), &before_accounts);
                    assert_eq!(engine.return_data(), Some((&ROOT, b"prior".as_slice())));
                } else {
                    // Dispatched failure: state + return data rolled back.
                    assert_eq!(
                        engine.accounts(),
                        &before_accounts,
                        "dispatch failure kept state: {e:?}"
                    );
                    assert_eq!(engine.return_data(), Some((&ROOT, b"prior".as_slice())));
                }
            }
        }
    }
    eprintln!("cpi engine: ok={ok} err={err} of {CPI_ENGINE_ITERS}");
    assert!(ok > 0 && err > 0);
}

#[test]
fn pda_semantic_invariants() {
    let mut rng = Rng::new(0x5044_4153_454d);
    let (mut on_curve, mut off_curve) = (0usize, 0usize);
    for _ in 0..PDA_ITERS {
        let program = rng.id();
        let seed_count = rng.below(20);
        let seeds_owned: Vec<Vec<u8>> = (0..seed_count)
            .map(|_| {
                let len = [0, 1, 16, 32, 33, 64][rng.below(6)];
                rng.bytes(len)
            })
            .collect();
        let seeds: Vec<&[u8]> = seeds_owned.iter().map(|s| s.as_slice()).collect();
        let caps_ok =
            seed_count <= MAX_PDA_SEEDS && seeds_owned.iter().all(|s| s.len() <= MAX_PDA_SEED_LEN);
        match derive_model_pda(&seeds, &program) {
            Ok(addr) => {
                assert!(caps_ok);
                assert_eq!(
                    addr,
                    derive_model_pda(&seeds, &program).unwrap(),
                    "deterministic"
                );
            }
            Err(_) => assert!(!caps_ok),
        }
        match create_program_address(&seeds, &program) {
            Ok(addr) => {
                off_curve += 1;
                assert!(caps_ok);
                assert!(!is_on_curve(&addr), "canonical PDA must be off-curve");
                assert_eq!(addr, derive_model_pda(&seeds, &program).unwrap());
            }
            Err(SbpfError::PdaAddressOnCurve) => {
                on_curve += 1;
                assert!(caps_ok);
                assert!(is_on_curve(&derive_model_pda(&seeds, &program).unwrap()));
            }
            Err(_) => assert!(!caps_ok),
        }
        if seed_count < MAX_PDA_SEEDS {
            match find_program_address(&seeds, &program) {
                Ok((addr, bump)) => {
                    assert!(caps_ok && bump >= 1);
                    assert!(!is_on_curve(&addr));
                    let mut with_bump = seeds.clone();
                    let bump_seed = [bump];
                    with_bump.push(&bump_seed);
                    assert_eq!(create_program_address(&with_bump, &program).unwrap(), addr);
                    // Maximality: every higher bump is on-curve.
                    for higher in (bump as u16 + 1)..=255 {
                        let higher_seed = [higher as u8];
                        let mut trial = seeds.clone();
                        trial.push(&higher_seed);
                        assert_eq!(
                            create_program_address(&trial, &program),
                            Err(SbpfError::PdaAddressOnCurve),
                            "bump {higher} should have been found before {bump}"
                        );
                    }
                }
                Err(_) => assert!(!caps_ok, "find failed within caps"),
            }
        }
        // Signer-seed derivation: caps first, on-curve fails whole set.
        let signer_seeds: CpiSignerSeeds = (0..rng.below(20))
            .map(|_| {
                (0..rng.below(20))
                    .map(|_| {
                        let n = [0, 4, 32, 33][rng.below(4)];
                        rng.bytes(n)
                    })
                    .collect()
            })
            .collect();
        if let Ok(addrs) = derive_pda_signers(&program, &signer_seeds) {
            assert!(signer_seeds.len() <= MAX_CPI_SIGNERS);
            assert_eq!(addrs.len(), signer_seeds.len());
            assert!(addrs.iter().all(|a| !is_on_curve(a)));
        }
    }
    eprintln!("pda: on_curve={on_curve} off_curve={off_curve}");
    assert!(on_curve > 0 && off_curve > 0);
}

// ---------------- receipts + identity ----------------

fn random_receipt(rng: &mut Rng, id: u64) -> WorkReceipt {
    let roles = [
        Role::FullValidator,
        Role::ReplayVerifier,
        Role::StateDiffRelay,
        Role::ArchiveIndexContributor,
        Role::LightClientWatcher,
    ];
    let role = roles[rng.below(roles.len())];
    let plausible = rng.below(2) == 0;
    let count = |rng: &mut Rng| {
        if plausible {
            rng.below(5_000) as u64
        } else {
            rng.pick_u64()
        }
    };
    let mut receipt = WorkReceipt {
        receipt_id: id,
        operator_id: 1 + rng.below(8) as u64,
        epoch: if plausible { 5 } else { rng.pick_u64() },
        role,
        coverage_permille: if plausible {
            1 + rng.below(1000) as u64
        } else {
            rng.pick_u64() % 2001
        },
        txs_verified: count(rng),
        txs_relayed: count(rng) / 10,
        txs_archived: count(rng) / 10,
        bytes_served: count(rng).saturating_mul(100),
        duration_secs: if plausible {
            60 + rng.below(86_400) as u64
        } else {
            rng.pick_u64()
        },
        work_key: {
            let mut k = [0u8; 32];
            k[0] = 1 + rng.below(4) as u8;
            if rng.below(10) == 0 { [0u8; 32] } else { k }
        },
        root_evidence: match rng.below(4) {
            0 => None,
            1 => Some(RootEvidence {
                hash: [0; 32],
                checked_against_canonical_root: true,
            }),
            2 => Some(RootEvidence {
                hash: [4; 32],
                checked_against_canonical_root: false,
            }),
            _ => Some(RootEvidence {
                hash: [4; 32],
                checked_against_canonical_root: true,
            }),
        },
    };
    if plausible {
        match role {
            Role::FullValidator => {
                receipt.coverage_permille = 1000;
                receipt.txs_archived = 0;
            }
            Role::ReplayVerifier => {
                receipt.txs_relayed = 0;
                receipt.txs_archived = 0;
                receipt.bytes_served = 0;
                receipt.txs_verified = receipt.txs_verified.max(1);
            }
            Role::StateDiffRelay => {
                receipt.txs_verified = 0;
                receipt.txs_archived = 0;
                receipt.txs_relayed = receipt.txs_relayed.max(1);
            }
            Role::ArchiveIndexContributor => {
                receipt.txs_verified = 0;
                receipt.txs_archived = receipt.txs_archived.max(1);
            }
            Role::LightClientWatcher => {
                receipt.txs_verified = 0;
                receipt.txs_relayed = 0;
                receipt.txs_archived = 0;
                receipt.bytes_served = 0;
            }
        }
    }
    receipt
}

#[test]
fn receipt_aggregation_invariants() {
    let mut rng = Rng::new(0x5243_5054_3500);
    let (mut ok, mut err) = (0usize, 0usize);
    for _ in 0..RECEIPT_ITERS {
        let mut config = EpochConfig::new(5, rng.pick_u64() % 1_000_000, 1 + rng.below(4) as u64);
        if rng.below(3) == 0 {
            config.epoch_total_txs = Some(1 + rng.below(1_000_000) as u64);
        }
        if rng.below(4) == 0 {
            config.max_score_per_operator = Some(rng.below(10_000) as u128);
        }
        let n = rng.below(12);
        let receipts: Vec<WorkReceipt> = (0..n)
            .map(|i| random_receipt(&mut rng, i as u64 + 1))
            .collect();
        // Score oracle: unchecked evidence = 0; checked but invalid =
        // error (never a positive score for invalid work).
        for receipt in &receipts {
            let creditworthy = receipt
                .root_evidence
                .map(|e| e.is_creditworthy())
                .unwrap_or(false);
            match receipt_score(&config, receipt) {
                Ok(score) => {
                    if !creditworthy {
                        assert_eq!(score, 0);
                    } else {
                        validate_receipt(&config, receipt)
                            .expect("positive-score path must be a valid receipt");
                    }
                }
                Err(_) => assert!(creditworthy, "unchecked evidence must score Ok(0)"),
            }
        }
        match aggregate_epoch(&config, &receipts) {
            Ok(agg) => {
                ok += 1;
                assert!(agg.allocated_credit_units <= agg.total_credit_units);
                if agg.total_raw_score > 0 {
                    assert_eq!(agg.allocated_credit_units, agg.total_credit_units);
                } else {
                    assert_eq!(agg.allocated_credit_units, 0);
                }
                let sum: u64 = agg.operators.iter().map(|o| o.credit_units).sum();
                assert_eq!(sum, agg.allocated_credit_units);
                assert!(
                    agg.operators
                        .windows(2)
                        .all(|w| w[0].operator_id < w[1].operator_id)
                );
                assert!(agg.operators.iter().all(|o| o.share_permille_floor <= 1000));
                // Input order must not matter.
                let mut shuffled = receipts.clone();
                shuffled.reverse();
                if shuffled.len() > 2 {
                    shuffled.swap(0, 2);
                }
                assert_eq!(aggregate_epoch(&config, &shuffled).unwrap(), agg);
            }
            Err(_) => err += 1,
        }
        // Duplicate receipt ids always reject.
        if receipts.len() >= 2 {
            let mut dup = receipts.clone();
            dup[1].receipt_id = dup[0].receipt_id;
            assert!(aggregate_epoch(&config, &dup).is_err());
        }
    }
    eprintln!("receipts: ok={ok} err={err} of {RECEIPT_ITERS}");
    assert!(ok > 0 && err > 0);

    // honest_submissions must not panic on out-of-range assignments or
    // receipt-id overflow (setup helper, but public API).
    let cfg = ReceiptNetworkConfig {
        epoch: 1,
        seed: [9; 32],
        num_chunks: 2,
        txs_per_chunk: 10,
        replication: 1,
        credit_pool_units: 100,
    };
    let assignments = vec![
        ChunkAssignment {
            chunk_id: 0,
            operator_ids: vec![1],
        },
        ChunkAssignment {
            chunk_id: u64::MAX,
            operator_ids: vec![2, 3],
        },
        ChunkAssignment {
            chunk_id: 1,
            operator_ids: vec![4],
        },
    ];
    let subs = honest_submissions(&cfg, &assignments, &[[1; 32], [2; 32]], u64::MAX - 1);
    assert!(
        subs.iter().all(|s| s.chunk_id < 2),
        "out-of-range chunk emitted: {subs:?}"
    );
}

#[test]
fn identity_accounting_invariants() {
    let mut rng = Rng::new(0x4944_454e_5435);
    for _ in 0..IDENTITY_ITERS {
        // Random params, including zero/invalid values: never panic.
        let params = IdentityCostParams {
            min_bond_units: [0, 1, 100, 1000, u64::MAX][rng.below(5)],
            bond_unit_units: [0, 1, 100, u64::MAX][rng.below(4)],
            work_proof_units_per_identity_epoch: rng.pick_u64(),
            bond_lock_epochs: rng.below(5) as u64,
            slash_bps_on_fake: rng.below(20_000) as u64,
            capital_cost_bps_per_epoch: rng.below(20_000) as u64,
            credited_receipts_per_weight_unit_epoch: rng.below(5) as u64,
            max_total_weight: rng.pick_u64(),
        };
        let bond = rng.pick_u64();
        let _ = bond_weight(&params, bond);
        let _ = max_identities_for_bond_budget(&params, bond);
        let _ = bond_needed_for_weight(&params, rng.pick_u64());
        let _ = split_scenario(
            &params,
            bond,
            rng.pick_u64(),
            rng.pick_u64(),
            rng.pick_u64(),
            rng.pick_u64(),
        );

        // Caps hold even for inconsistent weight > total_weight.
        let pool = rng.pick_u64();
        let weight = rng.pick_u64();
        let total = rng.pick_u64();
        assert!(credit_cap_units(pool, weight, total) <= pool);
        assert!(slot_quota(&params, pool, weight, total) <= pool);
        let mut carry = QuotaCarry::new();
        let total_w = 1 + rng.below(1000) as u64;
        for epoch in 0..4 {
            let slots = rng.below(10_000) as u64;
            let w = rng.below(total_w as usize + 1) as u64;
            assert!(carry.advance_for_epoch(epoch, slots, w, total_w) <= slots);
        }

        // Valid params: splitting never raises weight/cap/quota.
        let p = IdentityCostParams::illustrative();
        let budget = rng.below(200_000) as u64;
        let other = rng.below(500) as u64;
        let single = split_scenario(&p, budget, 1, other, 60_000, 300).unwrap();
        for k in 2..=10u64 {
            let split = split_scenario(&p, budget, k, other, 60_000, 300).unwrap();
            assert!(split.total_weight <= single.total_weight);
            assert!(split.total_credit_cap_units <= single.total_credit_cap_units);
            assert!(split.total_slot_quota <= single.total_slot_quota);
            assert!(split.total_work_burned_per_epoch > single.total_work_burned_per_epoch);
        }

        // allocate_capped_credit: repeated operator entries must be
        // aggregated under one cap; total never exceeds the pool.
        let evaluated: Vec<EvaluatedIdentity> = (1..=4u64)
            .map(|id| EvaluatedIdentity {
                operator_id: id,
                bond_units: 10_000,
                weight: [0, 10, 50, 100][rng.below(4)],
                reasons: Vec::new(),
                epoch_cost_units: 0,
                slashable_units: 0,
            })
            .collect();
        let verified: Vec<(u64, u64)> = (0..rng.below(12))
            .map(|_| (1 + rng.below(6) as u64, rng.below(100) as u64))
            .collect();
        let alloc = allocate_capped_credit(10_000, &evaluated, &verified);
        let total_credit: u64 = alloc.iter().map(|a| a.credit_units).sum();
        assert!(total_credit <= 10_000, "allocated {total_credit} over pool");
        let mut seen_ops: Vec<u64> = alloc.iter().map(|a| a.operator_id).collect();
        seen_ops.sort_unstable();
        seen_ops.dedup();
        assert_eq!(
            seen_ops.len(),
            alloc.len(),
            "operator repeated in allocation"
        );
        for a in &alloc {
            assert!(a.credit_units <= a.cap_units);
        }
        // total_weight saturates instead of overflowing.
        let huge = vec![
            EvaluatedIdentity {
                operator_id: 1,
                bond_units: 0,
                weight: u64::MAX,
                reasons: Vec::new(),
                epoch_cost_units: 0,
                slashable_units: 0,
            },
            EvaluatedIdentity {
                operator_id: 2,
                bond_units: 0,
                weight: u64::MAX,
                reasons: Vec::new(),
                epoch_cost_units: 0,
                slashable_units: 0,
            },
        ];
        assert_eq!(total_weight(&huge), u64::MAX);
    }

    // Weighted assignment + evaluation semantic fuzz (valid params).
    let p = IdentityCostParams::illustrative();
    for _ in 0..200 {
        let regs: Vec<IdentityRegistration> = (0..rng.below(12))
            .map(|i| {
                let mut digest = [0u8; 32];
                digest[24..].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                IdentityRegistration {
                    operator_id: if rng.below(10) == 0 { 0 } else { i as u64 + 1 },
                    bond_id: 100 + i as u64,
                    bond_units: [0, 999, 1000, 10_000, 1_000_000][rng.below(5)],
                    work_proof_units: [0, 49, 50, 500][rng.below(4)],
                    work_proof_digest: digest,
                    registered_epoch: rng.below(3) as u64,
                    lock_until_epoch: rng.below(5) as u64,
                }
            })
            .collect();
        if let Ok(evaluated) = evaluate_registrations(&p, &regs, 2) {
            assert!(
                evaluated
                    .windows(2)
                    .all(|w| w[0].operator_id < w[1].operator_id)
            );
            for e in &evaluated {
                assert_eq!(e.eligible(), e.weight > 0 && e.reasons.is_empty());
                if !e.reasons.is_empty() {
                    assert_eq!(e.weight, 0);
                }
            }
        }
        let cfg = WeightedAssignmentConfig {
            epoch: 2,
            seed: [7; 32],
            num_chunks: [0, 1, 50, 100_000, u64::MAX][rng.below(5)],
            replication: rng.below(6) as u64,
        };
        if let Ok(report) = assign_weighted_chunks(&p, &regs, &cfg) {
            assert_eq!(
                report.assigned_slots + report.unfilled_slots,
                cfg.num_chunks * cfg.replication
            );
            for (_, assigned, quota) in &report.slots {
                assert!(assigned <= quota, "quota exceeded");
            }
            for assignment in &report.assignments {
                let mut ids = assignment.operator_ids.clone();
                ids.sort_unstable();
                ids.dedup();
                assert_eq!(
                    ids.len(),
                    assignment.operator_ids.len(),
                    "duplicate replica"
                );
            }
        }
    }
}
