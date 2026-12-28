//! Remaining canonical crypto syscalls.
//!
//! Implemented here: Edwards (curve id 0) `sol_curve_group_op`
//! (add/subtract/multiply) and `sol_curve_multiscalar_mul`, via
//! the established `curve25519-dalek` arithmetic already in
//! shc-core's dependency tree (transitively via the direct
//! `ed25519-dalek` dependency; see the seam note in `sbpf.rs`).
//! Known vectors below are the Edwards25519 base point B and
//! small multiples of it, cross-checked against independent
//! curve arithmetic; identity and -B are the canonical
//! encodings. Non-canonical scalars (at/above the group order
//! L) and non-decompressing points are graceful r0=1 with
//! nothing written; unsupported curve ids / group ops abort
//! with `UnsupportedSyscallContext` (SIMD-0137).
//!
//! Still fail-closed `UnknownSyscall` (no established primitive
//! reachable from this crate's dependencies, none hand-rolled):
//! `sol_keccak256`, `sol_secp256k1_recover`, `sol_blake3`,
//! `sol_poseidon`, `sol_curve_pairing_map`,
//! `sol_alt_bn128_group_op`, `sol_alt_bn128_compression`,
//! `sol_big_mod_exp`. The per-syscall crate seam is documented
//! in the `sbpf.rs` module doc.

use shc_core::sbpf::{
    BuiltinSyscalls, CURVE_GROUP_OP_ADD, CURVE_GROUP_OP_MULTIPLY, CURVE_GROUP_OP_SUBTRACT,
    CURVE25519_EDWARDS, CURVE25519_RISTRETTO, Config, CpiEngine, CpiFrame, CpiSyscalls, INPUT_BASE,
    MAX_CURVE_MULTISCALAR_POINTS, Memory, MemoryRegion, Permissions, Program,
    SYSCALL_COST_CURVE_GROUP_OP_ADD, SYSCALL_COST_CURVE_GROUP_OP_MULTIPLY,
    SYSCALL_COST_CURVE_GROUP_OP_SUBTRACT, SYSCALL_COST_CURVE_MULTISCALAR_MUL_BASE,
    SYSCALL_COST_CURVE_MULTISCALAR_MUL_PER_POINT, SYSCALL_SOL_CURVE_GROUP_OP,
    SYSCALL_SOL_CURVE_MULTISCALAR_MUL, SbpfError, SharedComputeBudget, SyscallHandler,
    UNIMPLEMENTED_CANONICAL_SYSCALLS, encode_raw,
};
use shc_core::system_program::AccountMap;

const DATA: u64 = 0x1_8000_0000;
const TEXT_VADDR: u64 = 0x1_0000_0000;
const SENTINEL: u8 = 0xee;

// Edwards25519 base point B, identity, -B, and 2B/3B/5B
// (compressed Edwards-y encodings).
const BASEPOINT: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];
const IDENTITY: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 1;
    b
};
const NEG_BASEPOINT: [u8; 32] = {
    let mut b = BASEPOINT;
    b[31] |= 0x80;
    b
};
const TWO_BASEPOINT: [u8; 32] = [
    0xc9, 0xa3, 0xf8, 0x6a, 0xae, 0x46, 0x5f, 0x0e, 0x56, 0x51, 0x38, 0x64, 0x51, 0x0f, 0x39, 0x97,
    0x56, 0x1f, 0xa2, 0xc9, 0xe8, 0x5e, 0xa2, 0x1d, 0xc2, 0x29, 0x23, 0x09, 0xf3, 0xcd, 0x60, 0x22,
];
const THREE_BASEPOINT: [u8; 32] = [
    0xd4, 0xb4, 0xf5, 0x78, 0x48, 0x68, 0xc3, 0x02, 0x04, 0x03, 0x24, 0x67, 0x17, 0xec, 0x16, 0x9f,
    0xf7, 0x9e, 0x26, 0x60, 0x8e, 0xa1, 0x26, 0xa1, 0xab, 0x69, 0xee, 0x77, 0xd1, 0xb1, 0x67, 0x12,
];
const FIVE_BASEPOINT: [u8; 32] = [
    0xed, 0xc8, 0x76, 0xd6, 0x83, 0x1f, 0xd2, 0x10, 0x5d, 0x0b, 0x43, 0x89, 0xca, 0x2e, 0x28, 0x31,
    0x66, 0x46, 0x92, 0x89, 0x14, 0x6e, 0x2c, 0xe0, 0x6f, 0xae, 0xfe, 0x98, 0xb2, 0x25, 0x48, 0xdf,
];
// Group order L, little-endian (non-canonical as a scalar).
const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];
// A compressed encoding that does not decompress (from the
// canonical curve25519 test vectors).
const INVALID_POINT: [u8; 32] = [
    120, 140, 152, 233, 41, 227, 203, 27, 87, 115, 25, 251, 219, 5, 84, 148, 117, 38, 84, 60, 87,
    144, 161, 146, 42, 34, 91, 155, 158, 189, 121, 79,
];

fn scalar(n: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&n.to_le_bytes());
    b
}

fn scratch(len: usize) -> Memory {
    Memory::new(vec![MemoryRegion {
        base: DATA,
        data: vec![SENTINEL; len],
        permissions: Permissions::READ_WRITE,
    }])
    .unwrap()
}

fn regs(args: [u64; 5]) -> [u64; 11] {
    let mut r = [0u64; 11];
    r[1..6].copy_from_slice(&args);
    r
}

fn put(memory: &mut Memory, addr: u64, bytes: &[u8]) {
    for (i, chunk) in bytes.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        if chunk.len() < 8 {
            let old = memory.read_bytes(addr + (i * 8) as u64, 8).unwrap();
            buf[chunk.len()..].copy_from_slice(&old[chunk.len()..]);
        }
        memory
            .write(addr + (i * 8) as u64, 8, u64::from_le_bytes(buf))
            .unwrap();
    }
}

/// Run one group_op with left at DATA, right at DATA+64, result
/// at DATA+128. Returns (r0, result bytes, memory).
fn group_op(
    handler: &mut BuiltinSyscalls,
    curve_id: u64,
    op: u64,
    left: &[u8; 32],
    right: &[u8; 32],
) -> Result<(u64, Vec<u8>, Memory), SbpfError> {
    let mut memory = scratch(256);
    put(&mut memory, DATA, left);
    put(&mut memory, DATA + 64, right);
    let r0 = handler.syscall(
        SYSCALL_SOL_CURVE_GROUP_OP,
        &mut regs([curve_id, op, DATA, DATA + 64, DATA + 128]),
        &mut memory,
    )?;
    let result = memory.read_bytes(DATA + 128, 32).unwrap();
    Ok((r0, result, memory))
}

#[test]
fn group_op_add_subtract_known_vectors() {
    let mut handler = BuiltinSyscalls::new();
    // B + B = 2B; B + identity = B; identity + B = B.
    for (left, right, expected) in [
        (BASEPOINT, BASEPOINT, TWO_BASEPOINT),
        (BASEPOINT, IDENTITY, BASEPOINT),
        (IDENTITY, BASEPOINT, BASEPOINT),
        (TWO_BASEPOINT, BASEPOINT, THREE_BASEPOINT),
    ] {
        let (r0, result, memory) = group_op(
            &mut handler,
            CURVE25519_EDWARDS,
            CURVE_GROUP_OP_ADD,
            &left,
            &right,
        )
        .unwrap();
        assert_eq!(r0, 0);
        assert_eq!(result, expected);
        // Neighbours untouched.
        assert_eq!(
            memory.read_bytes(DATA + 160, 16).unwrap(),
            vec![SENTINEL; 16]
        );
    }
    // B - B = identity; identity - B = -B; 3B - B = 2B.
    for (left, right, expected) in [
        (BASEPOINT, BASEPOINT, IDENTITY),
        (IDENTITY, BASEPOINT, NEG_BASEPOINT),
        (THREE_BASEPOINT, BASEPOINT, TWO_BASEPOINT),
        (BASEPOINT, NEG_BASEPOINT, TWO_BASEPOINT),
    ] {
        let (r0, result, _) = group_op(
            &mut handler,
            CURVE25519_EDWARDS,
            CURVE_GROUP_OP_SUBTRACT,
            &left,
            &right,
        )
        .unwrap();
        assert_eq!(r0, 0);
        assert_eq!(result, expected);
    }
}

#[test]
fn group_op_multiply_known_vectors_and_scalar_rejection() {
    let mut handler = BuiltinSyscalls::new();
    // Left operand is the scalar, right is the point.
    for (s, point, expected) in [
        (scalar(0), BASEPOINT, IDENTITY),
        (scalar(1), BASEPOINT, BASEPOINT),
        (scalar(2), BASEPOINT, TWO_BASEPOINT),
        (scalar(3), BASEPOINT, THREE_BASEPOINT),
        (scalar(5), BASEPOINT, FIVE_BASEPOINT),
        (scalar(7), IDENTITY, IDENTITY),
        // (L - 1) * B = -B: the largest canonical scalar.
        (
            {
                let mut b = GROUP_ORDER;
                b[0] -= 1;
                b
            },
            BASEPOINT,
            NEG_BASEPOINT,
        ),
    ] {
        let (r0, result, _) = group_op(
            &mut handler,
            CURVE25519_EDWARDS,
            CURVE_GROUP_OP_MULTIPLY,
            &s,
            &point,
        )
        .unwrap();
        assert_eq!(r0, 0, "scalar {s:?}");
        assert_eq!(result, expected, "scalar {s:?}");
    }
    // Non-canonical scalars (L, L + 1, 2^256 - 1) are rejected
    // with r0=1 and nothing written -- never reduced mod L.
    let mut l_plus_one = GROUP_ORDER;
    l_plus_one[0] += 1;
    for s in [GROUP_ORDER, l_plus_one, [0xffu8; 32]] {
        let (r0, result, _) = group_op(
            &mut handler,
            CURVE25519_EDWARDS,
            CURVE_GROUP_OP_MULTIPLY,
            &s,
            &BASEPOINT,
        )
        .unwrap();
        assert_eq!(r0, 1, "scalar {s:?}");
        assert_eq!(result, vec![SENTINEL; 32]);
    }
}

#[test]
fn group_op_invalid_point_and_unsupported_ids() {
    let mut handler = BuiltinSyscalls::new();
    // Invalid point on either side of add/subtract, or as the
    // multiply point: r0=1, result untouched.
    for (op, left, right) in [
        (CURVE_GROUP_OP_ADD, INVALID_POINT, BASEPOINT),
        (CURVE_GROUP_OP_ADD, BASEPOINT, INVALID_POINT),
        (CURVE_GROUP_OP_SUBTRACT, BASEPOINT, INVALID_POINT),
        (CURVE_GROUP_OP_MULTIPLY, scalar(2), INVALID_POINT),
    ] {
        let (r0, result, _) =
            group_op(&mut handler, CURVE25519_EDWARDS, op, &left, &right).unwrap();
        assert_eq!(r0, 1);
        assert_eq!(result, vec![SENTINEL; 32]);
    }
    // Ristretto and unknown curve ids abort, never a verdict;
    // unknown group ops abort too. Nothing is written.
    for curve_id in [CURVE25519_RISTRETTO, 2, u64::MAX] {
        let mut memory = scratch(256);
        put(&mut memory, DATA, &BASEPOINT);
        put(&mut memory, DATA + 64, &BASEPOINT);
        let before = memory.clone();
        assert_eq!(
            handler.syscall(
                SYSCALL_SOL_CURVE_GROUP_OP,
                &mut regs([curve_id, CURVE_GROUP_OP_ADD, DATA, DATA + 64, DATA + 128]),
                &mut memory
            ),
            Err(SbpfError::UnsupportedSyscallContext(
                "sol_curve_group_op: unsupported curve_id"
            ))
        );
        assert_eq!(memory, before);
    }
    let mut memory = scratch(256);
    put(&mut memory, DATA, &BASEPOINT);
    put(&mut memory, DATA + 64, &BASEPOINT);
    let before = memory.clone();
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_CURVE_GROUP_OP,
            &mut regs([CURVE25519_EDWARDS, 3, DATA, DATA + 64, DATA + 128]),
            &mut memory
        ),
        Err(SbpfError::UnsupportedSyscallContext(
            "sol_curve_group_op: unsupported group_op"
        ))
    );
    assert_eq!(memory, before);
}

#[test]
fn group_op_pointer_validation_and_aliasing() {
    let mut handler = BuiltinSyscalls::new();
    // Out-of-bounds input / result and read-only result are
    // memory errors, nothing written.
    let mut memory = scratch(256);
    put(&mut memory, DATA, &BASEPOINT);
    let before = memory.clone();
    for args in [
        [
            CURVE25519_EDWARDS,
            CURVE_GROUP_OP_ADD,
            DATA + 100_000,
            DATA,
            DATA + 128,
        ],
        [CURVE25519_EDWARDS, CURVE_GROUP_OP_ADD, DATA, 0, DATA + 128],
        [
            CURVE25519_EDWARDS,
            CURVE_GROUP_OP_ADD,
            DATA,
            DATA,
            DATA + 240,
        ],
    ] {
        assert!(matches!(
            handler.syscall(SYSCALL_SOL_CURVE_GROUP_OP, &mut regs(args), &mut memory),
            Err(SbpfError::MemoryOutOfBounds { .. })
        ));
        assert_eq!(memory, before);
    }
    let mut memory = Memory::new(vec![MemoryRegion {
        base: DATA,
        data: vec![SENTINEL; 256],
        permissions: Permissions::READ_ONLY,
    }])
    .unwrap();
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_CURVE_GROUP_OP,
            &mut regs([
                CURVE25519_EDWARDS,
                CURVE_GROUP_OP_ADD,
                DATA,
                DATA,
                DATA + 128
            ]),
            &mut memory
        ),
        Err(SbpfError::MemoryPermissionDenied { write: true, .. })
    ));
    // Result aliasing an input is deterministic: inputs are
    // snapshotted before the write (B + B into B's slot = 2B).
    let mut memory = scratch(256);
    put(&mut memory, DATA, &BASEPOINT);
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_CURVE_GROUP_OP,
                &mut regs([CURVE25519_EDWARDS, CURVE_GROUP_OP_ADD, DATA, DATA, DATA]),
                &mut memory
            )
            .unwrap(),
        0
    );
    assert_eq!(memory.read_bytes(DATA, 32).unwrap(), TWO_BASEPOINT);
}

#[test]
fn multiscalar_mul_known_vectors_and_rejection() {
    let mut handler = BuiltinSyscalls::new();
    let run = |handler: &mut BuiltinSyscalls,
               scalars: &[[u8; 32]],
               points: &[[u8; 32]]|
     -> Result<(u64, Vec<u8>), SbpfError> {
        let mut memory = scratch(4096);
        for (i, s) in scalars.iter().enumerate() {
            put(&mut memory, DATA + (i * 32) as u64, s);
        }
        for (i, p) in points.iter().enumerate() {
            put(&mut memory, DATA + 1024 + (i * 32) as u64, p);
        }
        let r0 = handler.syscall(
            SYSCALL_SOL_CURVE_MULTISCALAR_MUL,
            &mut regs([
                CURVE25519_EDWARDS,
                DATA,
                DATA + 1024,
                scalars.len() as u64,
                DATA + 2048,
            ]),
            &mut memory,
        )?;
        Ok((r0, memory.read_bytes(DATA + 2048, 32).unwrap()))
    };
    // 2B + 3B = 5B; 1B + 1(-B) = identity; single term = mul.
    assert_eq!(
        run(
            &mut handler,
            &[scalar(2), scalar(3)],
            &[BASEPOINT, BASEPOINT]
        )
        .unwrap(),
        (0, FIVE_BASEPOINT.to_vec())
    );
    assert_eq!(
        run(
            &mut handler,
            &[scalar(1), scalar(1)],
            &[BASEPOINT, NEG_BASEPOINT]
        )
        .unwrap(),
        (0, IDENTITY.to_vec())
    );
    assert_eq!(
        run(&mut handler, &[scalar(3)], &[BASEPOINT]).unwrap(),
        (0, THREE_BASEPOINT.to_vec())
    );
    // Any invalid point or non-canonical scalar anywhere in
    // the list: r0=1, nothing written.
    for (scalars, points) in [
        (vec![scalar(1), scalar(1)], vec![BASEPOINT, INVALID_POINT]),
        (vec![scalar(1), GROUP_ORDER], vec![BASEPOINT, BASEPOINT]),
        (vec![[0xffu8; 32]], vec![BASEPOINT]),
    ] {
        let (r0, result) = run(&mut handler, &scalars, &points).unwrap();
        assert_eq!(r0, 1);
        assert_eq!(result, vec![SENTINEL; 32]);
    }
    // Empty MSM is the identity and dereferences neither array:
    // null pointers are accepted.
    let mut memory = scratch(256);
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_CURVE_MULTISCALAR_MUL,
                &mut regs([CURVE25519_EDWARDS, 0, 0, 0, DATA + 128]),
                &mut memory
            )
            .unwrap(),
        0
    );
    assert_eq!(memory.read_bytes(DATA + 128, 32).unwrap(), IDENTITY);
    // Ristretto / unknown curve ids abort.
    for curve_id in [CURVE25519_RISTRETTO, 99] {
        let mut memory = scratch(256);
        let before = memory.clone();
        assert_eq!(
            handler.syscall(
                SYSCALL_SOL_CURVE_MULTISCALAR_MUL,
                &mut regs([curve_id, DATA, DATA + 64, 1, DATA + 128]),
                &mut memory
            ),
            Err(SbpfError::UnsupportedSyscallContext(
                "sol_curve_multiscalar_mul: unsupported curve_id"
            ))
        );
        assert_eq!(memory, before);
    }
    // Over the cap: explicit argument-too-large at quote and at
    // dispatch, before any array is read.
    let over = MAX_CURVE_MULTISCALAR_POINTS + 1;
    let mut memory = scratch(256);
    assert_eq!(
        handler.syscall_compute_cost(
            SYSCALL_SOL_CURVE_MULTISCALAR_MUL,
            &regs([CURVE25519_EDWARDS, DATA, DATA + 64, over, DATA + 128]),
            &memory
        ),
        Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_curve_multiscalar_mul",
            len: over,
            max: MAX_CURVE_MULTISCALAR_POINTS,
        })
    );
    assert_eq!(
        handler.syscall(
            SYSCALL_SOL_CURVE_MULTISCALAR_MUL,
            &mut regs([CURVE25519_EDWARDS, DATA, DATA + 64, over, DATA + 128]),
            &mut memory
        ),
        Err(SbpfError::SyscallArgumentTooLarge {
            syscall: "sol_curve_multiscalar_mul",
            len: over,
            max: MAX_CURVE_MULTISCALAR_POINTS,
        })
    );
    // Arrays running past the region end are memory errors.
    let mut memory = scratch(256);
    put(&mut memory, DATA, &scalar(1));
    assert!(matches!(
        handler.syscall(
            SYSCALL_SOL_CURVE_MULTISCALAR_MUL,
            &mut regs([CURVE25519_EDWARDS, DATA, DATA + 240, 1, DATA + 128]),
            &mut memory
        ),
        Err(SbpfError::MemoryOutOfBounds { .. })
    ));
}

#[test]
fn curve_syscall_cost_quotes_are_canonical() {
    let mut handler = BuiltinSyscalls::new();
    let memory = scratch(256);
    for (op, cost) in [
        (CURVE_GROUP_OP_ADD, SYSCALL_COST_CURVE_GROUP_OP_ADD),
        (
            CURVE_GROUP_OP_SUBTRACT,
            SYSCALL_COST_CURVE_GROUP_OP_SUBTRACT,
        ),
        (
            CURVE_GROUP_OP_MULTIPLY,
            SYSCALL_COST_CURVE_GROUP_OP_MULTIPLY,
        ),
    ] {
        assert_eq!(
            handler
                .syscall_compute_cost(
                    SYSCALL_SOL_CURVE_GROUP_OP,
                    &regs([CURVE25519_EDWARDS, op, DATA, DATA + 64, DATA + 128]),
                    &memory
                )
                .unwrap(),
            cost
        );
    }
    // Canonical Agave Edwards values, pinned.
    assert_eq!(SYSCALL_COST_CURVE_GROUP_OP_ADD, 473);
    assert_eq!(SYSCALL_COST_CURVE_GROUP_OP_SUBTRACT, 475);
    assert_eq!(SYSCALL_COST_CURVE_GROUP_OP_MULTIPLY, 2_177);
    assert_eq!(SYSCALL_COST_CURVE_MULTISCALAR_MUL_BASE, 2_273);
    assert_eq!(SYSCALL_COST_CURVE_MULTISCALAR_MUL_PER_POINT, 758);
    // MSM: empty and single pay the base; each additional point
    // adds the per-point cost.
    for (count, cost) in [
        (0, SYSCALL_COST_CURVE_MULTISCALAR_MUL_BASE),
        (1, SYSCALL_COST_CURVE_MULTISCALAR_MUL_BASE),
        (
            2,
            SYSCALL_COST_CURVE_MULTISCALAR_MUL_BASE + SYSCALL_COST_CURVE_MULTISCALAR_MUL_PER_POINT,
        ),
        (
            10,
            SYSCALL_COST_CURVE_MULTISCALAR_MUL_BASE
                + 9 * SYSCALL_COST_CURVE_MULTISCALAR_MUL_PER_POINT,
        ),
    ] {
        assert_eq!(
            handler
                .syscall_compute_cost(
                    SYSCALL_SOL_CURVE_MULTISCALAR_MUL,
                    &regs([CURVE25519_EDWARDS, DATA, DATA + 64, count, DATA + 128]),
                    &memory
                )
                .unwrap(),
            cost
        );
    }
}

#[test]
fn remaining_crypto_syscalls_stay_fail_closed() {
    // Exact remaining gap after this track.
    let names: Vec<&str> = UNIMPLEMENTED_CANONICAL_SYSCALLS
        .iter()
        .map(|(_, name)| *name)
        .collect();
    assert_eq!(
        names,
        [
            "sol_keccak256",
            "sol_secp256k1_recover",
            "sol_blake3",
            "sol_poseidon",
            "sol_curve_pairing_map",
            "sol_alt_bn128_group_op",
            "sol_alt_bn128_compression",
            "sol_big_mod_exp",
        ]
    );
    let mut handler = BuiltinSyscalls::new();
    for (hash, _name) in UNIMPLEMENTED_CANONICAL_SYSCALLS {
        let mut memory = scratch(512);
        let before = memory.clone();
        assert_eq!(
            handler
                .syscall_compute_cost(*hash, &regs([DATA, 1, DATA + 64, 0, 0]), &memory)
                .unwrap(),
            0
        );
        assert_eq!(
            handler.syscall(*hash, &mut regs([DATA, 1, DATA + 64, 0, 0]), &mut memory),
            Err(SbpfError::UnknownSyscall { hash: *hash })
        );
        assert_eq!(memory, before);
    }
    assert!(handler.logs().is_empty());
}

// ---- guest run + CPI delegation -------------------------------------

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
    b[24..32].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[48..52].copy_from_slice(&3u32.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    let p = phoff;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
    b[p + 8..p + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
    b[p + 16..p + 24].copy_from_slice(&TEXT_VADDR.to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&(text_len as u64).to_le_bytes());
    b[p + 40..p + 48].copy_from_slice(&(text_len as u64).to_le_bytes());
    b[p + 48..p + 56].copy_from_slice(&8u64.to_le_bytes());
    for (i, slot) in text.iter().enumerate() {
        b[text_off + i * 8..text_off + i * 8 + 8].copy_from_slice(slot);
    }
    b
}

fn lddw(dst: u8, imm: u64) -> [[u8; 8]; 2] {
    [
        encode_raw(0x18, dst, 0, 0, imm as u32 as i32),
        encode_raw(0, 0, 0, 0, (imm >> 32) as u32 as i32),
    ]
}

#[test]
fn guest_run_group_op_metering_and_limit_atomicity() {
    // Input layout: scalar 2 at +0, basepoint at +64, result at
    // +128. Program: r1=0 (Edwards), r2=2 (multiply),
    // r3=INPUT, r4=INPUT+64, r5=INPUT+128, call, exit.
    let mut text = Vec::new();
    text.push(encode_raw(0xb7, 1, 0, 0, CURVE25519_EDWARDS as i32));
    text.push(encode_raw(0xb7, 2, 0, 0, CURVE_GROUP_OP_MULTIPLY as i32));
    text.extend(lddw(3, INPUT_BASE));
    text.extend(lddw(4, INPUT_BASE + 64));
    text.extend(lddw(5, INPUT_BASE + 128));
    text.push(encode_raw(0x85, 0, 0, 0, SYSCALL_SOL_CURVE_GROUP_OP as i32));
    text.push(encode_raw(0x95, 0, 0, 0, 0));
    let program = Program::from_elf(&make_elf(&text)).unwrap();
    let mut input = vec![0u8; 512];
    input[..32].copy_from_slice(&scalar(2));
    input[64..96].copy_from_slice(&BASEPOINT);
    // Slots: 1+1+2+2+2+1+1 = 10, plus the multiply quote.
    let total = 10 + SYSCALL_COST_CURVE_GROUP_OP_MULTIPLY;
    let cfg = Config {
        compute_limit: total,
        writable_input: true,
        ..Config::default()
    };
    let mut handler = BuiltinSyscalls::new();
    let out = program
        .run_with_syscalls(&input, &cfg, &mut handler)
        .unwrap();
    assert_eq!(out.return_value, 0);
    assert_eq!(out.compute_used, total);
    assert_eq!(
        out.memory.read_bytes(INPUT_BASE + 128, 32).unwrap(),
        TWO_BASEPOINT
    );
    // One unit short: quoted before dispatch, no partial run.
    let cfg = Config {
        compute_limit: total - 1,
        writable_input: true,
        ..Config::default()
    };
    assert!(matches!(
        program.run_with_syscalls(&input, &cfg, &mut handler),
        Err(SbpfError::ComputeLimitExceeded { .. })
    ));
}

#[test]
fn cpi_handler_delegates_curve_ops() {
    let caller = CpiFrame::new([200; 32], Vec::new()).unwrap();
    let engine = CpiEngine::new(AccountMap::new(), 4).unwrap();
    let mut handler = CpiSyscalls::new(caller, engine, SharedComputeBudget::new(1_000_000));
    let mut memory = scratch(512);
    put(&mut memory, DATA, &BASEPOINT);
    put(&mut memory, DATA + 64, &BASEPOINT);
    assert_eq!(
        handler
            .syscall_compute_cost(
                SYSCALL_SOL_CURVE_GROUP_OP,
                &regs([
                    CURVE25519_EDWARDS,
                    CURVE_GROUP_OP_ADD,
                    DATA,
                    DATA + 64,
                    DATA + 128
                ]),
                &memory
            )
            .unwrap(),
        SYSCALL_COST_CURVE_GROUP_OP_ADD
    );
    assert_eq!(
        handler
            .syscall(
                SYSCALL_SOL_CURVE_GROUP_OP,
                &mut regs([
                    CURVE25519_EDWARDS,
                    CURVE_GROUP_OP_ADD,
                    DATA,
                    DATA + 64,
                    DATA + 128
                ]),
                &mut memory
            )
            .unwrap(),
        0
    );
    assert_eq!(memory.read_bytes(DATA + 128, 32).unwrap(), TWO_BASEPOINT);
}
